"""Line-delimited JSON-RPC stdio loop and transparent Host MCP proxy."""

from __future__ import annotations

import base64
import io
import json
import math
import os
import posixpath
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import BoundedSemaphore, Lock
from typing import Any, Callable, TextIO
from urllib.request import Request, urlopen

from . import __version__
from .endpoint import HostEndpoint
from .http_mcp import MCPHTTPClient, MCPTransportError
from .selfupdate import current_vmp_core_version, mcp_update_notice
from decrypthub_vmp_core.mcp_tools import (
    LiveBridge,
    VMP_TOOL_NAMES,
    dispatch_vmp_tool,
    vmp_tool_definitions,
)

_MAPS_LINE_RE = re.compile(
    r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+(\S+)\s+([0-9a-fA-F]+)\s+\S+\s+\d+(?:\s+(.*))?$"
)
_MAX_MEM_COALESCE_SPAN = 65536
_MAX_MEM_COALESCE_GAP = 4096
_OOP_READ_CHUNK_MAX = 65536
_MAPS_PAGE_LIMIT = 512
_MAPS_MAX_PAGES = 32
_ARTIFACT_READ_CHUNK = 262144
_ARTIFACT_MAX_BYTES = 64 * 1024 * 1024
_ANDROID_SYSROOT_CACHE_LIBS: frozenset[str] = frozenset({
    "libc.so",
    "libm.so",
    "libc++_shared.so",
    "libz.so",
    "libdl.so",
    "liblog.so",
    "libstdc++.so",
    "libandroid.so",
    "libnativewindow.so",
})
_JNI_PRIM_MAP: dict[str, str] = {
    "Z": "boolean",
    "B": "byte",
    "C": "char",
    "S": "short",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}


def _android_sysroot_cache_dir() -> Path:
    env_dir = os.environ.get("DECRYPTHUB_SYSROOT_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".decrypthub" / "sysroot" / "android").resolve()


def _parse_hex_addr(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = int(text, 16)
            return parsed if parsed >= 0 else None
        except ValueError:
            return None
    return None


def _decode_mem_bytes(payload: dict[str, Any] | None) -> bytes | None:
    if not isinstance(payload, dict) or payload.get("ok") is False:
        return None
    for b64_key in ("b64", "base64"):
        b64_str = payload.get(b64_key)
        if isinstance(b64_str, str) and b64_str:
            try:
                return base64.b64decode(b64_str)
            except ValueError:
                return None
    hex_str = (
        payload.get("hex")
        or payload.get("dataHex")
        or (payload.get("data") if isinstance(payload.get("data"), str) else None)
    )
    if isinstance(hex_str, str) and hex_str:
        try:
            return bytes.fromhex(hex_str.replace(" ", "").replace("\n", ""))
        except ValueError:
            return None
    return None


def _normalize_map_entry(entry: Any) -> dict[str, Any] | None:
    if isinstance(entry, str):
        m = _MAPS_LINE_RE.match(entry.strip())
        if not m:
            return None
        start = int(m.group(1), 16)
        end = int(m.group(2), 16)
        if end <= start:
            return None
        return {
            "start": start,
            "end": end,
            "perms": m.group(3),
            "offset": int(m.group(4), 16),
            "path": (m.group(5) or "").strip(),
        }
    if isinstance(entry, dict):
        raw_start = entry["start"] if "start" in entry else (
            entry["startAddr"] if "startAddr" in entry else entry.get("base")
        )
        raw_end = entry["end"] if "end" in entry else entry.get("endAddr")
        start = _parse_hex_addr(raw_start)
        end = _parse_hex_addr(raw_end)
        if end is None and start is not None:
            raw_size = entry.get("size")
            if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size > 0:
                end = start + raw_size
        if start is None or end is None or end <= start:
            return None
        raw_off = entry["offset"] if "offset" in entry else (
            entry["fileOffset"] if "fileOffset" in entry else entry.get("off")
        )
        offset = _parse_hex_addr(raw_off) or 0
        perms = str(entry.get("perms") or entry.get("prot") or "")
        path = str(entry.get("path") or entry.get("name") or entry.get("file") or "").strip()
        return {
            "start": start,
            "end": end,
            "perms": perms,
            "offset": offset,
            "path": path,
        }
    return None


def _jni_sig_to_java_params(sig: str) -> list[str] | None:
    """Convert a JNI method descriptor like `(Ljava/lang/String;[BI)V` to ADH java_call param types."""
    text = (sig or "").strip()
    if not text.startswith("(") or ")" not in text:
        return None
    inner = text[1 : text.index(")")]
    params: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        dims = 0
        while i < n and inner[i] == "[":
            dims += 1
            i += 1
        if i >= n:
            break
        ch = inner[i]
        if ch in _JNI_PRIM_MAP:
            base = _JNI_PRIM_MAP[ch]
            i += 1
        elif ch == "L":
            semi = inner.find(";", i + 1)
            if semi < 0:
                return None
            base = inner[i + 1 : semi].replace("/", ".")
            i = semi + 1
        else:
            return None
        params.append(base + ("[]" * dims))
    return params


def _jni_sig_return_type(sig: str) -> str:
    """Extract the return-type descriptor after `)` in a JNI signature, e.g. `(...)Z` -> `Z`."""
    text = (sig or "").strip()
    close = text.find(")")
    if not text.startswith("(") or close < 0:
        return ""
    return text[close + 1 :].strip()


def _signed_int_mask(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    u = val & mask
    sign = 1 << (bits - 1)
    return u - (1 << bits) if (u & sign) else u


def _coerce_java_call_arg(item: Any, param_type: str | None, *, is_jni: bool = False) -> Any:
    """Coerce a raw Python/ARM64-register argument to match ADH `validateJavaCallArgs`."""
    if isinstance(item, dict) and item.get("type") == "bytes" and "hex" in item:
        return {"$bytesHex": str(item["hex"])}
    if isinstance(item, (bytes, bytearray)):
        return {"$bytesHex": bytes(item).hex()}
    if not param_type:
        return item

    pt = param_type.strip()
    if pt in ("boolean", "java.lang.Boolean"):
        if isinstance(item, bool):
            return item
        if isinstance(item, int):
            return bool(item)
        if isinstance(item, str):
            low = item.strip().lower()
            if low in ("true", "1"):
                return True
            if low in ("false", "0"):
                return False
        return bool(item)
    if pt in ("byte", "java.lang.Byte"):
        if isinstance(item, bool):
            return 1 if item else 0
        if isinstance(item, int):
            return _signed_int_mask(item, 8)
        return item
    if pt in ("short", "java.lang.Short"):
        if isinstance(item, bool):
            return 1 if item else 0
        if isinstance(item, int):
            return _signed_int_mask(item, 16)
        return item
    if pt in ("int", "java.lang.Integer"):
        if isinstance(item, bool):
            return 1 if item else 0
        if isinstance(item, int):
            return _signed_int_mask(item, 32)
        return item
    if pt in ("long", "java.lang.Long"):
        if isinstance(item, bool):
            return 1 if item else 0
        if isinstance(item, int):
            return _signed_int_mask(item, 64)
        return item
    if pt in ("char", "java.lang.Character"):
        if isinstance(item, int) and not isinstance(item, bool):
            code = item & 0xFFFF
            # validateJavaCallArgs requires a 1-byte ASCII char for agent java_call.cpp
            if code > 0x7F and (code & 0xFF) <= 0x7F:
                code = code & 0xFF
            return chr(code)
        if isinstance(item, str) and len(item) > 1:
            return item[0]
        return item
    if is_jni and item == 0 and not isinstance(item, bool):
        if pt not in ("float", "double", "java.lang.Float", "java.lang.Double"):
            return None
    return item


def _coerce_java_call_result(ret_val: Any, return_type: str, result_hex: str | None = None) -> Any:
    """Coerce stringified `java_call` return values back to typed Python / bytes payloads."""
    rt = (return_type or "").strip()
    if rt in ("V", "void"):
        return None
    if isinstance(ret_val, dict) and "$bytesHex" in ret_val:
        return {"type": "bytes", "hex": str(ret_val["$bytesHex"])}
    if ret_val == "null" and rt not in ("", "java.lang.String", "Ljava/lang/String;", "java.lang.CharSequence"):
        return None
    if isinstance(result_hex, str) and ret_val is not None:
        return {"type": "bytes", "hex": result_hex}
    if isinstance(ret_val, str) and ret_val.startswith("$bytesHex:"):
        return {"type": "bytes", "hex": ret_val[len("$bytesHex:") :]}
    if rt in ("Z", "boolean", "java.lang.Boolean"):
        if isinstance(ret_val, bool):
            return ret_val
        if isinstance(ret_val, str):
            return ret_val.strip().lower() == "true"
        if isinstance(ret_val, (int, float)):
            return bool(ret_val)
        return ret_val
    if rt in ("B", "S", "I", "J", "byte", "short", "int", "long", "java.lang.Byte", "java.lang.Short", "java.lang.Integer", "java.lang.Long"):
        if isinstance(ret_val, str):
            try:
                return int(ret_val.strip(), 0)
            except ValueError:
                return ret_val
        return ret_val
    if rt in ("C", "char", "java.lang.Character"):
        if isinstance(ret_val, str) and len(ret_val) == 1:
            return ord(ret_val)
        return ret_val
    if rt in ("F", "D", "float", "double", "java.lang.Float", "java.lang.Double"):
        if isinstance(ret_val, str):
            try:
                return float(ret_val.strip())
            except ValueError:
                return ret_val
        return ret_val
    return ret_val


def _normalize_native_call_arg(item: Any, *, default_outbuf_size: int = 32) -> tuple[Any, bool]:
    """Normalize one `adh.call` argument spec; returns `(normalized, is_outbuf)`."""
    if isinstance(item, dict):
        atype = str(item.get("type") or "").lower()
        if atype == "bytes":
            raw_b = item.get("hex")
            if not isinstance(raw_b, str):
                val_b = item.get("value", item.get("data", b""))
                raw_b = bytes(val_b).hex() if isinstance(val_b, (bytes, bytearray)) else str(val_b or "")
            return {"type": "bytes", "hex": raw_b}, False
        if atype == "cstr":
            return {"type": "cstr", "value": str(item.get("value") or "")}, False
        if atype == "outbuf":
            sz = max(1, int(item.get("size", default_outbuf_size)))
            return {"type": "outbuf", "size": sz}, True
        if atype == "int":
            val_i = item.get("value", 0)
            return (int(val_i, 0) if isinstance(val_i, str) else int(val_i)), False
        return item, False
    if isinstance(item, (bytes, bytearray)):
        return {"type": "bytes", "hex": bytes(item).hex()}, False
    if isinstance(item, bool):
        return (1 if item else 0), False
    if isinstance(item, int):
        return item, False
    if isinstance(item, str):
        try:
            return int(item, 0), False
        except ValueError:
            return {"type": "cstr", "value": item}, False
    return item, False


def _normalize_java_class_name(raw: str) -> str:
    text = (raw or "").strip()
    if text.startswith("L") and text.endswith(";") and len(text) > 2:
        text = text[1:-1]
    return text.replace("/", ".")


def _resolve_module_map_path(name: str, maps: list[dict[str, Any]]) -> str | None:
    """Resolve a module basename or symlink path (e.g. `/system/lib64/libc.so`) to its canonical
    real backing path from `/proc/<pid>/maps` (e.g. `/apex/com.android.runtime/lib64/bionic/libc.so`).
    """
    norm = name.replace("\\", "/").strip()
    if not norm:
        return None
    base = posixpath.basename(norm)
    if not base or base in (".", ".."):
        return None

    seen_paths: list[str] = []
    seen_set: set[str] = set()
    for row in maps:
        mpath = str(row.get("path") or "").strip()
        if not mpath or not mpath.startswith("/") or mpath.startswith("/dev/") or mpath.endswith("(deleted)"):
            continue
        if mpath not in seen_set:
            seen_set.add(mpath)
            seen_paths.append(mpath)

    # 1. Exact path match (unless a /system/ path has a canonical /apex/ backing in maps)
    base_matches = [p for p in seen_paths if posixpath.basename(p) == base]
    if norm in seen_set and not (norm.startswith("/system/") and any("/apex/" in p for p in base_matches)):
        return norm

    # 2. Canonical basename match (resolves `/system/lib64/libc.so` -> `/apex/.../lib64/.../libc.so`)
    if base_matches:
        base_matches.sort(
            key=lambda p: (
                0 if "/apex/" in p else 1,
                0 if ("/lib64/" in p or "/arm64/" in p or "/arm64-v8a/" in p) else 1,
                len(p),
                p,
            )
        )
        return base_matches[0]

    # 3. Suffix match when caller passed a relative subpath
    suffix = "/" + norm.lstrip("/")
    for p in seen_paths:
        if p.endswith(suffix):
            return p

    # 4. Direct path fallback if maps did not contain the module
    return norm if norm.startswith("/") else None


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{os.getpid()}.tmp"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, dest)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _request_id(message: Any) -> Any:
    value = message.get("id") if isinstance(message, dict) else None
    if type(value) in (str, int) or value is None:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    return None


def _error_response(message: Any, code: int, detail: str) -> dict[str, Any] | None:
    if isinstance(message, dict) and "id" not in message:
        print(f"adh: {detail}", file=sys.stderr, flush=True)
        return None
    return {"jsonrpc": "2.0", "id": _request_id(message),
            "error": {"code": code, "message": detail}}


class TransparentProxy:
    """Host MCP JSON-RPC proxy with optional focused tool surface and safe single-agent auto-control."""

    FOCUSED_CORE_TOOLS: tuple[str, ...] = (
        "quick_triage",
        "analyze_app",
        "process_list",
        "devices",
        "capture_controls",
        "runtime_diagnostics",
        "analysis_guide",
        "unpack_package",
        "dex_index_search",
        "dex_xref",
        "native_symbols",
        "native_xref",
        "crypto_variant_scan",
        "java_hook",
        "java_call",
        "java_call_result",
        "java_enum",
        "native_hook",
        "native_look",
        "native_backtrace",
        "native_call",
        "memory_maps",
        "memory_read",
        "memory_read_chain",
        "memory_search",
        "memory_disasm",
        "trace_session",
        "jni_hook",
        "jni_env_hook",
        "dumps_list",
        "artifact_read",
        "script_eval",
        "root_watch",
        "live_captures",
        "capture_detail",
        "http_exchanges",
        "crypto_evidence",
        "batch_ops",
        "operations",
        *VMP_TOOL_NAMES,
    )

    _FIND_TOOLS_DEF: dict[str, Any] = {
        "name": "adh_find_tools",
        "description": (
            "Search the full Host ADH tool catalogue (95+ tools) by keyword or exact names and inspect full "
            "descriptions/inputSchemas on demand. Any discovered tool can then be called directly via normal tool call."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Case-insensitive substring matched against tool name and description"},
                "names": {"type": "array", "items": {"type": "string"}, "description": "Exact tool names to inspect"},
                "includeSchema": {"type": "boolean", "description": "Include full inputSchema and unabridged description (default false)"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Max results (default 25)"},
            },
        },
    }

    def __init__(
        self,
        endpoint: HostEndpoint,
        *,
        auto_control: bool = False,
        profile: str = "full",
    ) -> None:
        if profile not in ("full", "focused"):
            raise ValueError(f"unsupported MCP profile: {profile}")
        self._endpoint = endpoint
        self._client = MCPHTTPClient(endpoint)
        self._auto_control = auto_control
        self._profile = profile
        self._tools_lock = Lock()
        self._cached_tools: list[dict[str, Any]] | None = None

    @staticmethod
    def _compact_description(name: str, text: str, limit: int = 280) -> str:
        clean = " ".join(text.split())
        if len(clean) <= limit:
            return clean
        cut = clean[:limit]
        for sep in (". ", "。", "; "):
            idx = cut.rfind(sep)
            if idx >= 80:
                cut = cut[: idx + len(sep)].rstrip()
                break
        return f"{cut} [call adh_find_tools(names=[\"{name}\"], includeSchema=true) for full spec]"

    @staticmethod
    def _parse_tool_payload(response: Any) -> dict[str, Any] | None:
        if not isinstance(response, dict):
            return None
        result = response.get("result")
        if not isinstance(result, dict):
            return None
        content = result.get("content")
        if not isinstance(content, list) or not content or not isinstance(content[0], dict):
            return None
        text = content[0].get("text")
        if not isinstance(text, str):
            return None
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None

    def _fetch_all_tools(self) -> list[dict[str, Any]]:
        with self._tools_lock:
            if self._cached_tools is not None:
                return list(self._cached_tools)
        reply = self._client.send({"jsonrpc": "2.0", "id": "adh-proxy-tools-cache", "method": "tools/list", "params": {}})
        tools = reply.get("result", {}).get("tools") if isinstance(reply, dict) else None
        if isinstance(tools, list):
            merged = self._merge_vmp_tools(tools)
            with self._tools_lock:
                self._cached_tools = list(merged)
            return list(merged)
        return list(vmp_tool_definitions(platform="android"))

    @staticmethod
    def _merge_vmp_tools(host_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        existing = {t.get("name") for t in host_tools if isinstance(t, dict)}
        out = list(host_tools)
        for vtool in vmp_tool_definitions(platform="android"):
            if vtool["name"] not in existing:
                out.append(vtool)
        return out

    def _host_api_url(self, api_path: str) -> str:
        mcp_path = str(self._endpoint.properties.get("mcp_path") or "/mcp").rstrip("/")
        prefix = mcp_path.rsplit("/", 1)[0]
        rel = api_path if api_path.startswith("/") else f"/{api_path}"
        return f"{self._endpoint.base_url}{prefix}{rel}"

    def _build_live_bridge(self, tool_args: dict[str, Any]) -> LiveBridge:
        session_id = tool_args.get("session")
        sid = session_id if isinstance(session_id, str) and session_id else None
        req_seq = [0]

        def _next_id(prefix: str) -> str:
            req_seq[0] += 1
            return f"adh-vmp-{prefix}-{req_seq[0]}"

        def _call_host_tool(
            tool_name: str,
            arguments: dict[str, Any],
            *,
            req_id: str | None = None,
            allow_auto_control: bool = False,
        ) -> tuple[bool, dict[str, Any] | None, Any]:
            call_args = dict(arguments)
            if sid and "session" not in call_args:
                call_args["session"] = sid
            req = {
                "jsonrpc": "2.0",
                "id": req_id or _next_id(tool_name),
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": call_args},
            }
            try:
                resp = self._client.send(req)
                if allow_auto_control and resp is not None:
                    resp = self._try_auto_control(req, resp)
            except Exception:
                return False, None, None
            if not isinstance(resp, dict) or "error" in resp:
                return False, None, resp
            res_obj = resp.get("result")
            is_err = isinstance(res_obj, dict) and res_obj.get("isError") is True
            payload = self._parse_tool_payload(resp)
            if is_err or payload is None or payload.get("ok") is False:
                return False, payload, resp
            return True, payload, resp

        def _read_mem_oop(va: int, size: int) -> bytes | None:
            parts: list[bytes] = []
            remaining = size
            cur = va
            while remaining > 0:
                chunk = min(_OOP_READ_CHUNK_MAX, remaining)
                oop_args: dict[str, Any] = {
                    "action": "oop_read",
                    "addr": hex(cur),
                    "size": chunk,
                }
                ok, payload, _ = _call_host_tool(
                    "runtime_diagnostics",
                    oop_args,
                    req_id=f"adh-vmp-oop-mem-{cur:x}",
                )
                if not ok:
                    break
                blob = _decode_mem_bytes(payload)
                if not blob:
                    break
                parts.append(blob)
                cur += len(blob)
                remaining -= len(blob)
                if len(blob) < chunk:
                    break
            return b"".join(parts) if parts else None

        def _read_mem(va: int, size: int) -> bytes | None:
            va_i = int(va, 0) if isinstance(va, str) else int(va)
            size_i = int(size)
            if size_i < 0:
                return None
            if size_i == 0:
                return b""
            ok, payload, _ = _call_host_tool(
                "memory_read",
                {"addr": hex(va_i), "size": size_i},
                req_id=f"adh-vmp-mem-{va_i:x}",
            )
            if ok:
                data = _decode_mem_bytes(payload)
                if data:
                    return data
            # Automatic Mode-0 fallback when injected memory_read fails or is unavailable
            return _read_mem_oop(va_i, size_i)

        def _read_mem_batch(ranges: list[tuple[int, int]]) -> list[bytes | None]:
            if not ranges:
                return []
            results: list[bytes | None] = [None] * len(ranges)
            valid: list[tuple[int, int, int]] = []
            for idx, item in enumerate(ranges):
                raw_va, raw_sz = item
                va_i = int(raw_va, 0) if isinstance(raw_va, str) else int(raw_va)
                sz_i = int(raw_sz)
                if sz_i == 0:
                    results[idx] = b""
                elif sz_i > 0:
                    valid.append((idx, va_i, sz_i))
            if not valid:
                return results

            valid.sort(key=lambda t: (t[1], -t[2]))
            groups: list[tuple[int, int, list[tuple[int, int, int]]]] = []
            for idx, va_i, sz_i in valid:
                end_i = va_i + sz_i
                if sz_i > _MAX_MEM_COALESCE_SPAN:
                    groups.append((va_i, end_i, [(idx, va_i, sz_i)]))
                    continue
                if groups:
                    g_start, g_end, g_items = groups[-1]
                    if (
                        (g_end - g_start) <= _MAX_MEM_COALESCE_SPAN
                        and va_i <= g_end + _MAX_MEM_COALESCE_GAP
                        and max(g_end, end_i) - g_start <= _MAX_MEM_COALESCE_SPAN
                    ):
                        g_items.append((idx, va_i, sz_i))
                        groups[-1] = (g_start, max(g_end, end_i), g_items)
                        continue
                groups.append((va_i, end_i, [(idx, va_i, sz_i)]))

            for g_start, g_end, g_items in groups:
                if len(g_items) == 1:
                    idx, va_i, sz_i = g_items[0]
                    results[idx] = _read_mem(va_i, sz_i)
                    continue
                span = g_end - g_start
                blob = _read_mem(g_start, span)
                for idx, va_i, sz_i in g_items:
                    off = va_i - g_start
                    if blob is not None and len(blob) >= off + sz_i:
                        results[idx] = blob[off : off + sz_i]
                    else:
                        # Partial or failed coalesced slice -> fall back cleanly to individual read
                        results[idx] = _read_mem(va_i, sz_i)
            return results

        def _extract_raw_map_rows(payload: dict[str, Any] | None) -> list[Any] | None:
            if not isinstance(payload, dict):
                return None
            for key in ("regions", "maps", "entries", "lines"):
                val = payload.get(key)
                if isinstance(val, list):
                    return val
            text = payload.get("text")
            if isinstance(text, str):
                return [ln for ln in text.splitlines() if ln.strip()]
            return None

        def _collect_paged_maps(tool_name: str, base_args: dict[str, Any]) -> tuple[bool, list[dict[str, Any]]]:
            rows: list[dict[str, Any]] = []
            offset = 0
            for page in range(_MAPS_MAX_PAGES):
                ok, payload, _ = _call_host_tool(
                    tool_name,
                    {**base_args, "limit": _MAPS_PAGE_LIMIT, "offset": offset},
                    req_id=_next_id(f"maps-{page}"),
                )
                raw_items = _extract_raw_map_rows(payload) if ok else None
                if raw_items is None:
                    if page == 0:
                        return False, []
                    break
                for item in raw_items:
                    norm = _normalize_map_entry(item)
                    if norm is not None:
                        rows.append(norm)
                if not raw_items:
                    break
                assert payload is not None
                next_off = payload.get("nextOffset")
                more = bool(payload.get("truncated") is True or payload.get("hasMore") is True)
                if isinstance(next_off, int) and next_off > offset:
                    offset = next_off
                elif more:
                    offset += len(raw_items)
                else:
                    break
            return True, rows

        def _list_maps() -> list[dict[str, Any]]:
            ok, rows = _collect_paged_maps("memory_maps", {"summary": False})
            if ok:
                return rows
            # Automatic Mode-0 fallback when injected memory_maps fails or is unavailable
            ok_oop, oop_rows = _collect_paged_maps("runtime_diagnostics", {"action": "oop_maps"})
            return oop_rows if ok_oop else []

        def _read_artifact_by_sha(sha: str) -> bytes | None:
            if not sha:
                return None
            chunks: list[bytes] = []
            offset = 0
            total = 0
            while total < _ARTIFACT_MAX_BYTES:
                ok, payload, _ = _call_host_tool(
                    "artifact_read",
                    {"sha": sha, "offset": offset, "limit": _ARTIFACT_READ_CHUNK, "format": "base64"},
                    req_id=_next_id("art"),
                )
                if not ok or not isinstance(payload, dict):
                    return None
                fmt = str(payload.get("format") or "").lower()
                raw_data = payload.get("data")
                chunk_bytes: bytes | None = None
                if isinstance(raw_data, str) and raw_data:
                    try:
                        if fmt in ("base64", "b64", ""):
                            chunk_bytes = base64.b64decode(raw_data)
                        elif fmt == "hex":
                            chunk_bytes = bytes.fromhex(raw_data)
                        else:
                            chunk_bytes = raw_data.encode("utf-8")
                    except ValueError:
                        return None
                else:
                    chunk_bytes = _decode_mem_bytes(payload)
                if not chunk_bytes:
                    break
                chunks.append(chunk_bytes)
                total += len(chunk_bytes)
                if payload.get("more") is not True:
                    break
                next_off = payload.get("nextOffset")
                if isinstance(next_off, int) and next_off > offset:
                    offset = next_off
                else:
                    offset += len(chunk_bytes)
            return b"".join(chunks) if chunks else None

        def _pull_module_via_http_dump(module_name: str) -> bytes | None:
            try:
                url = self._host_api_url("/api/module/dump")
                body_obj: dict[str, Any] = {"name": module_name}
                if sid:
                    body_obj["session"] = sid
                body = json.dumps(body_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                headers = {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": f"adh/{__version__}",
                }
                client_id = getattr(self._client, "client_id", None)
                if isinstance(client_id, str) and client_id:
                    headers["X-Adh-Client-Id"] = client_id
                req = Request(url, data=body, headers=headers, method="POST")
                op_token = getattr(self._client, "operator_token", None)
                if isinstance(op_token, str) and op_token:
                    req.add_unredirected_header("X-Adh-Operator-Key", op_token)
                with urlopen(req, timeout=20.0) as resp:
                    raw = resp.read()
                data = json.loads(raw.decode("utf-8", errors="replace")) if raw else None
            except Exception:
                return None
            if not isinstance(data, dict) or data.get("ok") is False or data.get("error"):
                return None
            inline = _decode_mem_bytes(data)
            if inline:
                return inline
            sha = str(data.get("sha256") or data.get("sha") or "").strip()
            if sha:
                pulled = _read_artifact_by_sha(sha)
                if pulled:
                    return pulled
            local_path = data.get("path")
            if (
                isinstance(local_path, str)
                and local_path
                and self._endpoint.host in ("127.0.0.1", "localhost", "::1")
            ):
                p = Path(local_path)
                if p.is_file():
                    try:
                        return p.read_bytes()
                    except OSError:
                        return None
            return None

        def _pull_module(name: str) -> bytes | None:
            raw_name = str(name or "").strip()
            if not raw_name:
                return None
            norm_name = raw_name.replace("\\", "/")
            base_name = posixpath.basename(norm_name)
            if not base_name or base_name in (".", ".."):
                return None

            # 1. Check local Android sysroot cache first (enables zero-phone offline runs)
            cache_dir = _android_sysroot_cache_dir()
            cache_file = cache_dir / base_name
            if cache_file.is_file():
                try:
                    cached = cache_file.read_bytes()
                    if len(cached) >= 4 and cached[:4] == b"\x7fELF":
                        return cached
                except OSError:
                    pass

            # 2. Resolve canonical backing path from list_maps() so O_NOFOLLOW succeeds on symlinks
            #    (e.g. `/system/lib64/libc.so` -> `/apex/com.android.runtime/lib64/bionic/libc.so`)
            maps = _list_maps()
            real_path = _resolve_module_map_path(norm_name, maps)

            blob: bytes | None = None
            if real_path:
                ok_fs, fs_payload, _ = _call_host_tool(
                    "fs_read",
                    {
                        "path": real_path,
                        "mode": "artifact",
                        "includeBase64": True,
                        "includeText": False,
                    },
                    req_id=_next_id("fs-read"),
                    allow_auto_control=True,
                )
                if ok_fs and isinstance(fs_payload, dict):
                    if (
                        isinstance(fs_payload.get("b64"), str)
                        and fs_payload["b64"]
                        and fs_payload.get("truncated") is not True
                        and not fs_payload.get("base64Omitted")
                    ):
                        blob = _decode_mem_bytes(fs_payload)
                    if not blob:
                        art = fs_payload.get("artifact")
                        sha = ""
                        if isinstance(art, dict):
                            sha = str(art.get("sha256") or art.get("sha") or "").strip()
                        if not sha:
                            sha = str(fs_payload.get("sha256") or fs_payload.get("sha") or "").strip()
                        if sha:
                            blob = _read_artifact_by_sha(sha)

            # 3. Fallback to Host HTTP POST /api/module/dump when fs_read(artifact) is unavailable
            if not blob:
                blob = _pull_module_via_http_dump(base_name)

            if not blob:
                return None

            # 4. Cache pulled Android system libraries in local sysroot for future offline runs
            is_sys_lib = base_name in _ANDROID_SYSROOT_CACHE_LIBS or bool(
                real_path and real_path.startswith(("/apex/", "/system/", "/vendor/", "/product/"))
            )
            if is_sys_lib and len(blob) >= 4 and blob[:4] == b"\x7fELF":
                _atomic_write_bytes(cache_file, blob)

            return blob

        def _rpc_call_native(spec: dict[str, Any]) -> dict[str, Any]:
            raw_addr = spec.get("addr")
            addr_str = ""
            if raw_addr is not None and raw_addr != "":
                if isinstance(raw_addr, int) and not isinstance(raw_addr, bool):
                    addr_str = hex(raw_addr)
                else:
                    addr_str = str(raw_addr).strip()
            mod_name = str(spec.get("module") or "").strip()
            sym_name = str(spec.get("symbol") or "").strip()
            if not addr_str and not sym_name:
                return {"ok": False, "error": "native rpc_call requires addr or symbol", "ret": 0, "retHex": "0x0", "outMemWrites": []}

            normalized_args: list[Any] = []
            outbuf_arg_indices: list[int] = []
            for arg_idx, item in enumerate(spec.get("args") or []):
                if isinstance(item, dict):
                    atype = str(item.get("type") or "").lower()
                    if atype == "bytes":
                        raw_b = item.get("hex")
                        if not isinstance(raw_b, str):
                            val_b = item.get("value", item.get("data", b""))
                            raw_b = bytes(val_b).hex() if isinstance(val_b, (bytes, bytearray)) else str(val_b or "")
                        normalized_args.append({"type": "bytes", "hex": raw_b})
                    elif atype == "cstr":
                        normalized_args.append({"type": "cstr", "value": str(item.get("value") or "")})
                    elif atype == "outbuf":
                        sz = max(1, int(item.get("size", 32)))
                        outbuf_arg_indices.append(arg_idx)
                        normalized_args.append({"type": "outbuf", "size": sz})
                    elif atype == "int":
                        val_i = item.get("value", 0)
                        normalized_args.append(int(val_i, 0) if isinstance(val_i, str) else int(val_i))
                    else:
                        normalized_args.append(item)
                elif isinstance(item, (bytes, bytearray)):
                    normalized_args.append({"type": "bytes", "hex": bytes(item).hex()})
                elif isinstance(item, bool):
                    normalized_args.append(1 if item else 0)
                elif isinstance(item, int):
                    normalized_args.append(item)
                elif isinstance(item, str):
                    try:
                        normalized_args.append(int(item, 0))
                    except ValueError:
                        normalized_args.append({"type": "cstr", "value": item})
                else:
                    normalized_args.append(item)

            js = (
                "(() => {"
                "let target = adh.args.addr;"
                "if (!target) {"
                "  target = adh.mod.findExport(adh.args.module || '', adh.args.symbol || '');"
                "  if (!target) throw new Error('export not found: ' + (adh.args.module || '') + '!' + (adh.args.symbol || ''));"
                "}"
                "const res = adh.call(target, adh.args.callArgs || []);"
                "return {"
                "  ret: res.ret !== undefined ? res.ret : (res.x0 !== undefined ? res.x0 : (res.retval !== undefined ? res.retval : 0)),"
                "  retHex: res.retHex || '',"
                "  outBufs: Array.isArray(res.outBufs) ? res.outBufs : []"
                "};"
                "})()"
            )
            call_args: dict[str, Any] = {
                "code": js,
                "args": {
                    "addr": addr_str,
                    "module": mod_name,
                    "symbol": sym_name,
                    "callArgs": normalized_args,
                },
                "allowCall": True,
                "confirm": True,
                "timeoutMs": int(spec.get("timeoutMs", 5000)),
            }
            ok, data, _ = _call_host_tool(
                "script_eval",
                call_args,
                req_id=_next_id("rpc-native"),
                allow_auto_control=True,
            )
            if not ok or not isinstance(data, dict):
                err = data.get("error") if isinstance(data, dict) else "native rpc_call failed"
                return {"ok": False, "error": str(err), "ret": 0, "retHex": "0x0", "outMemWrites": []}

            val = data.get("result")
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except json.JSONDecodeError:
                    val = {}
            if not isinstance(val, dict):
                val = {}

            raw_ret = val.get("ret")
            if raw_ret is None:
                raw_ret = val.get("x0")
            if raw_ret is None:
                raw_ret = val.get("retval")
            raw_ret_hex = val.get("retHex")
            ret_int = 0
            if isinstance(raw_ret, int) and not isinstance(raw_ret, bool):
                ret_int = raw_ret
            elif isinstance(raw_ret, str) and raw_ret.strip():
                try:
                    ret_int = int(raw_ret.strip(), 0)
                except ValueError:
                    ret_int = 0
            elif isinstance(raw_ret_hex, str) and raw_ret_hex.strip():
                try:
                    ret_int = int(raw_ret_hex.strip(), 0)
                except ValueError:
                    ret_int = 0

            if isinstance(raw_ret_hex, str) and raw_ret_hex.strip():
                rh = raw_ret_hex.strip()
                ret_hex = rh if rh.lower().startswith("0x") else f"0x{rh}"
            else:
                ret_hex = hex(ret_int & 0xFFFFFFFFFFFFFFFF)

            out_mem_writes: list[dict[str, Any]] = []
            raw_writes = val.get("outMemWrites")
            if isinstance(raw_writes, list):
                for mw in raw_writes:
                    if isinstance(mw, dict) and isinstance(mw.get("hex"), str):
                        out_mem_writes.append({
                            "argIndex": int(mw.get("argIndex", 0)),
                            "offset": int(mw.get("offset", 0) or 0),
                            "hex": mw["hex"],
                        })
            raw_out_bufs = val.get("outBufs")
            if isinstance(raw_out_bufs, list) and not out_mem_writes:
                for k, ob in enumerate(raw_out_bufs):
                    if isinstance(ob, dict) and isinstance(ob.get("hex"), str):
                        arg_i = ob.get("argIndex")
                        if not isinstance(arg_i, int):
                            if k < len(outbuf_arg_indices):
                                arg_i = outbuf_arg_indices[k]
                            elif isinstance(ob.get("index"), int):
                                arg_i = ob["index"]
                            else:
                                arg_i = k
                        out_mem_writes.append({
                            "argIndex": arg_i,
                            "offset": int(ob.get("offset", 0) or 0),
                            "hex": ob["hex"],
                        })
                    elif isinstance(ob, str) and ob:
                        arg_i = outbuf_arg_indices[k] if k < len(outbuf_arg_indices) else k
                        out_mem_writes.append({"argIndex": arg_i, "offset": 0, "hex": ob})

            return {
                "ok": True,
                "ret": ret_int,
                "retHex": ret_hex,
                "result": ret_int,
                "outMemWrites": out_mem_writes,
            }

        def _rpc_call_java(spec: dict[str, Any]) -> dict[str, Any]:
            class_name = _normalize_java_class_name(str(spec.get("className") or spec.get("class") or ""))
            method = str(spec.get("method") or "").strip()
            if not class_name or not method:
                return {"ok": False, "error": "java/jni rpc_call requires class/className and method", "ret": None, "result": None, "outMemWrites": []}

            field = str(spec.get("field") or "").strip()
            if not field and isinstance(spec.get("target"), dict):
                field = str(spec["target"].get("field") or spec["target"].get("staticField") or "").strip()

            explicit_params = spec.get("params")
            sig = str(spec.get("sig") or "").strip()
            param_list: list[str] | None = None
            if isinstance(explicit_params, str):
                params_str = explicit_params.strip()
                param_list = [p.strip() for p in params_str.split(",") if p.strip()] if params_str else []
            elif isinstance(explicit_params, list):
                param_list = [str(p).strip() for p in explicit_params if str(p).strip()]
                params_str = ",".join(param_list)
            else:
                parsed_sig = _jni_sig_to_java_params(sig)
                if parsed_sig is not None:
                    param_list = parsed_sig
                    params_str = ",".join(parsed_sig)
                else:
                    params_str = ""

            raw_args = list(spec.get("args") or [])
            if param_list is not None:
                raw_args = raw_args[: len(param_list)]
            is_jni_call = str(spec.get("kind") or "").strip().lower() == "jni"
            converted_args: list[Any] = []
            for idx, item in enumerate(raw_args):
                p_type = param_list[idx] if (param_list is not None and idx < len(param_list)) else None
                converted_args.append(_coerce_java_call_arg(item, p_type, is_jni=is_jni_call))

            use_obj_invoke = bool(
                spec.get("useObjectInvoke") is True
                or spec.get("tool") == "object_invoke"
                or (field and not params_str and not converted_args and not spec.get("detach"))
            )

            ok = False
            data: dict[str, Any] | None = None
            if use_obj_invoke and field:
                ok, data, _ = _call_host_tool(
                    "object_invoke",
                    {"className": class_name, "field": field, "method": method},
                    req_id=_next_id("rpc-obj"),
                    allow_auto_control=True,
                )

            if not ok:
                jc_args: dict[str, Any] = {
                    "className": class_name,
                    "method": method,
                    "params": params_str,
                    "args": converted_args,
                }
                if field:
                    jc_args["field"] = field
                if spec.get("detach") is True:
                    jc_args["detach"] = True
                    jc_args["waitMs"] = int(spec.get("waitMs", 10000))
                ok, data, _ = _call_host_tool(
                    "java_call",
                    jc_args,
                    req_id=_next_id("rpc-java"),
                    allow_auto_control=True,
                )

            if not ok or not isinstance(data, dict):
                err = data.get("error") if isinstance(data, dict) else "java rpc_call failed"
                return {"ok": False, "error": str(err), "ret": None, "result": None, "outMemWrites": []}

            ret_val: Any = None
            meta_obj: dict[str, Any] = data
            call_obj = data.get("call")
            if isinstance(call_obj, dict):
                if call_obj.get("state") == "failed":
                    return {
                        "ok": False,
                        "error": str(call_obj.get("error") or "detached java_call failed"),
                        "ret": None,
                        "result": None,
                        "outMemWrites": [],
                    }
                inner = call_obj.get("result")
                if isinstance(inner, dict) and "result" in inner:
                    meta_obj = inner
                    ret_val = inner.get("result")
                else:
                    ret_val = inner
            elif "result" in data:
                raw_res = data.get("result")
                if (
                    isinstance(raw_res, dict)
                    and "result" in raw_res
                    and "$bytesHex" not in raw_res
                    and raw_res.get("type") != "bytes"
                ):
                    meta_obj = raw_res
                    ret_val = raw_res.get("result")
                else:
                    ret_val = raw_res
            elif "value" in data:
                ret_val = data.get("value")

            return_type = str(
                meta_obj.get("returnType")
                or data.get("returnType")
                or _jni_sig_return_type(sig)
                or ""
            ).strip()
            raw_res_hex = meta_obj.get("resultHex")
            if not isinstance(raw_res_hex, str):
                raw_res_hex = data.get("resultHex") if isinstance(data.get("resultHex"), str) else None
            ret_val = _coerce_java_call_result(ret_val, return_type, raw_res_hex)

            out_mem_writes = data.get("outMemWrites") if isinstance(data.get("outMemWrites"), list) else []
            return {
                "ok": True,
                "ret": ret_val,
                "result": ret_val,
                "outMemWrites": out_mem_writes,
            }

        def _rpc_call(spec: dict[str, Any]) -> dict[str, Any]:
            if not isinstance(spec, dict):
                return {"ok": False, "error": "rpc_call spec must be a dict", "ret": None, "result": None, "outMemWrites": []}
            kind = str(spec.get("kind") or "").strip().lower()
            if kind == "native":
                return _rpc_call_native(spec)
            if kind in ("java", "jni"):
                return _rpc_call_java(spec)
            return {"ok": False, "error": f"unsupported rpc_call kind: {kind!r}", "ret": None, "result": None, "outMemWrites": []}

        live_oracle_fn: Callable[[bytes, int, int, str], bytes] | None = None
        if tool_args.get("use_live_oracle") is True:
            raw_oracle_sym = tool_args.get("symbol")
            oracle_symbol = ""
            oracle_sym_addr: int | None = None
            if isinstance(raw_oracle_sym, int) and not isinstance(raw_oracle_sym, bool):
                oracle_sym_addr = raw_oracle_sym
                oracle_symbol = hex(raw_oracle_sym)
            elif raw_oracle_sym is not None:
                oracle_symbol = str(raw_oracle_sym).strip()
                if oracle_symbol and re.match(r"^(?:0x[0-9a-fA-F]+|\d+)$", oracle_symbol):
                    try:
                        oracle_sym_addr = int(oracle_symbol, 0)
                    except ValueError:
                        oracle_sym_addr = None
            oracle_module = str(tool_args.get("module") or "").strip()
            if not oracle_module and isinstance(tool_args.get("binary"), str):
                oracle_module = str(tool_args["binary"]).replace("\\", "/").rsplit("/", 1)[-1]
            out_size = int(tool_args.get("out_size", 32))
            arg_template = tool_args.get("arg_template")

            def _build_oracle_call_args(
                payload_bytes: bytes, ts: int, nonce: int, dev: str
            ) -> tuple[list[Any], int]:
                if not isinstance(arg_template, list) or not arg_template:
                    return (
                        [
                            {"type": "bytes", "hex": payload_bytes.hex()},
                            len(payload_bytes),
                            int(ts),
                            int(nonce),
                            {"type": "cstr", "value": str(dev)},
                            {"type": "outbuf", "size": out_size},
                        ],
                        0,
                    )
                built: list[Any] = []
                outbuf_count = 0
                explicit_out_idx = -1
                for item in arg_template:
                    tok = item if isinstance(item, str) else (
                        item.get("placeholder") if isinstance(item, dict) else None
                    )
                    if tok == "$payload_ptr":
                        built.append({"type": "bytes", "hex": payload_bytes.hex()})
                    elif tok == "$payload_len":
                        built.append(len(payload_bytes))
                    elif tok == "$ts":
                        built.append(int(ts))
                    elif tok == "$nonce":
                        built.append(int(nonce))
                    elif tok == "$device_id":
                        built.append({"type": "cstr", "value": str(dev)})
                    elif tok == "$out_ptr":
                        explicit_out_idx = outbuf_count
                        outbuf_count += 1
                        built.append({"type": "outbuf", "size": out_size})
                    else:
                        norm_arg, is_out = _normalize_native_call_arg(item, default_outbuf_size=out_size)
                        if is_out:
                            outbuf_count += 1
                        built.append(norm_arg)
                chosen_idx = explicit_out_idx if explicit_out_idx >= 0 else (outbuf_count - 1)
                return built, chosen_idx

            def _live_oracle(payload_bytes: bytes, ts: int, nonce: int, dev: str) -> bytes:
                built_args, out_buf_idx = _build_oracle_call_args(payload_bytes, ts, nonce, dev)
                js = (
                    "(() => {"
                    "let sym;"
                    "if (adh.args.symbolIsAddr) {"
                    "  const off = BigInt(adh.args.symbolAddr);"
                    "  if (adh.args.module && off < 0x100000000n) {"
                    "    const mod = adh.mod.base(adh.args.module);"
                    "    if (!mod || !mod.base) throw new Error('module not found: ' + adh.args.module);"
                    "    sym = adh.ptr.add(mod.base, adh.args.symbolAddr);"
                    "  } else {"
                    "    sym = adh.args.symbolAddr;"
                    "  }"
                    "} else {"
                    "  sym = adh.mod.findExport(adh.args.module, adh.args.symbol);"
                    "  if (!sym) throw new Error('export not found: ' + adh.args.module + '!' + adh.args.symbol);"
                    "}"
                    "const res = adh.call(sym, adh.args.callArgs);"
                    "const bufs = Array.isArray(res.outBufs) ? res.outBufs : [];"
                    "const idx = (typeof adh.args.outBufIdx === 'number' && adh.args.outBufIdx >= 0) ? adh.args.outBufIdx : (bufs.length - 1);"
                    "const entry = (idx >= 0 && idx < bufs.length) ? bufs[idx] : bufs[0];"
                    "return { outHex: entry ? (typeof entry === 'string' ? entry : (entry.hex || '')) : '' };"
                    "})()"
                )
                call_args: dict[str, Any] = {
                    "code": js,
                    "args": {
                        "module": oracle_module,
                        "symbol": oracle_symbol,
                        "symbolIsAddr": oracle_sym_addr is not None,
                        "symbolAddr": hex(oracle_sym_addr) if oracle_sym_addr is not None else "",
                        "callArgs": built_args,
                        "outBufIdx": out_buf_idx,
                        "payloadHex": payload_bytes.hex(),
                        "payloadLen": len(payload_bytes),
                        "ts": int(ts),
                        "nonce": int(nonce),
                        "dev": str(dev),
                        "outSize": out_size,
                    },
                    "allowCall": True,
                    "confirm": True,
                    "timeoutMs": 5000,
                }
                if sid:
                    call_args["session"] = sid
                req_msg = {
                    "jsonrpc": "2.0",
                    "id": f"adh-vmp-oracle-{nonce:x}",
                    "method": "tools/call",
                    "params": {"name": "script_eval", "arguments": call_args},
                }
                resp = self._client.send(req_msg)
                resp = self._try_auto_control(req_msg, resp)
                data = self._parse_tool_payload(resp)
                if not data or data.get("ok") is False:
                    raise RuntimeError(f"live oracle failed: {data.get('error') if isinstance(data, dict) else resp}")
                val = data.get("result")
                if isinstance(val, str):
                    try:
                        val = json.loads(val)
                    except Exception:
                        val = {}
                out_hex = val.get("outHex") if isinstance(val, dict) else None
                if not isinstance(out_hex, str) or not out_hex:
                    raise RuntimeError("live oracle returned empty output buffer")
                return bytes.fromhex(out_hex)

            if oracle_symbol and (oracle_module or (oracle_sym_addr is not None and oracle_sym_addr >= 0x100000000)):
                live_oracle_fn = _live_oracle

        return LiveBridge(
            platform="android",
            read_mem=_read_mem,
            read_mem_batch=_read_mem_batch,
            list_maps=_list_maps,
            live_oracle=live_oracle_fn,
            rpc_call=_rpc_call,
            pull_module=_pull_module,
        )

    def _handle_vmp_tool(self, message: dict[str, Any], name: str) -> dict[str, Any]:
        args = message.get("params", {}).get("arguments") or {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": _request_id(message),
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments must be an object"})}], "isError": True},
            }
        try:
            payload = dispatch_vmp_tool(name, args, bridge=self._build_live_bridge(args))
            is_err = payload.get("ok") is False
            compact = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            text = compact if len(compact) > 4096 else json.dumps(payload, ensure_ascii=False, indent=2)
            return {
                "jsonrpc": "2.0",
                "id": _request_id(message),
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": payload,
                    "isError": is_err,
                },
            }
        except Exception as exc:
            err_payload = {"ok": False, "error": str(exc)}
            return {
                "jsonrpc": "2.0",
                "id": _request_id(message),
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }

    def _handle_find_tools(self, message: dict[str, Any]) -> dict[str, Any]:
        args = message.get("params", {}).get("arguments") or {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": _request_id(message),
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments must be an object"})}], "isError": True},
            }
        all_tools = self._fetch_all_tools()
        query = str(args.get("query") or "").strip().casefold()
        names = args.get("names")
        exact_names = {str(n) for n in names} if isinstance(names, list) and names else None
        include_schema = args.get("includeSchema") is True
        raw_limit = args.get("limit", 25)
        limit = max(1, min(100, int(raw_limit))) if isinstance(raw_limit, int) else 25

        matched: list[dict[str, Any]] = []
        found_names: set[str] = set()
        for tool in all_tools:
            tname = str(tool.get("name", ""))
            tdesc = str(tool.get("description", ""))
            if exact_names is not None:
                if tname not in exact_names:
                    continue
                found_names.add(tname)
            elif query:
                if query not in tname.casefold() and query not in tdesc.casefold():
                    continue
            entry: dict[str, Any] = {
                "name": tname,
                "description": tdesc if include_schema else self._compact_description(tname, tdesc, limit=220),
            }
            if include_schema:
                entry["inputSchema"] = tool.get("inputSchema")
            else:
                props = (tool.get("inputSchema") or {}).get("properties") or {}
                entry["args"] = [k for k in props.keys() if k != "_operation"]
            matched.append(entry)

        payload: dict[str, Any] = {
            "ok": True,
            "totalAvailable": len(all_tools),
            "matched": len(matched),
            "returned": min(len(matched), limit),
            "tools": matched[:limit],
            "note": "Call any listed tool directly via its exact tool name.",
        }
        if exact_names is not None:
            missing = sorted(exact_names - found_names)
            if missing:
                payload["missingNames"] = missing
        return {
            "jsonrpc": "2.0",
            "id": _request_id(message),
            "result": {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}]},
        }

    def _try_auto_control(self, message: dict[str, Any], first_response: Any) -> Any:
        params = message.get("params")
        if not isinstance(params, dict):
            return first_response
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name or tool_name == "operations":
            return first_response
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return first_response
        # Never refresh or retry if the caller already supplied explicit _operation metadata.
        if "_operation" in arguments and arguments["_operation"] is not None:
            return first_response
        result = first_response.get("result") if isinstance(first_response, dict) else None
        if not isinstance(result, dict) or result.get("isError") is not True:
            return first_response
        payload = self._parse_tool_payload(first_response)
        if not payload or payload.get("code") != "CONTROL_REQUIRED":
            return first_response

        snap_args: dict[str, Any] = {"action": "snapshot", "tool": tool_name, "arguments": arguments}
        if isinstance(arguments.get("session"), str) and arguments["session"]:
            snap_args["session"] = arguments["session"]
        snap_req = {
            "jsonrpc": "2.0",
            "id": f"adh-auto-snap-{_request_id(message)}",
            "method": "tools/call",
            "params": {"name": "operations", "arguments": snap_args},
        }
        try:
            snap_resp = self._client.send(snap_req)
        except Exception:
            return first_response
        snap = self._parse_tool_payload(snap_resp)
        if not snap or snap.get("ok") is not True:
            return first_response
        # Never override operator-held, paused, or quarantined resources.
        if (
            snap.get("owner") == "operator"
            or snap.get("held") is True
            or snap.get("paused") is True
            or snap.get("quarantined") is True
        ):
            return first_response
        rev, epoch, host_epoch = snap.get("revision"), snap.get("epoch"), snap.get("hostEpoch")
        if not all(type(v) is int for v in (rev, epoch, host_epoch)):
            return first_response

        retry_msg = {
            **message,
            "params": {
                **params,
                "arguments": {
                    **arguments,
                    "_operation": {
                        "expectedRevision": rev,
                        "controlEpoch": epoch,
                        "hostEpoch": host_epoch,
                    },
                },
            },
        }
        return self._client.send(retry_msg)

    @classmethod
    def _augment_quick_triage_update_notice(cls, response: dict[str, Any]) -> dict[str, Any]:
        """Inject non-blocking CLI/vmp-core/Host/phone version visibility into quick_triage responses."""
        payload = cls._parse_tool_payload(response)
        if not payload or payload.get("ok") is False:
            return response
        host_info = payload.get("host") if isinstance(payload.get("host"), dict) else {}
        host_ver = str(host_info.get("version") or "").strip() or None
        host_upd = host_info.get("update") if isinstance(host_info.get("update"), dict) else {}
        host_latest = str(host_upd.get("latest") or "").strip() or None if host_upd.get("available") else None
        host_rel_url = str(host_upd.get("releaseUrl") or "").strip() or None
        sessions_obj = payload.get("sessions") if isinstance(payload.get("sessions"), dict) else {}
        rows = sessions_obj.get("rows") if isinstance(sessions_obj.get("rows"), list) else []
        dev_ver: str | None = None
        for r in rows:
            if isinstance(r, dict) and r.get("online") and isinstance(r.get("agentVer"), str) and r["agentVer"].strip():
                dev_ver = r["agentVer"].strip()
                break
        notice = mcp_update_notice(
            host_version=host_ver,
            host_latest=host_latest,
            host_release_url=host_rel_url,
            device_version=dev_ver,
        )
        updated = dict(payload)
        updated["cliVersions"] = {"cli": __version__, "vmpCore": current_vmp_core_version()}
        if notice is not None:
            updated["cliUpdateNotice"] = notice
        result = dict(response.get("result") or {})
        content = list(result.get("content") or [])
        if content and isinstance(content[0], dict):
            content[0] = {**content[0], "text": json.dumps(updated, ensure_ascii=False)}
            result["content"] = content
        if "structuredContent" in result:
            result["structuredContent"] = updated
        return {**response, "result": result}

    def handle(self, message: Any) -> Any | None:
        try:
            if isinstance(message, dict):
                method = message.get("method")
                if method == "tools/call" and isinstance(message.get("params"), dict):
                    tname = message["params"].get("name")
                    if tname == "adh_find_tools":
                        return self._handle_find_tools(message)
                    if isinstance(tname, str) and tname in VMP_TOOL_NAMES:
                        return self._handle_vmp_tool(message, tname)
                try:
                    response = self._client.send(message)
                except MCPTransportError:
                    # Graceful offline fallback: allow PC-side VMP tools even when Host :8088 is offline
                    if method == "initialize":
                        return {
                            "jsonrpc": "2.0",
                            "id": _request_id(message),
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "adh-vmp-offline", "version": "1.0.0"},
                                "instructions": (
                                    "ADH Host daemon is currently unreachable; offline PC-side VMP analysis & Unicorn "
                                    "emulation tools (vmp_*) remain available."
                                ),
                            },
                        }
                    if method == "tools/list":
                        return {
                            "jsonrpc": "2.0",
                            "id": _request_id(message),
                            "result": {"tools": vmp_tool_definitions(platform="android")},
                        }
                    if method == "notifications/initialized":
                        return None
                    raise
                if method == "tools/list" and isinstance(response, dict):
                    tools = response.get("result", {}).get("tools")
                    if isinstance(tools, list):
                        merged = self._merge_vmp_tools(tools)
                        with self._tools_lock:
                            self._cached_tools = list(merged)
                        if self._profile == "focused":
                            by_name = {t.get("name"): t for t in merged if isinstance(t, dict) and isinstance(t.get("name"), str)}
                            focused: list[dict[str, Any]] = []
                            for core_name in self.FOCUSED_CORE_TOOLS:
                                item = by_name.get(core_name)
                                if item is None:
                                    continue
                                focused.append({
                                    **item,
                                    "description": self._compact_description(core_name, str(item.get("description", ""))),
                                })
                            focused.append(self._FIND_TOOLS_DEF)
                            return {**response, "result": {**response["result"], "tools": focused}}
                        return {**response, "result": {**response["result"], "tools": merged}}
                elif method == "initialize" and isinstance(response, dict) and isinstance(response.get("result"), dict):
                    notes: list[str] = []
                    if self._profile == "focused":
                        notes.append(
                            "FOCUSED MCP PROFILE: tools/list shows the curated core tools with compact specs; "
                            "call adh_find_tools(query=..., includeSchema=true) to discover or inspect all 95+ Host tools, and invoke any tool directly by name."
                        )
                    if self._auto_control:
                        notes.append(
                            "AUTO-CONTROL ENABLED: when a write tool omits _operation and no operator holds the target, "
                            "adh mcp observes operations(snapshot) once automatically; explicit _operation conflicts and operator locks still fail closed."
                        )
                    upd_notice = mcp_update_notice()
                    if upd_notice is not None:
                        cmds = upd_notice.get("recommendedCommands") or []
                        cmd_hint = f" (run: {', '.join(cmds)})" if cmds else ""
                        notes.append(f"[UPDATE NOTICE] {upd_notice['summary']}{cmd_hint}")
                    if notes:
                        existing = str(response["result"].get("instructions") or "")
                        joined = (existing + "\n\n" + "\n".join(notes)).strip()
                        return {**response, "result": {**response["result"], "instructions": joined}}
                elif method == "tools/call":
                    if self._auto_control:
                        response = self._try_auto_control(message, response)
                    if (
                        isinstance(message.get("params"), dict)
                        and message["params"].get("name") == "quick_triage"
                        and isinstance(response, dict)
                    ):
                        response = self._augment_quick_triage_update_notice(response)
                    return response
                return response
            return self._client.send(message)
        except MCPTransportError as exc:
            return _error_response(message, -32000, str(exc))
        except Exception as exc:  # noqa: BLE001 — preserve correlation on unexpected failures
            return _error_response(message, -32603, f"Internal error: {exc}")


def configure_stdio_utf8() -> None:
    """MCP stdio and CLI JSON output are UTF-8. Windows consoles/pipes default to GBK."""
    for name in ("stdin", "stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None:
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
        enc = (getattr(stream, "encoding", None) or "").lower().replace("_", "-")
        if enc != "utf-8":
            buf = getattr(stream, "buffer", None)
            if buf is not None:
                try:
                    setattr(
                        sys,
                        name,
                        io.TextIOWrapper(buf, encoding="utf-8", errors="replace", line_buffering=(name != "stdin")),
                    )
                except Exception:
                    pass


def serve_stdio(
    handler: Callable[[Any], Any | None],
    *,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
    max_workers: int = 8,
) -> None:
    """Keep reading while HTTP runs; cancellation has its own bounded lane.

    At capacity, reject locally rather than block stdin or queue unbounded work.
    EOF drains accepted work. Cancelling only forwards the notification: it does
    not prove that the Host/target stopped and never replays the original call.
    """
    if input_stream is None or output_stream is None or input_stream is sys.stdin or output_stream is sys.stdout:
        configure_stdio_utf8()
    if input_stream is None:
        input_stream = sys.stdin
    if output_stream is None:
        output_stream = sys.stdout
    if max_workers < 1:
        raise ValueError("max_workers must be positive")
    output_lock = Lock()
    request_slots = BoundedSemaphore(max_workers)
    cancellation_slots = BoundedSemaphore(2)

    def write_response(response: Any) -> None:
        if response is not None:
            line = json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
            with output_lock:
                output_stream.write(line)
                output_stream.flush()

    def dispatch(message: Any, slots: BoundedSemaphore) -> None:
        try:
            try:
                response = handler(message)
                write_response(response)
            except MCPTransportError as exc:
                write_response(_error_response(message, -32000, str(exc)))
            except Exception as exc:  # noqa: BLE001 — one bad message must not kill stdio
                write_response(_error_response(message, -32603, f"Internal error: {exc}"))
        finally:
            slots.release()

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="adh-request") as requests, \
            ThreadPoolExecutor(max_workers=2, thread_name_prefix="adh-cancel") as cancellations:
        for raw_line in input_stream:
            if not raw_line.strip():
                continue
            try:
                message = json.loads(raw_line)
            except json.JSONDecodeError:
                write_response({"jsonrpc": "2.0", "id": None,
                                "error": {"code": -32700, "message": "Parse error"}})
                continue
            is_cancellation = (isinstance(message, dict) and "id" not in message
                               and message.get("method") == "notifications/cancelled")
            pool, slots = (cancellations, cancellation_slots) if is_cancellation else (requests, request_slots)
            if not slots.acquire(blocking=False):
                write_response(_error_response(message, -32000, "Proxy at capacity; message was not forwarded"))
                continue
            pool.submit(dispatch, message, slots)
