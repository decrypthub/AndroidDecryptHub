"""Line-delimited JSON-RPC stdio loop and transparent Host MCP proxy."""

from __future__ import annotations

import base64
import copy
import dataclasses
import inspect
import io
import json
import math
import os
import posixpath
import re
import struct
import sys
import tempfile
import time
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
_DEFAULT_MCP_MAX_INLINE_BYTES = 48 * 1024
_SPILL_SMALL_META_KEYS: tuple[str, ...] = (
    "code",
    "error",
    "sha",
    "mode",
    "query",
    "counts",
    "searchedDexCount",
    "matchedDexCount",
    "total",
    "count",
    "truncatedCategories",
    "resolvedSha",
    "hint",
)


def mcp_max_inline_bytes() -> int:
    raw = os.environ.get("ADH_MCP_MAX_INLINE_BYTES", "").strip()
    if not raw:
        return _DEFAULT_MCP_MAX_INLINE_BYTES
    try:
        val = int(raw)
    except ValueError:
        return _DEFAULT_MCP_MAX_INLINE_BYTES
    if val <= 0:
        return 0
    return max(256, val)


def _compact_preview(value: Any, *, max_chars: int = 240) -> str:
    if isinstance(value, str):
        text = value
    else:
        try:
            text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            text = str(value)
    text = " ".join(text.split())
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3] + "..."


def _write_mcp_spill_file(tool_name: str, payload_text: str) -> Path | None:
    safe_tool = re.sub(r"[^a-zA-Z0-9_.-]+", "_", tool_name or "tool").strip("._")[:48] or "tool"
    ts_ms = int(time.time() * 1000)
    pid = os.getpid()
    candidates = [
        Path.cwd() / ".adh" / "spills",
        Path(tempfile.gettempdir()) / "adh_mcp_spills",
    ]
    for spill_dir in candidates:
        try:
            spill_dir.mkdir(parents=True, exist_ok=True)
            for seq in range(64):
                suffix = "" if seq == 0 else f"_{seq}"
                dest = spill_dir / f"{safe_tool}_{ts_ms}_{pid}{suffix}.json"
                try:
                    with open(dest, "x", encoding="utf-8") as fp:
                        fp.write(payload_text)
                    return dest.resolve()
                except FileExistsError:
                    continue
        except OSError:
            continue
    return None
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
_ANDROID_EMU_CORE_LIBC_SYMBOLS: tuple[str, ...] = (
    "malloc",
    "calloc",
    "realloc",
    "free",
    "memcpy",
    "memmove",
    "memset",
    "strlen",
    "strcmp",
    "pthread_mutex_lock",
    "pthread_mutex_unlock",
    "gettimeofday",
    "clock_gettime",
    "getrandom",
)
_ANDROID_EMU_CORE_LIBC_SYMBOLS_SET: frozenset[str] = frozenset(_ANDROID_EMU_CORE_LIBC_SYMBOLS)
_ARM64_ALWAYS_ADDR_REGS: frozenset[str] = frozenset({"sp", "pc", "lr", "fp", "x29", "x30", "tpidr_el0"})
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


def _parse_int_addr(val: Any, default: int = 0) -> int:
    if type(val) is int:
        return val
    if isinstance(val, str) and val.strip():
        try:
            return int(val.strip(), 0)
        except ValueError:
            return default
    return default


def _strip_arm64_tbi(addr: int) -> int:
    """Strip Android ARM64 TBI / MTE top tag byte (bits 56..63, e.g. 0xb4...) from user pointers.

    Preserves kernel-space addresses (top byte 0xff) and non-pointer 64-bit bit patterns
    whose bits 48..55 are non-zero.
    """
    if addr <= 0:
        return addr
    top_byte = (addr >> 56) & 0xFF
    if top_byte != 0 and top_byte != 0xFF:
        low = addr & 0x00FFFFFFFFFFFFFF
        if low != 0 and (low >> 48) == 0:
            return low
    return addr


def _strip_arm64_tbi_reg_value(reg_name: str, val: int) -> int:
    """Strip Android ARM64 TBI / MTE tag byte from a register value when it is a user pointer."""
    if val <= 0:
        return val
    low = _strip_arm64_tbi(val)
    if low == val:
        return val
    rname = reg_name.strip().lower()
    if rname in _ARM64_ALWAYS_ADDR_REGS:
        return low if low >= 0x10000 else val
    # For general-purpose registers (x0..x28), only untag plausible Android user-space pointers
    if 0x10000000 <= low < 0x0000800000000000:
        return low
    return val


def _apply_restore_patches_to_bytes(
    va: int,
    data: bytes | None,
    patches: list[tuple[int, bytes]],
) -> bytes | None:
    """Overlay saved pre-hook original prologue bytes onto any overlapping memory read."""
    if not data or not patches:
        return data
    end = va + len(data)
    buf: bytearray | None = None
    for patch_va, orig_bytes in patches:
        patch_end = patch_va + len(orig_bytes)
        if patch_end <= va or patch_va >= end:
            continue
        ov_start = max(va, patch_va)
        ov_end = min(end, patch_end)
        if buf is None:
            buf = bytearray(data)
        buf[ov_start - va : ov_end - va] = orig_bytes[ov_start - patch_va : ov_end - patch_va]
    return bytes(buf) if buf is not None else data


def _read_elf_clean_bytes(
    image_path: str | Path | None,
    image_base: int,
    va: int,
    size: int = 24,
) -> bytes | None:
    """Read clean pre-hook bytes for `va` from a local 64-bit little-endian ELF image via PT_LOAD."""
    if not image_path or image_base < 0x10000 or va < image_base or size <= 0:
        return None
    p = Path(image_path).expanduser()
    if not p.is_file():
        return None
    rva = va - image_base
    try:
        with open(p, "rb") as fp:
            ehdr = fp.read(64)
            if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF" or ehdr[4] != 2 or ehdr[5] != 1:
                return None
            e_phoff = struct.unpack_from("<Q", ehdr, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 54)
            if e_phentsize < 56 or e_phnum == 0 or e_phnum > 512:
                return None
            fp.seek(e_phoff)
            ph_table = fp.read(e_phentsize * e_phnum)
            for idx in range(e_phnum):
                off = idx * e_phentsize
                if off + 56 > len(ph_table):
                    break
                p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz = struct.unpack_from(
                    "<IIQQQQQ", ph_table, off
                )
                if p_type != 1 or p_filesz == 0:
                    continue
                if p_vaddr <= rva and (rva - p_vaddr) + size <= p_filesz:
                    fp.seek(p_offset + (rva - p_vaddr))
                    raw = fp.read(size)
                    return raw if len(raw) == size else None
    except OSError:
        return None
    return None


def _vmp_snapshot_core_params() -> frozenset[str]:
    """Inspect VMP-Core's live snapshot helper signature for optional parameters."""
    try:
        from decrypthub_vmp_core import emu_bundle as _eb

        fn = getattr(_eb, "capture_live_snapshot", None) or getattr(_eb, "snapshot_bundle_via_reader", None)
        if callable(fn):
            return frozenset(inspect.signature(fn).parameters.keys())
    except Exception:
        pass
    return frozenset()


def _vmp_core_runtime_info() -> dict[str, Any]:
    """Return resolved decrypthub_vmp_core source path, version, and native accelerator status."""
    core_dir = ""
    core_ver = "unknown"
    try:
        import decrypthub_vmp_core as _vmp_mod

        mod_file = getattr(_vmp_mod, "__file__", None)
        if isinstance(mod_file, str) and mod_file:
            core_dir = str(Path(mod_file).resolve().parent)
        core_ver = str(getattr(_vmp_mod, "__version__", "unknown") or "unknown")
    except Exception:
        pass

    native_available = False
    native_reason: str | None = None
    native_lib_path: str | None = None
    try:
        from decrypthub_vmp_core.native_bridge import get_native_status

        st = get_native_status()
        if isinstance(st, dict):
            native_available = bool(st.get("available"))
            if isinstance(st.get("reason"), str) and st["reason"].strip():
                native_reason = st["reason"].strip()
            if isinstance(st.get("nativeLibPath"), str) and st["nativeLibPath"].strip():
                native_lib_path = st["nativeLibPath"].strip()
    except Exception as exc:
        native_reason = str(exc)

    native_hint: str | None = None
    if not native_available:
        detail = f" ({native_reason})" if native_reason else ""
        native_hint = (
            f"dh_vmp_native accelerator is unavailable in coreSourceDir='{core_dir or 'unknown'}' "
            f"(decrypthub-vmp-core {core_ver}){detail}. "
            "If MCP and `adh` CLI resolve different Python environments, align PYTHONPATH or reinstall "
            "matching decrypthub-vmp-core / dh_vmp_native (`adh update` or `pip install -U decrypthub-vmp-core`)."
        )
    return {
        "coreSourceDir": core_dir,
        "coreVersion": core_ver,
        "nativeAvailable": native_available,
        "nativeReason": native_reason,
        "nativeLibPath": native_lib_path,
        "nativeHint": native_hint,
    }


def _attach_vmp_core_telemetry(tool_name: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Attach coreSourceDir, coreVersion, and actionable nativeHint to vmp_emu_run / vmp_probe_crypto."""
    if tool_name not in ("vmp_emu_run", "vmp_probe_crypto") or not isinstance(payload, dict):
        return payload
    info = _vmp_core_runtime_info()
    out = dict(payload)
    if info["coreSourceDir"] and not out.get("coreSourceDir"):
        out["coreSourceDir"] = info["coreSourceDir"]
    if info["coreVersion"] and not out.get("coreVersion"):
        out["coreVersion"] = info["coreVersion"]

    diag = out.get("diagnostics")
    diag_native_unavailable = False
    if isinstance(diag, dict):
        diag_copy = dict(diag)
        if info["coreSourceDir"] and not diag_copy.get("coreSourceDir"):
            diag_copy["coreSourceDir"] = info["coreSourceDir"]
        if info["coreVersion"] and not diag_copy.get("coreVersion"):
            diag_copy["coreVersion"] = info["coreVersion"]
        nb = diag_copy.get("nativeBackend")
        if isinstance(nb, dict) and nb.get("available") is False:
            diag_native_unavailable = True
        out["diagnostics"] = diag_copy

    dfa = out.get("dfa")
    dfa_native_unavailable = False
    if isinstance(dfa, dict) and dfa.get("ok") is False:
        err_low = str(dfa.get("error") or "").lower()
        if "dh_vmp_native" in err_low or "unavailable" in err_low:
            dfa_native_unavailable = True

    fb_low = str(out.get("nativeFallbackReason") or "").lower()
    fb_native_unavailable = "dh_vmp_native" in fb_low or ("native" in fb_low and "unavailable" in fb_low)

    if not info["nativeAvailable"] or diag_native_unavailable or dfa_native_unavailable or fb_native_unavailable:
        hint = info["nativeHint"] or (
            f"dh_vmp_native accelerator is unavailable in coreSourceDir='{info['coreSourceDir'] or 'unknown'}' "
            f"(decrypthub-vmp-core {info['coreVersion']}). Align MCP and CLI Python environments / PYTHONPATH "
            "or reinstall decrypthub-vmp-core (`adh update` or `pip install -U decrypthub-vmp-core`)."
        )
        if not out.get("nativeHint"):
            out["nativeHint"] = hint
        if dfa_native_unavailable and isinstance(dfa, dict):
            dfa_copy = dict(dfa)
            if not dfa_copy.get("nativeHint"):
                dfa_copy["nativeHint"] = hint
            if info["coreSourceDir"] and not dfa_copy.get("coreSourceDir"):
                dfa_copy["coreSourceDir"] = info["coreSourceDir"]
            if info["coreVersion"] and not dfa_copy.get("coreVersion"):
                dfa_copy["coreVersion"] = info["coreVersion"]
            out["dfa"] = dfa_copy
    return out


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
        self._live_symbols_lock = Lock()
        self._live_symbols_cache: dict[str, dict[str, int]] = {}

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
        for vtool in copy.deepcopy(vmp_tool_definitions(platform="android")):
            if vtool["name"] == "vmp_snapshot_for_emu":
                props = vtool.get("inputSchema", {}).get("properties")
                if isinstance(props, dict):
                    if "restore_patches" not in props:
                        props["restore_patches"] = {
                            "type": "array",
                            "description": (
                                "Optional [{va, bytes_hex}] pre-hook prologue patches to restore over live memory "
                                "(auto-populated from active/soft-unhooked native_hook inline slots on Android)."
                            ),
                            "items": {
                                "type": "object",
                                "required": ["va", "bytes_hex"],
                                "properties": {
                                    "va": {"type": ["string", "integer"]},
                                    "bytes_hex": {"type": "string"},
                                },
                            },
                        }
                    if "live_symbols" not in props:
                        props["live_symbols"] = {
                            "type": "object",
                            "description": (
                                "Optional symbol->address map for emulator stubs "
                                "(core Android libc.so malloc/mem/pthread/time/getrandom symbols are auto-resolved and cached per session)."
                            ),
                        }
                    if "hit_buffers" not in props:
                        props["hit_buffers"] = {
                            "type": "array",
                            "maxItems": 32,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "va": {"type": ["string", "integer"]},
                                    "address": {"type": ["string", "integer"]},
                                    "hex": {"type": "string"},
                                    "bytes_hex": {"type": "string"},
                                    "base64": {"type": "string"},
                                    "label": {"type": "string"},
                                },
                            },
                            "description": (
                                "Optional hit-time memory buffers (e.g. from root_watch / native_hook mem windows) "
                                "overlaid into page-aligned snapshot segments overriding stale post-return live reads."
                            ),
                        }
                    if "stack_hex" not in props:
                        props["stack_hex"] = {
                            "type": "string",
                            "description": "Optional hit-time stack bytes as hex (overlaid at stack_addr or regs['sp']).",
                        }
                    if "stack_addr" not in props:
                        props["stack_addr"] = {
                            "type": ["string", "integer"],
                            "description": "Optional base VA for stack_hex (defaults to regs['sp']).",
                        }
            elif vtool["name"] == "vmp_emu_run":
                props = vtool.get("inputSchema", {}).get("properties")
                if isinstance(props, dict) and "va_space" not in props:
                    props["va_space"] = {
                        "type": "string",
                        "enum": ["auto", "runtime", "file"],
                        "description": (
                            "Address space for hex `symbol` when `imageSlide != 0`: 'auto' (default), "
                            "'file' (always add imageSlide), or 'runtime' (use exact runtime VA without adding slide)."
                        ),
                    }
            if vtool["name"] not in existing:
                out.append(vtool)
        return out

    def _host_api_url(self, api_path: str) -> str:
        mcp_path = str(self._endpoint.properties.get("mcp_path") or "/mcp").rstrip("/")
        prefix = mcp_path.rsplit("/", 1)[0]
        rel = api_path if api_path.startswith("/") else f"/{api_path}"
        return f"{self._endpoint.base_url}{prefix}{rel}"

    def _call_host_tool_once(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        session: str | None = None,
        req_id: str | None = None,
        allow_auto_control: bool = False,
    ) -> tuple[bool, dict[str, Any] | None, Any]:
        call_args = dict(arguments)
        if session and "session" not in call_args:
            call_args["session"] = session
        req = {
            "jsonrpc": "2.0",
            "id": req_id or f"adh-vmp-host-{tool_name}",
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

    def _collect_inline_restore_patches(
        self,
        tool_args: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], list[tuple[int, bytes]]]:
        """Collect pre-hook original prologue bytes from active/soft-unhooked inline native hooks + caller overrides."""
        raw_sid = tool_args.get("session")
        sid = raw_sid.strip() if isinstance(raw_sid, str) and raw_sid.strip() else None
        image_path = tool_args.get("image_path")
        image_base = _strip_arm64_tbi(_parse_int_addr(tool_args.get("image_base"), 0))

        by_va: dict[int, tuple[bytes, int | None, str | None]] = {}
        ok, payload, _ = self._call_host_tool_once(
            "native_hook",
            {"action": "status"},
            session=sid,
            req_id="adh-vmp-hook-status",
        )
        if ok and isinstance(payload, dict):
            status_obj = payload.get("status") if isinstance(payload.get("status"), dict) else payload
            active_hooks = status_obj.get("hooks") if isinstance(status_obj.get("hooks"), list) else []
            inactive_hooks = status_obj.get("inactive") if isinstance(status_obj.get("inactive"), list) else []

            candidates: list[tuple[dict[str, Any], bool]] = []
            for h in active_hooks:
                if isinstance(h, dict):
                    candidates.append((h, True))
            for h in inactive_hooks:
                if isinstance(h, dict):
                    candidates.append((h, False))

            for h, is_active in candidates:
                if str(h.get("mode") or "").strip().lower() != "inline":
                    continue
                if is_active:
                    if h.get("patched") is False:
                        continue
                else:
                    # Only soft-unhooked / still-patched inline hooks retain trampolines in code memory
                    if h.get("patched") is not True or h.get("patchesRestored") is True or h.get("state") == "retired":
                        continue
                va = _strip_arm64_tbi(_parse_int_addr(h.get("target") or h.get("address"), 0))
                if va < 0x10000:
                    continue
                orig_hex = (
                    h.get("origBytesHex")
                    or h.get("orig_bytes_hex")
                    or h.get("bytes_hex")
                    or h.get("bytesHex")
                )
                raw: bytes | None = None
                if isinstance(orig_hex, str) and orig_hex.strip():
                    cleaned = orig_hex.replace(" ", "").strip()
                    if cleaned.lower().startswith("0x"):
                        cleaned = cleaned[2:]
                    try:
                        raw = bytes.fromhex(cleaned)
                    except ValueError:
                        raw = None
                if not raw and image_path and image_base >= 0x10000:
                    raw = _read_elf_clean_bytes(image_path, image_base, va, 24)
                if raw:
                    hook_id = h.get("id") if type(h.get("id")) is int else None
                    sym = str(h.get("symbol") or "").strip() or None
                    by_va[va] = (raw, hook_id, sym)

        # Merge caller-supplied explicit restore_patches (caller wins on exact VA match)
        explicit_patches = tool_args.get("restore_patches")
        if isinstance(explicit_patches, list):
            for item in explicit_patches:
                if not isinstance(item, dict):
                    continue
                va = _strip_arm64_tbi(_parse_int_addr(item.get("va") or item.get("address"), 0))
                hx = (
                    item.get("bytes_hex")
                    or item.get("bytesHex")
                    or item.get("origBytesHex")
                    or item.get("orig_bytes_hex")
                    or item.get("hex")
                )
                if va < 0x10000:
                    continue
                raw_caller: bytes | None = None
                if isinstance(hx, (bytes, bytearray)):
                    raw_caller = bytes(hx)
                elif isinstance(hx, str) and hx.strip():
                    cleaned = hx.replace(" ", "").strip()
                    if cleaned.lower().startswith("0x"):
                        cleaned = cleaned[2:]
                    try:
                        raw_caller = bytes.fromhex(cleaned)
                    except ValueError:
                        raw_caller = None
                if raw_caller:
                    by_va[va] = (raw_caller, None, str(item.get("symbol") or "").strip() or None)

        patch_dicts: list[dict[str, Any]] = []
        patch_tuples: list[tuple[int, bytes]] = []
        for va in sorted(by_va):
            raw, hook_id, sym = by_va[va]
            entry: dict[str, Any] = {"va": hex(va), "bytes_hex": raw.hex()}
            if hook_id is not None:
                entry["hookId"] = hook_id
            if sym:
                entry["symbol"] = sym
            patch_dicts.append(entry)
            patch_tuples.append((va, raw))
        return patch_dicts, patch_tuples

    def _resolve_android_live_symbols(self, tool_args: dict[str, Any]) -> dict[str, int]:
        """Resolve and cache core Android libc.so runtime symbol addresses per session."""
        raw_sid = tool_args.get("session")
        sid = raw_sid.strip() if isinstance(raw_sid, str) and raw_sid.strip() else None

        resolved: dict[str, int] = {}
        cached_hit = False
        if sid:
            with self._live_symbols_lock:
                cached = self._live_symbols_cache.get(sid)
                if cached is not None:
                    resolved = dict(cached)
                    cached_hit = True

        if not cached_hit:
            offset = 0
            for page in range(4):
                ok, payload, _ = self._call_host_tool_once(
                    "native_symbols",
                    {"module": "libc.so", "kind": "func", "limit": 5000, "offset": offset},
                    session=sid,
                    req_id=f"adh-vmp-libc-syms-{page}",
                )
                if not ok or not isinstance(payload, dict):
                    break
                base = _strip_arm64_tbi(_parse_int_addr(payload.get("base"), 0))
                rows = payload.get("symbols")
                if base < 0x10000 or not isinstance(rows, list):
                    break
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    sname = str(row.get("name") or "").strip()
                    if sname not in _ANDROID_EMU_CORE_LIBC_SYMBOLS_SET or sname in resolved:
                        continue
                    off_val = _parse_int_addr(row.get("offset"), -1)
                    if off_val >= 0:
                        resolved[sname] = base + off_val
                if len(resolved) >= len(_ANDROID_EMU_CORE_LIBC_SYMBOLS_SET):
                    break
                next_off = payload.get("nextOffset")
                if isinstance(next_off, int) and next_off > offset:
                    offset = next_off
                else:
                    break
            if sid and resolved:
                with self._live_symbols_lock:
                    self._live_symbols_cache[sid] = dict(resolved)

        caller_syms = tool_args.get("live_symbols")
        if isinstance(caller_syms, dict):
            for sym, raw_addr in caller_syms.items():
                if not isinstance(sym, str) or not sym.strip():
                    continue
                addr = _strip_arm64_tbi(_parse_int_addr(raw_addr, 0))
                if addr >= 0x10000:
                    resolved[sym.strip()] = addr
        return resolved

    def _dispatch_vmp_snapshot_for_emu(self, args: dict[str, Any]) -> dict[str, Any]:
        """Strip Android ARM64 TBI tags, auto-restore inline hook prologues, and populate core libc live_symbols."""
        norm_args = dict(args)
        stripped_tbi_regs: dict[str, dict[str, str]] = {}

        raw_regs = args.get("regs")
        if isinstance(raw_regs, dict):
            cleaned_regs: dict[str, Any] = {}
            for k, v in raw_regs.items():
                k_str = str(k)
                if isinstance(v, (int, str)) and not isinstance(v, bool):
                    raw_int = _parse_int_addr(v, -1)
                    if raw_int >= 0:
                        clean_int = _strip_arm64_tbi_reg_value(k_str, raw_int)
                        if clean_int != raw_int:
                            stripped_tbi_regs[k_str.lower()] = {"raw": hex(raw_int), "clean": hex(clean_int)}
                            cleaned_regs[k_str] = hex(clean_int)
                            continue
                cleaned_regs[k_str] = v
            norm_args["regs"] = cleaned_regs

        if "image_base" in args and args["image_base"] is not None:
            raw_base = _parse_int_addr(args["image_base"], -1)
            if raw_base >= 0:
                clean_base = _strip_arm64_tbi(raw_base)
                if clean_base != raw_base:
                    norm_args["image_base"] = hex(clean_base)

        raw_extras = args.get("extra_ranges")
        if isinstance(raw_extras, list):
            cleaned_extras: list[Any] = []
            for item in raw_extras:
                if isinstance(item, dict) and item.get("va") is not None:
                    raw_va = _parse_int_addr(item["va"], -1)
                    if raw_va >= 0:
                        clean_va = _strip_arm64_tbi(raw_va)
                        if clean_va != raw_va:
                            cleaned_extras.append({**item, "va": hex(clean_va)})
                            continue
                cleaned_extras.append(item)
            norm_args["extra_ranges"] = cleaned_extras

        if "stack_addr" in args and args["stack_addr"] is not None:
            raw_sa = _parse_int_addr(args["stack_addr"], -1)
            if raw_sa >= 0:
                clean_sa = _strip_arm64_tbi(raw_sa)
                if clean_sa != raw_sa:
                    norm_args["stack_addr"] = hex(clean_sa)

        raw_hit_bufs = args.get("hit_buffers")
        if isinstance(raw_hit_bufs, list):
            cleaned_hit_bufs: list[Any] = []
            for item in raw_hit_bufs:
                if isinstance(item, dict):
                    va_key = "va" if item.get("va") is not None else ("address" if item.get("address") is not None else None)
                    if va_key is not None:
                        raw_hb_va = _parse_int_addr(item[va_key], -1)
                        if raw_hb_va >= 0:
                            clean_hb_va = _strip_arm64_tbi(raw_hb_va)
                            if clean_hb_va != raw_hb_va:
                                cleaned_hit_bufs.append({**item, va_key: hex(clean_hb_va)})
                                continue
                cleaned_hit_bufs.append(item)
            norm_args["hit_buffers"] = cleaned_hit_bufs

        patch_dicts, patch_tuples = self._collect_inline_restore_patches(norm_args)
        live_syms = self._resolve_android_live_symbols(norm_args)
        live_syms_hex = {k: hex(v) for k, v in live_syms.items()}

        bridge = self._build_live_bridge(
            norm_args,
            restore_patches=patch_tuples,
            live_symbols=live_syms,
        )
        vmp_args = dict(norm_args)
        core_params = _vmp_snapshot_core_params()
        if patch_dicts and (not core_params or "restore_patches" in core_params or "restore_patches" in args):
            vmp_args["restore_patches"] = patch_dicts
        if live_syms_hex and (not core_params or "live_symbols" in core_params or "live_symbols" in args):
            vmp_args["live_symbols"] = live_syms_hex

        payload = dispatch_vmp_tool("vmp_snapshot_for_emu", vmp_args, bridge=bridge)
        if isinstance(payload, dict) and payload.get("ok") is True:
            out_dir = payload.get("bundleDir") or norm_args.get("output_dir")
            if isinstance(out_dir, str) and out_dir and (live_syms_hex or patch_dicts or stripped_tbi_regs):
                manifest_path = Path(out_dir).resolve() / "manifest.json"
                if manifest_path.is_file():
                    try:
                        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                        if isinstance(manifest, dict):
                            changed = False
                            meta = manifest.get("meta")
                            if not isinstance(meta, dict):
                                meta = {}
                                manifest["meta"] = meta
                            if live_syms_hex:
                                if not isinstance(manifest.get("liveSymbols"), dict) or not manifest["liveSymbols"]:
                                    manifest["liveSymbols"] = live_syms_hex
                                    changed = True
                                if not isinstance(meta.get("liveSymbols"), dict) or not meta["liveSymbols"]:
                                    meta["liveSymbols"] = live_syms_hex
                                    changed = True
                            if patch_dicts:
                                if not isinstance(meta.get("restorePatches"), list) or not meta["restorePatches"]:
                                    meta["restorePatches"] = patch_dicts
                                    changed = True
                            if stripped_tbi_regs:
                                if not isinstance(meta.get("strippedTbiRegs"), dict) or not meta["strippedTbiRegs"]:
                                    meta["strippedTbiRegs"] = stripped_tbi_regs
                                    changed = True
                            if changed:
                                _atomic_write_bytes(
                                    manifest_path,
                                    (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                                )
                    except Exception:
                        pass
            payload = {
                **payload,
                "restoredHookPatches": len(patch_dicts),
                "liveSymbolsCount": len(live_syms_hex),
            }
            if patch_dicts:
                payload["restorePatches"] = patch_dicts
            if live_syms_hex:
                payload["liveSymbols"] = live_syms_hex
            if stripped_tbi_regs:
                payload["strippedTbiRegs"] = stripped_tbi_regs
        return payload

    def _build_live_bridge(
        self,
        tool_args: dict[str, Any],
        *,
        restore_patches: list[tuple[int, bytes]] | None = None,
        live_symbols: dict[str, int] | None = None,
    ) -> LiveBridge:
        active_patches: list[tuple[int, bytes]] = list(restore_patches or [])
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
            return self._call_host_tool_once(
                tool_name,
                arguments,
                session=sid,
                req_id=req_id or _next_id(tool_name),
                allow_auto_control=allow_auto_control,
            )

        def _read_mem_oop(va: int, size: int) -> bytes | None:
            parts: list[bytes] = []
            remaining = size
            cur = _strip_arm64_tbi(va)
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
            va_i = _strip_arm64_tbi(int(va, 0) if isinstance(va, str) else int(va))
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
                    return _apply_restore_patches_to_bytes(va_i, data, active_patches)
            # Automatic Mode-0 fallback when injected memory_read fails or is unavailable
            return _apply_restore_patches_to_bytes(va_i, _read_mem_oop(va_i, size_i), active_patches)

        def _read_mem_batch(ranges: list[tuple[int, int]]) -> list[bytes | None]:
            if not ranges:
                return []
            results: list[bytes | None] = [None] * len(ranges)
            valid: list[tuple[int, int, int]] = []
            for idx, item in enumerate(ranges):
                raw_va, raw_sz = item
                va_i = _strip_arm64_tbi(int(raw_va, 0) if isinstance(raw_va, str) else int(raw_va))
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

        bridge_kwargs: dict[str, Any] = {
            "platform": "android",
            "read_mem": _read_mem,
            "read_mem_batch": _read_mem_batch,
            "list_maps": _list_maps,
            "live_oracle": live_oracle_fn,
            "rpc_call": _rpc_call,
            "pull_module": _pull_module,
        }
        bridge_field_names = {f.name for f in dataclasses.fields(LiveBridge)}
        if "live_symbols" in bridge_field_names and live_symbols:
            bridge_kwargs["live_symbols"] = dict(live_symbols)
        if "restore_patches" in bridge_field_names and active_patches:
            bridge_kwargs["restore_patches"] = [
                {"va": hex(p_va), "bytes_hex": p_bytes.hex()} for p_va, p_bytes in active_patches
            ]
        return LiveBridge(**bridge_kwargs)

    def _handle_vmp_tool(self, message: dict[str, Any], name: str) -> dict[str, Any]:
        args = message.get("params", {}).get("arguments") or {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": _request_id(message),
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments must be an object"})}], "isError": True},
            }
        try:
            if name == "vmp_snapshot_for_emu":
                payload = self._dispatch_vmp_snapshot_for_emu(args)
            elif name == "vmp_emu_run" and args.get("lazy_live_fetch"):
                patch_dicts, patch_tuples = self._collect_inline_restore_patches(args)
                emu_args = dict(args)
                if patch_dicts:
                    emu_args["restore_patches"] = patch_dicts
                bridge = self._build_live_bridge(emu_args, restore_patches=patch_tuples)
                payload = dispatch_vmp_tool(name, emu_args, bridge=bridge)
                if patch_dicts and isinstance(payload, dict):
                    payload = {**payload, "activeRestorePatches": len(patch_dicts)}
            else:
                payload = dispatch_vmp_tool(name, args, bridge=self._build_live_bridge(args))
            if isinstance(payload, dict):
                payload = _attach_vmp_core_telemetry(name, payload)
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
            err_payload: dict[str, Any] = {"ok": False, "error": str(exc)}
            err_payload = _attach_vmp_core_telemetry(name, err_payload)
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

    @classmethod
    def _maybe_spill_mcp_response(cls, tool_name: str, response: Any) -> Any:
        """Spill oversized MCP tool responses (>48 KiB default) to a local file with a compact summary."""
        budget = mcp_max_inline_bytes()
        if budget <= 0 or not isinstance(response, dict):
            return response
        result = response.get("result")
        if not isinstance(result, dict):
            return response
        content = result.get("content")
        if not isinstance(content, list) or not content or not isinstance(content[0], dict):
            return response
        first_item = content[0]
        if first_item.get("type") != "text" or not isinstance(first_item.get("text"), str):
            return response
        text = first_item["text"]
        raw_bytes = text.encode("utf-8")
        total_bytes = len(raw_bytes)
        if total_bytes <= budget:
            return response

        spill_path = _write_mcp_spill_file(tool_name, text)
        if spill_path is None:
            return response

        parsed: Any = None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None

        is_err = result.get("isError") is True
        ok_val = parsed.get("ok", not is_err) if isinstance(parsed, dict) else (not is_err)
        preview_chars = min(1500, max(120, budget // 4))
        envelope: dict[str, Any] = {
            "ok": bool(ok_val),
            "spilled": True,
            "truncated": True,
            "tool": tool_name,
            "spilledPath": str(spill_path),
            "totalBytes": total_bytes,
            "budgetBytes": budget,
            "preview": _compact_preview(text, max_chars=preview_chars),
            "hint": (
                f"Response ({total_bytes} bytes) exceeded {budget}-byte MCP inline budget; "
                "full JSON written to spilledPath. Inspect spilledPath locally or narrow query/limit parameters."
            ),
        }

        if tool_name == "batch_ops" and isinstance(parsed, dict) and isinstance(parsed.get("results"), list):
            for k in ("total", "executed", "succeeded", "failed", "stoppedEarly"):
                if k in parsed:
                    envelope[k] = parsed[k]
            step_summaries: list[dict[str, Any]] = []
            for idx, step in enumerate(parsed["results"]):
                if not isinstance(step, dict):
                    step_json = json.dumps(step, ensure_ascii=False, separators=(",", ":"))
                    step_summaries.append({
                        "index": idx,
                        "tool": "",
                        "ok": False,
                        "byteSize": len(step_json.encode("utf-8")),
                        "preview": _compact_preview(step, max_chars=200),
                    })
                    continue
                step_json = json.dumps(step, ensure_ascii=False, separators=(",", ":"))
                preview_src = step["result"] if "result" in step else step.get("error", step)
                entry: dict[str, Any] = {
                    "index": step.get("index", idx),
                    "tool": str(step.get("tool") or ""),
                    "ok": bool(step.get("ok", False)),
                    "byteSize": len(step_json.encode("utf-8")),
                    "preview": _compact_preview(preview_src, max_chars=200),
                }
                if isinstance(step.get("code"), str) and step["code"]:
                    entry["code"] = step["code"]
                if step.get("error") is not None:
                    entry["error"] = _compact_preview(step["error"], max_chars=200)
                step_summaries.append(entry)
            envelope["steps"] = step_summaries
        elif isinstance(parsed, dict):
            for key in _SPILL_SMALL_META_KEYS:
                if key in parsed and key not in envelope:
                    val = parsed[key]
                    try:
                        val_bytes = len(json.dumps(val, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                    except Exception:
                        val_bytes = 9999
                    if val_bytes <= 512:
                        envelope[key] = val

        envelope_text = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
        if len(envelope_text.encode("utf-8")) > budget:
            envelope["preview"] = _compact_preview(text, max_chars=120)
            if isinstance(envelope.get("steps"), list):
                for entry in envelope["steps"]:
                    if isinstance(entry, dict) and isinstance(entry.get("preview"), str):
                        entry["preview"] = _compact_preview(entry["preview"], max_chars=64)
            envelope_text = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
            if len(envelope_text.encode("utf-8")) > budget and "steps" in envelope:
                envelope["stepsCount"] = len(envelope["steps"])
                envelope["steps"] = envelope["steps"][:8]
                envelope_text = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))

        new_content = [{**first_item, "text": envelope_text}, *content[1:]]
        new_result = {**result, "content": new_content}
        if "structuredContent" in new_result:
            new_result["structuredContent"] = envelope
        return {**response, "result": new_result}

    def _maybe_handle_local_batch_ops(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Intercept batch_ops when any step invokes a local Python tool (vmp_* / adh_find_tools)."""
        params = message.get("params")
        if not isinstance(params, dict):
            return None
        args = params.get("arguments")
        if not isinstance(args, dict):
            return None
        steps = args.get("steps")
        if not isinstance(steps, list):
            return None
        local_names = set(VMP_TOOL_NAMES) | {"adh_find_tools"}
        has_local = any(
            isinstance(st, dict)
            and isinstance(st.get("tool"), str)
            and st["tool"].strip() in local_names
            for st in steps
        )
        if not has_local:
            return None

        req_id = _request_id(message)
        if len(steps) < 1 or len(steps) > 16:
            err_payload = {"ok": False, "code": "INVALID_ARGUMENT", "error": "steps must contain 1..16 items"}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }

        stop_on_error = args.get("stopOnError") is not False
        raw_top_session = args.get("session")
        explicit_top_session = (
            raw_top_session.strip()
            if isinstance(raw_top_session, str) and raw_top_session.strip()
            else None
        )
        step_sessions: set[str] = set()
        for st in steps:
            if isinstance(st, dict) and isinstance(st.get("arguments"), dict):
                s = st["arguments"].get("session")
                if isinstance(s, str) and s.strip():
                    step_sessions.add(s.strip())
        shared_session = explicit_top_session or (next(iter(step_sessions)) if len(step_sessions) == 1 else None)

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        stopped_early = False
        top_operation = args.get("_operation") if isinstance(args.get("_operation"), dict) else None
        used_top_operation = False

        for idx, step in enumerate(steps):
            if not isinstance(step, dict) or not isinstance(step.get("tool"), str) or not step["tool"].strip():
                err_payload = {
                    "ok": False,
                    "code": "INVALID_ARGUMENT",
                    "error": f"steps[{idx}].tool must be a non-empty string",
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }
            tool_name = step["tool"].strip()
            if tool_name in ("batch_ops", "operations"):
                err_payload = {
                    "ok": False,
                    "code": "INVALID_ARGUMENT",
                    "error": f"steps[{idx}]: cannot invoke {tool_name} inside batch_ops",
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }

            raw_step_args = step.get("arguments")
            step_args: dict[str, Any] = dict(raw_step_args) if isinstance(raw_step_args, dict) else {}
            step_args.pop("_operation", None)
            if shared_session and step_args.get("session") is None:
                step_args["session"] = shared_session

            step_req: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": f"{req_id}-step-{idx}",
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": step_args},
            }

            if tool_name in VMP_TOOL_NAMES:
                step_resp = self._handle_vmp_tool(step_req, tool_name)
            elif tool_name == "adh_find_tools":
                step_resp = self._handle_find_tools(step_req)
            else:
                if top_operation is not None and not used_top_operation and not self._auto_control:
                    step_args["_operation"] = dict(top_operation)
                    used_top_operation = True
                try:
                    step_resp = self._client.send(step_req)
                    if self._auto_control and step_resp is not None:
                        step_resp = self._try_auto_control(step_req, step_resp)
                except MCPTransportError as exc:
                    failed += 1
                    results.append({
                        "index": idx,
                        "tool": tool_name,
                        "ok": False,
                        "error": str(exc),
                        "code": "TRANSPORT_ERROR",
                    })
                    if stop_on_error:
                        stopped_early = idx < len(steps) - 1
                        break
                    continue

            if not isinstance(step_resp, dict):
                failed += 1
                results.append({
                    "index": idx,
                    "tool": tool_name,
                    "ok": False,
                    "error": "empty or invalid tool response",
                    "code": "OPERATION_FAILED",
                })
                if stop_on_error:
                    stopped_early = idx < len(steps) - 1
                    break
                continue

            if "error" in step_resp:
                err_obj = step_resp["error"]
                err_msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
                failed += 1
                results.append({
                    "index": idx,
                    "tool": tool_name,
                    "ok": False,
                    "error": err_msg or "tool call rejected",
                    "code": "MCP_ERROR",
                })
                if stop_on_error:
                    stopped_early = idx < len(steps) - 1
                    break
                continue

            res_obj = step_resp.get("result") if isinstance(step_resp.get("result"), dict) else {}
            payload = (
                res_obj["structuredContent"]
                if "structuredContent" in res_obj
                else self._parse_tool_payload(step_resp)
            )
            if payload is None:
                content = res_obj.get("content")
                if isinstance(content, list) and content and isinstance(content[0], dict):
                    payload = content[0].get("text")
            step_failed = bool(
                res_obj.get("isError") is True
                or (isinstance(payload, dict) and payload.get("ok") is False)
            )
            if step_failed:
                failed += 1
                entry: dict[str, Any] = {
                    "index": idx,
                    "tool": tool_name,
                    "ok": False,
                    "result": payload,
                }
                if isinstance(payload, dict):
                    if isinstance(payload.get("error"), str) and payload["error"]:
                        entry["error"] = payload["error"]
                    if isinstance(payload.get("code"), str) and payload["code"]:
                        entry["code"] = payload["code"]
                results.append(entry)
                if stop_on_error:
                    stopped_early = idx < len(steps) - 1
                    break
            else:
                succeeded += 1
                results.append({
                    "index": idx,
                    "tool": tool_name,
                    "ok": True,
                    "result": payload,
                })

        batch_payload: dict[str, Any] = {
            "ok": failed == 0,
            "total": len(steps),
            "executed": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "stoppedEarly": stopped_early,
            "results": results,
        }
        compact = json.dumps(batch_payload, ensure_ascii=False, separators=(",", ":"))
        text = compact if len(compact) > 4096 else json.dumps(batch_payload, ensure_ascii=False, indent=2)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "structuredContent": batch_payload,
                "isError": failed > 0,
            },
        }

    def handle(self, message: Any) -> Any | None:
        try:
            if isinstance(message, dict):
                method = message.get("method")
                if method == "tools/call" and isinstance(message.get("params"), dict):
                    tname = message["params"].get("name")
                    if tname == "adh_find_tools":
                        return self._maybe_spill_mcp_response(tname, self._handle_find_tools(message))
                    if isinstance(tname, str) and tname in VMP_TOOL_NAMES:
                        return self._maybe_spill_mcp_response(tname, self._handle_vmp_tool(message, tname))
                    if tname == "batch_ops":
                        local_batch = self._maybe_handle_local_batch_ops(message)
                        if local_batch is not None:
                            return self._maybe_spill_mcp_response("batch_ops", local_batch)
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
                    if isinstance(message.get("params"), dict) and isinstance(message["params"].get("name"), str):
                        response = self._maybe_spill_mcp_response(message["params"]["name"], response)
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
