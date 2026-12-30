"""Line-delimited JSON-RPC stdio loop and transparent Host MCP proxy."""

from __future__ import annotations

import base64
import io
import json
import math
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore, Lock
from typing import Any, Callable, TextIO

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

    def _build_live_bridge(self, tool_args: dict[str, Any]) -> LiveBridge:
        session_id = tool_args.get("session")

        def _read_mem(va: int, size: int) -> bytes | None:
            call_args: dict[str, Any] = {"addr": hex(va), "size": int(size)}
            if isinstance(session_id, str) and session_id:
                call_args["session"] = session_id
            req = {
                "jsonrpc": "2.0",
                "id": f"adh-vmp-mem-{va:x}",
                "method": "tools/call",
                "params": {"name": "memory_read", "arguments": call_args},
            }
            try:
                resp = self._client.send(req)
            except Exception:
                return None
            payload = self._parse_tool_payload(resp)
            if not payload or payload.get("ok") is False:
                return None
            b64_str = payload.get("b64")
            if isinstance(b64_str, str) and b64_str:
                try:
                    return base64.b64decode(b64_str)
                except ValueError:
                    return None
            hex_str = payload.get("hex") or payload.get("dataHex") or (payload.get("data") if isinstance(payload.get("data"), str) else None)
            if isinstance(hex_str, str) and hex_str:
                try:
                    return bytes.fromhex(hex_str.replace(" ", "").replace("\n", ""))
                except ValueError:
                    return None
            return None

        live_oracle_fn: Callable[[bytes, int, int, str], bytes] | None = None
        if tool_args.get("use_live_oracle") is True:
            oracle_symbol = str(tool_args.get("symbol") or "").strip()
            oracle_module = str(tool_args.get("module") or "").strip()
            if not oracle_module and isinstance(tool_args.get("binary"), str):
                oracle_module = str(tool_args["binary"]).replace("\\", "/").rsplit("/", 1)[-1]
            out_size = int(tool_args.get("out_size", 32))

            def _live_oracle(payload_bytes: bytes, ts: int, nonce: int, dev: str) -> bytes:
                js = (
                    "(() => {"
                    "const sym = adh.mod.findExport(adh.args.module, adh.args.symbol);"
                    "if (!sym) throw new Error('export not found: ' + adh.args.module + '!' + adh.args.symbol);"
                    "const res = adh.call(sym, ["
                    "{type:'bytes', hex: adh.args.payloadHex}, adh.args.payloadLen,"
                    "adh.args.ts, adh.args.nonce,"
                    "{type:'cstr', value: adh.args.dev},"
                    "{type:'outbuf', size: adh.args.outSize}"
                    "]);"
                    "return { outHex: (res.outBufs && res.outBufs[0]) ? res.outBufs[0].hex : '' };"
                    "})()"
                )
                call_args: dict[str, Any] = {
                    "code": js,
                    "args": {
                        "module": oracle_module,
                        "symbol": oracle_symbol,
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
                if isinstance(session_id, str) and session_id:
                    call_args["session"] = session_id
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

            if oracle_symbol and oracle_module:
                live_oracle_fn = _live_oracle

        return LiveBridge(platform="android", read_mem=_read_mem, live_oracle=live_oracle_fn)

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
