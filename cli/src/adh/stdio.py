"""Line-delimited JSON-RPC stdio loop and transparent Host MCP proxy."""

from __future__ import annotations

import io
import json
import math
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore, Lock
from typing import Any, Callable, TextIO

from .endpoint import HostEndpoint
from .http_mcp import MCPHTTPClient, MCPTransportError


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
        "analysis_guide",
        "unpack_package",
        "dex_index_search",
        "dex_xref",
        "native_symbols",
        "native_xref",
        "crypto_variant_scan",
        "java_hook",
        "java_call",
        "java_enum",
        "native_hook",
        "native_look",
        "native_call",
        "memory_read",
        "memory_read_chain",
        "memory_search",
        "memory_disasm",
        "script_eval",
        "root_watch",
        "live_captures",
        "http_exchanges",
        "crypto_evidence",
        "batch_ops",
        "operations",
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
            with self._tools_lock:
                self._cached_tools = list(tools)
            return list(tools)
        return []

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

    def handle(self, message: Any) -> Any | None:
        try:
            if isinstance(message, dict):
                method = message.get("method")
                if method == "tools/call" and isinstance(message.get("params"), dict):
                    if message["params"].get("name") == "adh_find_tools":
                        return self._handle_find_tools(message)
                response = self._client.send(message)
                if method == "tools/list" and isinstance(response, dict):
                    tools = response.get("result", {}).get("tools")
                    if isinstance(tools, list):
                        with self._tools_lock:
                            self._cached_tools = list(tools)
                        if self._profile == "focused":
                            by_name = {t.get("name"): t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)}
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
                    if notes:
                        existing = str(response["result"].get("instructions") or "")
                        joined = (existing + "\n\n" + "\n".join(notes)).strip()
                        return {**response, "result": {**response["result"], "instructions": joined}}
                elif method == "tools/call" and self._auto_control:
                    return self._try_auto_control(message, response)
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
    input_stream: TextIO = sys.stdin,
    output_stream: TextIO = sys.stdout,
    max_workers: int = 8,
) -> None:
    """Keep reading while HTTP runs; cancellation has its own bounded lane.

    At capacity, reject locally rather than block stdin or queue unbounded work.
    EOF drains accepted work. Cancelling only forwards the notification: it does
    not prove that the Host/target stopped and never replays the original call.
    """
    if input_stream is sys.stdin or output_stream is sys.stdout:
        configure_stdio_utf8()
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
