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
    def __init__(self, endpoint: HostEndpoint) -> None:
        self._endpoint = endpoint
        self._client = MCPHTTPClient(endpoint)

    def handle(self, message: Any) -> Any | None:
        try:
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
