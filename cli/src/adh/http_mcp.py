"""HTTP JSON-RPC client for Host ADH Daemon POST /mcp."""

from __future__ import annotations

import json
import os
import uuid
from http.client import HTTPException, IncompleteRead
from threading import Lock
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from . import __version__
from .observation import observe_result
from .endpoint import HostEndpoint


DEFAULT_MCP_TIMEOUT = 60.0

# Heavy host/target operations need longer HTTP windows so large commercial APKs
# (50+ DEX dumps, multi-DEX SQLite queries, QBDI traces, batch_ops) never trip
# a premature transport timeout while the Host operation is still making progress.
MCP_TOOL_TIMEOUTS: dict[str, float] = {
    # 300s tier: bulk dumps & unpack pipelines
    "dump_all_dex": 300.0,
    "unpack_package": 300.0,
    "dex_recover": 300.0,
    "so_dump": 300.0,
    "module_dump": 300.0,
    # 180s tier: heavy traces, multi-DEX scans, memory scans, batches, file pulls
    "trace_session": 180.0,
    "batch_ops": 180.0,
    "pull_file": 180.0,
    "fs_read": 180.0,
    "memory_scan": 180.0,
    "memory_search": 180.0,
    "memory_scan_magic": 180.0,
    "memory_dump": 180.0,
    "dex_index": 180.0,
    "dex_index_search": 180.0,
    "dex_search": 180.0,
    "dex_method_code": 180.0,
    "dex_xref": 180.0,
    "qbdi_trace": 180.0,
    "analyze_app": 180.0,
}


def default_mcp_timeout() -> float:
    raw = os.environ.get("ADH_MCP_TIMEOUT", "").strip()
    if raw:
        try:
            val = float(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    return DEFAULT_MCP_TIMEOUT


def resolve_mcp_timeout(message: Any, *, base_timeout: float | None = None) -> float:
    """Select an HTTP timeout appropriate for the JSON-RPC request."""
    base = float(base_timeout) if base_timeout is not None else default_mcp_timeout()
    if not isinstance(message, dict) or message.get("method") != "tools/call":
        return base
    params = message.get("params")
    if not isinstance(params, dict):
        return base
    tool_name = params.get("name")
    resolved = base
    if isinstance(tool_name, str) and tool_name:
        resolved = max(resolved, MCP_TOOL_TIMEOUTS.get(tool_name, 0.0))
    arguments = params.get("arguments")
    if isinstance(arguments, dict):
        if tool_name == "batch_ops" and isinstance(arguments.get("steps"), list):
            for step in arguments["steps"]:
                if isinstance(step, dict) and isinstance(step.get("tool"), str):
                    resolved = max(resolved, MCP_TOOL_TIMEOUTS.get(step["tool"].strip(), 0.0))
        op_meta = arguments.get("_operation")
        if isinstance(op_meta, dict):
            op_ms = op_meta.get("timeoutMs")
            if isinstance(op_ms, (int, float)) and not isinstance(op_ms, bool) and op_ms > 0:
                resolved = max(resolved, min(630.0, float(op_ms) / 1000.0 + 15.0))
    return resolved


class MCPTransportError(RuntimeError):
    pass


class MCPHTTPClient:
    def __init__(self, endpoint: HostEndpoint, *, timeout: float | None = None, operator: bool = False) -> None:
        self.endpoint = endpoint
        self._explicit_timeout: float | None = float(timeout) if timeout is not None else None
        self.timeout = self._explicit_timeout if self._explicit_timeout is not None else default_mcp_timeout()
        self._state_lock = Lock()
        self._endpoint_generation = 0
        self.session_id: str | None = None
        self.client_id = uuid.uuid4().hex
        self.operator_token = os.environ.get("ADH_OPERATOR_TOKEN") if operator else None
        if operator and not self.operator_token:
            raise MCPTransportError(
                "--operator requires ADH_OPERATOR_TOKEN in this process environment "
                "(hint: read `operatorKey` from <ADH_DATA_DIR>/operations/operator-access.json and set ADH_OPERATOR_TOKEN)"
            )

    def update_endpoint(self, endpoint: HostEndpoint) -> None:
        with self._state_lock:
            if endpoint.mcp_url != self.endpoint.mcp_url:
                self.session_id = None
                self._endpoint_generation += 1
            self.endpoint = endpoint

    def send(self, message: Any, *, timeout: float | None = None) -> Any | None:
        body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        # Only protect shared state, never hold a lock across blocking I/O.
        with self._state_lock:
            endpoint = self.endpoint
            session_id = self.session_id
            generation = self._endpoint_generation
        if timeout is not None:
            effective_timeout = float(timeout)
        elif self._explicit_timeout is not None:
            effective_timeout = self._explicit_timeout
        else:
            effective_timeout = resolve_mcp_timeout(message)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"adh/{__version__}",
            "X-Adh-Client-Id": self.client_id,
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        request = Request(endpoint.mcp_url, data=body, headers=headers, method="POST")
        if self.operator_token:
            request.add_unredirected_header("X-Adh-Operator-Key", self.operator_token)
        try:
            try:
                with urlopen(request, timeout=effective_timeout) as response:
                    received_session = response.headers.get("Mcp-Session-Id")
                    if received_session:
                        with self._state_lock:
                            # A late response must not restore an old endpoint/session.
                            if self._endpoint_generation == generation and self.session_id == session_id:
                                self.session_id = received_session
                    payload = response.read()
                    if response.status in (202, 204) or not payload:
                        return None
                    value = json.loads(payload)
                    return observe_result(message, value, request.full_url, response.geturl())
            except HTTPError as exc:
                with exc:
                    detail = exc.read().decode("utf-8", errors="replace")
                raise MCPTransportError(
                    f"MCP HTTP {exc.code} ({endpoint.mcp_url}): {detail or exc.reason}"
                ) from exc
        except (IncompleteRead, HTTPException, URLError, TimeoutError, OSError) as exc:
            raise MCPTransportError(
                f"MCP HTTP exchange failed ({endpoint.mcp_url}): {exc}; "
                "Host/target execution may continue; inspect durable operations before retrying writes"
            ) from exc
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise MCPTransportError(f"host returned invalid JSON: {exc}") from exc


def probe_endpoint(endpoint: HostEndpoint, *, timeout: float = 3.0) -> HostEndpoint:
    request = Request(
        endpoint.health_url,
        headers={"Accept": "application/json", "User-Agent": f"adh/{__version__}"},
        method="GET",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            health = json.loads(response.read())
    except (HTTPException, HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError, UnicodeError):
        return endpoint.with_properties({"status": "unreachable"})
    if not isinstance(health, dict) or health.get("ok") is not True:
        return endpoint.with_properties({"status": "unreachable"})
    props: dict[str, Any] = {
        "status": "online",
        "service": health.get("service") or health.get("name"),
        "version": health.get("version"),
        "agents": health.get("agents"),
        "mcp_tools": health.get("mcpTools"),
        "apps": health.get("apps", []),
    }
    update = health.get("update")
    if isinstance(update, dict) and update.get("available") is True:
        props["update"] = {
            "available": True,
            "current": update.get("current"),
            "latest": update.get("latest"),
            "releaseUrl": update.get("releaseUrl"),
        }
    return endpoint.with_properties(props)
