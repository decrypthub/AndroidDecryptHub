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


class MCPTransportError(RuntimeError):
    pass


class MCPHTTPClient:
    def __init__(self, endpoint: HostEndpoint, *, timeout: float = 120.0, operator: bool = False) -> None:
        self.endpoint = endpoint
        self.timeout = timeout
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

    def send(self, message: Any) -> Any | None:
        body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        # Only protect shared state, never hold a lock across blocking I/O.
        with self._state_lock:
            endpoint = self.endpoint
            session_id = self.session_id
            generation = self._endpoint_generation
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
                with urlopen(request, timeout=self.timeout) as response:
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
