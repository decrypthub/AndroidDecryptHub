"""Read-only, versioned inventory consumed by desktop applications and Agents."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .endpoint import HostEndpoint
from .http_mcp import probe_endpoint
from .selfupdate import current_vmp_core_version, mcp_update_notice


def inventory(endpoints: list[HostEndpoint], *, timeout: float = 3.0, source: str = "explicit") -> dict[str, Any]:
    unique = list({endpoint.key: endpoint for endpoint in endpoints}.values())
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(unique)))) as pool:
        checked = list(pool.map(lambda endpoint: probe_endpoint(endpoint, timeout=timeout), unique))
    connections = []
    targets = []
    first_host_ver: str | None = None
    first_host_latest: str | None = None
    first_host_rel: str | None = None
    for endpoint in checked:
        online = endpoint.properties.get("status") == "online"
        h_ver = endpoint.properties.get("version")
        h_upd = endpoint.properties.get("update") if isinstance(endpoint.properties.get("update"), dict) else None
        if online and first_host_ver is None and isinstance(h_ver, str):
            first_host_ver = h_ver
            if h_upd and h_upd.get("available"):
                first_host_latest = h_upd.get("latest")
                first_host_rel = h_upd.get("releaseUrl")
        connections.append({"endpoint": endpoint.mcp_url, "online": online,
                            "version": h_ver,
                            "error": None if online else "unreachable"})
        apps = endpoint.properties.get("apps")
        for app in apps if isinstance(apps, list) else []:
            if not isinstance(app, dict) or not isinstance(app.get("sessionId"), str):
                continue
            targets.append({"id": app["sessionId"], "name": str(app.get("package") or app["sessionId"]),
                            "package": app.get("package"), "pid": app.get("pid"),
                            "endpoint": endpoint.mcp_url, "online": online and app.get("online") is True})
    notice = mcp_update_notice(
        host_version=first_host_ver,
        host_latest=first_host_latest,
        host_release_url=first_host_rel,
    )
    return {"schemaVersion": 1, "component": "adh", "version": __version__,
            "vmpCoreVersion": current_vmp_core_version(),
            **({"updateNotice": notice} if notice is not None else {}),
            "checkedAt": datetime.now(timezone.utc).isoformat(), "connections": connections, "targets": targets,
            "configuration": {"source": source, "endpoints": [endpoint.mcp_url for endpoint in checked]}}
