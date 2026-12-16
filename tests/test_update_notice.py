from __future__ import annotations

import io
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

from adh import cli
from adh.endpoint import HostEndpoint
from adh.http_mcp import probe_endpoint


def _serve_health(payload: dict) -> tuple[HTTPServer, str]:
    body = json.dumps(payload).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/health":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args) -> None:  # pragma: no cover
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def test_probe_endpoint_forwards_available_host_update() -> None:
    server, base = _serve_health(
        {
            "ok": True,
            "service": "adhd",
            "version": "3.0.0",
            "agents": 0,
            "mcpTools": 95,
            "apps": [],
            "update": {
                "available": True,
                "current": "3.0.0",
                "latest": "3.1.0",
                "releaseUrl": "https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v3.1.0",
            },
        }
    )
    try:
        probed = probe_endpoint(HostEndpoint.from_url(base))
        assert probed.properties["status"] == "online"
        assert probed.properties["update"] == {
            "available": True,
            "current": "3.0.0",
            "latest": "3.1.0",
            "releaseUrl": "https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v3.1.0",
        }
        notice = cli._format_update_notice(probed)
        assert notice is not None
        assert "3.0.0 -> 3.1.0" in notice
        assert "releases/tag/v3.1.0" in notice
    finally:
        server.shutdown()
        server.server_close()


def test_mcp_writes_update_notice_to_stderr_only(monkeypatch, capsys) -> None:
    server, base = _serve_health(
        {
            "ok": True,
            "service": "adhd",
            "version": "3.0.0",
            "agents": 0,
            "mcpTools": 95,
            "apps": [],
            "update": {
                "available": True,
                "current": "3.0.0",
                "latest": "3.1.0",
                "releaseUrl": "https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v3.1.0",
            },
        }
    )
    try:
        monkeypatch.setattr(cli, "serve_stdio", lambda handler: None)
        rc = cli.main(["mcp", "--endpoint", base])
        assert rc == 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Host update available (3.0.0 -> 3.1.0)" in captured.err
    finally:
        server.shutdown()
        server.server_close()
