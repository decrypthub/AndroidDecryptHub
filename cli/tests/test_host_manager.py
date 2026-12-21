from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

from adh import cli, host_manager


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_fake_host_script(tmp_path: Path) -> Path:
    host_root = tmp_path / "fake-host"
    daemon_src = host_root / "daemon" / "src"
    daemon_src.mkdir(parents=True, exist_ok=True)
    # Minimal Python HTTP server acting as a fake Host ADH Daemon
    entry = daemon_src / "index.ts"
    entry.write_text(
        """
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer

port = int(os.environ.get("ADH_HTTP_PORT", "8088"))

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"ok": True, "service": "adhd", "version": "3.1.0", "agents": 0, "mcpTools": 96, "apps": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return

print(f"fake host listening on {port}", flush=True)
HTTPServer(("127.0.0.1", port), Handler).serve_forever()
""".strip()
        + "\n",
        encoding="utf-8",
    )
    return host_root


def test_host_start_status_logs_stop_and_doctor(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    host_root = _write_fake_host_script(tmp_path)
    port = _free_port()

    # Point layout discovery to Python so the fake index.ts runs without needing real Node
    fake_layout = host_manager.HostLayout(
        node_bin=Path(sys.executable),
        daemon_dir=host_root / "daemon",
        entry_file=host_root / "daemon" / "src" / "index.ts",
        source="test-stub",
    )
    monkeypatch.setattr(host_manager, "find_host_layout", lambda explicit_dir=None: fake_layout)

    try:
        rc = cli.main(["host", "start", "--port", str(port), "--data-dir", str(tmp_path / "data"), "--json"])
        assert rc == 0
        started = json.loads(capsys.readouterr().out)
        assert started["ok"] is True
        assert started["started"] is True
        assert started["version"] == "3.1.0"
        assert started["mcpTools"] == 96

        # Starting again on the same port reuses the running Host
        rc2 = cli.main(["host", "start", "--port", str(port), "--json"])
        assert rc2 == 0
        reused = json.loads(capsys.readouterr().out)
        assert reused["alreadyRunning"] is True

        # Status reports online + managed
        rc3 = cli.main(["host", "status", "--port", str(port), "--json"])
        assert rc3 == 0
        st = json.loads(capsys.readouterr().out)
        assert st["online"] is True
        assert st["managed"] is True

        # Logs contain startup line
        rc4 = cli.main(["host", "logs", "--lines", "10", "--json"])
        assert rc4 == 0
        logs = json.loads(capsys.readouterr().out)
        assert f"fake host listening on {port}" in logs["content"]

        # Doctor prints JSON report & --mcp-config prints ready-to-paste JSON
        rc5 = cli.main(["doctor", "--port", str(port), "--json"])
        assert rc5 == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["localHost"]["online"] is True
        assert doc["mcpConfig"]["mcpServers"]["adh"]["command"] == "adh"

        rc6 = cli.main(["doctor", "--mcp-config", "--auto-start"])
        assert rc6 == 0
        mcp_cfg = json.loads(capsys.readouterr().out)
        assert mcp_cfg["mcpServers"]["adh"]["args"] == ["mcp", "--auto-start"]
    finally:
        rc_stop = cli.main(["host", "stop", "--json"])
        assert rc_stop == 0
        stopped = json.loads(capsys.readouterr().out)
        assert stopped["ok"] is True


def test_mcp_auto_start_starts_local_host_and_keeps_stdout_clean(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    host_root = _write_fake_host_script(tmp_path)
    port = _free_port()

    fake_layout = host_manager.HostLayout(
        node_bin=Path(sys.executable),
        daemon_dir=host_root / "daemon",
        entry_file=host_root / "daemon" / "src" / "index.ts",
        source="test-stub",
    )
    monkeypatch.setattr(host_manager, "find_host_layout", lambda explicit_dir=None: fake_layout)
    monkeypatch.setattr(cli, "serve_stdio", lambda handler: None)

    try:
        rc = cli.main(
            [
                "mcp",
                "--endpoint",
                f"http://127.0.0.1:{port}",
                "--auto-start",
                "--data-dir",
                str(tmp_path / "data"),
            ]
        )
        assert rc == 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert f"started local Host on http://127.0.0.1:{port}" in captured.err
    finally:
        host_manager.stop_host()


def test_find_host_layout_reuses_saved_host_json(tmp_path: Path, monkeypatch) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    monkeypatch.delenv("ADH_HOST_DIR", raising=False)
    host_root = tmp_path / "saved-adh"
    (host_root / "daemon" / "src").mkdir(parents=True)
    (host_root / "daemon" / "src" / "index.ts").write_text("// stub\n", encoding="utf-8")
    (host_root / "runtime").mkdir(parents=True)
    node_name = "node.exe" if sys.platform == "win32" else "node"
    (host_root / "runtime" / node_name).write_text("stub", encoding="utf-8")

    # Persist host.json as start_host does, then switch cwd to an unrelated empty folder.
    host_manager.host_prefs_path().parent.mkdir(parents=True, exist_ok=True)
    host_manager.host_prefs_path().write_text(
        json.dumps({"hostDir": str(host_root)}), encoding="utf-8"
    )
    unrelated = tmp_path / "elsewhere"
    unrelated.mkdir()
    monkeypatch.chdir(unrelated)

    layout = host_manager.find_host_layout()
    assert layout is not None
    assert layout.daemon_dir == (host_root / "daemon").resolve()
    assert layout.source == "saved:host.json"


def test_host_stop_force_stops_verified_unmanaged_host(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    host_root = _write_fake_host_script(tmp_path)
    port = _free_port()

    fake_layout = host_manager.HostLayout(
        node_bin=Path(sys.executable),
        daemon_dir=host_root / "daemon",
        entry_file=host_root / "daemon" / "src" / "index.ts",
        source="test-stub",
    )
    monkeypatch.setattr(host_manager, "find_host_layout", lambda explicit_dir=None: fake_layout)

    try:
        rc = cli.main(["host", "start", "--port", str(port), "--data-dir", str(tmp_path / "data"), "--json"])
        assert rc == 0
        started = json.loads(capsys.readouterr().out)
        assert started["ok"] is True

        # Simulate unmanaged Host by clearing CLI state file while process stays alive
        host_manager._clear_state()

        # Without --force: refuses with clear hint mentioning --force
        rc_no_force = cli.main(["host", "stop", "--port", str(port), "--json"])
        assert rc_no_force == 1
        refused = json.loads(capsys.readouterr().out)
        assert refused["ok"] is False
        assert refused["unmanaged"] is True
        assert "--force" in refused["error"]

        # With --force: verifies /health == adhd and terminates listening PID
        rc_force = cli.main(["host", "stop", "--port", str(port), "--force", "--json"])
        assert rc_force == 0
        forced = json.loads(capsys.readouterr().out)
        assert forced["ok"] is True
        assert forced["stopped"] is True
        assert forced["forced"] is True
        assert forced["unmanaged"] is True
    finally:
        host_manager.stop_host(port=port, force=True)
