"""Regression tests for 2027-01-02 CLI improvements:
1. host_manager.start_host respects daemon/.env.local ADH_DATA_DIR when --data-dir is omitted.
2. `adh tools` exposes vmp_* tools alongside Host tools.
3. `adh call vmp_*` dispatches local VMP tools with `--unwrap`.
4. `adh control recover --device <id> --all --release --operator` resolves device + Host ledgers in one shot.
"""
from __future__ import annotations

import json
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from adh import cli, host_manager


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_start_host_respects_env_local_data_dir_when_not_overridden(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    monkeypatch.delenv("ADH_DATA_DIR", raising=False)

    host_root = tmp_path / "fake-host"
    daemon_dir = host_root / "daemon"
    (daemon_dir / "src").mkdir(parents=True)
    env_local_data = (tmp_path / "custom-env-local-data").resolve()
    (daemon_dir / ".env.local").write_text(f'ADH_DATA_DIR="{env_local_data}"\n', encoding="utf-8")

    # Fake host records whether ADH_DATA_DIR was forced in process env
    seen_file = tmp_path / "seen_env.json"
    (daemon_dir / "src" / "index.ts").write_text(
        f"""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

Path({str(seen_file)!r}).write_text(json.dumps({{"ADH_DATA_DIR_IN_ENV": "ADH_DATA_DIR" in os.environ}}))
port = int(os.environ.get("ADH_HTTP_PORT", "8088"))

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({{"ok": True, "service": "adhd", "version": "3.8.0", "agents": 0, "mcpTools": 100, "apps": []}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()
    def log_message(self, *args):
        return

HTTPServer(("127.0.0.1", port), Handler).serve_forever()
""".strip() + "\n",
        encoding="utf-8",
    )

    port = _free_port()
    fake_layout = host_manager.HostLayout(
        node_bin=Path(sys.executable),
        daemon_dir=daemon_dir,
        entry_file=daemon_dir / "src" / "index.ts",
        source="test-stub",
    )
    monkeypatch.setattr(host_manager, "find_host_layout", lambda explicit_dir=None: fake_layout)

    try:
        rc = cli.main(["host", "start", "--port", str(port), "--json"])
        assert rc == 0
        started = json.loads(capsys.readouterr().out)
        assert started["ok"] is True
        assert Path(started["dataDir"]).resolve() == env_local_data
        seen = json.loads(seen_file.read_text(encoding="utf-8"))
        # Must NOT override .env.local via process env
        assert seen["ADH_DATA_DIR_IN_ENV"] is False
    finally:
        host_manager.stop_host(port=port, force=True)


def test_tools_and_call_expose_vmp_tools_with_mcp_parity(capsys) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            result = {"tools": [{"name": "quick_triage", "description": "triage", "inputSchema": {"type": "object"}}]}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}).encode())

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = Thread(target=srv.serve_forever, daemon=True)
    t.start()
    ep = f"http://127.0.0.1:{srv.server_port}"
    try:
        rc = cli.main(["tools", "--endpoint", ep, "--json"])
        assert rc == 0
        tools = json.loads(capsys.readouterr().out)["tools"]
        names = [x["name"] for x in tools]
        assert names[0] == "quick_triage"
        assert "vmp_analyze_binary" in names
        assert "vmp_disasm" in names
        assert "vmp_emu_run" in names

        # Calling a vmp_* tool directly through `adh call` dispatches locally (never hits Host as unknown tool)
        rc2 = cli.main([
            "call", "vmp_analyze_binary",
            "--arguments", json.dumps({"path": "nonexistent_fixture_xyz.so"}),
            "--endpoint", ep,
            "--unwrap",
        ])
        assert rc2 == 1
        out2 = json.loads(capsys.readouterr().out)
        assert out2["ok"] is False
        assert "nonexistent_fixture_xyz.so" in out2.get("error", "") or "No such file" in out2.get("error", "") or "not found" in out2.get("error", "").lower()
    finally:
        srv.shutdown()
        srv.server_close()
        t.join()


def test_control_recover_device_and_all_one_shot(monkeypatch, capsys) -> None:
    monkeypatch.setenv("ADH_OPERATOR_TOKEN", "test-op-token")
    state = {
        "device_rev": 10,
        "unresolved": [{"operationId": "dev-op-1"}],
        "host_quarantined": {"device:dev-1": True, "target:sess-1:1:2:3": True},
        "host_owner": {"device:dev-1": "ai", "target:sess-1:1:2:3": "ai", "host": "ai"},
        "calls": [],
    }
    rev_counter = {"n": 200}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            params = req.get("params", {})
            name = params.get("name")
            args = params.get("arguments", {})
            is_op = "X-Adh-Operator-Key" in self.headers
            state["calls"].append((name, args.get("action"), args.get("method"), args.get("resource"), is_op))

            def reply(val):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(val)}],
                        "isError": val.get("ok") is False,
                    },
                }).encode())

            if name == "devices" and args.get("action") == "info":
                # Mirror real Device Daemon double-nested result.result payload
                reply({
                    "ok": True,
                    "bootId": "boot-1",
                    "daemonInstanceId": "daemon-1",
                    "result": {
                        "result": {
                            "stateRevision": state["device_rev"],
                            "unresolvedOperations": list(state["unresolved"]),
                        },
                    },
                })
                return
            if name == "devices" and args.get("action") == "call" and args.get("method") == "operations.resolve":
                assert is_op is True
                assert args.get("expectedDeviceRevision") == state["device_rev"]
                state["device_rev"] += 1
                state["unresolved"] = []
                state["host_owner"]["device:dev-1"] = "operator"
                reply({"ok": True, "resolved": True})
                return
            if name == "operations" and args.get("action") == "list":
                reply({"ok": True, "operations": [{"id": "op-x", "resource": "target:sess-1:1:2:3", "state": "unknown"}]})
                return
            if name == "operations" and args.get("action") == "snapshot":
                rev_counter["n"] += 1
                res = args.get("resource") or "target:sess-1:1:2:3"
                reply({
                    "ok": True,
                    "resource": res,
                    "revision": rev_counter["n"],
                    "epoch": rev_counter["n"] + 1,
                    "hostEpoch": 7,
                    "owner": state["host_owner"].get(res, "ai"),
                    "quarantined": state["host_quarantined"].get(res, False),
                })
                return
            if name == "operations" and args.get("action") == "resolve":
                res = args.get("resource")
                state["host_quarantined"][res] = False
                state["host_owner"][res] = "operator"
                reply({"ok": True, "resource": res, "owner": "operator"})
                return
            if name == "operations" and args.get("action") == "release":
                res = args.get("resource")
                state["host_owner"][res] = "ai"
                reply({"ok": True, "resource": res, "owner": "ai"})
                return
            if name == "capture_controls" and args.get("action") == "recover":
                assert is_op is False
                reply({"ok": True, "recovered": True})
                return
            reply({"ok": False, "error": f"unexpected {name} {args}"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = Thread(target=srv.serve_forever, daemon=True)
    t.start()
    ep = f"http://127.0.0.1:{srv.server_port}"
    try:
        rc = cli.main([
            "control", "recover",
            "--device", "dev-1",
            "--session", "sess-1",
            "--all", "--release", "--operator",
            "--endpoint", ep, "--json",
        ])
        out = json.loads(capsys.readouterr().out)
        assert rc == 0, out
        assert out["ok"] is True
        assert len(out["resolvedDeviceOps"]) == 1 and out["resolvedDeviceOps"][0]["ok"] is True
        assert len(out["resolvedHostResources"]) == 2
        assert len(out["releasedResources"]) >= 2
        assert out["aiRecover"]["ok"] is True
        assert state["unresolved"] == []
        assert state["host_owner"]["device:dev-1"] == "ai"
        assert state["host_owner"]["target:sess-1:1:2:3"] == "ai"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join()


def test_control_recover_resolves_host_before_device_and_handles_dead_target_offline(monkeypatch, capsys) -> None:
    """Wave3 #4:
    - Host uncertain op MUST be resolved BEFORE Device operations.resolve (otherwise Host rejects
      the device call on a quarantined device:<id> resource and forces running recover twice).
    - `--resource` works without requiring `--session`.
    - Dead target (`TARGET_OFFLINE`) on `aiRecover` records `alreadyOffline: true` with `ok: true`.
    - Missing `ADH_OPERATOR_TOKEN` with `--operator` prints a clear hint naming operator-access.json.
    """
    monkeypatch.delenv("ADH_OPERATOR_TOKEN", raising=False)
    rc_no_tok = cli.main(["control", "recover", "--resource", "host", "--operator", "--endpoint", "http://127.0.0.1:1"])
    err_no_tok = capsys.readouterr().err
    assert rc_no_tok == 1
    assert "ADH_OPERATOR_TOKEN" in err_no_tok
    assert "operator-access.json" in err_no_tok
    assert "operatorKey" in err_no_tok

    monkeypatch.setenv("ADH_OPERATOR_TOKEN", "test-op-token")
    state = {
        "device_rev": 20,
        "unresolved": [{"operationId": "dev-op-99"}],
        "host_quarantined": {"device:dev-9": True, "target:sess-dead:1:2:3": True},
        "host_owner": {"device:dev-9": "ai", "target:sess-dead:1:2:3": "ai", "host": "ai"},
        "order": [],
    }
    rev_counter = {"n": 300}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            params = req.get("params", {})
            name = params.get("name")
            args = params.get("arguments", {})

            def reply(val):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(val)}],
                        "isError": val.get("ok") is False,
                    },
                }).encode())

            if name == "devices" and args.get("action") == "info":
                reply({
                    "ok": True,
                    "bootId": "boot-9",
                    "daemonInstanceId": "daemon-9",
                    "result": {
                        "stateRevision": state["device_rev"],
                        "unresolvedOperations": list(state["unresolved"]),
                    },
                })
                return
            if name == "devices" and args.get("action") == "call" and args.get("method") == "operations.resolve":
                # Simulate real Host gate: reject if Host quarantine on device:dev-9 was not resolved FIRST!
                if state["host_quarantined"].get("device:dev-9"):
                    reply({"ok": False, "code": "UNKNOWN_EXECUTION", "error": "device:dev-9 has unresolved Host effects"})
                    return
                state["order"].append("device_resolve")
                state["device_rev"] += 1
                state["unresolved"] = []
                state["host_owner"]["device:dev-9"] = "operator"
                reply({"ok": True, "resolved": True})
                return
            if name == "operations" and args.get("action") == "list":
                reply({"ok": True, "operations": [{"id": "op-z", "resource": "target:sess-dead:1:2:3", "state": "unknown"}]})
                return
            if name == "operations" and args.get("action") == "snapshot":
                rev_counter["n"] += 1
                if args.get("tool") == "capture_controls":
                    reply({"ok": False, "code": "TARGET_OFFLINE", "error": "explicit online session required"})
                    return
                res = args.get("resource") or "target:sess-dead:1:2:3"
                reply({
                    "ok": True,
                    "resource": res,
                    "revision": rev_counter["n"],
                    "epoch": rev_counter["n"] + 1,
                    "hostEpoch": 9,
                    "owner": state["host_owner"].get(res, "ai"),
                    "quarantined": state["host_quarantined"].get(res, False),
                })
                return
            if name == "operations" and args.get("action") == "resolve":
                res = args.get("resource")
                state["order"].append(f"host_resolve:{res}")
                state["host_quarantined"][res] = False
                state["host_owner"][res] = "operator"
                reply({"ok": True, "resource": res, "owner": "operator"})
                return
            if name == "operations" and args.get("action") == "release":
                res = args.get("resource")
                state["order"].append(f"release:{res}")
                state["host_owner"][res] = "ai"
                reply({"ok": True, "resource": res, "owner": "ai"})
                return
            reply({"ok": False, "error": f"unexpected {name} {args}"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = Thread(target=srv.serve_forever, daemon=True)
    t.start()
    ep = f"http://127.0.0.1:{srv.server_port}"
    try:
        # 1) Full --device + --session + --all + --release: Host resolves BEFORE Device, dead session -> alreadyOffline
        rc = cli.main([
            "control", "recover",
            "--device", "dev-9",
            "--session", "sess-dead",
            "--all", "--release", "--operator",
            "--endpoint", ep, "--json",
        ])
        out = json.loads(capsys.readouterr().out)
        assert rc == 0, out
        assert out["ok"] is True
        assert out["alreadyOffline"] is True
        assert out["aiRecover"]["alreadyOffline"] is True
        assert state["order"].index("host_resolve:device:dev-9") < state["order"].index("device_resolve")
        assert state["order"].index("device_resolve") < state["order"].index("release:device:dev-9")

        # 2) `--resource` works WITHOUT requiring `--session`!
        state["host_quarantined"]["target:solo:1:2:3"] = True
        state["host_owner"]["target:solo:1:2:3"] = "ai"
        rc2 = cli.main([
            "control", "recover",
            "--resource", "target:solo:1:2:3",
            "--release", "--operator",
            "--endpoint", ep, "--json",
        ])
        out2 = json.loads(capsys.readouterr().out)
        assert rc2 == 0, out2
        assert out2["ok"] is True
        assert out2["scope"] == "resource"
        assert state["host_quarantined"]["target:solo:1:2:3"] is False
        assert state["host_owner"]["target:solo:1:2:3"] == "ai"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join()

