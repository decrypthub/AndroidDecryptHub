"""Synchronous `adh control recover` and operator->AI handoff (--release) regression tests.

Never contacts a real Host, device or ADB: each test runs a loopback mock HTTP server on an ephemeral port.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from adh import cli


@pytest.fixture
def recover_host():
    state = {"calls": [], "recover_ok": True, "release_ok": True, "ai_recover_ok": True}
    revision_counter = {"n": 100}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            params = data.get("params", {})
            name = params.get("name")
            args = params.get("arguments", {})
            is_operator = "X-Adh-Operator-Key" in self.headers
            state["calls"].append({"name": name, "arguments": args, "operator": is_operator})

            def mcp_value(value):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({
                    "jsonrpc": "2.0",
                    "id": data["id"],
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(value)}],
                        "isError": value.get("ok") is False,
                    },
                }).encode())

            if name == "operations" and args.get("action") == "snapshot":
                revision_counter["n"] += 1
                rev = revision_counter["n"]
                resource = args.get("resource") or f"target:{args.get('session', 'sess-1')}:4321:1010:999"
                mcp_value({"ok": True, "resource": resource, "revision": rev, "epoch": rev + 10, "hostEpoch": 5, "owner": "operator" if is_operator else "ai"})
                return
            if name == "operations" and args.get("action") == "release":
                if state["release_ok"]:
                    mcp_value({"ok": True, "resource": args.get("resource"), "owner": "ai", "epoch": 999})
                else:
                    mcp_value({"ok": False, "code": "STALE_CONTROL", "error": "synthetic release conflict"})
                return
            if name == "capture_controls" and args.get("action") == "recover":
                # Async submit must never be used by control recover.
                prior_recovers = sum(1 for c in state["calls"][:-1] if c["name"] == "capture_controls" and c["arguments"].get("action") == "recover")
                ok = state["recover_ok"] if prior_recovers == 0 else state["ai_recover_ok"]
                if ok:
                    mcp_value({"ok": True, "recovered": True, "disposition": args.get("disposition")})
                else:
                    mcp_value({
                        "ok": False,
                        "code": "UNKNOWN_EXECUTION",
                        "error": "controller has unconfirmed effects",
                        "hint": "inspect original op then operator resolve",
                        "nextSteps": [{"step": 1, "title": "inspect"}],
                    })
                return
            mcp_value({"ok": False, "code": "UNEXPECTED_CALL", "error": f"unexpected {name} {args.get('action')}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", state
    server.shutdown()
    server.server_close()
    thread.join()


def test_control_recover_waits_for_sync_result_and_never_submits(recover_host, capsys):
    endpoint, state = recover_host
    rc = cli.main(["control", "recover", "--session", "sess-1", "--disposition", "retain", "--endpoint", endpoint, "--json"])
    out = capsys.readouterr()
    assert rc == 0
    parsed = json.loads(out.out)
    assert parsed["ok"] is True and parsed["recovered"] is True
    assert parsed["steps"]["recover"]["ok"] is True
    assert [c["name"] for c in state["calls"]] == ["operations", "capture_controls"]
    assert all(c["arguments"].get("action") != "submit" for c in state["calls"])


def test_control_recover_sync_failure_propagates_unknown_and_nextsteps(recover_host, capsys):
    endpoint, state = recover_host
    state["recover_ok"] = False
    rc = cli.main(["control", "recover", "--session", "sess-1", "--endpoint", endpoint, "--json"])
    out = capsys.readouterr()
    assert rc == 1
    parsed = json.loads(out.out)
    assert parsed["ok"] is False
    assert parsed["code"] == "UNKNOWN_EXECUTION"
    assert parsed["hint"] == "inspect original op then operator resolve"
    assert isinstance(parsed["nextSteps"], list) and parsed["nextSteps"][0]["step"] == 1
    assert parsed["steps"]["recover"]["ok"] is False
    assert "control recover failed" in out.err


def test_control_recover_operator_release_hands_control_back_to_ai_and_binds_ai_epoch(recover_host, capsys, monkeypatch):
    endpoint, state = recover_host
    monkeypatch.setenv("ADH_OPERATOR_TOKEN", "synthetic-test-token")
    rc = cli.main([
        "control", "recover", "--session", "sess-1", "--disposition", "cleanup",
        "--operator", "--release", "--endpoint", endpoint, "--json",
    ])
    out = capsys.readouterr()
    assert rc == 0, out.out + out.err
    parsed = json.loads(out.out)
    assert parsed["ok"] is True
    assert set(parsed["steps"].keys()) == {"recover", "release", "aiRecover"}
    assert all(s["ok"] for s in parsed["steps"].values())
    assert "warnings" not in parsed

    calls = state["calls"]
    # 6 RPCs: op snapshot -> op recover -> op snapshot -> op release -> AI snapshot -> AI recover
    assert [(c["name"], c["arguments"].get("action")) for c in calls] == [
        ("operations", "snapshot"),
        ("capture_controls", "recover"),
        ("operations", "snapshot"),
        ("operations", "release"),
        ("operations", "snapshot"),
        ("capture_controls", "recover"),
    ]
    assert [c["operator"] for c in calls] == [True, True, True, True, False, False]
    # release uses fresh snapshot taken AFTER recover (rev 102), NOT the pre-recover snapshot (rev 101).
    assert calls[1]["arguments"]["_operation"]["expectedRevision"] == 101
    assert calls[3]["arguments"]["_operation"]["expectedRevision"] == 102
    assert calls[3]["arguments"]["resource"] == "target:sess-1:4321:1010:999"
    # Final AI recover is disposition=retain and uses post-release snapshot (rev 103).
    assert calls[5]["arguments"]["disposition"] == "retain"
    assert calls[5]["arguments"]["_operation"]["expectedRevision"] == 103


def test_control_recover_operator_without_release_warns_about_control_held(recover_host, capsys, monkeypatch):
    endpoint, state = recover_host
    monkeypatch.setenv("ADH_OPERATOR_TOKEN", "synthetic-test-token")
    rc = cli.main(["control", "recover", "--session", "sess-1", "--operator", "--endpoint", endpoint, "--json"])
    out = capsys.readouterr()
    assert rc == 0
    parsed = json.loads(out.out)
    assert parsed["ok"] is True
    assert parsed.get("warnings") and "--release" in parsed["warnings"][0]
    assert "warning:" in out.err
    assert len(state["calls"]) == 2


def test_control_recover_explicit_versions_skip_snapshot(recover_host, capsys):
    endpoint, state = recover_host
    rc = cli.main([
        "control", "recover", "--session", "sess-1",
        "--revision", "4", "--epoch", "3", "--host-epoch", "2",
        "--endpoint", endpoint, "--json",
    ])
    out = capsys.readouterr()
    assert rc == 0
    assert len(state["calls"]) == 1
    assert state["calls"][0]["name"] == "capture_controls"
    assert state["calls"][0]["arguments"]["_operation"] == {"expectedRevision": 4, "controlEpoch": 3, "hostEpoch": 2}
