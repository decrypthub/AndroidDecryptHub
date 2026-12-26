"""Tests for 2026-12-25 ADH CLI ergonomics fixes."""
from __future__ import annotations

import json
from adh import cli
from adh.endpoint import HostEndpoint


class _StubMCPClient:
    def __init__(self, endpoint, operator: bool = False) -> None:
        self.endpoint = endpoint
        self.operator = operator
        self.sent: list[dict] = []

    def send(self, payload: dict) -> dict:
        self.sent.append(payload)
        name = payload["params"]["name"]
        args = payload["params"]["arguments"]
        if name == "operations" and args.get("action") == "snapshot":
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {
                    "content": [{
                        "type": "text",
                        "text": json.dumps({
                            "ok": True,
                            "resource": "target:s1:100:10001:55",
                            "revision": 7,
                            "epoch": 2,
                            "hostEpoch": 1,
                        }),
                    }]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {
                "content": [{
                    "type": "text",
                    "text": json.dumps({"ok": True, "echoOp": args.get("_operation")}),
                }]
            },
        }


def test_adh_call_auto_control_fetches_snapshot_and_attaches_operation(monkeypatch, capsys):
    stub_instances: list[_StubMCPClient] = []

    def _factory(ep, operator: bool = False):
        inst = _StubMCPClient(ep, operator=operator)
        stub_instances.append(inst)
        return inst

    ep = HostEndpoint.from_url("http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "_resolve_saved", lambda override: ep)
    monkeypatch.setattr(cli, "MCPHTTPClient", _factory)

    rc = cli.main([
        "call",
        "native_hook",
        "--auto-control",
        "--arguments",
        '{"session":"s1","action":"hook","mode":"inline","module":"libc.so","symbol":"open"}',
        "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    body = json.loads(out["result"]["content"][0]["text"])
    assert body["ok"] is True
    assert body["echoOp"] == {"expectedRevision": 7, "controlEpoch": 2, "hostEpoch": 1}
    assert len(stub_instances[0].sent) == 2
    assert stub_instances[0].sent[0]["params"]["name"] == "operations"
    assert stub_instances[0].sent[1]["params"]["name"] == "native_hook"


def test_control_acknowledge_error_names_resolve_command(monkeypatch, capsys):
    ep = HostEndpoint.from_url("http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "_resolve_saved", lambda override: ep)
    monkeypatch.setattr(cli, "MCPHTTPClient", lambda e, operator=False: _StubMCPClient(e, operator=operator))

    rc = cli.main(["control", "release", "--acknowledge"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "adh control resolve --acknowledge" in err


def test_host_restart_target_runs_analyze_app_and_optional_claim(monkeypatch, capsys):
    calls: list[dict] = []

    class _RestartClient:
        def __init__(self, endpoint, timeout: float = 10.0, operator: bool = False) -> None:
            self.endpoint = endpoint
            self.timeout = timeout
            self.operator = operator

        def send(self, payload: dict) -> dict:
            calls.append(payload)
            name = payload["params"]["name"]
            args = payload["params"]["arguments"]
            if name == "operations" and args.get("action") == "snapshot":
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "revision": 3, "epoch": 1, "hostEpoch": 2})}]},
                }
            if name == "analyze_app":
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "package": args["package"], "session": "s-new", "pid": 4321, "process": args["package"], "elapsedMs": 1200})}]},
                }
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "claimed": True})}]},
            }

    ep = HostEndpoint.from_url("http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "_resolve_saved", lambda override: ep)
    monkeypatch.setattr(cli, "MCPHTTPClient", _RestartClient)

    rc = cli.main(["host", "restart-target", "--package", "com.example.demo", "--claim", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["session"] == "s-new"
    assert out["claim"] == {"ok": True, "claimed": True}
    assert out["steps"]["restart"]["ok"] is True
    assert out["steps"]["claim"]["ok"] is True
    assert [c["params"]["name"] for c in calls] == ["operations", "analyze_app", "operations", "capture_controls"]
    assert calls[1]["params"]["arguments"]["forceRestart"] is True
    assert calls[1]["params"]["arguments"]["triage"] is False


def test_host_restart_target_treats_nonfatal_triage_failure_as_warning_and_still_claims(monkeypatch, capsys):
    calls: list[dict] = []

    class _LegacyHostClient:
        def __init__(self, endpoint, timeout: float = 10.0, operator: bool = False) -> None:
            self.endpoint = endpoint

        def send(self, payload: dict) -> dict:
            calls.append(payload)
            name = payload["params"]["name"]
            args = payload["params"]["arguments"]
            if name == "operations" and args.get("action") == "snapshot":
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "revision": 5, "epoch": 1, "hostEpoch": 2})}]},
                }
            if name == "analyze_app":
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "result": {"content": [{"type": "text", "text": json.dumps({
                        "ok": False,
                        "package": args["package"],
                        "session": "s-restarted",
                        "pid": 9001,
                        "process": args["package"],
                        "elapsedMs": 3200,
                        "phases": {
                            "scope": {"ok": True},
                            "launch": {"ok": True},
                            "triage": {"ok": False, "detail": {"failedSteps": [{"step": "capture_on", "error": "NO_HOOKS_INSTALLED"}]}},
                        },
                    })}]},
                }
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "claimed": True})}]},
            }

    ep = HostEndpoint.from_url("http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "_resolve_saved", lambda override: ep)
    monkeypatch.setattr(cli, "MCPHTTPClient", _LegacyHostClient)

    rc = cli.main(["host", "restart-target", "--package", "com.example.hardened", "--claim", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["steps"]["restart"]["ok"] is True
    assert out["steps"]["claim"]["ok"] is True
    assert out["warnings"] and "triage" in out["warnings"][0]
    assert [c["params"]["name"] for c in calls] == ["operations", "analyze_app", "operations", "capture_controls"]


def test_tasks_get_auto_retries_with_task_id_when_given_positional_task_id(monkeypatch, capsys):
    calls: list[dict] = []

    class _TasksClient:
        def __init__(self, endpoint, operator: bool = False) -> None:
            self.endpoint = endpoint

        def send(self, payload: dict) -> dict:
            args = payload["params"]["arguments"]
            calls.append(args)
            if args.get("id") == "task-123":
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "result": {"content": [{"type": "text", "text": json.dumps({
                        "ok": False,
                        "code": "OPERATION_NOT_FOUND",
                        "error": 'operation does not exist (task-123 is a taskId; pass taskId="task-123" instead of id)',
                    })}]},
                }
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "task": {"id": args.get("taskId"), "state": "completed"}})}]},
            }

    ep = HostEndpoint.from_url("http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "_resolve_saved", lambda override: ep)
    monkeypatch.setattr(cli, "MCPHTTPClient", _TasksClient)

    rc = cli.main(["tasks", "get", "task-123", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["task"]["id"] == "task-123"
    assert len(calls) == 2
    assert calls[0].get("id") == "task-123"
    assert calls[1].get("taskId") == "task-123"


def test_host_restart_target_requires_package(capsys):
    rc = cli.main(["host", "restart-target"])
    assert rc == 2
    assert "--package" in capsys.readouterr().err


def test_adh_call_unwrap_prints_inner_json_and_propagates_inner_error(monkeypatch, capsys):
    class _UnwrapClient:
        def __init__(self, endpoint, operator: bool = False) -> None:
            self.endpoint = endpoint

        def send(self, payload: dict) -> dict:
            name = payload["params"]["name"]
            if name == "ok_tool":
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "value": 42})}]},
                }
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "code": "BAD_ARG", "error": "boom"})}]},
            }

    ep = HostEndpoint.from_url("http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "_resolve_saved", lambda override: ep)
    monkeypatch.setattr(cli, "MCPHTTPClient", _UnwrapClient)

    rc = cli.main(["call", "ok_tool", "--unwrap"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True, "value": 42}

    rc2 = cli.main(["call", "bad_tool", "-u"])
    assert rc2 == 1
    assert json.loads(capsys.readouterr().out)["code"] == "BAD_ARG"


def test_host_restart_target_operator_release_hands_control_back_before_claim(monkeypatch, capsys):
    events: list[tuple[bool, str, dict]] = []

    class _ReleaseClient:
        def __init__(self, endpoint, timeout: float = 10.0, operator: bool = False) -> None:
            self.operator = operator

        def send(self, payload: dict) -> dict:
            name = payload["params"]["name"]
            args = payload["params"]["arguments"]
            events.append((self.operator, name, args))
            if name == "operations" and args.get("action") == "snapshot":
                return {"jsonrpc": "2.0", "id": payload["id"], "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "revision": 10, "epoch": 2, "hostEpoch": 3})}]}}
            if name == "operations" and args.get("action") == "release":
                return {"jsonrpc": "2.0", "id": payload["id"], "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "resource": "host", "owner": "ai", "paused": False})}]}}
            if name == "analyze_app":
                return {"jsonrpc": "2.0", "id": payload["id"], "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "package": args["package"], "session": "s-fresh", "pid": 5555, "process": args["package"], "elapsedMs": 800})}]}}
            return {"jsonrpc": "2.0", "id": payload["id"], "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "claimed": True})}]}}

    ep = HostEndpoint.from_url("http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "_resolve_saved", lambda override: ep)
    monkeypatch.setattr(cli, "MCPHTTPClient", _ReleaseClient)

    rc = cli.main(["host", "restart-target", "--package", "com.example.app", "--operator", "--release", "--claim", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["steps"]["restart"]["ok"] is True
    assert out["steps"]["release"]["ok"] is True
    assert out["steps"]["claim"]["ok"] is True
    assert "warnings" not in out
    # Restart & release used operator=True; subsequent claim used operator=False (AI)!
    assert [(op, n, a.get("action")) for op, n, a in events] == [
        (True, "operations", "snapshot"),
        (True, "analyze_app", None),
        (True, "operations", "snapshot"),
        (True, "operations", "release"),
        (False, "operations", "snapshot"),
        (False, "capture_controls", "claim"),
    ]

    # Without --release, --operator emits a clear warning about paused host control
    events.clear()
    rc2 = cli.main(["host", "restart-target", "--package", "com.example.app", "--operator", "--json"])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["ok"] is True
    assert any("--release" in w for w in out2.get("warnings", []))

