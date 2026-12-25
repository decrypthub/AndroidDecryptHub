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
