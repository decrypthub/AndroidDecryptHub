"""Tests for focused MCP tool surface and safe single-agent auto-control in adh proxy."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace

import pytest

from adh import cli
from adh.endpoint import HostEndpoint
from adh.stdio import TransparentProxy


@pytest.fixture
def mock_host():
    state = SimpleNamespace(
        calls=[],
        snapshot_payload={
            "ok": True, "revision": 12, "epoch": 3, "hostEpoch": 1,
            "owner": "ai", "paused": False, "holders": [],
            "uncertainResources": [], "uncertainOperations": [],
        },
        write_reply={"ok": True, "hookId": 7},
    )

    long_desc = "Detailed native hook documentation. " + ("Extra spec detail. " * 30)
    tools = [
        {"name": "quick_triage", "description": "Read-only summary of Host and targets.", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "native_hook", "description": long_desc, "inputSchema": {"type": "object", "properties": {"session": {"type": "string"}, "_operation": {"type": "object"}}}},
        {"name": "memory_read_chain", "description": "Follow pointer chain.", "inputSchema": {"type": "object", "properties": {"addr": {"type": "string"}}}},
        {"name": "batch_ops", "description": "Run multiple tools.", "inputSchema": {"type": "object", "properties": {"steps": {"type": "array"}}}},
        {"name": "operations", "description": "Control operations.", "inputSchema": {"type": "object", "properties": {"action": {"type": "string"}}}},
        {"name": "long_tail_special_tool", "description": "Specialized dex recovery helper for edge cases.", "inputSchema": {"type": "object", "properties": {"sha": {"type": "string"}}}},
    ]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def reply(self, payload):
            raw = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state.calls.append(msg)
            method = msg.get("method")
            if method == "initialize":
                self.reply({"jsonrpc": "2.0", "id": msg["id"], "result": {"serverInfo": {"name": "adhd"}, "instructions": "BASE"}})
                return
            if method == "tools/list":
                self.reply({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": tools}})
                return
            if method == "tools/call":
                name = msg["params"]["name"]
                args = msg["params"].get("arguments") or {}
                if name == "operations" and args.get("action") == "snapshot":
                    self.reply({"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "content": [{"type": "text", "text": json.dumps(state.snapshot_payload)}],
                    }})
                    return
                if name == "native_hook":
                    if "_operation" not in args:
                        self.reply({"jsonrpc": "2.0", "id": msg["id"], "result": {
                            "content": [{"type": "text", "text": json.dumps({"ok": False, "code": "CONTROL_REQUIRED", "error": "need _operation"})}],
                            "isError": True,
                        }})
                        return
                    if args["_operation"].get("expectedRevision") != state.snapshot_payload.get("revision"):
                        self.reply({"jsonrpc": "2.0", "id": msg["id"], "result": {
                            "content": [{"type": "text", "text": json.dumps({"ok": False, "code": "STALE_CONTROL", "error": "stale"})}],
                            "isError": True,
                        }})
                        return
                    self.reply({"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "content": [{"type": "text", "text": json.dumps(state.write_reply)}],
                    }})
                    return
                if name == "long_tail_special_tool":
                    self.reply({"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": True, "sha": args.get("sha")})}],
                    }})
                    return
            self.reply({"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    state.url = f"http://127.0.0.1:{server.server_port}"
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_focused_profile_trims_tool_list_and_supports_adh_find_tools_and_direct_tail_calls(mock_host):
    proxy = TransparentProxy(HostEndpoint.from_url(mock_host.url), profile="focused", auto_control=True)
    init = proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert "FOCUSED MCP PROFILE" in init["result"]["instructions"]
    assert "AUTO-CONTROL ENABLED" in init["result"]["instructions"]

    listed = proxy.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
    names = [t["name"] for t in listed]
    assert "quick_triage" in names
    assert "adh_find_tools" in names
    assert "long_tail_special_tool" not in names
    native_desc = next(t["description"] for t in listed if t["name"] == "native_hook")
    assert "adh_find_tools" in native_desc
    assert len(native_desc) < 420

    found = proxy.handle({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "adh_find_tools", "arguments": {"query": "dex recovery", "includeSchema": True}},
    })
    payload = json.loads(found["result"]["content"][0]["text"])
    assert payload["matched"] == 1
    assert payload["tools"][0]["name"] == "long_tail_special_tool"
    assert "sha" in payload["tools"][0]["inputSchema"]["properties"]

    # Long-tail tools remain directly callable without wrapper indirection.
    direct = proxy.handle({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "long_tail_special_tool", "arguments": {"sha": "abc"}},
    })
    assert json.loads(direct["result"]["content"][0]["text"]) == {"ok": True, "sha": "abc"}


def test_auto_control_observes_snapshot_once_on_control_required_and_respects_fences(mock_host):
    proxy = TransparentProxy(HostEndpoint.from_url(mock_host.url), auto_control=True)
    # 1. Missing _operation + unheld resource -> auto-snapshot once and succeed.
    res = proxy.handle({
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {"name": "native_hook", "arguments": {"session": "s1"}},
    })
    assert res["result"].get("isError") is not True
    assert json.loads(res["result"]["content"][0]["text"]) == {"ok": True, "hookId": 7}
    assert [c["params"]["name"] for c in mock_host.calls] == ["native_hook", "operations", "native_hook"]
    assert mock_host.calls[-1]["params"]["arguments"]["_operation"] == {
        "expectedRevision": 12, "controlEpoch": 3, "hostEpoch": 1,
    }

    # 2. Explicit stale _operation -> NEVER auto-refreshed or retried.
    mock_host.calls.clear()
    stale = proxy.handle({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": "native_hook", "arguments": {
            "session": "s1",
            "_operation": {"expectedRevision": 1, "controlEpoch": 3, "hostEpoch": 1},
        }},
    })
    assert stale["result"]["isError"] is True
    assert json.loads(stale["result"]["content"][0]["text"])["code"] == "STALE_CONTROL"
    assert len(mock_host.calls) == 1

    # 3. Operator-held resource -> NEVER overridden.
    mock_host.calls.clear()
    mock_host.snapshot_payload = {
        "ok": True, "revision": 12, "epoch": 3, "hostEpoch": 1,
        "owner": "operator", "paused": False, "holders": ["host"],
        "uncertainResources": [], "uncertainOperations": [],
    }
    blocked = proxy.handle({
        "jsonrpc": "2.0", "id": 12, "method": "tools/call",
        "params": {"name": "native_hook", "arguments": {"session": "s1"}},
    })
    assert blocked["result"]["isError"] is True
    assert json.loads(blocked["result"]["content"][0]["text"])["code"] == "CONTROL_REQUIRED"
    assert [c["params"]["name"] for c in mock_host.calls] == ["native_hook", "operations"]


@pytest.mark.parametrize("snapshot_patch", [
    {"paused": True},
    {"holders": ["target:one"]},
    {"uncertainResources": ["target:one"]},
    {"uncertainOperations": ["op-1"]},
])
def test_auto_control_respects_current_snapshot_blockers(mock_host, snapshot_patch):
    proxy = TransparentProxy(HostEndpoint.from_url(mock_host.url), auto_control=True)
    mock_host.snapshot_payload = {
        "ok": True, "revision": 12, "epoch": 3, "hostEpoch": 1,
        "owner": "ai", "paused": False, "holders": [],
        "uncertainResources": [], "uncertainOperations": [],
        **snapshot_patch,
    }
    blocked = proxy.handle({
        "jsonrpc": "2.0", "id": 13, "method": "tools/call",
        "params": {"name": "native_hook", "arguments": {"session": "s1"}},
    })
    assert blocked["result"]["isError"] is True
    assert json.loads(blocked["result"]["content"][0]["text"])["code"] == "CONTROL_REQUIRED"
    assert [c["params"]["name"] for c in mock_host.calls] == ["native_hook", "operations"]


def test_doctor_mcp_config_includes_focused_flag(capsys):
    rc = cli.main(["doctor", "--mcp-config", "--focused", "--auto-start"])
    assert rc == 0
    cfg = json.loads(capsys.readouterr().out)
    assert cfg["mcpServers"]["adh"]["args"] == ["mcp", "--auto-start", "--focused"]
