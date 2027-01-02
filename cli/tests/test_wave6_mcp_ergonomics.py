"""Wave-6C regression tests: dynamic MCP timeouts, 48 KiB auto-spill, local batch_ops vmp_* dispatch, and vmp_disasm pass-through."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from adh import cli, http_mcp, stdio
from adh.endpoint import HostEndpoint
from adh.http_mcp import MCPHTTPClient, resolve_mcp_timeout
from adh.stdio import TransparentProxy


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.status = 200
        self.headers: dict[str, str] = {}

    def read(self) -> bytes:
        return self._body

    def geturl(self) -> str:
        return "http://127.0.0.1:18088/mcp"

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_: Any) -> None:
        return None


# ---- 1. Per-tool dynamic HTTP MCP timeouts ----------------------------------


def test_dynamic_mcp_timeout_tiers_and_env_override(monkeypatch) -> None:
    monkeypatch.delenv("ADH_MCP_TIMEOUT", raising=False)

    # Default 60s for ordinary tools & non-tools/call RPCs
    assert resolve_mcp_timeout({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) == 60.0
    assert resolve_mcp_timeout({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "process_list", "arguments": {}},
    }) == 60.0

    # 300s tier: dump_all_dex, unpack_package, dex_recover, so_dump
    for heavy in ("dump_all_dex", "unpack_package", "dex_recover", "so_dump"):
        msg = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": heavy, "arguments": {}}}
        assert resolve_mcp_timeout(msg) == 300.0, heavy

    # 180s tier: trace_session, batch_ops, pull_file, memory_scan, dex_index_search, dex_search
    for med in ("trace_session", "batch_ops", "pull_file", "memory_scan", "dex_index_search", "dex_search"):
        msg = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": med, "arguments": {}}}
        assert resolve_mcp_timeout(msg) == 180.0, med

    # batch_ops containing dump_all_dex escalates to 300s
    batch_heavy = {
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {
            "name": "batch_ops",
            "arguments": {"steps": [{"tool": "process_list", "arguments": {}}, {"tool": "dump_all_dex", "arguments": {}}]},
        },
    }
    assert resolve_mcp_timeout(batch_heavy) == 300.0

    # _operation.timeoutMs extends timeout cleanly
    op_msg = {
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "java_call", "arguments": {"_operation": {"timeoutMs": 240_000}}},
    }
    assert resolve_mcp_timeout(op_msg) == 255.0

    # ADH_MCP_TIMEOUT overrides base cleanly
    monkeypatch.setenv("ADH_MCP_TIMEOUT", "90")
    assert resolve_mcp_timeout({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "process_list", "arguments": {}},
    }) == 90.0
    assert resolve_mcp_timeout({
        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"name": "dump_all_dex", "arguments": {}},
    }) == 300.0

    monkeypatch.setenv("ADH_MCP_TIMEOUT", "450")
    assert resolve_mcp_timeout({
        "jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "dump_all_dex", "arguments": {}},
    }) == 450.0


def test_mcp_http_client_passes_dynamic_and_explicit_timeouts_to_urlopen(monkeypatch) -> None:
    monkeypatch.delenv("ADH_MCP_TIMEOUT", raising=False)
    seen_timeouts: list[float] = []

    def _fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
        seen_timeouts.append(timeout)
        return _FakeHTTPResponse({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    monkeypatch.setattr(http_mcp, "urlopen", _fake_urlopen)
    ep = HostEndpoint.from_url("http://127.0.0.1:18088")

    # Default client uses dynamic per-tool timeout
    client = MCPHTTPClient(ep)
    client.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "process_list", "arguments": {}}})
    client.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "dex_index_search", "arguments": {}}})
    client.send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dump_all_dex", "arguments": {}}})
    assert seen_timeouts == [60.0, 180.0, 300.0]

    # Explicit constructor timeout is respected verbatim
    explicit_client = MCPHTTPClient(ep, timeout=7.5)
    explicit_client.send({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "dump_all_dex", "arguments": {}}})
    assert seen_timeouts[-1] == 7.5


# ---- 2. 48 KiB Auto-Spill Guard in TransparentProxy -------------------------


def test_auto_spill_guard_on_oversized_batch_ops_and_single_tool(monkeypatch, tmp_path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ADH_MCP_MAX_INLINE_BYTES", raising=False)
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:18088"), auto_control=False, profile="full")

    # 1. Small payload (<48 KiB) stays inline untouched
    small_payload = {"ok": True, "query": "sig", "strings": [{"value": "hello"}]}
    monkeypatch.setattr(
        proxy._client,
        "send",
        lambda msg: {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": json.dumps(small_payload)}]},
        },
    )
    small_resp = proxy.handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "dex_index_search", "arguments": {"query": "sig"}},
    })
    assert json.loads(small_resp["result"]["content"][0]["text"]) == small_payload
    assert not (tmp_path / ".adh" / "spills").exists()

    # 2. Oversized batch_ops (~156 KB) spills to <cwd>/.adh/spills/ and returns per-step compact summary
    huge_batch = {
        "ok": True,
        "total": 2,
        "executed": 2,
        "succeeded": 2,
        "failed": 0,
        "stoppedEarly": False,
        "results": [
            {
                "index": 0,
                "tool": "dex_index_search",
                "ok": True,
                "result": {"ok": True, "query": "kwaishou_sig", "strings": [{"idx": i, "value": "x" * 200} for i in range(400)]},
            },
            {
                "index": 1,
                "tool": "dex_index_search",
                "ok": True,
                "result": {"ok": True, "query": "ns_sig3", "strings": [{"idx": i, "value": "y" * 200} for i in range(400)]},
            },
        ],
    }
    huge_text = json.dumps(huge_batch, ensure_ascii=False, separators=(",", ":"))
    assert len(huge_text.encode("utf-8")) > 150_000

    monkeypatch.setattr(
        proxy._client,
        "send",
        lambda msg: {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": huge_text}]},
        },
    )
    spilled_resp = proxy.handle({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "batch_ops",
            "arguments": {"steps": [{"tool": "dex_index_search", "arguments": {"query": "kwaishou_sig"}}]},
        },
    })
    inline_text = spilled_resp["result"]["content"][0]["text"]
    assert len(inline_text.encode("utf-8")) <= 48 * 1024
    env = json.loads(inline_text)
    assert env["ok"] is True
    assert env["spilled"] is True
    assert env["totalBytes"] == len(huge_text.encode("utf-8"))
    assert isinstance(env["preview"], str) and len(env["preview"]) > 0
    assert len(env["steps"]) == 2
    assert env["steps"][0]["index"] == 0
    assert env["steps"][0]["tool"] == "dex_index_search"
    assert env["steps"][0]["ok"] is True
    assert env["steps"][0]["byteSize"] > 70_000
    assert "kwaishou_sig" in env["steps"][0]["preview"]

    spill_file = Path(env["spilledPath"])
    assert spill_file.is_file()
    assert spill_file.parent == (tmp_path / ".adh" / "spills").resolve()
    assert spill_file.name.startswith("batch_ops_")
    assert json.loads(spill_file.read_text(encoding="utf-8")) == huge_batch

    # 3. Custom ADH_MCP_MAX_INLINE_BYTES + fallback to tempdir when cwd/.adh/spills is unwritable
    monkeypatch.setenv("ADH_MCP_MAX_INLINE_BYTES", "1024")
    big_vmp = {"ok": True, "mode": "disasm", "instructions": [{"addr": hex(i), "text": "nop " + ("z" * 40)} for i in range(60)]}
    orig_mkdir = Path.mkdir

    def _fail_cwd_spills_mkdir(self: Path, *a: Any, **kw: Any) -> None:
        if ".adh" in self.parts:
            raise PermissionError("read-only cwd")
        return orig_mkdir(self, *a, **kw)

    with patch("adh.stdio.dispatch_vmp_tool", return_value=big_vmp), patch.object(Path, "mkdir", _fail_cwd_spills_mkdir):
        vmp_resp = proxy.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "vmp_disasm", "arguments": {"path": "libfoo.so"}},
        })
    vmp_env = json.loads(vmp_resp["result"]["content"][0]["text"])
    assert vmp_env["spilled"] is True
    assert vmp_resp["result"]["structuredContent"]["spilled"] is True
    fallback_path = Path(vmp_env["spilledPath"])
    assert fallback_path.is_file()
    assert fallback_path.parent.name == "adh_mcp_spills"
    assert json.loads(fallback_path.read_text(encoding="utf-8")) == big_vmp
    fallback_path.unlink(missing_ok=True)


# ---- 3. batch_ops local Python vmp_* dispatch -------------------------------


def test_batch_ops_all_local_vmp_runs_offline_without_daemon(monkeypatch) -> None:
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:18088"), auto_control=False, profile="focused")

    def _forbid_daemon(_msg: Any) -> Any:
        raise AssertionError("Host daemon must NOT be called for all-local vmp_* batch_ops")

    monkeypatch.setattr(proxy._client, "send", _forbid_daemon)

    calls: list[tuple[str, dict[str, Any]]] = []

    def _fake_vmp(name: str, args: dict[str, Any], bridge: Any = None) -> dict[str, Any]:
        calls.append((name, dict(args)))
        return {"ok": True, "tool": name, "target": args.get("target"), "mode": args.get("mode")}

    with patch("adh.stdio.dispatch_vmp_tool", side_effect=_fake_vmp):
        resp = proxy.handle({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "batch_ops",
                "arguments": {
                    "steps": [
                        {"tool": "vmp_disasm", "arguments": {"path": "libks.so", "mode": "disasm", "target": "0x1000"}},
                        {"tool": "vmp_disasm", "arguments": {"path": "libks.so", "mode": "xrefs", "target": "0x2000", "xref_kind": "bl"}},
                    ],
                },
            },
        })

    assert "error" not in resp
    assert resp["result"]["isError"] is False
    body = json.loads(resp["result"]["content"][0]["text"])
    assert body["ok"] is True
    assert body["total"] == 2
    assert body["executed"] == 2
    assert body["succeeded"] == 2
    assert body["failed"] == 0
    assert body["results"][0]["tool"] == "vmp_disasm"
    assert body["results"][0]["result"]["target"] == "0x1000"
    assert body["results"][1]["result"]["mode"] == "xrefs"
    assert len(calls) == 2


def test_batch_ops_mixed_daemon_and_vmp_preserves_order_session_and_stop_on_error(monkeypatch) -> None:
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:18088"), auto_control=False, profile="focused")
    events: list[tuple[str, str, dict[str, Any]]] = []

    def _fake_daemon_send(msg: dict[str, Any]) -> dict[str, Any]:
        tname = msg["params"]["name"]
        targs = msg["params"]["arguments"]
        events.append(("daemon", tname, dict(targs)))
        if tname == "memory_maps":
            return {
                "jsonrpc": "2.0", "id": msg["id"],
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "regions": 42})}]},
            }
        return {
            "jsonrpc": "2.0", "id": msg["id"],
            "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "code": "BOOM", "error": "daemon fail"})}], "isError": True},
        }

    def _fake_vmp(name: str, args: dict[str, Any], bridge: Any = None) -> dict[str, Any]:
        events.append(("vmp", name, dict(args)))
        if args.get("fail"):
            return {"ok": False, "error": "bad target"}
        return {"ok": True, "insns": 12}

    monkeypatch.setattr(proxy._client, "send", _fake_daemon_send)
    with patch("adh.stdio.dispatch_vmp_tool", side_effect=_fake_vmp):
        # 1. Mixed batch with stopOnError=True (default): step 0 (daemon) -> step 1 (vmp fail) -> stops before step 2!
        resp1 = proxy.handle({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {
                "name": "batch_ops",
                "arguments": {
                    "session": "sess-ks",
                    "steps": [
                        {"tool": "memory_maps", "arguments": {}},
                        {"tool": "vmp_disasm", "arguments": {"path": "libks.so", "fail": True}},
                        {"tool": "memory_maps", "arguments": {}},
                    ],
                },
            },
        })
        body1 = json.loads(resp1["result"]["content"][0]["text"])
        assert body1["ok"] is False
        assert body1["executed"] == 2
        assert body1["succeeded"] == 1
        assert body1["failed"] == 1
        assert body1["stoppedEarly"] is True
        assert [e[0] for e in events] == ["daemon", "vmp"]
        assert events[0][2]["session"] == "sess-ks"
        assert events[1][2]["session"] == "sess-ks"

        # 2. Mixed batch with stopOnError=False runs all 3 steps in exact order
        events.clear()
        resp2 = proxy.handle({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {
                "name": "batch_ops",
                "arguments": {
                    "stopOnError": False,
                    "steps": [
                        {"tool": "memory_maps", "arguments": {"session": "sess-ks"}},
                        {"tool": "vmp_disasm", "arguments": {"path": "libks.so", "fail": True}},
                        {"tool": "vmp_disasm", "arguments": {"path": "libks.so", "target": "0x400"}},
                    ],
                },
            },
        })
        body2 = json.loads(resp2["result"]["content"][0]["text"])
        assert body2["executed"] == 3
        assert body2["succeeded"] == 2
        assert body2["failed"] == 1
        assert body2["stoppedEarly"] is False
        assert [e[0] for e in events] == ["daemon", "vmp", "vmp"]
        # Shared session inferred from step 0 propagated to steps 1 & 2
        assert events[1][2]["session"] == "sess-ks"
        assert events[2][2]["session"] == "sess-ks"

        # 3. Pure daemon batch_ops (no vmp_* tools) still forwards as ONE batch_ops call to daemon
        forwarded: list[dict[str, Any]] = []
        monkeypatch.setattr(
            proxy._client,
            "send",
            lambda msg: forwarded.append(msg) or {
                "jsonrpc": "2.0", "id": msg["id"],
                "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "total": 1, "executed": 1, "succeeded": 1, "failed": 0, "results": []})}]},
            },
        )
        proxy.handle({
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": {"name": "batch_ops", "arguments": {"steps": [{"tool": "process_list", "arguments": {}}]}},
        })
        assert len(forwarded) == 1
        assert forwarded[0]["params"]["name"] == "batch_ops"


# ---- 4. vmp_disasm schema & mode pass-through -------------------------------


def test_vmp_disasm_schema_and_new_modes_pass_through_dynamically(monkeypatch) -> None:
    """ADH CLI dynamically exposes vmp_core's vmp_disasm schema and forwards new modes/args without any allowlist."""
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:18088"), auto_control=False, profile="full")

    fake_vmp_defs = [
        {
            "name": "vmp_disasm",
            "description": "Updated vmp_disasm with xrefs & functions modes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "mode": {"type": "string", "enum": ["disasm", "bytes", "symbols", "strings", "xrefs", "functions"]},
                    "query": {"type": "string"},
                    "xref_kind": {"type": "string", "enum": ["all", "bl", "adrp"]},
                },
                "required": ["path"],
            },
        }
    ]
    received_args: list[dict[str, Any]] = []

    def _fake_dispatch(name: str, args: dict[str, Any], bridge: Any = None) -> dict[str, Any]:
        received_args.append(dict(args))
        return {"ok": True, "mode": args.get("mode"), "query": args.get("query"), "xref_kind": args.get("xref_kind")}

    monkeypatch.setattr(
        proxy._client,
        "send",
        lambda msg: {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "process_list", "description": "list", "inputSchema": {"type": "object"}}]}},
    )
    with patch.object(stdio, "vmp_tool_definitions", return_value=fake_vmp_defs), \
            patch.object(stdio, "dispatch_vmp_tool", side_effect=_fake_dispatch):
        tools_resp = proxy.handle({"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {}})
        tools = tools_resp["result"]["tools"]
        disasm_def = next(t for t in tools if t["name"] == "vmp_disasm")
        assert set(disasm_def["inputSchema"]["properties"]["mode"]["enum"]) >= {"xrefs", "functions"}
        assert "query" in disasm_def["inputSchema"]["properties"]
        assert "xref_kind" in disasm_def["inputSchema"]["properties"]

        call_resp = proxy.handle({
            "jsonrpc": "2.0", "id": 21, "method": "tools/call",
            "params": {
                "name": "vmp_disasm",
                "arguments": {"path": "libkwsgmain.so", "mode": "functions", "query": "sig3", "xref_kind": "bl"},
            },
        })
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        assert payload["ok"] is True
        assert payload["mode"] == "functions"
        assert payload["query"] == "sig3"
        assert payload["xref_kind"] == "bl"
        assert received_args == [{"path": "libkwsgmain.so", "mode": "functions", "query": "sig3", "xref_kind": "bl"}]


# ---- 5. Wave-7C: --host alias & allow_abbrev=False -------------------------


def test_cli_host_alias_and_no_silent_abbreviation() -> None:
    """`adh mcp --host http://127.0.0.1:18088` must bind endpoint, NEVER silently abbreviate to --host-dir."""
    parser = cli.build_parser()

    ns_mcp = parser.parse_args(["mcp", "--host", "http://127.0.0.1:18088"])
    assert ns_mcp.endpoint == "http://127.0.0.1:18088"
    assert ns_mcp.host_dir is None

    ns_dir = parser.parse_args(["mcp", "--host-dir", "/opt/adh"])
    assert ns_dir.host_dir == "/opt/adh"
    assert ns_dir.endpoint is None

    ns_call = parser.parse_args(["call", "process_list", "--host", "http://127.0.0.1:18088"])
    assert ns_call.endpoint == "http://127.0.0.1:18088"

    # Truncated unknown prefix MUST fail loudly with exit code 2 (allow_abbrev=False)
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["mcp", "--hos", "http://127.0.0.1:18088"])
    assert excinfo.value.code == 2
