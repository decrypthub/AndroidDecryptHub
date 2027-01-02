"""Wave-8C P1-8 regression tests for MCP vs `adh` CLI vmp-core parity, Wave-7/8 schema forwarding,
and `coreSourceDir` / `coreVersion` / `nativeHint` telemetry.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import adh.cli as adh_cli
from adh.endpoint import HostEndpoint
from adh.stdio import TransparentProxy


class _FakeClient:
    def __init__(self, handler):
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def send(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(msg)
        return self._handler(msg)


def _tool_ok(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": False,
        },
    }


def test_vmp_schema_exposes_wave78_params_even_on_older_core_and_forwards_cleanly(tmp_path: Path) -> None:
    # 1. Verify current schema exposes stack_hex, stack_addr, hit_buffers on vmp_snapshot_for_emu and va_space on vmp_emu_run
    merged = {t["name"]: t for t in TransparentProxy._merge_vmp_tools([])}
    snap_props = merged["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    for key in ("stack_hex", "stack_addr", "hit_buffers", "restore_patches", "live_symbols"):
        assert key in snap_props
    emu_props = merged["vmp_emu_run"]["inputSchema"]["properties"]
    assert "va_space" in emu_props

    # 2. Verify fallback schema injection when running against an older vmp_tool_definitions without those keys
    minimal_defs = [
        {"name": "vmp_snapshot_for_emu", "inputSchema": {"type": "object", "properties": {"output_dir": {"type": "string"}}}},
        {"name": "vmp_emu_run", "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}}}},
    ]
    with patch("adh.stdio.vmp_tool_definitions", return_value=minimal_defs):
        merged_old = {t["name"]: t for t in TransparentProxy._merge_vmp_tools([])}
    for key in ("stack_hex", "stack_addr", "hit_buffers", "restore_patches", "live_symbols"):
        assert key in merged_old["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "va_space" in merged_old["vmp_emu_run"]["inputSchema"]["properties"]

    # 3. Verify vmp_snapshot_for_emu strips TBI on stack_addr & hit_buffers and forwards hit-time stack/buffers cleanly
    stack_va = 0x77675C2000
    buf_va = 0x75DAB613E0
    hit_stack = b"CHACHA_KEY_32B_LIVE_HIT_SNAPSHOT" + b"\xAB" * (4096 - 32)
    hit_buf = b"HIT_TIME_INPUT_BUF"

    def fake_send(msg: dict[str, Any]) -> dict[str, Any]:
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "native_hook":
            return _tool_ok({"ok": True, "status": {"hooks": [], "inactive": []}})
        if name == "native_symbols":
            return _tool_ok({"ok": True, "base": "0x7700000000", "symbols": [], "nextOffset": None})
        if name == "memory_read":
            # Simulate stale all-zero post-return live memory on device!
            sz = int(args.get("size", 0))
            return _tool_ok({"ok": True, "b64": base64.b64encode(b"\x00" * sz).decode("ascii")})
        return _tool_ok({"ok": True})

    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))
    proxy._client = _FakeClient(fake_send)  # type: ignore[assignment]

    out_dir = tmp_path / "wave8_hit_bundle"
    resp = proxy.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "vmp_snapshot_for_emu",
            "arguments": {
                "session": "s-shopee",
                "output_dir": str(out_dir),
                "regs": {"pc": "0x75ca987990", "sp": f"0xb4{stack_va:014x}", "x0": f"0xb4{buf_va:014x}"},
                "stack_addr": f"0xb4{stack_va:014x}",
                "stack_hex": hit_stack.hex(),
                "hit_buffers": [{"va": f"0xb4{buf_va:014x}", "hex": hit_buf.hex(), "label": "arg_x0"}],
            },
        },
    })
    assert resp is not None
    assert resp["result"]["isError"] is False
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    # Hit-time stack bytes MUST override stale post-return all-zero live stack reads!
    stack_seg = next(s for s in manifest["segments"] if int(s["va"], 16) <= stack_va < int(s["va"], 16) + s["size"])
    stack_data = (out_dir / stack_seg["file"]).read_bytes()
    off = stack_va - int(stack_seg["va"], 16)
    assert stack_data[off : off + 32] == b"CHACHA_KEY_32B_LIVE_HIT_SNAPSHOT"

    buf_seg = next(s for s in manifest["segments"] if int(s["va"], 16) <= buf_va < int(s["va"], 16) + s["size"])
    buf_data = (out_dir / buf_seg["file"]).read_bytes()
    boff = buf_va - int(buf_seg["va"], 16)
    assert buf_data[boff : boff + len(hit_buf)] == hit_buf

    # 4. Verify vmp_emu_run forwards va_space cleanly (both direct and lazy_live_fetch=True)
    seen_va_spaces: list[Any] = []

    def fake_dispatch(tool_name: str, args: dict[str, Any], *, bridge: Any = None) -> dict[str, Any]:
        assert tool_name == "vmp_emu_run"
        seen_va_spaces.append(args.get("va_space"))
        return {"ok": True, "completed": True, "executedInsns": 10}

    with patch("adh.stdio.dispatch_vmp_tool", side_effect=fake_dispatch):
        r1 = proxy.handle({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "vmp_emu_run", "arguments": {"binary": "x.so", "symbol": "0x75ca987990", "va_space": "runtime"}},
        })
        r2 = proxy.handle({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "vmp_emu_run", "arguments": {"binary": "x.so", "symbol": "0x351990", "va_space": "file", "lazy_live_fetch": True}},
        })
    assert r1 is not None and r1["result"]["isError"] is False
    assert r2 is not None and r2["result"]["isError"] is False
    assert seen_va_spaces == ["runtime", "file"]


def test_vmp_emu_run_and_probe_crypto_telemetry_and_native_hint() -> None:
    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))

    # Case A: dh_vmp_native unavailable -> coreSourceDir, coreVersion, and actionable nativeHint attached
    unavailable_info = {
        "coreSourceDir": "C:\\Python314\\Lib\\site-packages\\decrypthub_vmp_core",
        "coreVersion": "0.8.3",
        "nativeAvailable": False,
        "nativeReason": "Could not locate dh_vmp_native.dll",
        "nativeLibPath": None,
        "nativeHint": (
            "dh_vmp_native accelerator is unavailable in coreSourceDir='C:\\Python314\\Lib\\site-packages\\decrypthub_vmp_core' "
            "(decrypthub-vmp-core 0.8.3) (Could not locate dh_vmp_native.dll). "
            "If MCP and `adh` CLI resolve different Python environments, align PYTHONPATH or reinstall matching decrypthub-vmp-core."
        ),
    }

    with patch("adh.stdio._vmp_core_runtime_info", return_value=unavailable_info):
        with patch(
            "adh.stdio.dispatch_vmp_tool",
            return_value={
                "ok": True,
                "dfa": {"ok": False, "error": "dh_vmp_native unavailable"},
            },
        ):
            probe_resp = proxy._handle_vmp_tool(
                {"id": 1, "params": {"arguments": {"binary": "lib.so", "symbol": "0x1000", "run_dfa": True}}},
                "vmp_probe_crypto",
            )
        probe_out = probe_resp["result"]["structuredContent"]
        assert probe_out["coreSourceDir"] == unavailable_info["coreSourceDir"]
        assert probe_out["coreVersion"] == "0.8.3"
        assert "PYTHONPATH" in probe_out["nativeHint"]
        assert probe_out["dfa"]["nativeHint"] == probe_out["nativeHint"]
        assert probe_out["dfa"]["coreSourceDir"] == unavailable_info["coreSourceDir"]
        assert probe_out["dfa"]["coreVersion"] == "0.8.3"

        with patch(
            "adh.stdio.dispatch_vmp_tool",
            return_value={
                "ok": True,
                "backend": "python-unicorn",
                "nativeAccelerated": False,
                "nativeFallbackReason": "dh_vmp_native unavailable",
                "diagnostics": {"nativeBackend": {"available": False}},
            },
        ):
            emu_resp = proxy._handle_vmp_tool(
                {"id": 2, "params": {"arguments": {"binary": "lib.so", "symbol": "0x1000", "include_diagnostics": True}}},
                "vmp_emu_run",
            )
        emu_out = emu_resp["result"]["structuredContent"]
        assert emu_out["coreSourceDir"] == unavailable_info["coreSourceDir"]
        assert emu_out["coreVersion"] == "0.8.3"
        assert emu_out["diagnostics"]["coreSourceDir"] == unavailable_info["coreSourceDir"]
        assert emu_out["diagnostics"]["coreVersion"] == "0.8.3"
        assert "dh_vmp_native" in emu_out["nativeHint"]

    # Case B: dh_vmp_native available -> coreSourceDir + coreVersion present, no nativeHint noise
    available_info = {
        "coreSourceDir": "X:\\VMP\\decrypthub-vmp-core\\src\\decrypthub_vmp_core",
        "coreVersion": "0.8.4",
        "nativeAvailable": True,
        "nativeReason": None,
        "nativeLibPath": "X:\\VMP\\decrypthub-vmp-core\\native\\target\\release\\dh_vmp_native.dll",
        "nativeHint": None,
    }
    with patch("adh.stdio._vmp_core_runtime_info", return_value=available_info), patch(
        "adh.stdio.dispatch_vmp_tool",
        return_value={"ok": True, "backend": "dh-vmp-native", "nativeAccelerated": True},
    ):
        emu_ok = proxy._handle_vmp_tool(
            {"id": 3, "params": {"arguments": {"binary": "lib.so", "symbol": "0x1000"}}},
            "vmp_emu_run",
        )["result"]["structuredContent"]
    assert emu_ok["coreSourceDir"] == available_info["coreSourceDir"]
    assert emu_ok["coreVersion"] == "0.8.4"
    assert "nativeHint" not in emu_ok


def test_cli_emu_run_va_space_and_call_telemetry_parity(capsys) -> None:
    parser = adh_cli.build_parser()
    parsed = parser.parse_args(["emu-run", "libfoo.so", "0x75ca987990", "--va-space", "runtime", "--json"])
    assert parsed.va_space == "runtime"

    # Verify `adh call vmp_probe_crypto --unwrap` returns identical coreSourceDir/coreVersion/nativeHint telemetry
    fake_info = {
        "coreSourceDir": "/opt/vmp_core",
        "coreVersion": "0.8.4",
        "nativeAvailable": False,
        "nativeReason": "missing dll",
        "nativeLibPath": None,
        "nativeHint": "install dh_vmp_native",
    }
    with patch("adh.stdio._vmp_core_runtime_info", return_value=fake_info), patch(
        "adh.stdio.dispatch_vmp_tool",
        return_value={"ok": True, "dfa": {"ok": False, "error": "dh_vmp_native unavailable"}},
    ):
        rc = adh_cli.main([
            "call",
            "vmp_probe_crypto",
            "--endpoint",
            "http://127.0.0.1:18088",
            "--arguments",
            '{"binary":"lib.so","symbol":"0x1000","run_dfa":true}',
            "--unwrap",
        ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["coreSourceDir"] == "/opt/vmp_core"
    assert out["coreVersion"] == "0.8.4"
    assert out["nativeHint"] == "install dh_vmp_native"
    assert out["dfa"]["nativeHint"] == "install dh_vmp_native"
