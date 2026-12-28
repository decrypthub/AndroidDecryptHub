"""Standalone offline MCP stdio server exposing the shared `vmp_*` tools.

Used both for isolated AI-Agent closed-loop evaluation (e.g., driving Claude Code with
`--strict-mcp-config` without touching a live Host daemon) and as offline fallback when
no live Android/iOS device daemon is running.
"""
from __future__ import annotations

import contextlib
import json
import sys
from typing import Any

from .mcp_tools import VMP_TOOL_NAMES, dispatch_vmp_tool, vmp_tool_definitions

PROTOCOL_VERSION = "2024-11-05"


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_mcp_request(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return _rpc_error(None, -32600, "Invalid Request")
    req_id = msg.get("id")
    method = msg.get("method")

    if method == "notifications/initialized" or (isinstance(method, str) and method.startswith("notifications/")):
        return None
    raw_params = msg.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif not isinstance(raw_params, dict):
        return _rpc_error(req_id, -32602, "Invalid params: params must be an object")
    else:
        params = raw_params
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "decrypthub-vmp-core", "version": "1.0.0"},
                "instructions": (
                    "DecryptHub PC-side VMP Analysis & Unicorn Emulation MCP Server. "
                    "Workflow: (1) vmp_analyze_binary to triage symbols, x30 dispatchers, br xN VMs, syscalls, "
                    "white-box LUTs; (2) vmp_disasm (modes: disasm/bytes/symbols/strings) to read ARM64 code, "
                    "relocated .data.rel.ro jump tables, and strings; (3) PREFER fast iterative dynamic probes "
                    "with vmp_emu_run (hook_pcs breakpoints + pointer deref to dump decrypted VM bytecode, "
                    "intermediate hashes, and host-bridge calls), vmp_emu_dispatch (opcode->handler map + "
                    "handlerDisasm), vmp_emu_diff, and vmp_probe_crypto over long mental execution of assembly; "
                    "(4) vmp_analyze_trace (vmp/slice/diff) to fold traces; "
                    "(5) write candidate Python script and verify 100% parity with vmp_verify_oracle."
                ),
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": vmp_tool_definitions()}}
    if method == "tools/call":
        name = params.get("name")
        raw_args = params.get("arguments")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif not isinstance(raw_args, dict):
            return _rpc_error(req_id, -32602, "Invalid params: arguments must be an object")
        else:
            args = raw_args
        if not isinstance(name, str) or name not in VMP_TOOL_NAMES:
            return _rpc_error(req_id, -32602, f"Unknown tool: {name!r}")
        try:
            payload = dispatch_vmp_tool(name, args, bridge=None)
            is_err = payload.get("ok") is False
        except BaseException as exc:  # noqa: BLE001 — malformed params/candidate errors stay correlated
            detail = f"{type(exc).__name__}: {exc}" if not isinstance(exc, Exception) else str(exc)
            payload = {"ok": False, "error": detail, "tool": name}
            is_err = True
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_err,
            },
        }
    return _rpc_error(req_id, -32601, f"Method not found: {method!r}")


def serve_stdio() -> int:
    for name in ("stdin", "stdout", "stderr"):
        s = getattr(sys, name, None)
        if s is not None and hasattr(s, "reconfigure"):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    protocol_out = sys.stdout
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = _rpc_error(None, -32700, f"Parse error: {exc}")
        else:
            try:
                # Tool code may print diagnostics; keep the JSON-RPC stream clean and survive BaseException.
                with contextlib.redirect_stdout(sys.stderr):
                    resp = handle_mcp_request(msg)
            except BaseException as exc:  # noqa: BLE001 — one bad line must not kill the server
                req_id = msg.get("id") if isinstance(msg, dict) else None
                detail = f"{type(exc).__name__}: {exc}" if not isinstance(exc, Exception) else str(exc)
                resp = _rpc_error(req_id, -32603, f"Internal error: {detail}")
        if resp is not None:
            protocol_out.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            protocol_out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
