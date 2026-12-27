#!/usr/bin/env python3
"""Closed-loop AI Agent Dogfooding & Behavior Audit Harness (Claude Code / ACP + ADH/IDH MCP).

Spawns Claude Code in a strictly isolated temp sandbox containing ONLY the target binary
(no source code, no Ground-Truth Oracle, NO WebSearch/WebFetch/Bash), connected strictly to
our local ADH/IDH MCP server (`--strict-mcp-config`), and records every single tool call,
error, retry, latency, token count, and Oracle parity result to expose real tool-UX gaps.

Supports:
  --transport stream-json  (default) Direct Claude Code JSONL event stream (full tool_use + tool_result)
  --transport acp          ACP JSON-RPC 2.0 via `npx -y @zed-industries/claude-code-acp`
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ADH_ROOT = ROOT.parent
IDH_ROOT = ADH_ROOT.parents[1] / "IDH" / "IOSDecryptHub"

SCENARIOS: dict[str, str] = {
    "crack_l1": (
        "You are reverse-engineering a stripped ARM64 ELF shared library at `{binary}`.\n"
        "RULES:\n"
        "- Web search and shell commands are disabled. Use ONLY the attached `adh-vmp` MCP tools plus Write/Read in your current temp directory.\n"
        "- Work iteratively in concise steps.\n"
        "GOAL:\n"
        "Completely recover the algorithm of `vmp_l1_sign(const uint8_t *payload, size_t len, uint64_t ts, uint32_t nonce, const char *device_id, uint8_t out32[32])`.\n"
        "Write a standalone Python file `candidate_l1.py` in your current working directory exporting:\n"
        "  def solve(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:\n"
        "Then call `vmp_verify_oracle` on `{binary}` symbol `vmp_l1_sign` against `candidate_l1.py` function `solve` (count=50) "
        "until `parityRate == 1.0`.\n"
        "End your final reply with a candid `TOOL_FEEDBACK:` section detailing any friction or suggestions for the MCP tools."
    ),
    "triage_l2_l3": (
        "You are reverse-engineering an unknown stripped ARM64 ELF shared library located at `{binary}`.\n"
        "RULES:\n"
        "- Do NOT search the web or run shell commands (they are disabled).\n"
        "- Use ONLY the attached `adh-vmp` MCP tools (plus Write/Read in your current working directory).\n"
        "TASKS:\n"
        "1. Perform static VMP & crypto triage on `{binary}` and identify:\n"
        "   (a) All `x30`-relative inline jump-table dispatchers and their devirtualized state count/blocks.\n"
        "   (b) All computed-goto `br xN` VMP dispatchers, direct `svc #0` syscall numbers, ARMv8 crypto pages, and any white-box LUT candidates (VA + size + entropy).\n"
        "   (c) Multi-program interpreter call clusters for `vmp_l2_multiprog_interp`.\n"
        "2. Emulate `vmp_l3_sign` on payload `order_id=1000&sku=vmp_0&qty=1`, ts=1798300000, nonce=0x1A2B3C4D, device_id=`DEV_BENCH_0000` (outbuf 32B):\n"
        "   (a) Extract the 32-byte signature and all live AES-128 key schedules.\n"
        "   (b) Prove whether `vmp_l3_sign` has a silent anti-tamper trap by comparing `tracer_pid=0` vs `tracer_pid=4242`.\n"
        "   (c) Fold the execution trace into a logical VM handler stream and measure dispatch hits & unique handlers.\n"
        "   (d) Run a differential crypto probe on `vmp_l3_sign`.\n"
        "3. Finally, include a concise `TOOL_FEEDBACK:` section listing ANY friction, missing tools, confusing parameters, "
        "excessive output, or gaps you encountered in the `adh-vmp` MCP tools.\n"
    ),
    "crack_l3": (
        "You are reverse-engineering a stripped ARM64 ELF shared library at `{binary}`.\n"
        "RULES:\n"
        "- Web search and shell commands are disabled. Use ONLY the attached `adh-vmp` MCP tools plus Write/Read in your current temp directory.\n"
        "- Work iteratively in short steps: prefer dynamic probes (`vmp_emu_run` with `hook_pcs` + `deref`, `vmp_emu_dispatch`, `vmp_disasm` `bytes` for relocated tables) to dump decrypted VM bytecode, opcode tables, and intermediate buffers instead of mentally simulating long assembly loops.\n"
        "GOAL:\n"
        "Completely recover the algorithm of `vmp_l3_sign(const uint8_t *payload, size_t len, uint64_t ts, uint32_t nonce, const char *device_id, uint8_t out32[32])`.\n"
        "Write a standalone Python file `candidate_l3.py` in your current working directory exporting:\n"
        "  def solve(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:\n"
        "Then call `vmp_verify_oracle` on `{binary}` symbol `vmp_l3_sign` against `candidate_l3.py` function `solve` (count=50) "
        "until `parityRate == 1.0` (or stop and explain the exact tool gap that blocked you).\n"
        "End your final reply with a candid `TOOL_FEEDBACK:` section detailing every friction point or missing capability in the MCP tools."
    ),
    "crack_l2": (
        "You are reverse-engineering a stripped ARM64 ELF shared library at `{binary}`.\n"
        "RULES:\n"
        "- Web search and shell commands are disabled. Use ONLY the attached `adh-vmp` MCP tools plus Write/Read in your current temp directory.\n"
        "GOAL:\n"
        "Analyze `vmp_l2_sign(const uint8_t *payload, size_t len, uint64_t ts, uint32_t nonce, const char *device_id, uint8_t out32[32])` "
        "(which uses an `x30` inline jump-table dispatcher and a ~151KB white-box AES table).\n"
        "Determine as much of its exact structure as possible using the MCP tools (hash algorithm, white-box AES input/output, "
        "tail mixing, and whether you can recover or replicate the algorithm in `candidate_l2.py` and verify via `vmp_verify_oracle`).\n"
        "End with a candid `TOOL_FEEDBACK:` section listing every missing tool or friction point you hit."
    ),
}


def build_mcp_config(server_kind: str, adh_host: str | None = None) -> dict[str, Any]:
    py_exe = sys.executable
    if server_kind == "offline-vmp":
        return {
            "mcpServers": {
                "adh-vmp": {
                    "command": py_exe,
                    "args": ["-m", "adh.vmp_core.stdio_server"],
                    "env": {
                        "PYTHONPATH": str(ADH_ROOT / "cli" / "src"),
                        "PYTHONUTF8": "1",
                    },
                }
            }
        }
    if server_kind == "adh-mcp":
        args = ["-m", "adh", "mcp", "--profile", "focused"]
        if adh_host:
            args.extend(["--host", adh_host])
        return {
            "mcpServers": {
                "adh-vmp": {
                    "command": py_exe,
                    "args": args,
                    "env": {
                        "PYTHONPATH": str(ADH_ROOT / "cli" / "src"),
                        "PYTHONUTF8": "1",
                    },
                }
            }
        }
    if server_kind == "idh-offline-vmp":
        return {
            "mcpServers": {
                "adh-vmp": {
                    "command": py_exe,
                    "args": ["-m", "idh.vmp_core.stdio_server"],
                    "env": {
                        "PYTHONPATH": str(IDH_ROOT / "cli" / "src"),
                        "PYTHONUTF8": "1",
                    },
                }
            }
        }
    raise ValueError(f"Unknown server kind: {server_kind}")


def parse_stream_json(lines: list[str]) -> dict[str, Any]:
    tool_calls: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    tool_hist: dict[str, int] = {}
    errors_by_tool: dict[str, list[str]] = {}
    assistant_texts: list[str] = []
    final_result: dict[str, Any] = {}
    oracle_verified = False
    oracle_best_parity: float | None = None
    init_tools: list[str] = []

    for raw in lines:
        raw = raw.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            continue

        etype = ev.get("type")
        if etype == "system" and ev.get("subtype") == "init":
            init_tools = list(ev.get("tools") or [])
        elif etype == "assistant":
            msg = ev.get("message") or {}
            for block in msg.get("content") or []:
                btype = block.get("type")
                if btype == "text" and isinstance(block.get("text"), str):
                    assistant_texts.append(block["text"])
                elif btype == "tool_use":
                    tid = str(block.get("id") or "")
                    tname = str(block.get("name") or "")
                    tinput = block.get("input") or {}
                    rec = {
                        "index": len(tool_calls) + 1,
                        "id": tid,
                        "tool": tname,
                        "argsKeys": sorted(tinput.keys()) if isinstance(tinput, dict) else [],
                        "argsPreview": json.dumps(tinput, ensure_ascii=False)[:240],
                        "isError": False,
                        "resultBytes": 0,
                        "errorPreview": None,
                    }
                    tool_calls.append(rec)
                    by_id[tid] = rec
                    tool_hist[tname] = tool_hist.get(tname, 0) + 1
        elif etype == "user":
            msg = ev.get("message") or {}
            for block in msg.get("content") or []:
                if block.get("type") == "tool_result":
                    tid = str(block.get("tool_use_id") or "")
                    rec = by_id.get(tid)
                    content = block.get("content")
                    if isinstance(content, list):
                        text = "\n".join(
                            str(c.get("text", "")) for c in content if isinstance(c, dict)
                        )
                    else:
                        text = str(content or "")
                    is_err = bool(block.get("is_error"))
                    # Also detect structured {"ok": false} inside non-isError MCP payload
                    parsed_payload = None
                    try:
                        parsed_payload = json.loads(text)
                    except Exception:
                        pass
                    if isinstance(parsed_payload, dict) and parsed_payload.get("ok") is False:
                        is_err = True
                    if isinstance(parsed_payload, dict) and "parityRate" in parsed_payload:
                        try:
                            pr = float(parsed_payload["parityRate"])
                            if oracle_best_parity is None or pr > oracle_best_parity:
                                oracle_best_parity = pr
                            if pr >= 1.0:
                                oracle_verified = True
                        except (TypeError, ValueError):
                            pass
                    if rec is not None:
                        rec["resultBytes"] = len(text.encode("utf-8"))
                        rec["isError"] = is_err
                        if is_err:
                            snippet = text[:280].replace("\n", " ")
                            rec["errorPreview"] = snippet
                            errors_by_tool.setdefault(rec["tool"], []).append(snippet)
        elif etype == "result":
            final_result = {
                "subtype": ev.get("subtype"),
                "isError": ev.get("is_error"),
                "numTurns": ev.get("num_turns"),
                "durationMs": ev.get("duration_ms"),
                "totalCostUsd": ev.get("total_cost_usd"),
                "usage": ev.get("usage"),
                "resultText": ev.get("result"),
            }

    failed = [c for c in tool_calls if c["isError"]]
    large_responses = [
        {"index": c["index"], "tool": c["tool"], "resultBytes": c["resultBytes"]}
        for c in tool_calls if c["resultBytes"] >= 20000
    ]
    repeated_errors = {t: errs for t, errs in errors_by_tool.items() if len(errs) >= 2}
    final_text = final_result.get("resultText") or ("\n\n".join(assistant_texts[-2:]))
    feedback_section = ""
    if "TOOL_FEEDBACK" in final_text:
        feedback_section = final_text.split("TOOL_FEEDBACK", 1)[1].lstrip(": \n")

    return {
        "initToolsCount": len(init_tools),
        "initMcpTools": [t for t in init_tools if t.startswith("mcp__")],
        "totalToolCalls": len(tool_calls),
        "failedToolCalls": len(failed),
        "errorRate": round(len(failed) / max(1, len(tool_calls)), 3),
        "toolHistogram": dict(sorted(tool_hist.items(), key=lambda kv: -kv[1])),
        "repeatedErrors": repeated_errors,
        "largeResponsesGe20KB": large_responses,
        "oracleVerified": oracle_verified,
        "oracleBestParity": oracle_best_parity,
        "resultSummary": {k: v for k, v in final_result.items() if k != "resultText"},
        "toolTimeline": tool_calls,
        "agentToolFeedback": feedback_section[:4000],
        "finalTextTail": final_text[-2500:],
    }


def _kill_proc_tree(proc: subprocess.Popen[Any]) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            return
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


def run_via_stream_json(
    claude_exe: str,
    sandbox_dir: Path,
    mcp_cfg_path: Path,
    prompt: str,
    *,
    model: str,
    effort: str,
    inherit_settings: bool,
    max_budget: float,
    timeout_sec: int,
    transcript_file: Path | None = None,
) -> tuple[int, list[str], str, bool]:
    cmd = [
        claude_exe,
        "-p",
        "--output-format", "stream-json",
        "--verbose",
        "--no-session-persistence",
        "--disable-slash-commands",
        "--strict-mcp-config",
        "--mcp-config", str(mcp_cfg_path),
        "--tools", "Write,Read",
        "--disallowedTools", "WebSearch,WebFetch,Bash,Agent,Glob,Grep,NotebookEdit,Edit",
        "--allowedTools", "mcp__adh-vmp__*,Write,Read",
        "--permission-mode", "bypassPermissions",
        "--model", model,
        "--effort", effort,
        "--max-budget-usd", str(max_budget),
    ]
    if not inherit_settings:
        cmd.extend([
            "--setting-sources", "user",
            "--system-prompt", (
                "You are an expert ARM64 reverse engineer evaluating DecryptHub's `adh-vmp` MCP tools inside an "
                "isolated sandbox. Ignore any external memory or advisor conventions; there is no MEMORY.md or "
                "advisor tool here. Work directly, methodically, and concisely using ONLY the attached `adh-vmp` "
                "MCP tools plus Write/Read in the current working directory."
            ),
        ])
    cmd.append(prompt)
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    proc = subprocess.Popen(
        cmd,
        cwd=str(sandbox_dir),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    assert proc.stdout and proc.stderr
    lines: list[str] = []
    stderr_chunks: list[str] = []
    timed_out = False

    import threading

    def _drain_err() -> None:
        assert proc.stderr
        for ln in proc.stderr:
            stderr_chunks.append(ln)

    def _drain_out() -> None:
        assert proc.stdout
        fh = transcript_file.open("w", encoding="utf-8") if transcript_file else None
        try:
            for ln in proc.stdout:
                lines.append(ln)
                if fh:
                    fh.write(ln)
                    fh.flush()
                # Live one-line telemetry so long runs are always observable
                s = ln.strip()
                if s.startswith("{"):
                    try:
                        ev = json.loads(s)
                        et = ev.get("type")
                        if et == "system" and ev.get("subtype") == "init":
                            mcps = [t for t in (ev.get("tools") or []) if t.startswith("mcp__")]
                            print(f"  [LIVE init] mcp_tools={len(mcps)} {mcps}", flush=True)
                        elif et == "assistant":
                            for b in (ev.get("message") or {}).get("content") or []:
                                if b.get("type") == "tool_use":
                                    print(f"  [LIVE call] {b.get('name')} keys={sorted((b.get('input') or {}).keys())}", flush=True)
                        elif et == "user":
                            for b in (ev.get("message") or {}).get("content") or []:
                                if b.get("type") == "tool_result":
                                    c = b.get("content")
                                    txt = "\n".join(str(x.get("text", "")) for x in c if isinstance(x, dict)) if isinstance(c, list) else str(c or "")
                                    print(f"  [LIVE res ] err={bool(b.get('is_error'))} bytes={len(txt.encode('utf-8'))} head={txt[:120].replace(chr(10), ' ')}", flush=True)
                        elif et == "result":
                            print(f"  [LIVE done] turns={ev.get('num_turns')} cost=${ev.get('total_cost_usd')} sub={ev.get('subtype')}", flush=True)
                    except Exception:
                        pass
        finally:
            if fh:
                fh.close()

    t_err = threading.Thread(target=_drain_err, daemon=True)
    t_out = threading.Thread(target=_drain_out, daemon=True)
    t_err.start()
    t_out.start()
    try:
        rc = proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_proc_tree(proc)
        rc = 124
    t_out.join(timeout=5)
    t_err.join(timeout=5)
    return rc, lines, "".join(stderr_chunks), timed_out


def run_via_acp(
    sandbox_dir: Path,
    mcp_cfg: dict[str, Any],
    prompt: str,
    *,
    timeout_sec: int,
    claude_exe: str | None = None,
) -> dict[str, Any]:
    """Drive Claude Code over Agent Client Protocol (ACP JSON-RPC 2.0) via @zed-industries/claude-code-acp."""
    mcp_servers = []
    for name, spec in (mcp_cfg.get("mcpServers") or {}).items():
        mcp_servers.append({
            "name": name,
            "command": spec["command"],
            "args": spec.get("args") or [],
            "env": [{"name": k, "value": v} for k, v in (spec.get("env") or {}).items()],
        })

    proc = subprocess.Popen(
        ["cmd.exe", "/d", "/s", "/c", "npx -y @zed-industries/claude-code-acp"],
        cwd=str(sandbox_dir),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdin and proc.stdout and proc.stderr
    req_id = 0
    updates: list[dict[str, Any]] = []
    stderr_lines: list[str] = []
    t_start = time.monotonic()

    import threading

    def _drain_acp_err() -> None:
        assert proc.stderr
        for ln in proc.stderr:
            stderr_lines.append(ln)

    t_err = threading.Thread(target=_drain_acp_err, daemon=True)
    t_err.start()

    def send_and_wait(method: str, params: dict[str, Any]) -> dict[str, Any]:
        nonlocal req_id
        req_id += 1
        my_id = req_id
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": my_id, "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        while True:
            if time.monotonic() - t_start > timeout_sec:
                raise TimeoutError(f"ACP timeout waiting for {method}")
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError(f"ACP EOF waiting for {method}; stderr={''.join(stderr_lines)[-800:]}")
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == my_id:
                return msg
            if msg.get("method") == "session/request_permission" and msg.get("id") is not None:
                # Auto-approve only adh-vmp MCP tools and sandbox Read/Write; deny shell/web
                p = msg.get("params") or {}
                title = json.dumps(p, ensure_ascii=False)
                forbidden = any(tok in title for tok in ("WebSearch", "WebFetch", "Bash", "PowerShell", "Edit"))
                allowed = (not forbidden) and any(tok in title for tok in ("adh-vmp", "vmp_", "Read", "Write"))
                opts = p.get("options") or []
                allow_opt = next((o.get("optionId") for o in opts if isinstance(o, dict) and o.get("kind") in ("allow_once", "allow_always")), "allow_once")
                outcome = {"outcome": "selected", "optionId": allow_opt} if allowed else {"outcome": "cancelled"}
                print(f"  [ACP perm] allow={allowed} {title[:140]}", flush=True)
                proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": outcome}}) + "\n")
                proc.stdin.flush()
            elif msg.get("method") == "session/update":
                upd = msg.get("params") or {}
                updates.append(upd)
                u_body = upd.get("update") or {}
                uk = u_body.get("sessionUpdate")
                if uk == "tool_call":
                    print(f"  [ACP call] {u_body.get('title') or u_body.get('toolCallId')} status={u_body.get('status')}", flush=True)
                elif uk == "tool_call_update" and u_body.get("status") in ("completed", "failed"):
                    print(f"  [ACP res ] {u_body.get('toolCallId')} status={u_body.get('status')}", flush=True)

    try:
        init = send_and_wait("initialize", {
            "protocolVersion": 1,
            "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}},
        })
        cc_opts: dict[str, Any] = {
            "disallowedTools": ["WebSearch", "WebFetch", "Bash", "Agent", "Glob", "Grep", "NotebookEdit", "Edit"],
            "permissionMode": "bypassPermissions",
            "settingSources": ["user"],
        }
        if claude_exe:
            cc_opts["pathToClaudeCodeExecutable"] = claude_exe
        sess = send_and_wait("session/new", {
            "cwd": str(sandbox_dir),
            "mcpServers": mcp_servers,
            "_meta": {"claudeCode": {"options": cc_opts}},
        })
        sid = (sess.get("result") or {}).get("sessionId")
        if not sid:
            raise RuntimeError(f"ACP session/new failed: {sess}")
        res = send_and_wait("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": prompt}]})
        tool_calls = [
            u.get("update") for u in updates
            if (u.get("update") or {}).get("sessionUpdate") == "tool_call"
        ]
        agent_text = "".join(
            str(((u.get("update") or {}).get("content") or {}).get("text") or "")
            for u in updates
            if (u.get("update") or {}).get("sessionUpdate") == "agent_message_chunk"
        )
        return {
            "ok": "error" not in res,
            "transport": "acp",
            "init": init.get("result"),
            "sessionId": sid,
            "promptResult": res.get("result"),
            "promptError": res.get("error"),
            "totalToolCalls": len(tool_calls),
            "acpToolTitles": [tc.get("title") for tc in tool_calls if isinstance(tc, dict)],
            "agentText": agent_text[-2500:],
            "updateCount": len(updates),
            "stderrPreview": "".join(stderr_lines)[-1500:],
        }
    finally:
        _kill_proc_tree(proc)
        t_err.join(timeout=3)


def main() -> int:
    ap = argparse.ArgumentParser(description="Closed-loop Claude Code / ACP dogfooding harness for ADH/IDH VMP MCP tools")
    ap.add_argument("--scenario", choices=sorted(SCENARIOS.keys()), default="triage_l2_l3")
    ap.add_argument("--prompt", help="Custom prompt overriding --scenario (may use {binary} placeholder)")
    ap.add_argument("--binary", type=Path, default=ROOT / "build" / "libadhvmp_bench_stripped.so")
    ap.add_argument("--server", choices=["offline-vmp", "adh-mcp", "idh-offline-vmp"], default="offline-vmp")
    ap.add_argument("--adh-host", help="Optional ADH Host URL for --server adh-mcp")
    ap.add_argument("--transport", choices=["stream-json", "acp"], default="stream-json")
    ap.add_argument("--model", default="sonnet", help="Claude Code model alias (default: sonnet)")
    ap.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], default="medium", help="Claude Code reasoning effort (default: medium)")
    ap.add_argument("--inherit-settings", action="store_true", help="Inherit user/project CLAUDE.md and hooks (default: disabled for clean sandbox)")
    ap.add_argument("--max-budget", type=float, default=1.50, help="Max USD budget per run (default: 1.50)")
    ap.add_argument("--timeout", type=int, default=300, help="Overall timeout seconds (default: 300)")
    ap.add_argument("--report-dir", type=Path, help="Optional directory to persist transcript.jsonl + audit.json")
    args = ap.parse_args()

    if not args.binary.is_file():
        raise FileNotFoundError(f"Target binary not found: {args.binary}")

    claude_exe = shutil.which("claude")
    if args.transport == "stream-json" and not claude_exe:
        raise RuntimeError("claude CLI not found on PATH")

    with tempfile.TemporaryDirectory(prefix="adh_claude_dogfood_", ignore_cleanup_errors=True) as td:
        sandbox = Path(td) / "workspace"
        sandbox.mkdir(parents=True, exist_ok=True)
        # Copy ONLY the stripped binary into the isolated sandbox (zero source files!)
        target_copy = sandbox / ("target" + args.binary.suffix)
        shutil.copy2(args.binary, target_copy)

        mcp_cfg = build_mcp_config(args.server, adh_host=args.adh_host)
        mcp_cfg_path = Path(td) / "mcp_config.json"
        mcp_cfg_path.write_text(json.dumps(mcp_cfg, indent=2), encoding="utf-8")

        raw_prompt = args.prompt if args.prompt else SCENARIOS[args.scenario]
        prompt = raw_prompt.format(binary=str(target_copy))

        print(f"=== CLAUDE CODE CLOSED-LOOP DOGFOOD ({args.scenario} / {args.server} / {args.transport} / {args.model} / effort={args.effort}) ===")
        print(f"  Sandbox binary: {target_copy} ({target_copy.stat().st_size} bytes)")
        print(f"  Restrictions  : WebSearch/WebFetch/Bash DISABLED, --strict-mcp-config ONLY, inherit_settings={args.inherit_settings}")

        t0 = time.monotonic()
        if args.report_dir:
            args.report_dir.mkdir(parents=True, exist_ok=True)
        if args.transport == "acp":
            acp_out = run_via_acp(sandbox, mcp_cfg, prompt, timeout_sec=args.timeout, claude_exe=claude_exe)
            audit = acp_out
            audit["wallSeconds"] = round(time.monotonic() - t0, 2)
            raw_lines = [json.dumps(acp_out, ensure_ascii=False)]
            rc = 0 if acp_out.get("ok") else 1
        else:
            rc, raw_lines, stderr, timed_out = run_via_stream_json(
                claude_exe, sandbox, mcp_cfg_path, prompt,
                model=args.model, effort=args.effort, inherit_settings=args.inherit_settings,
                max_budget=args.max_budget, timeout_sec=args.timeout,
                transcript_file=(args.report_dir / "transcript.jsonl") if args.report_dir else None,
            )
            audit = parse_stream_json(raw_lines)
            audit["exitCode"] = rc
            audit["timedOut"] = timed_out
            audit["wallSeconds"] = round(time.monotonic() - t0, 2)
            audit["stderrPreview"] = stderr[:1000] if stderr else ""
            # Record any candidate files written by Claude inside sandbox
            audit["sandboxFilesCreated"] = [
                {"name": p.name, "bytes": p.stat().st_size}
                for p in sorted(sandbox.iterdir()) if p.name != target_copy.name
            ]

        if args.report_dir:
            args.report_dir.mkdir(parents=True, exist_ok=True)
            (args.report_dir / "transcript.jsonl").write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
            (args.report_dir / "audit.json").write_text(json.dumps(audit, ensure_ascii=False, indent=2), encoding="utf-8")

        print("\n=== AGENT BEHAVIOR & FRICTION AUDIT ===")
        print(json.dumps({
            k: audit.get(k)
            for k in (
                "exitCode", "wallSeconds", "initMcpTools", "totalToolCalls", "failedToolCalls",
                "errorRate", "toolHistogram", "repeatedErrors", "largeResponsesGe20KB",
                "oracleVerified", "oracleBestParity", "sandboxFilesCreated", "resultSummary",
            )
            if k in audit
        }, ensure_ascii=False, indent=2))

        if audit.get("toolTimeline"):
            print("\n=== TOOL CALL TIMELINE ===")
            for c in audit["toolTimeline"]:
                status = "ERR" if c["isError"] else "OK "
                print(f"  #{c['index']:02d} [{status}] {c['tool']} ({c['resultBytes']}B) args={c['argsKeys']}")
                if c["errorPreview"]:
                    print(f"       -> {c['errorPreview']}")

        if audit.get("agentToolFeedback"):
            print("\n=== CLAUDE CODE TOOL_FEEDBACK ===")
            print(audit["agentToolFeedback"])

        return 0 if rc == 0 else rc


if __name__ == "__main__":
    raise SystemExit(main())
