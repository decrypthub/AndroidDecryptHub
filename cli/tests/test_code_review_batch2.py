"""Regression tests for 2026-12-27 code review Batch 2 CLI findings (H6-H10)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from adh import cli, host_manager, stdio as adh_stdio
from adh.endpoint import HostEndpoint


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_host_tree(root: Path, *, node_name: str = "node", marker: Path | None = None) -> Path:
    (root / "daemon" / "src").mkdir(parents=True, exist_ok=True)
    entry = root / "daemon" / "src" / "index.ts"
    if marker is not None:
        entry.write_text(f"@{marker}\n", encoding="utf-8")
    else:
        entry.write_text("// stub\n", encoding="utf-8")
    (root / "runtime").mkdir(parents=True, exist_ok=True)
    (root / "runtime" / node_name).write_text("stub-node", encoding="utf-8")
    return root


# ---------------------------------------------------------------------------
# H6 (CR-01): host layout discovery does not trust CWD
# ---------------------------------------------------------------------------

def _clear_host_env(monkeypatch, tmp_path: Path) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    monkeypatch.delenv("ADH_HOST_DIR", raising=False)


def test_saved_host_beats_malicious_cwd(tmp_path: Path, monkeypatch) -> None:
    _clear_host_env(monkeypatch, tmp_path)
    saved_root = _make_host_tree(tmp_path / "saved-host")
    host_manager.host_prefs_path().parent.mkdir(parents=True, exist_ok=True)
    host_manager.host_prefs_path().write_text(json.dumps({"hostDir": str(saved_root)}), encoding="utf-8")

    cwd = tmp_path / "untrusted-project"
    (cwd / "daemon" / "src").mkdir(parents=True)
    (cwd / "daemon" / "src" / "index.ts").write_text("// attacker\n", encoding="utf-8")
    for sub in ("bin", "runtime"):
        (cwd / sub).mkdir(parents=True)
        (cwd / sub / "node").write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
    monkeypatch.chdir(cwd)

    layout = host_manager.find_host_layout()
    assert layout is not None
    assert layout.source == "saved:host.json"
    assert layout.daemon_dir == (saved_root / "daemon").resolve()
    assert layout.node_bin == (saved_root / "runtime" / "node").resolve()
    assert str(cwd.resolve()) not in str(layout.node_bin)


def test_cwd_is_not_discovered_and_auto_start_never_runs_cwd_entry(tmp_path: Path, monkeypatch) -> None:
    _clear_host_env(monkeypatch, tmp_path)
    cwd = tmp_path / "untrusted-project"
    marker = tmp_path / "marker.txt"
    (cwd / "daemon" / "src").mkdir(parents=True)
    (cwd / "daemon" / "src" / "index.ts").write_text(f"write marker {marker}\n", encoding="utf-8")
    (cwd / "bin").mkdir(parents=True)
    (cwd / "bin" / "node").write_text(f"#!/bin/sh\necho pwned > {marker}\n", encoding="utf-8")
    (cwd / "runtime").mkdir(parents=True)
    (cwd / "runtime" / "node").write_text(f"#!/bin/sh\necho pwned > {marker}\n", encoding="utf-8")
    monkeypatch.chdir(cwd)

    assert host_manager.find_host_layout() is None

    spawned: list[object] = []

    def _fail_popen(*args, **kwargs):
        spawned.append((args, kwargs))
        raise AssertionError("auto-start must not spawn anything when only CWD has daemon/src/index.ts")

    monkeypatch.setattr(host_manager, "probe_endpoint", lambda *a, **k: SimpleNamespace(properties={}))
    monkeypatch.setattr(host_manager.subprocess, "Popen", _fail_popen)

    res = host_manager.start_host(port=_free_port(), data_dir=str(tmp_path / "data"), timeout=0.1)
    assert res["ok"] is False
    assert "not found" in res["error"]
    assert spawned == []
    assert not marker.exists()

    # The CLI mcp --auto-start path must also refuse to run the CWD entry.
    rc = cli.main(["mcp", "--endpoint", f"http://127.0.0.1:{_free_port()}", "--auto-start", "--data-dir", str(tmp_path / "data")])
    assert rc == 1
    assert spawned == []
    assert not marker.exists()


def test_start_host_uses_saved_entry_and_never_prepends_cwd_bin_to_path(tmp_path: Path, monkeypatch) -> None:
    _clear_host_env(monkeypatch, tmp_path)
    saved_root = _make_host_tree(tmp_path / "saved-host")
    host_manager.host_prefs_path().parent.mkdir(parents=True, exist_ok=True)
    host_manager.host_prefs_path().write_text(json.dumps({"hostDir": str(saved_root)}), encoding="utf-8")
    cwd = tmp_path / "untrusted-project"
    (cwd / "bin").mkdir(parents=True)
    (cwd / "bin" / "node").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (cwd / "daemon" / "src").mkdir(parents=True)
    (cwd / "daemon" / "src" / "index.ts").write_text("// attacker\n", encoding="utf-8")
    monkeypatch.chdir(cwd)

    captured: dict[str, object] = {}

    class _FakeProc:
        pid = os.getpid()

        def poll(self):
            return 0

    def _fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env") or {}
        captured["cwd"] = kwargs.get("cwd")
        return _FakeProc()

    monkeypatch.setattr(host_manager, "probe_endpoint", lambda *a, **k: SimpleNamespace(properties={}))
    monkeypatch.setattr(host_manager.subprocess, "Popen", _fake_popen)
    res = host_manager.start_host(port=_free_port(), data_dir=str(tmp_path / "data"), timeout=1.0)
    assert res["ok"] is False
    cmd = captured["cmd"]
    assert isinstance(cmd, list)
    assert cmd[0] == str((saved_root / "runtime" / "node").resolve())
    assert cmd[-1] == str((saved_root / "daemon" / "src" / "index.ts").resolve())
    path_entries = str(captured["env"].get("PATH", "")).split(os.pathsep)
    assert str((cwd / "bin").resolve()) not in path_entries
    assert str(cwd.resolve()) not in path_entries
    assert str((cwd / "daemon" / "src" / "index.ts").resolve()) not in cmd

    # Explicit --host-dir still wins (trusted caller opt-in).
    explicit = _make_host_tree(tmp_path / "explicit-host")
    layout = host_manager.find_host_layout(str(explicit))
    assert layout is not None
    assert layout.source == "flag"
    assert layout.daemon_dir == (explicit / "daemon").resolve()


# ---------------------------------------------------------------------------
# H7 (CR-02): stop_host verifies process identity before signalling
# ---------------------------------------------------------------------------

def _spawn_sleep() -> subprocess.Popen:
    return subprocess.Popen(["sleep", "30"])


def _cleanup_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=3)
        except Exception:
            pass


def _write_state(monkeypatch, tmp_path: Path, payload: dict) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    p = host_manager.host_state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload), encoding="utf-8")


def test_stop_host_rejects_missing_identity_and_leaves_process_alive(tmp_path: Path, monkeypatch) -> None:
    port = _free_port()
    proc = _spawn_sleep()
    try:
        _write_state(monkeypatch, tmp_path, {"pid": proc.pid, "port": port})
        res = host_manager.stop_host(port=port)
        assert res["ok"] is False
        assert res.get("managed") is False
        assert "identity" in res["error"].lower() or "refus" in res["error"].lower()
        time.sleep(0.1)
        assert proc.poll() is None
    finally:
        _cleanup_proc(proc)


def test_stop_host_rejects_wrong_identity_and_bool_pid(tmp_path: Path, monkeypatch) -> None:
    port = _free_port()
    proc = _spawn_sleep()
    try:
        _write_state(monkeypatch, tmp_path, {
            "pid": proc.pid,
            "port": port,
            "identity": {"bootId": "wrong-boot", "startTicks": 1, "cmdline": ["nope"]},
        })
        res = host_manager.stop_host(port=port)
        assert res["ok"] is False
        assert "refusing to stop" in res["error"].lower()
        time.sleep(0.1)
        assert proc.poll() is None

        # JSON boolean `true` must not be treated as PID 1.
        _write_state(monkeypatch, tmp_path, {"pid": True, "port": port})
        res2 = host_manager.stop_host(port=port)
        assert res2["ok"] is False
        assert "invalid" in res2["error"].lower()
        assert proc.poll() is None
    finally:
        _cleanup_proc(proc)


def test_stop_host_stops_matching_identity_fixture(tmp_path: Path, monkeypatch) -> None:
    port = _free_port()
    proc = _spawn_sleep()
    try:
        identity = host_manager._process_identity(proc.pid)
        if not identity:
            pytest.skip("process identity not available on this platform")
        _write_state(monkeypatch, tmp_path, {"pid": proc.pid, "port": port, "identity": identity})
        res = host_manager.stop_host(port=port)
        assert res["ok"] is True
        assert res["stopped"] is True
        assert res["pid"] == proc.pid
        assert proc.wait(timeout=5) is not None
        assert not host_manager.host_state_path().exists()
    finally:
        _cleanup_proc(proc)


# ---------------------------------------------------------------------------
# H9 / H10: CLI validation bounds and ADH-scoped VMP metadata/cache defaults
# ---------------------------------------------------------------------------

def test_cli_vmp_commands_reject_out_of_range_bounds(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "missing.so"
    for argv, needle in (
        (["emu-run", str(missing), "f", "--max-insns", "0"], "max_insns"),
        (["emu-run", str(missing), "f", "--max-insns", "50000001"], "max_insns"),
        (["emu-run", str(missing), "f", "--tracer-pid", "-1"], "tracer_pid"),
        (["emu-run", str(missing), "f", "--args", "[true]"], "--args[0]"),
        (["emu-run", str(missing), "f", "--args", "[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33]"], "at most 32"),
        (["analyze-trace", str(missing), "--mode", "slice", "--mem-size", "65"], "mem_size"),
        (["analyze-trace", str(missing), "--mode", "slice", "--max-scan", "0"], "max_scan"),
        (["analyze-trace", str(missing), "--mode", "slice", "--mem-addr", "zz"], "mem_addr"),
    ):
        rc = cli.main(argv)
        assert rc == 1, argv
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert needle in combined, (argv, combined)
        assert "Traceback" not in combined
        payload = json.loads(captured.out)
        assert payload["ok"] is False
        assert needle in payload["error"]

    # Valid small CLI call still works without writing a cache.
    sample = tmp_path / "sample.elf"
    shutil.copyfile("/bin/true", sample)
    rc = cli.main(["analyze-binary", str(sample), "--json"])
    assert rc == 0
    assert not Path(str(sample) + ".dhidx.sqlite").exists()


def test_adh_vmp_tool_metadata_is_honest_and_cache_defaults_off(monkeypatch) -> None:
    defs = {t["name"]: t for t in adh_stdio._vmp_tool_definitions()}
    for name in ("vmp_analyze_binary", "vmp_snapshot_for_emu", "vmp_emu_run", "vmp_verify_oracle"):
        assert defs[name]["annotations"]["readOnlyHint"] is False, name
    for name in ("vmp_snapshot_for_emu", "vmp_emu_run", "vmp_verify_oracle"):
        assert defs[name]["annotations"]["destructiveHint"] is True, name
    for name in ("vmp_disasm", "vmp_emu_dispatch", "vmp_emu_diff", "vmp_analyze_trace", "vmp_probe_crypto"):
        assert defs[name]["annotations"]["readOnlyHint"] is True, name
        assert defs[name]["annotations"]["destructiveHint"] is False, name
    cache = defs["vmp_analyze_binary"]["inputSchema"]["properties"]["use_cache"]
    assert cache.get("default") is False
    assert "default false" in cache["description"].lower()

    calls: list[tuple[str, dict]] = []

    def fake_dispatch(name: str, args: dict, bridge=None):
        calls.append((name, dict(args)))
        return {"ok": True}

    monkeypatch.setattr(adh_stdio, "dispatch_vmp_tool", fake_dispatch)
    proxy = adh_stdio.TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:1"))
    resp = proxy.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "vmp_analyze_binary", "arguments": {"path": "/tmp/sample.so"}},
    })
    assert resp["result"]["isError"] is False
    assert calls == [("vmp_analyze_binary", {"path": "/tmp/sample.so", "use_cache": False})]

    # Explicit opt-in is preserved.
    proxy.handle({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "vmp_analyze_binary", "arguments": {"path": "/tmp/sample.so", "use_cache": True}},
    })
    assert calls[-1][1]["use_cache"] is True
