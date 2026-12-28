"""Regression tests for 2026-12-27 code review Batch 2 CLI findings (H6-H10)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from adh import cli, host_manager
from adh.vmp_core import EmuBundle
from adh.vmp_core.emu_bundle import BundleSegment
from adh.vmp_core.emu_workbench import (
    MAX_ARG_BYTES,
    Arm64EmuWorkbench,
    invalid_argument,
)
from adh.vmp_core.mcp_tools import LiveBridge, dispatch_vmp_tool, vmp_tool_definitions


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
# H8 (CR-03): emu_bundle path containment
# ---------------------------------------------------------------------------

def _write_bundle_manifest(bundle: Path, manifest: dict) -> Path:
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (bundle / "regs.json").write_text("{}", encoding="utf-8")
    return bundle


def test_emu_bundle_rejects_absolute_path_segment(tmp_path: Path) -> None:
    bundle = _write_bundle_manifest(tmp_path / "abs-bundle", {
        "schemaVersion": 1,
        "segments": [{"va": "0x1000", "size": 10, "file": "/etc/hostname"}],
    })
    with pytest.raises(ValueError):
        EmuBundle.load(bundle)
    with pytest.raises(ValueError):
        Arm64EmuWorkbench().load_snapshot_bundle(bundle)

    valid_root = tmp_path / "manual"
    valid_root.mkdir()
    bad_seg = BundleSegment(va=0x1000, size=10, file="/etc/hostname")
    bundle_obj = EmuBundle(root=valid_root, segments=[bad_seg])
    with pytest.raises(ValueError):
        bundle_obj.read_segment_bytes(bad_seg)


def test_emu_bundle_rejects_parent_traversal_segment(tmp_path: Path) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"SECRET")
    bundle = _write_bundle_manifest(tmp_path / "trav-bundle", {
        "schemaVersion": 1,
        "segments": [{"va": "0x1000", "size": 6, "file": "../outside.bin"}],
    })
    with pytest.raises(ValueError):
        EmuBundle.load(bundle)
    with pytest.raises(ValueError):
        Arm64EmuWorkbench().load_snapshot_bundle(bundle)


def test_emu_bundle_rejects_symlink_escape_for_segment_lazy_page_and_image(tmp_path: Path) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"SECRETDATA")
    bundle = _write_bundle_manifest(tmp_path / "sym-bundle", {
        "schemaVersion": 1,
        "segments": [{"va": "0x1000", "size": 10, "file": "segments/link.bin"}],
        "imagePath": "image-link.so",
    })
    (bundle / "segments").mkdir()
    (bundle / "segments" / "link.bin").symlink_to(outside)
    (bundle / "image-link.so").symlink_to(outside)
    with pytest.raises(ValueError):
        EmuBundle.load(bundle)

    # Remove image escape and verify segment symlink is still rejected.
    (bundle / "image-link.so").unlink()
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    del manifest["imagePath"]
    (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError):
        EmuBundle.load(bundle)
    with pytest.raises(ValueError):
        Arm64EmuWorkbench().load_snapshot_bundle(bundle)

    # Lazy page symlink escape is rejected at read/list time.
    valid = EmuBundle.create(tmp_path / "lazy-bundle")
    lazy_dir = valid.root / "lazy_pages"
    lazy_dir.mkdir(exist_ok=True)
    page_name = f"page_{0x55550000:016x}.bin"
    (lazy_dir / page_name).symlink_to(outside)
    with pytest.raises(ValueError):
        valid.get_lazy_page(0x55550000)
    with pytest.raises(ValueError):
        valid.list_lazy_pages()


def test_emu_bundle_rejects_bad_schema_version_and_legacy_traversal(tmp_path: Path) -> None:
    for bad_ver in (2, 0, True, "1", None):
        bundle = _write_bundle_manifest(tmp_path / f"schema-{bad_ver}", {
            "schemaVersion": bad_ver,
            "segments": [],
        })
        with pytest.raises(ValueError):
            EmuBundle.load(bundle)

    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"SECRET")
    legacy = _write_bundle_manifest(tmp_path / "legacy", {
        "segments": [{"va": "0x1000", "size": 6, "file": "../outside.bin"}],
    })
    with pytest.raises(ValueError):
        Arm64EmuWorkbench().load_snapshot_bundle(legacy)


def test_emu_bundle_image_path_is_contained_and_external_image_is_copied(tmp_path: Path) -> None:
    bad = _write_bundle_manifest(tmp_path / "bad-image", {
        "schemaVersion": 1,
        "segments": [],
        "imagePath": "/etc/hostname",
    })
    with pytest.raises(ValueError):
        EmuBundle.load(bad)
    bad2 = _write_bundle_manifest(tmp_path / "bad-image2", {
        "schemaVersion": 1,
        "segments": [],
        "imagePath": "../outside.so",
    })
    with pytest.raises(ValueError):
        EmuBundle.load(bad2)

    external = tmp_path / "external.so"
    external.write_bytes(b"\x7fELF-stub")
    good = EmuBundle.create(tmp_path / "good-bundle", image_path=external)
    assert good.image_path == "image/external.so"
    assert (tmp_path / "good-bundle" / "image" / "external.so").read_bytes() == b"\x7fELF-stub"
    loaded = EmuBundle.load(tmp_path / "good-bundle")
    assert loaded.resolve_image_path() == (tmp_path / "good-bundle" / "image" / "external.so").resolve()


def test_emu_bundle_declared_size_mismatch_rejected(tmp_path: Path) -> None:
    img = tmp_path / "img.bin"
    img.write_bytes(b"x")
    bundle = EmuBundle.create(tmp_path / "size-bundle", raw_segments=[{"va": 0x1000, "data": b"abcd"}])
    bundle.segments[0].size = 99
    with pytest.raises(ValueError):
        bundle.read_segment_bytes(bundle.segments[0])


# ---------------------------------------------------------------------------
# H9 (CR-04): VMP parameter bounds validation
# ---------------------------------------------------------------------------

def _call_invalid(tool: str, args: dict, bridge: LiveBridge | None = None) -> None:
    with pytest.raises(ValueError, match="INVALID_ARGUMENT"):
        dispatch_vmp_tool(tool, args, bridge=bridge)


def test_vmp_dispatch_rejects_analyze_binary_and_disasm_bounds() -> None:
    _call_invalid("vmp_analyze_binary", {"path": "missing.so", "use_cache": "yes"})
    _call_invalid("vmp_analyze_binary", {"path": "missing.so", "cluster_interpreter": True})
    _call_invalid("vmp_analyze_binary", {"path": ""})
    _call_invalid("vmp_analyze_binary", {"path": 123})

    for bad in (
        {"count": 0}, {"count": 401}, {"count": True}, {"count": 1.5}, {"count": "10"},
        {"size": 0}, {"size": 4097}, {"limit": 0}, {"limit": 501},
        {"mode": "bogus"}, {"target": ""}, {"filter": 123},
    ):
        args = {"path": "missing.so"}
        args.update(bad)
        _call_invalid("vmp_disasm", args)


def test_vmp_dispatch_rejects_emu_run_bounds_before_file_access() -> None:
    base = {"binary": "definitely-missing.so", "symbol": "f"}
    for bad in (
        {"max_insns": 0}, {"max_insns": -1}, {"max_insns": True}, {"max_insns": 1.5},
        {"max_insns": "10"}, {"max_insns": 50_000_001},
        {"max_trace_rows": 0}, {"max_trace_rows": 1_000_001},
        {"skip_insns": -1}, {"skip_insns": 50_000_001},
        {"record_trace": "yes"}, {"record_mem": 1}, {"lazy_live_fetch": "true"},
        {"tracer_pid": -1}, {"tracer_pid": True}, {"fixed_time_sec": True},
        {"args": [{"type": "outbuf", "size": 0}]},
        {"args": [{"type": "outbuf", "size": 65537}]},
        {"args": [{"type": "outbuf", "size": True}]},
        {"args": [{"type": "bytes", "hex": "00" * (MAX_ARG_BYTES + 1)}]},
        {"args": [{"type": "bytes", "hex": "zz"}]},
        {"args": [{"type": "bytes", "hex": 123}]},
        {"args": [{"type": "cstr", "value": "x" * 65537}]},
        {"args": [{"type": "int", "value": True}]},
        {"args": [True]},
        {"args": [{"type": "bogus"}]},
        {"args": [0, 1, 2, 3, 4, 5, 6, 7, 8]},
        {"args": "not-a-list"},
        {"hook_pcs": [{"pc": "0x1000", "max_hits": 0}]},
        {"hook_pcs": [{"pc": "0x1000", "max_hits": 129}]},
        {"hook_pcs": [{"pc": f"0x{0x1000 + i:x}"} for i in range(9)]},
        {"hook_pcs": [{"pc": "0x1000", "deref": [{"reg": "x0", "size": 4097}]}]},
        {"hook_pcs": "not-a-list"},
        {"jni_callbacks": {"a": object()}},
        {"jni_callbacks": "not-an-object"},
        {"patch_hex": {"target": "0x1000", "hex": "00" * (MAX_ARG_BYTES + 1)}},
        {"patch_hex": {"target": "0x1000", "hex": "zz"}},
        {"trace_out": 123},
    ):
        args = dict(base)
        args.update(bad)
        _call_invalid("vmp_emu_run", args)
    _call_invalid("vmp_emu_run", {"symbol": "f"})


def test_vmp_dispatch_rejects_dispatch_diff_and_trace_bounds(tmp_path: Path) -> None:
    for bad in (
        {"probe_range": 0}, {"probe_range": 257}, {"probe_range": True},
        {"max_insns": 0}, {"max_insns": 20_000_001}, {"max_insns": True},
        {"probe_opcodes": "yes"}, {"opcode_reg": 123},
        {"args": [{"type": "outbuf", "size": 65537}]},
    ):
        args = {"binary": "missing.so", "symbol": "f", "dispatch_pc": "0x1000"}
        args.update(bad)
        _call_invalid("vmp_emu_dispatch", args)
    _call_invalid("vmp_emu_dispatch", {"binary": "missing.so", "symbol": "f", "dispatch_pc": "not-a-va"})

    for bad in (
        {"max_insns": 0}, {"max_insns": 10_000_001}, {"max_insns": True},
        {"out_arg_index": 8}, {"out_arg_index": -1}, {"out_arg_index": True},
        {"args_a": [{"type": "outbuf", "size": 70000}]},
    ):
        args = {"binary": "missing.so", "symbol": "f", "args_a": [], "args_b": []}
        args.update(bad)
        _call_invalid("vmp_emu_diff", args)
    _call_invalid("vmp_emu_diff", {"binary": "missing.so", "symbol": "f", "args_a": []})

    missing = tmp_path / "missing-trace.jsonl"
    for bad in (
        {"mode": "slice", "mem_size": 0}, {"mode": "slice", "mem_size": 65},
        {"mode": "slice", "mem_size": True}, {"mode": "slice", "register": "x0", "max_scan": 0},
        {"mode": "slice", "register": "x0", "max_scan": 131073},
        {"mode": "slice", "register": "x0", "before_seq": -1},
        {"mode": "slice", "register": "x0", "include_address_deps": "yes"},
        {"mode": "slice", "mem_addr": "zz"}, {"mode": "slice", "mem_addr": True},
        {"mode": "vmp", "max_preview": 7}, {"mode": "vmp", "max_preview": 257},
        {"mode": "diff"}, {"mode": "diff", "other_path": 123},
        {"mode": "bogus"},
    ):
        args = {"path": str(missing)}
        args.update(bad)
        _call_invalid("vmp_analyze_trace", args)


def test_vmp_dispatch_rejects_probe_and_oracle_bounds(tmp_path: Path) -> None:
    for bad in (
        {"out_size": 0}, {"out_size": 1025}, {"out_size": 10**9}, {"out_size": True},
        {"max_probe_bytes": 0}, {"max_probe_bytes": 65}, {"max_probe_bytes": True},
        {"payload_hex": "00" * (MAX_ARG_BYTES + 1)}, {"payload_hex": "zz"}, {"payload_hex": True},
        {"ts": True}, {"nonce": True}, {"device_id": 123}, {"device_id": "x" * 65537},
        {"probe_extra_args": "yes"},
    ):
        args = {"binary": "missing.so", "symbol": "f", "payload_hex": "00"}
        args.update(bad)
        _call_invalid("vmp_probe_crypto", args)
    _call_invalid("vmp_probe_crypto", {"binary": "missing.so", "symbol": "f"})

    for bad in (
        {"out_size": 0}, {"out_size": 1025}, {"out_size": True}, {"out_size": 10**9},
        {"count": 0}, {"count": 501}, {"count": True},
        {"seed": True}, {"use_live_oracle": "yes"},
        {"candidate_script": ""}, {"candidate_func": ""}, {"candidate_func": 123},
    ):
        args = {
            "binary": "missing.so",
            "symbol": "f",
            "candidate_script": str(tmp_path / "candidate.py"),
            "candidate_func": "compute",
        }
        args.update(bad)
        _call_invalid("vmp_verify_oracle", args)
    _call_invalid("vmp_verify_oracle", {"binary": "missing.so", "symbol": "f"})


def test_vmp_dispatch_rejects_snapshot_bounds(tmp_path: Path) -> None:
    bridge = LiveBridge(platform="android", read_mem=lambda va, size: None)
    out_dir = tmp_path / "should-not-exist"
    base = {"output_dir": str(out_dir), "regs": {"x0": 0}}
    for bad in (
        {"stack_bytes": 4095}, {"stack_bytes": 262145}, {"stack_bytes": True},
        {"pointer_window_bytes": 4095}, {"pointer_window_bytes": 65537},
        {"extra_ranges": [{"va": "0x1000", "size": 0}]},
        {"extra_ranges": [{"va": "0x1000", "size": 1_048_577}]},
        {"extra_ranges": [{"va": True, "size": 1}]},
        {"extra_ranges": "not-a-list"},
        {"extra_ranges": [{"va": "0x1000", "size": 1}] * 33},
        {"regs": {"x0": True}}, {"regs": {"x0": -1}}, {"regs": "not-an-object"},
        {"regs": {"x0": 1, **{f"x{i}": 0 for i in range(1, 65)}}},
        {"image_base": True}, {"image_path": ""}, {"output_dir": ""},
    ):
        args = dict(base)
        args.update(bad)
        _call_invalid("vmp_snapshot_for_emu", args, bridge=bridge)
    assert not out_dir.exists()


def test_vmp_dispatch_accepts_valid_small_calls(tmp_path: Path) -> None:
    sample = tmp_path / "sample.elf"
    shutil.copyfile("/bin/true", sample)

    # H10: default caching is off (no filesystem write unless explicitly requested).
    res = dispatch_vmp_tool("vmp_analyze_binary", {"path": str(sample)})
    assert res["ok"] is True
    assert res["fromCache"] is False
    cache_file = Path(str(sample) + ".dhidx.sqlite")
    assert not cache_file.exists()

    res_cached = dispatch_vmp_tool("vmp_analyze_binary", {"path": str(sample), "use_cache": True})
    assert res_cached["ok"] is True
    assert res_cached["fromCache"] is False
    assert cache_file.is_file()
    res_hit = dispatch_vmp_tool("vmp_analyze_binary", {"path": str(sample), "use_cache": True})
    assert res_hit["fromCache"] is True

    trace = tmp_path / "tiny.jsonl"
    trace.write_text(json.dumps({"seq": 0, "addr": "0x1000", "text": "ret"}) + "\n", encoding="utf-8")
    tr = dispatch_vmp_tool("vmp_analyze_trace", {"path": str(trace), "mode": "vmp"})
    assert tr["ok"] is True

    # CLI analyze-binary also defaults to no cache write.
    sample2 = tmp_path / "sample2.elf"
    shutil.copyfile("/bin/true", sample2)
    rc = cli.main(["analyze-binary", str(sample2), "--json"])
    assert rc == 0
    assert not Path(str(sample2) + ".dhidx.sqlite").exists()


# ---------------------------------------------------------------------------
# H10 (CR-05): honest read-only/destructive annotations
# ---------------------------------------------------------------------------

def test_vmp_tool_annotations_reflect_writes_and_code_execution() -> None:
    defs = {t["name"]: t for t in vmp_tool_definitions()}

    for name in ("vmp_analyze_binary", "vmp_snapshot_for_emu", "vmp_emu_run", "vmp_verify_oracle"):
        annotations = defs[name]["annotations"]
        assert annotations["readOnlyHint"] is False, name

    for name in ("vmp_verify_oracle", "vmp_emu_run", "vmp_snapshot_for_emu"):
        assert defs[name]["annotations"]["destructiveHint"] is True, name

    for name in ("vmp_disasm", "vmp_emu_dispatch", "vmp_emu_diff", "vmp_analyze_trace", "vmp_probe_crypto"):
        annotations = defs[name]["annotations"]
        assert annotations["readOnlyHint"] is True, name
        assert annotations["destructiveHint"] is False, name

    cache_desc = defs["vmp_analyze_binary"]["inputSchema"]["properties"]["use_cache"]["description"]
    assert "default false" in cache_desc.lower()
