"""Regression tests for pre-release audit fixes (2026-12-29)."""
from __future__ import annotations

import json
import struct
import time
from pathlib import Path

import pytest

from decrypthub_vmp_core.aes_scanner import _AES_RCON, _rotword, _subword
from decrypthub_vmp_core.emu_bundle import BundleSegment, EmuBundle
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import vmp_tool_definitions
from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, lift_trace_slice
from decrypthub_vmp_core.tracedb import export_tracedb, merge_tracedbs
from decrypthub_vmp_core.vm_handler_lifter import _lift_vm_handler_body, _vm_expr_fmt


def _expand_aes128_schedule(key16: bytes) -> bytes:
    w = [struct.unpack(">I", key16[i * 4:(i + 1) * 4])[0] for i in range(4)]
    for i in range(4, 44):
        temp = w[i - 1]
        if i % 4 == 0:
            temp = _subword(_rotword(temp)) ^ _AES_RCON[i // 4 - 1]
        w.append((w[i - 4] ^ temp) & 0xFFFFFFFF)
    return b"".join(struct.pack(">I", x) for x in w)


def test_b1_pre_free_and_pre_zeroize_aes128_capture():
    """B1: emu_stubs must import scan_buffer_aes128_schedules so free()/memset() capture ephemeral keys."""
    wb = Arm64EmuWorkbench()
    key_free = bytes(range(0x10, 0x20))
    key_zero = bytes(range(0x30, 0x40))
    sched_free = _expand_aes128_schedule(key_free)
    sched_zero = _expand_aes128_schedule(key_zero)

    ptr1 = wb.alloc_bytes(sched_free)
    ptr2 = wb.alloc_bytes(sched_zero)

    # Trigger stub `free(ptr1)` and `memset(ptr2, 0, 176)` directly through Unicorn
    free_va = wb._stub_by_name["free"]
    memset_va = wb._stub_by_name["memset"]
    wb.run_call(free_va, [ptr1], scan_aes_schedules=False)
    wb.run_call(memset_va, [ptr2, 0, len(sched_zero)], scan_aes_schedules=False)

    by_key = {item["keyHex"]: item["source"] for item in wb.aes_schedules_captured}
    assert by_key.get(key_free.hex()) == "pre-free-scan"
    assert by_key.get(key_zero.hex()) == "pre-zeroize-scan"


def test_h6_unmapped_write_recorded_as_write():
    """H6a: _on_mem_unmapped must compare against UC_MEM_WRITE_UNMAPPED, not UC_HOOK_MEM_WRITE_UNMAPPED."""
    pages: dict[int, bytes] = {0x0000_0002_0000_0000: b"\x00" * 0x1000}
    wb = Arm64EmuWorkbench(page_fetcher=lambda va, sz: pages.get(va))
    code_va = 0x0000_0001_0000_0000
    wb.uc.mem_map(code_va, 0x1000)
    # str x0, [x1]; ret
    wb.uc.mem_write(code_va, struct.pack("<II", 0xF9000020, 0xD65F03C0))
    res = wb.run_call(code_va, [0x11223344, 0x0000_0002_0000_0000], scan_aes_schedules=False)
    assert res["completed"] is True
    assert wb.lazy_pages_fetched, "expected lazy page fetch on unmapped write"
    assert wb.lazy_pages_fetched[0]["op"] == "write"


def test_h5_vm_handler_lifter_no_exponential_blowup():
    """H5: Alternating ARX/Feistel handler (18 rounds = 36 insns) must finish fast with no DAG blowup."""
    body: list[str] = []
    for i in range(18):
        addr_a = 0x1000 + i * 8
        addr_b = addr_a + 4
        body.append(f"0x{addr_a:x}: add x0, x0, x1")
        body.append(f"0x{addr_b:x}: eor x1, x1, x0")
    t0 = time.perf_counter()
    res = _lift_vm_handler_body(
        body,
        vpc_reg="x23",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=4,
        vrf_base_reg="x22",
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5, f"handler lifting blew up: {elapsed:.3f}s"
    assert res["liftedSemantics"] is not None


def test_ssa_expr_sdiv_w32_zero_extend_and_bad_imm():
    """Medium: sdiv folds signed, wN zero-extends 32-bit results, bad immediates never crash, asr renders valid C."""
    q = _bin_e("sdiv", _const_e(-2), _const_e(2), [0])
    assert q == _const_e(-1)
    assert ">>" in _vm_expr_fmt(("bin", "asr", ("sym", "a"), ("const", 3)))

    rows = [
        {"seq": 0, "addr": "0x1000", "text": "mov w0, #0xffffffff"},
        {"seq": 1, "addr": "0x1004", "text": "add w0, w0, #1"},
    ]
    lifted = lift_trace_slice(rows, register="x0")
    assert lifted["finalExpr"] == "0"

    bad_rows = [
        {"seq": 0, "addr": "0x1000", "text": "mov x0, #1.0"},
    ]
    lifted_bad = lift_trace_slice(bad_rows, register="x0")
    assert lifted_bad["target"] == "x0"


def test_emu_bundle_rejects_path_traversal(tmp_path: Path):
    """Medium: EmuBundle.read_segment_bytes must block ../ escape outside bundle root."""
    secret = tmp_path / "secret.bin"
    secret.write_bytes(b"SECRET")
    bdir = tmp_path / "bundle"
    bdir.mkdir()
    bundle = EmuBundle(root=bdir, platform="android", arch="arm64", image_path=None, image_base=0x1_0000_0000)
    with pytest.raises(ValueError, match="escapes bundle root"):
        bundle.read_segment_bytes(BundleSegment(va=0x2000, size=6, file="../secret.bin"))


def test_tracedb_merge_preserves_weight_and_rebased_flag(tmp_path: Path):
    """Medium: merge_tracedbs must preserve 7th-column weight on re-merge and record rebased flag."""
    rows1 = [
        {"seq": i, "from": "0x101000", "to": f"0x10200{(i % 3) * 4:x}"}
        for i in range(12)
    ]
    d1 = tmp_path / "db1"
    d2 = tmp_path / "db2"
    m1 = tmp_path / "merged1"
    m2 = tmp_path / "merged2"
    export_tracedb(rows1, d1, module_base=0x100000, module_end=0x200000)
    export_tracedb(rows1, d2, module_base=0x100000, module_end=0x200000)
    r1 = merge_tracedbs([d1, d2], m1)
    assert r1["rebased"] is True
    assert r1["topDispatchers"][0]["hits"] == 24
    # Re-merging an already-merged TraceDB must preserve total weight (24 + 12 = 36, not 3 + 12 = 15)
    r2 = merge_tracedbs([m1, d1], m2)
    assert r2["topDispatchers"][0]["hits"] == 36


def test_mcp_tool_schemas_session_and_readonly_hint():
    defs = {d["name"]: d for d in vmp_tool_definitions(platform="android")}
    assert "session" in defs["vmp_emu_run"]["inputSchema"]["properties"]
    assert defs["vmp_analyze_trace"]["annotations"]["readOnlyHint"] is False


def test_run_android_device_e2e_imports_os():
    src = (Path(__file__).resolve().parents[2] / "vmp-benchmark" / "tools" / "run_android_device_e2e.py").read_text(encoding="utf-8")
    assert "\nimport os\n" in src
