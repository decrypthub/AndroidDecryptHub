"""Regression tests for ADH CLI PC-side VMP analysis & Unicorn emulation commands (2026-12-27)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from adh import cli
from adh.emu_workbench import Arm64EmuWorkbench

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_SO = Path(
    os.environ.get("ADH_VMP_BENCH_SO")
    or os.environ.get("VMP_BENCH_SO")
    or (REPO_ROOT / "vmp-benchmark" / "build" / "libadhvmp_bench.so")
).expanduser()


@pytest.mark.skipif(
    not BENCH_SO.is_file(),
    reason=f"compiled ARM64 VMP benchmark .so not present at {BENCH_SO} (build vmp-benchmark or set ADH_VMP_BENCH_SO)",
)
def test_adh_analyze_binary_and_trace_and_emu_run(tmp_path: Path, capsys):
    rc1 = cli.main(["analyze-binary", str(BENCH_SO), "--json"])
    assert rc1 == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["ok"] is True
    assert len(rep["x30InlineDispatchers"]) >= 1
    assert rep["x30InlineDispatchers"][0]["callSites"][0]["stateCount"] == 4
    assert any(c["sizeBytes"] >= 140000 for c in rep["whiteboxLutCandidates"])

    # Run L2 in Unicorn, emit JSONL trace, then run `adh analyze-trace`
    emu = Arm64EmuWorkbench(BENCH_SO)
    p = emu.alloc_bytes(b"order_id=1000&sku=vmp_0&qty=1")
    d = emu.alloc_cstr("DEV_BENCH_0000")
    o = emu.malloc(64)
    r2 = emu.run_call("vmp_l2_sign", [p, 29, 1798300000, 0x1A2B3C4D, d, o], record_trace=True, record_mem=True, max_trace_rows=10000)
    trace_file = tmp_path / "l2.jsonl"
    trace_file.write_text("\n".join(json.dumps(r) for r in r2["traceRows"]) + "\n", encoding="utf-8")

    rc2 = cli.main(["analyze-trace", str(trace_file), "--mode", "vmp", "--json"])
    assert rc2 == 0
    tr = json.loads(capsys.readouterr().out)
    assert tr["ok"] is True
    assert any(x["kind"] == "x30-ret-table" for x in tr["likelyVmpDispatchers"])
    assert any(x["spanBytes"] > 65536 for x in tr["lookupTableCandidates"])

    # Verify `adh emu-run` CLI directly on vmp_l3_tamper_status
    rc3 = cli.main(["emu-run", str(BENCH_SO), "vmp_l3_tamper_status", "--json"])
    assert rc3 == 0
    er = json.loads(capsys.readouterr().out)
    assert er["ok"] is True
    assert er["returnX0"] == 0
