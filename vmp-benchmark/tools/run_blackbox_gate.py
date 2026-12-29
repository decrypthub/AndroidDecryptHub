#!/usr/bin/env python3
"""Layer-5 Black-Box VMP Benchmark Gate (M5).

Drives ONLY the stripped ARM64 binary (`libadhvmp_bench_stripped.so`) exclusively through the
unified `vmp_*` MCP tool surface (`dispatch_vmp_tool`) shared by ADH & IDH:
  1. vmp_analyze_binary  (static x30 devirt, 151KB white-box LUT, br xN, svc #0, ARMv8 crypto,
                          multi-program clustering, SQLite BinaryIndexCache hit)
  2. vmp_emu_run         (L3 full execution + trace + mem + 2 live AES-128 schedules + L4 128KB)
  3. vmp_analyze_trace   (logical vmStream folding of ~86k insns -> compact VM handler stream)
  4. vmp_emu_dispatch    (dynamic br xN dispatcher histogram)
  5. vmp_emu_diff        (behavioral diff detecting L3 silent anti-tamper poison & input delta)
  6. vmp_probe_crypto    (differential avalanche probe + key schedule capture)
  7. vmp_verify_oracle   (100/100 parity x 3 levels = 300/300 random vectors on stripped binary!)
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADH_CLI_SRC = ROOT.parent / "cli" / "src"
sys.path.insert(0, str(ADH_CLI_SRC))
sys.path.insert(0, str(ROOT / "tools"))

from decrypthub_vmp_core.mcp_tools import dispatch_vmp_tool
import vmp_cc


def main() -> int:
    t0 = time.monotonic()
    stripped = ROOT / "build" / "libadhvmp_bench_stripped.so"
    if not stripped.exists():
        raise FileNotFoundError(f"Missing stripped binary: {stripped} (run build.sh first)")

    print(f"=== LAYER-5 BLACK-BOX VMP GATE ({stripped.name}, {stripped.stat().st_size} bytes) ===")

    # 1. Static binary analysis + SQLite cache check + multi-program clustering
    st1 = dispatch_vmp_tool("vmp_analyze_binary", {"path": str(stripped), "use_cache": True})
    assert st1["ok"] is True
    assert len(st1["x30InlineDispatchers"]) >= 1
    assert st1["x30InlineDispatchers"][0]["callSites"][0]["stateCount"] == 4
    assert len(st1["indirectBranches"]) >= 1
    assert st1["whiteboxLutCandidates"][0]["sizeBytes"] >= 140000
    assert {s["syscallNr"] for s in st1["directSyscalls"]} >= {56, 63, 57}
    assert len(st1["armv8CryptoPages"]) >= 1

    st2 = dispatch_vmp_tool("vmp_analyze_binary", {"path": str(stripped), "use_cache": True})
    assert st2.get("fromCache") is True, f"Expected BinaryIndexCache SQLite hit on 2nd call: {st2.get('fromCache')}"

    st_mp = dispatch_vmp_tool(
        "vmp_analyze_binary",
        {"path": str(stripped), "use_cache": False, "cluster_interpreter": "vmp_l2_multiprog_interp"},
    )
    assert st_mp["interpreterClusters"]["uniqueProgramGroups"] >= 3
    print("  [1/7 PASS] vmp_analyze_binary: x30(4 states), 151KB WB LUT, br xN, svc 56/63/57, ARMv8 crypto, 3-prog clusters, SQLite fromCache=True")

    with tempfile.TemporaryDirectory(prefix="adh_layer5_gate_") as td:
        trace_path = Path(td) / "l3_trace.jsonl"
        payload_hex = b"order_id=1000&sku=vmp_0&qty=1".hex()
        l3_args = [
            {"type": "bytes", "hex": payload_hex},
            29,
            1798300000,
            0x1A2B3C4D,
            {"type": "cstr", "value": "DEV_BENCH_0000"},
            {"type": "outbuf", "size": 32},
        ]

        # 2. vmp_emu_run with trace + mem + live AES-128 schedule extraction
        run_res = dispatch_vmp_tool(
            "vmp_emu_run",
            {
                "binary": str(stripped),
                "symbol": "vmp_l3_sign",
                "args": l3_args,
                "record_trace": True,
                "record_mem": True,
                "max_trace_rows": 262144,
                "trace_out": str(trace_path),
            },
        )
        assert run_res["ok"] is True and run_res["completed"] is True and run_res["returnX0"] == 32
        got_l3 = run_res["outbufs"][0]["hex"]
        exp_l3 = vmp_cc.compute_l3(b"order_id=1000&sku=vmp_0&qty=1", 1798300000, 0x1A2B3C4D, b"DEV_BENCH_0000").hex()
        assert got_l3 == exp_l3, f"L3 stripped emu mismatch: {got_l3} != {exp_l3}"
        keys = {k["keyHex"] for k in run_res["aesSchedules"]}
        assert vmp_cc.L3_STREAM_KEY.hex() in keys and vmp_cc.L3_VM_MIX_KEY.hex() in keys
        assert trace_path.exists() and run_res["traceRowCount"] > 50000
        print(f"  [2/7 PASS] vmp_emu_run: completed=True, L3 sig exact, 2 live AES-128 keys captured, {run_res['traceRowCount']} trace rows written")

        # 3. vmp_analyze_trace (logical vmStream folding)
        tr_res = dispatch_vmp_tool("vmp_analyze_trace", {"path": str(trace_path), "mode": "vmp"})
        assert tr_res["ok"] is True
        vm_stream = tr_res.get("vmStream") or []
        total_disp = sum(int(s.get("repeatCount", s.get("repeat", 1))) for s in vm_stream)
        assert total_disp >= 50, f"Expected >=50 VM dispatch hits in vmStream: {vm_stream[:5]}"
        assert 10 <= len(vm_stream) <= 200, f"Unexpected folded vmStream step count: {len(vm_stream)}"
        print(f"  [3/7 PASS] vmp_analyze_trace: folded {run_res['traceRowCount']} insns -> {total_disp} dispatch hits / {len(vm_stream)} logical VM steps")

        # 4. vmp_emu_dispatch (using the br xN VA discovered statically in Step 1!)
        br0 = st1["indirectBranches"][0]
        disp_res = dispatch_vmp_tool(
            "vmp_emu_dispatch",
            {
                "binary": str(stripped),
                "symbol": "vmp_l3_sign",
                "args": l3_args,
                "dispatch_pc": br0["va"],
                "target_reg": br0["reg"],
            },
        )
        assert disp_res["ok"] is True
        assert disp_res["totalDispatchHits"] >= 50, f"Expected >=50 observed br hits: {disp_res}"
        assert disp_res["uniqueHandlers"] >= 6, f"Expected >=6 unique VM handlers: {disp_res}"
        print(f"  [4/7 PASS] vmp_emu_dispatch: {disp_res['totalDispatchHits']} hits at {disp_res['dispatchPc']} across {disp_res['uniqueHandlers']} unique VM handlers")

        # 5. vmp_emu_diff (input differential + silent tamper poison detection)
        l3_args_b = list(l3_args)
        l3_args_b[0] = {"type": "bytes", "hex": b"order_id=1001&sku=vmp_0&qty=1".hex()}
        diff_res = dispatch_vmp_tool(
            "vmp_emu_diff",
            {"binary": str(stripped), "symbol": "vmp_l3_sign", "args_a": l3_args, "args_b": l3_args_b, "out_arg_index": 5},
        )
        assert diff_res["ok"] is True and diff_res["outputByteDiffCount"] > 16
        # Also verify silent anti-tamper poison via tracer_pid=4242 through MCP
        poison_res = dispatch_vmp_tool(
            "vmp_emu_run",
            {"binary": str(stripped), "symbol": "vmp_l3_sign", "args": l3_args, "tracer_pid": 4242},
        )
        assert poison_res["ok"] is True and poison_res["returnX0"] == 32
        assert poison_res["outbufs"][0]["hex"] != got_l3
        assert poison_res["outbufs"][0]["hex"] == vmp_cc.compute_l3(
            b"order_id=1000&sku=vmp_0&qty=1", 1798300000, 0x1A2B3C4D, b"DEV_BENCH_0000", poison=0xDEADBEEF
        ).hex()
        print(f"  [5/7 PASS] vmp_emu_diff + silent tamper: {diff_res['outputByteDiffCount']}/32 bytes changed; TracerPid=4242 silent poison confirmed")

        # 6. vmp_probe_crypto (differential avalanche matrix + live schedules)
        probe_res = dispatch_vmp_tool(
            "vmp_probe_crypto",
            {"binary": str(stripped), "symbol": "vmp_l3_sign", "payload_hex": payload_hex, "max_probe_bytes": 6},
        )
        assert probe_res["ok"] is True
        assert probe_res["avgOutputByteSpread"] >= 0.85, f"Unexpected low avalanche: {probe_res}"
        assert len(probe_res["aesSchedules"]) >= 2
        print(f"  [6/7 PASS] vmp_probe_crypto: avgOutputByteSpread={probe_res['avgOutputByteSpread']}, class={probe_res['classification']}, keys={len(probe_res['aesSchedules'])}")

        # 7. vmp_verify_oracle: 100/100 random vectors across L1, L2, L3 = 300/300 parity + L4 128KB
        total_vecs = 0
        for sym, fn_name in [
            ("vmp_l1_sign", "compute_l1"),
            ("vmp_l2_sign", "compute_l2"),
            ("vmp_l3_sign", "compute_l3"),
        ]:
            ov = dispatch_vmp_tool(
                "vmp_verify_oracle",
                {
                    "binary": str(stripped),
                    "symbol": sym,
                    "candidate_script": str(ROOT / "tools" / "vmp_cc.py"),
                    "candidate_func": fn_name,
                    "count": 100,
                    "seed": 20261227,
                },
            )
            assert ov["ok"] is True and ov["parityRate"] == 1.0 and ov["passed"] == 100, f"Oracle failed for {sym}: {ov}"
            total_vecs += ov["passed"]

        # Plus L4 128 KiB chained verification through vmp_emu_run MCP tool
        exp_tok = vmp_cc.compute_l4_register(b"BENCH_SEED")
        big_payload = bytes(((i * 31 + 7) & 0xFF) for i in range(131072))
        l4_res = dispatch_vmp_tool(
            "vmp_emu_run",
            {
                "binary": str(stripped),
                "symbol": "vmp_l4_sign",
                "args": [
                    {"type": "bytes", "hex": big_payload.hex()},
                    len(big_payload),
                    1798300123,
                    0xCAFE1234,
                    {"type": "cstr", "value": "DEV_BIG_128K"},
                    {"type": "bytes", "hex": exp_tok.hex()},
                    0,
                    0,
                    {"type": "outbuf", "size": 32},
                ],
            },
        )
        assert l4_res["ok"] is True and l4_res["completed"] is True and l4_res["returnX0"] == 32
        exp_l4 = vmp_cc.compute_l4(big_payload, 1798300123, 0xCAFE1234, b"DEV_BIG_128K", exp_tok, b"DEFAULT_L4_SALT").hex()
        assert l4_res["outbufs"][0]["hex"] == exp_l4
        print(f"  [7/7 PASS] vmp_verify_oracle: {total_vecs}/300 random vectors (L1/L2/L3 100/100 each) + L4 131,072B EXACT MATCH!")

    elapsed = time.monotonic() - t0
    print(f"\nALL 7/7 LAYER-5 BLACK-BOX VMP GATES PASSED ON STRIPPED BINARY in {elapsed:.1f}s!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
