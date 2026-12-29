"""Cross-language Golden Contract Parity Gate between Host TypeScript (`daemon/src/`)
and shared Python (`vmp_core/`).

Executes identical adversarial trace fixtures through Node 24 (`vmp_trace_analyzer.ts` +
`tracedb_exporter.ts`) and Python (`slice_trace_rows`, `diff_trace_rows`, `analyze_vmp_rows`,
`export_tracedb`) and asserts 1:1 semantic parity so the zero-Python Host Daemon and the
Capstone/Unicorn CLI engine can never drift out of sync.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from decrypthub_vmp_core.trace_analysis import (
    analyze_vmp_rows,
    diff_trace_rows,
    export_tracedb,
    slice_trace_rows,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DAEMON_DIR = REPO_ROOT / "daemon"


def _has_node() -> bool:
    return shutil.which("node") is not None and (DAEMON_DIR / "src" / "vmp_trace_analyzer.ts").is_file()


def _mk_regs(overrides: dict[int, str]) -> list[str]:
    regs = ["0x0"] * 31
    for idx, val in overrides.items():
        regs[idx] = val
    return regs


@pytest.mark.skipif(not _has_node(), reason="Node 24 or daemon/src not available")
def test_ts_and_python_trace_engines_match_on_all_5_golden_contracts(tmp_path: Path) -> None:
    # 1. Memory-hop backward taint slice (`str -> ldr` + stepped-into `bl` + stack-canary `mrs`)
    case1_slice = [
        {"seq": 0, "addr": "0x1000", "text": "mov x1, #0x41"},
        {"seq": 1, "addr": "0x1004", "text": "bl #0x2000"},
        {"seq": 2, "addr": "0x2000", "text": "eor x0, x1, #0x1a"},
        {"seq": 3, "addr": "0x2004", "text": "str x0, [x27, #0]", "mem": [{"op": "w", "addr": "0x70001000", "size": 8, "val": "0x5b"}]},
        {"seq": 4, "addr": "0x2008", "text": "ldr x2, [x27, #0]", "mem": [{"op": "r", "addr": "0x70001000", "size": 8, "val": "0x5b"}]},
        {"seq": 5, "addr": "0x200c", "text": "add x3, x2, #0x5"},
        {"seq": 6, "addr": "0x2010", "text": "ret"},
        {"seq": 7, "addr": "0x1008", "text": "mrs x8, tpidr_el0"},
        {"seq": 8, "addr": "0x100c", "text": "ret"},
    ]

    # 2. Sparse `onlyAtPcs + recordRegs` VMP checkpoint trace
    handlers = ["0x5000", "0x5100", "0x5200", "0x5300"]
    case2_only_at_pcs = [
        {"seq": i * 12, "addr": "0x4000", "text": "br x13", "sp": "0x7ff000", "regs": _mk_regs({13: handlers[i % 4]})}
        for i in range(16)
    ]

    # 3. Full + recordRegs trace with multi-caller helper `ret` (including `cbz` branch to `ret` + stack `ldr x30, [sp]`)
    case3_helper_ret: list[dict[str, Any]] = []
    seq_c = 0
    for round_i in range(3):
        for cs in (0x1000, 0x1020, 0x1040, 0x1060):
            ret_site = hex(cs + 4)
            rg = _mk_regs({30: ret_site})
            case3_helper_ret.append({"seq": seq_c, "addr": hex(cs), "text": "bl #0x2000", "regs": rg}); seq_c += 1
            case3_helper_ret.append({"seq": seq_c, "addr": "0x2000", "text": "cbz x0, #0x200c", "regs": rg}); seq_c += 1
            if round_i % 2 == 0:
                case3_helper_ret.append({"seq": seq_c, "addr": "0x2004", "text": "eor x0, x0, #0x33", "regs": rg}); seq_c += 1
                case3_helper_ret.append({"seq": seq_c, "addr": "0x2008", "text": "ldr x30, [sp], #0x10", "regs": rg}); seq_c += 1
            case3_helper_ret.append({"seq": seq_c, "addr": "0x200c", "text": "ret", "regs": rg}); seq_c += 1
            case3_helper_ret.append({"seq": seq_c, "addr": ret_site, "text": "add x1, x1, x0", "regs": rg}); seq_c += 1

    # 4. Meituan-style `x30`-relative inline jump-table `ret` dispatcher
    x30_targets = ["0x9100", "0x9200", "0x9300", "0x9400"]
    case4_x30_disp: list[dict[str, Any]] = []
    seq_x = 0
    for i in range(12):
        tgt = x30_targets[i % 4]
        case4_x30_disp.extend([
            {"seq": seq_x, "addr": "0x9000", "text": "ldr w8, [x30, w9, uxtw #2]"},
            {"seq": seq_x + 1, "addr": "0x9004", "text": "add x30, x30, w8, uxtw"},
            {"seq": seq_x + 2, "addr": "0x9008", "text": "ret"},
            {"seq": seq_x + 3, "addr": tgt, "text": "eor x0, x0, x1"},
        ])
        seq_x += 4

    # 5. Edge mode with legacy `0x0 -> entry` pseudo-edge + external library call & return
    case5_edges = [
        {"seq": 0, "from": "0x0", "to": "0x7000104000", "addr": "0x7000104000", "text": ""},
        {"seq": 10, "from": "0x7000104000", "to": "0x7000105000", "addr": "0x7000105000", "text": ""},
        {"seq": 20, "from": "0x7000104000", "to": "0x7000105100", "addr": "0x7000105100", "text": ""},
        {"seq": 30, "from": "0x7000104000", "to": "0x7000105200", "addr": "0x7000105200", "text": ""},
        {"seq": 40, "from": "0x7000105210", "to": "0x7100008000", "addr": "0x7100008000", "text": ""},
        {"seq": 50, "from": "0x7100008020", "to": "0x7000105214", "addr": "0x7000105214", "text": ""},
        {"seq": 60, "from": "0x7000104000", "to": "0x7000105000", "addr": "0x7000105000", "text": ""},
    ]

    # Write JSONL files for TraceDB export comparison
    c2_jsonl = tmp_path / "case2.jsonl"
    c2_jsonl.write_text("\n".join(json.dumps(r) for r in case2_only_at_pcs) + "\n", encoding="utf-8")
    c5_jsonl = tmp_path / "case5.jsonl"
    c5_jsonl.write_text("\n".join(json.dumps(r) for r in case5_edges) + "\n", encoding="utf-8")

    payload_file = tmp_path / "golden_payload.json"
    payload_file.write_text(
        json.dumps({
            "case1": case1_slice,
            "case2": case2_only_at_pcs,
            "case3": case3_helper_ret,
            "case4": case4_x30_disp,
            "case5": case5_edges,
            "c2Jsonl": str(c2_jsonl),
            "c5Jsonl": str(c5_jsonl),
            "tsDb2": str(tmp_path / "ts_db2"),
            "tsDb5": str(tmp_path / "ts_db5"),
        }),
        encoding="utf-8",
    )

    ts_runner = f"""
import {{ readFileSync }} from 'node:fs';
import {{ sliceTraceRows, diffTraceRows, analyzeVmpRows }} from './src/vmp_trace_analyzer.ts';
import {{ exportPersistedTraceDb }} from './src/tracedb_exporter.ts';

const data = JSON.parse(readFileSync({json.dumps(str(payload_file))}, 'utf8'));
const s1 = sliceTraceRows(data.case1, {{ register: 'x3' }});
const d1 = diffTraceRows(data.case1, data.case1.map((r, i) => i === 2 ? {{ ...r, addr: '0x2999' }} : r));
const v2 = analyzeVmpRows(data.case2);
const v3 = analyzeVmpRows(data.case3);
const v4 = analyzeVmpRows(data.case4);
const v5 = analyzeVmpRows(data.case5);
const db2 = await exportPersistedTraceDb({{
  id: '00000000-0000-4000-8000-000000000002',
  jsonlPath: data.c2Jsonl,
  targetDir: data.tsDb2,
  meta: {{ mode: 'full', complete: true, recorded: data.case2.length }},
  modBase: 0x1000n,
  modEnd: 0x9000n,
  maxScan: 100000,
}});
const db5 = await exportPersistedTraceDb({{
  id: '00000000-0000-4000-8000-000000000005',
  jsonlPath: data.c5Jsonl,
  targetDir: data.tsDb5,
  meta: {{ mode: 'edge', complete: true, recorded: data.case5.length }},
  modBase: 0x7000000000n,
  modEnd: 0x7000200000n,
  maxScan: 100000,
}});
console.log(JSON.stringify({{ s1, d1, v2, v3, v4, v5, db2, db5 }}));
"""
    proc = subprocess.run(
        ["node", "--input-type=module"],
        input=ts_runner,
        cwd=str(DAEMON_DIR),
        capture_output=True,
        text=True,
        check=True,
    )
    ts_out = json.loads(proc.stdout.strip().splitlines()[-1])

    # Run Python vmp_core on the exact same 5 fixtures
    py_s1 = slice_trace_rows(case1_slice, register="x3")
    py_d1 = diff_trace_rows(case1_slice, [{**r, "addr": "0x2999"} if i == 2 else r for i, r in enumerate(case1_slice)])
    py_v2 = analyze_vmp_rows(case2_only_at_pcs)
    py_v3 = analyze_vmp_rows(case3_helper_ret)
    py_v4 = analyze_vmp_rows(case4_x30_disp)
    py_v5 = analyze_vmp_rows(case5_edges)
    py_db2 = export_tracedb(c2_jsonl, tmp_path / "py_db2", module_base="0x1000", module_end="0x9000")
    py_db5 = export_tracedb(c5_jsonl, tmp_path / "py_db5", module_base="0x7000000000", module_end="0x7000200000")

    # Assert 1:1 parity across all 5 Golden Contracts!
    assert [r["seq"] for r in ts_out["s1"]["selected"]] == [r["seq"] for r in py_s1["selected"]] == [0, 2, 3, 4, 5]
    assert ts_out["s1"]["memoryHops"] == py_s1["memoryHops"] == 2
    assert ts_out["s1"]["complete"] is py_s1["complete"] is True
    assert ts_out["d1"]["firstPcDivergence"]["index"] == py_d1["firstPcDivergence"]["index"] == 2

    def _disp_sig(v: dict[str, Any]) -> list[tuple[str, int, int]]:
        return [(d["pc"], d["hits"], d["uniqueTargets"]) for d in v["likelyVmpDispatchers"]]

    assert _disp_sig(ts_out["v2"]) == _disp_sig(py_v2) == [("0x4000", 16, 4)]
    assert _disp_sig(ts_out["v3"]) == _disp_sig(py_v3) == []
    assert _disp_sig(ts_out["v4"]) == _disp_sig(py_v4) == [("0x9008", 12, 4)]
    assert _disp_sig(ts_out["v5"]) == _disp_sig(py_v5) == [("0x7000104000", 4, 3)]

    assert ts_out["db2"]["edgeCount"] == py_db2["edgeCount"] == 16
    ts_flow2 = (tmp_path / "ts_db2" / "flow.row").read_text(encoding="utf-8").strip().splitlines()
    py_flow2 = (tmp_path / "py_db2" / "flow.row").read_text(encoding="utf-8").strip().splitlines()
    assert ts_flow2 == py_flow2

    assert ts_out["db5"]["edgeCount"] == py_db5["edgeCount"] == 6
    assert ts_out["db5"]["callEvents"] == py_db5["callEvents"] == 2
    ts_flow5 = (tmp_path / "ts_db5" / "flow.row").read_text(encoding="utf-8").strip().splitlines()
    py_flow5 = (tmp_path / "py_db5" / "flow.row").read_text(encoding="utf-8").strip().splitlines()
    assert ts_flow5 == py_flow5
