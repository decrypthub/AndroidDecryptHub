"""Million-scale VMP trace, Unicorn edge/dispatcher mode, ExternalBoundary,
automated VMP skeleton profiler, and xdec-compatible TraceDB export tests.

Runs against the real compiled ARM64 VMP benchmark ELF (`libadhvmp_bench.so`, L1-L4)
as well as a synthetic 300,000-row JSONL streaming benchmark.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BENCH_SO = ROOT / "vmp-benchmark" / "build" / "libadhvmp_bench.so"
BENCH_SO_STRIPPED = ROOT / "vmp-benchmark" / "build" / "libadhvmp_bench_stripped.so"
BENCH_TOOLS = ROOT / "vmp-benchmark" / "tools"
if str(BENCH_TOOLS) not in sys.path:
    sys.path.insert(0, str(BENCH_TOOLS))

from decrypthub_vmp_core.binary_vmp import analyze_binary_vmp
from decrypthub_vmp_core.emu_bundle import EmuBundle
from decrypthub_vmp_core.emu_workbench import (
    Arm64EmuWorkbench,
    scan_buffer_aes128_schedules,
    scan_buffer_aes256_schedules,
)
from decrypthub_vmp_core.mcp_tools import dispatch_vmp_tool
from decrypthub_vmp_core.trace_analysis import (
    analyze_vmp_rows,
    export_tracedb,
    lift_trace_slice,
    load_trace_iter,
    profile_vm_architecture,
)


def _has_bench() -> bool:
    return BENCH_SO.is_file()


def _has_stripped_bench() -> bool:
    return BENCH_SO_STRIPPED.is_file()


@pytest.mark.skipif(not _has_bench(), reason="compiled libadhvmp_bench.so not built")
def test_real_l4_128kb_million_insn_edge_trace_and_tracedb(tmp_path: Path) -> None:
    """Real multi-million-instruction ARM64 execution (L4 with 128 KiB payload) in fast edge mode."""
    import vmp_cc

    emu = Arm64EmuWorkbench(BENCH_SO)
    seed_ptr = emu.alloc_bytes(b"BENCH_SEED")
    tok_ptr = emu.malloc(64)
    assert emu.run_call("vmp_l4_register_session", [seed_ptr, 10, tok_ptr])["returnX0"] == 32
    exp_tok = vmp_cc.compute_l4_register(b"BENCH_SEED")
    assert bytes(emu.uc.mem_read(tok_ptr, 32)) == exp_tok

    # 1 MiB payload executes ~53 million real ARM64 instructions through SHA-256 + L3 VMP + L2 WB-AES!
    big_payload = bytes(((i * 31 + 7) & 0xFF) for i in range(1024 * 1024))
    bp_ptr = emu.alloc_bytes(big_payload)
    dev_ptr = emu.alloc_cstr("DEV_BIG_1M")
    out_ptr = emu.malloc(64)

    t0 = time.perf_counter()
    res = emu.run_call(
        "vmp_l4_sign",
        [bp_ptr, len(big_payload), 1798300123, 0xCAFE1234, dev_ptr, tok_ptr, 0, 0, out_ptr],
        max_insns=100_000_000,
        trace_mode="edge",
        max_trace_rows=1_000_000,
        record_boundaries=True,
    )
    elapsed = time.perf_counter() - t0
    print(f"\n[L4 1MiB edge] blockLowerBoundInsns={res['executedInsns']:,} edges={len(res['traceRows']):,} elapsed={elapsed:.3f}s")

    assert res["completed"] is True
    assert res["returnX0"] == 32
    assert res["traceMode"] == "edge"
    assert res["executedInsns"] is not None and res["executedInsns"] > 100_000
    assert elapsed < 30.0, f"Edge mode too slow: {elapsed:.2f}s"

    got = bytes(emu.uc.mem_read(out_ptr, 32)).hex()
    exp = vmp_cc.compute_l4(big_payload, 1798300123, 0xCAFE1234, b"DEV_BIG_1M", exp_tok, b"DEFAULT_L4_SALT").hex()
    assert got == exp

    # Also verify exact instruction count (>6.6M) on 128 KiB payload and prove edge is much faster than full
    p128 = big_payload[:131072]
    p128_ptr = emu.alloc_bytes(p128)
    t_edge0 = time.perf_counter()
    r_edge128 = emu.run_call(
        "vmp_l4_sign",
        [p128_ptr, len(p128), 1798300123, 0xCAFE1234, dev_ptr, tok_ptr, 0, 0, out_ptr],
        max_insns=50_000_000,
        trace_mode="edge",
        max_trace_rows=1_000_000,
    )
    dt_edge = time.perf_counter() - t_edge0
    t_full0 = time.perf_counter()
    r_full128 = emu.run_call(
        "vmp_l4_sign",
        [p128_ptr, len(p128), 1798300123, 0xCAFE1234, dev_ptr, tok_ptr, 0, 0, out_ptr],
        max_insns=50_000_000,
        record_trace=True,
        trace_mode="full",
        max_trace_rows=2000,
    )
    dt_full = time.perf_counter() - t_full0
    print(f"[L4 128KiB] exactInsns={r_full128['executedInsns']:,} edge={dt_edge:.3f}s vs full={dt_full:.3f}s ({dt_full/max(dt_edge,1e-4):.1f}x faster)")
    assert r_edge128["completed"] is True and r_full128["completed"] is True
    assert r_full128["executedInsns"] > 5_000_000
    assert dt_edge < dt_full

    rows = res["traceRows"]
    assert len(rows) > 1000
    assert "from" in rows[0] and "to" in rows[0]

    # External boundaries must record libc/syscall interactions
    boundaries = res.get("boundaries") or []
    assert len(boundaries) >= 1
    b_kinds = {b["kind"] for b in boundaries}
    assert b_kinds & {"libc_stub", "syscall"}

    # Analyze edge trace directly and export xdec-compatible TraceDB
    vmp = analyze_vmp_rows(rows)
    assert vmp["traceKind"] == "edge"

    mod_lo = emu.image_base
    mod_hi = max(s.vaddr + s.memsz + emu.image_slide for s in emu.img.segments)
    db_dir = tmp_path / "l4_tracedb"
    exported = export_tracedb(rows, db_dir, module_base=mod_lo, module_end=mod_hi)
    assert exported["ok"] is True
    assert exported["format"] == "adh-tracedb/v6-compat"
    assert exported["edgeCount"] == len(rows)
    assert (db_dir / "trace.row").is_file()
    assert (db_dir / "flow.row").is_file()
    assert (db_dir / "callgraph.row").is_file()
    assert (db_dir / "manifest.json").is_file()
    manifest = json.loads((db_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["edgeCount"] == len(rows)


@pytest.mark.skipif(not _has_bench(), reason="compiled libadhvmp_bench.so not built")
def test_real_l3_vmp_dispatcher_mode_and_automated_skeleton_profiler(tmp_path: Path) -> None:
    """Real L3 computed-goto VMP: auto-discover dispatcher -> trace_mode='dispatcher' -> profile_vm_architecture."""
    import vmp_cc

    # 1. Auto-discover indirect branch VAs statically (no hardcoded offset!)
    static_rep = analyze_binary_vmp(BENCH_SO)
    br_vas = [b["va"] for b in static_rep["indirectBranches"] if b.get("va")]
    assert br_vas, f"Expected at least one indirect `br` dispatcher in libadhvmp_bench.so: {static_rep['indirectBranches']}"

    emu = Arm64EmuWorkbench(BENCH_SO)
    v0 = vmp_cc.emit_vectors(1)[0]
    p_bytes = v0["payload"].encode("ascii")
    p_ptr = emu.alloc_bytes(p_bytes)
    d_ptr = emu.alloc_cstr(v0["device_id"])
    out_ptr = emu.malloc(64)

    # 2. Run in zero-overhead dispatcher snapshot mode + record external boundaries
    res = emu.run_call(
        "vmp_l3_sign",
        [p_ptr, len(p_bytes), v0["ts"], v0["nonce"], d_ptr, out_ptr],
        trace_mode="dispatcher",
        dispatcher_pcs=br_vas,
        record_boundaries=True,
    )
    assert res["completed"] is True
    assert res["returnX0"] == 32
    assert bytes(emu.uc.mem_read(out_ptr, 32)).hex() == v0["l3"]
    assert res["traceMode"] == "dispatcher"

    rows = res["traceRows"]
    assert len(rows) >= 20, f"Expected >=20 L3 VM dispatch cycles, got {len(rows)}"
    assert "dispatchPc" in rows[0] and "handlerPc" in rows[0] and len(rows[0]["regs"]) == 31

    # Verify EmuBundle boundary persistence round-trip
    boundaries = res.get("boundaries") or []
    assert any(b["kind"] == "syscall" and b["name"] == "openat" for b in boundaries)
    bundle = EmuBundle.create(tmp_path / "l3_bundle", platform="android", regs={"sp": 0x70000000})
    bundle.save_boundaries(boundaries)
    loaded_b = EmuBundle.load(tmp_path / "l3_bundle").load_boundaries()
    assert len(loaded_b) == len(boundaries)
    assert bundle.summary()["recordedBoundaries"] == len(boundaries)

    # 3. Persist JSONL and run automated VMP skeleton profiler with static binary disassembly!
    trace_file = tmp_path / "l3_dispatcher.jsonl"
    with trace_file.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")

    profile = profile_vm_architecture(trace_file, binary_path=BENCH_SO, image_base=emu.image_base)
    print(
        f"\n[L3 profiler] disp={profile['primaryDispatcher']} "
        f"vpc={profile['vpcCandidates'][:2]} "
        f"vmCtx={[c['reg'] for c in profile['vmContextBaseCandidates'][:5]]} "
        f"isaCats={profile['isaCategoryCounts']}"
    )
    assert profile["traceKind"] == "dispatcher"
    assert profile["primaryDispatcher"] is not None
    assert profile["primaryDispatcher"]["hits"] >= 20
    assert profile["primaryDispatcher"]["uniqueHandlers"] >= 5
    assert profile["primaryDispatcher"]["regSnapshotsAnalyzed"] >= 20

    # Must automatically detect VPC candidate register and VM context/table base pointers!
    assert len(profile["vpcCandidates"]) >= 1, f"Expected VPC candidate, got {profile}"
    assert profile["vpcCandidates"][0]["score"] >= 0.55
    assert len(profile["vmContextBaseCandidates"]) >= 1, f"Expected VM context/table pointer candidates, got {profile}"

    # Must produce disassembled semantic ISA table for L3 handlers
    isa = profile["handlerIsaTable"]
    assert len(isa) >= 5
    assert all(h["sampleDisasm"] for h in isa[:5]), "Expected static ARM64 disassembly for active L3 handlers"
    assert sum(profile["isaCategoryCounts"].values()) == len(isa)
    assert len(profile["vmStreamPreview"]) >= 1

    # 4. Also verify MCP dispatch_vmp_tool end-to-end (`vmp_emu_run` + `vmp_analyze_trace`)
    mcp_trace = tmp_path / "mcp_l3_edge.jsonl"
    mcp_db = tmp_path / "mcp_l3_db"
    run_out = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(BENCH_SO),
            "symbol": "vmp_l3_sign",
            "args": [
                {"type": "bytes", "hex": p_bytes.hex()},
                len(p_bytes),
                v0["ts"],
                v0["nonce"],
                {"type": "cstr", "value": v0["device_id"]},
                {"type": "outbuf", "size": 32},
            ],
            "trace_mode": "dispatcher",
            "dispatcher_pcs": br_vas,
            "record_boundaries": True,
            "trace_out": str(mcp_trace),
            "export_tracedb_dir": str(mcp_db),
        },
    )
    assert run_out["ok"] is True
    assert run_out["outbufs"][0]["hex"] == v0["l3"]
    assert run_out["traceRowCount"] >= 20
    assert run_out["traceDb"]["format"] == "adh-tracedb/v6-compat"
    assert len(run_out["boundaries"]) >= 1

    prof_mcp = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {"path": str(mcp_trace), "mode": "profile", "binary": str(BENCH_SO)},
    )
    assert prof_mcp["ok"] is True
    assert prof_mcp["primaryDispatcher"]["uniqueHandlers"] >= 5
    assert len(prof_mcp["vpcCandidates"]) >= 1

    db_mcp = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {"path": str(mcp_trace), "mode": "export_tracedb", "out_dir": str(tmp_path / "mcp_db_2")},
    )
    assert db_mcp["ok"] is True
    assert db_mcp["edgeCount"] == run_out["traceRowCount"]


def test_streaming_300k_edge_jsonl_profiler_and_tracedb(tmp_path: Path) -> None:
    """Prove 300,000-row JSONL streaming stays fast and accurate beyond the old 131,072 cap."""
    trace_file = tmp_path / "edge_300k.jsonl"
    handlers = ["0x7000105000", "0x7000105100", "0x7000105200", "0x7000105300", "0x7000105400", "0x7000105500"]
    n_rows = 300_000
    with trace_file.open("w", encoding="utf-8") as fh:
        for i in range(n_rows):
            h = handlers[i % len(handlers)]
            fh.write(f'{{"seq":{i * 15},"from":"0x7000104000","to":"{h}","addr":"{h}","text":""}}\n')

    # Streaming iterator reads past old 131,072 limit
    cnt = sum(1 for _ in load_trace_iter(trace_file, max_rows=500_000))
    assert cnt == n_rows

    t0 = time.perf_counter()
    prof = profile_vm_architecture(trace_file, max_rows=500_000)
    elapsed_prof = time.perf_counter() - t0
    assert prof["totalRows"] == n_rows
    assert prof["traceKind"] == "edge"
    assert prof["primaryDispatcher"]["pc"] == "0x7000104000"
    assert prof["primaryDispatcher"]["hits"] == n_rows
    assert prof["primaryDispatcher"]["uniqueHandlers"] == 6
    assert prof["primaryDispatcher"]["avgArmInsnsPerHandler"] == 15.0
    assert elapsed_prof < 15.0, f"300k streaming profiler took {elapsed_prof:.2f}s"

    db_out = export_tracedb(trace_file, tmp_path / "db_300k", module_base="0x7000000000", module_end="0x7000200000")
    assert db_out["totalRows"] == n_rows
    assert db_out["edgeCount"] == n_rows
    assert db_out["topDispatchers"][0]["pc"] == "0x7000104000"


@pytest.mark.skipif(not _has_stripped_bench(), reason="compiled libadhvmp_bench_stripped.so not built")
def test_stripped_l3_zero_config_virtual_cfg_and_opcode_recovery(tmp_path: Path) -> None:
    """Zero-config devirtualization on a completely STRIPPED ARM64 VMP binary:
    auto-discovers dispatcher & VPC, archives decrypted mmap bytecode before munmap,
    reconstructs Virtual Basic-Block CFG, and recovers exact 16B VM instruction opcode/operand layout.
    """
    import vmp_cc

    emu = Arm64EmuWorkbench(BENCH_SO_STRIPPED)
    v0 = vmp_cc.emit_vectors(1)[0]
    p_bytes = v0["payload"].encode("ascii")
    p_ptr = emu.alloc_bytes(p_bytes)
    d_ptr = emu.alloc_cstr(v0["device_id"])
    out_ptr = emu.malloc(64)

    # ZERO dispatcher_pcs and ZERO vpc_reg passed!
    res = emu.run_call(
        "vmp_l3_sign",
        [p_ptr, len(p_bytes), v0["ts"], v0["nonce"], d_ptr, out_ptr],
        trace_mode="dispatcher",
        record_boundaries=True,
    )
    assert res["completed"] is True
    assert res["returnX0"] == 32
    assert bytes(emu.uc.mem_read(out_ptr, 32)).hex() == v0["l3"]

    # Decrypted anonymous mmap bytecode buffer MUST be preserved before munmap!
    eph = res.get("ephemeralBuffers") or []
    assert any(b["kind"] == "munmap" and b["nonZeroBytes"] >= 600 for b in eph), f"Missing munmap bytecode archive: {eph}"

    # Persist to JSONL and profile (verifying vpcBytesHex survives JSONL serialization!)
    trace_p = tmp_path / "stripped_l3.jsonl"
    with trace_p.open("w", encoding="utf-8") as fh:
        for row in res["traceRows"]:
            fh.write(json.dumps(row) + "\n")

    prof = profile_vm_architecture(trace_p, binary_path=BENCH_SO_STRIPPED, image_base=emu.image_base)
    assert prof["primaryDispatcher"]["hits"] >= 100
    assert prof["primaryDispatcher"]["uniqueHandlers"] == 12
    assert prof["vpcCandidates"][0]["reg"] == "x23"
    assert prof["vpcCandidates"][0]["dominantStride"] == 16

    # Virtual CFG must isolate the 3 virtual blocks (setup -> 6-iteration mix loop -> epilogue)
    vcfg = prof["virtualCfg"]
    assert vcfg is not None
    assert vcfg["uniqueVpcs"] == 43
    assert vcfg["blockCount"] == 3
    assert vcfg["loopBackEdges"] == 1
    assert len(vcfg["vmBranchHandlers"]) == 1

    # Bytecode format must recover exact 1-byte opcode at offset 0 with 1.0 purity and struct operand offsets
    bf = prof["bytecodeFormat"]
    assert bf is not None
    assert bf["strideBytes"] == 16
    assert bf["opcodeField"]["offset"] == 0
    assert bf["opcodeField"]["purity"] == 1.0
    assert bf["opcodeField"]["distinctOpcodeValues"] == 12
    assert 2 in bf["operandByteOffsets"] and 8 in bf["operandByteOffsets"]
    assert 6 not in bf["operandByteOffsets"] and 7 not in bf["operandByteOffsets"]  # struct pad!

    # Virtual Program Disassembly + Structured Virtual Pseudo-C Decompilation (xdec Phase 2 lifted equations!)
    vdis = prof["virtualDisassembly"]
    assert len(vdis) == 43
    assert all(item["handlerId"] and item["opcode"] and item["vmOpHint"] for item in vdis)
    assert prof["dispatcherPrelude"] is not None
    assert prof["dispatcherPrelude"]["vrfBaseReg"] == "x19"
    assert prof["dispatcherPrelude"]["decodedFields"]["x9"] == "u64[+8]"
    assert sum(1 for h in prof["handlerIsaTable"] if h.get("liftedSemantics")) == 12
    pseudo_c = prof["virtualPseudoC"]
    assert "uint64_t vm_program_devirt(void *vm_state, uint64_t *vr)" in pseudo_c
    assert "VB00:" in pseudo_c and "VB01:" in pseudo_c and "VB02:" in pseudo_c
    assert "LOOP HEADER" in pseudo_c
    assert "0xd93755b3b56d7a66ULL" in pseudo_c  # auto-recovered 64-bit magic constants!
    assert "0x9e3779b97f4a7c15ULL" in pseudo_c
    assert "rol64(vr[18], 13)" in pseudo_c
    assert "ror64(vr[19], 7)" in pseudo_c
    assert "if (vr[14] < vr[16]) goto VB01;" in pseudo_c
    assert "return vr[0];" in pseudo_c

    # Test raw QBDI `onlyAtPcs=[dispPc], recordRegs=true` shape (where rows are only `br x13` + `regs`,
    # with NO explicit `handlerPc` and NO `vpcBytesHex` — profiler MUST resolve targets from `regs[13]`
    # AND instantiate concrete devirtualized C directly from prelude-decoded `regs[9..12]`!)
    raw_only_at_pcs = [
        {"seq": i, "addr": row["dispatchPc"], "text": "br x13", "sp": row["sp"], "regs": row["regs"]}
        for i, row in enumerate(res["traceRows"])
    ]
    prof_raw_qbdi = profile_vm_architecture(raw_only_at_pcs, binary_path=BENCH_SO_STRIPPED, image_base=emu.image_base)
    assert prof_raw_qbdi["primaryDispatcher"]["kind"] == "indirect-reg-snapshot"
    assert prof_raw_qbdi["primaryDispatcher"]["uniqueHandlers"] == 12
    assert prof_raw_qbdi["vpcCandidates"][0]["reg"] == "x23"
    assert prof_raw_qbdi["virtualCfg"]["blockCount"] == 3
    assert "0xd93755b3b56d7a66ULL" in prof_raw_qbdi["virtualPseudoC"]
    assert "rol64(vr[18], 13)" in prof_raw_qbdi["virtualPseudoC"]
    assert "if (vr[14] < vr[16]) goto VB01;" in prof_raw_qbdi["virtualPseudoC"]

    # Test multi-run TraceDB export + merge_tracedbs + IDA/Ghidra script generation & syntax check!
    import py_compile

    db_a = export_tracedb(res["traceRows"][:60], tmp_path / "db_a", module_base=emu.image_base, module_end=emu.image_base + 0x50000)
    db_b = export_tracedb(res["traceRows"][40:], tmp_path / "db_b", module_base=emu.image_base, module_end=emu.image_base + 0x50000)
    assert Path(db_a["files"]["idaScript"]).is_file() and Path(db_a["files"]["ghidraScript"]).is_file()
    merged = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {"path": str(tmp_path / "db_a"), "other_paths": [str(tmp_path / "db_b")], "mode": "merge_tracedb", "out_dir": str(tmp_path / "db_merged")},
    )
    assert merged["ok"] is True
    assert merged["format"] == "adh-tracedb/v6-compat-merged"
    assert merged["mergedRuns"] == 2
    assert merged["differentialEdgeCount"] >= 1
    py_compile.compile(merged["files"]["idaScript"], doraise=True)
    py_compile.compile(merged["files"]["ghidraScript"], doraise=True)


@pytest.mark.skipif(not _has_stripped_bench(), reason="compiled libadhvmp_bench_stripped.so not built")
def test_stripped_l2_x30_auto_dispatcher() -> None:
    """Zero-config dispatcher mode also auto-discovers Meituan-style x30-ret inline jump-table dispatchers."""
    import vmp_cc

    emu = Arm64EmuWorkbench(BENCH_SO_STRIPPED)
    v0 = vmp_cc.emit_vectors(1)[0]
    p_bytes = v0["payload"].encode("ascii")
    p_ptr = emu.alloc_bytes(p_bytes)
    d_ptr = emu.alloc_cstr(v0["device_id"])
    out_ptr = emu.malloc(64)

    res = emu.run_call("vmp_l2_sign", [p_ptr, len(p_bytes), v0["ts"], v0["nonce"], d_ptr, out_ptr], trace_mode="dispatcher")
    assert res["completed"] is True
    assert res["returnX0"] == 32
    assert bytes(emu.uc.mem_read(out_ptr, 32)).hex() == v0["l2"]
    prof = profile_vm_architecture(res["traceRows"], binary_path=BENCH_SO_STRIPPED, image_base=emu.image_base)
    assert prof["primaryDispatcher"] is not None
    assert prof["primaryDispatcher"]["hits"] == 4
    assert prof["primaryDispatcher"]["uniqueHandlers"] == 4


@pytest.mark.skipif(not _has_stripped_bench(), reason="compiled libadhvmp_bench_stripped.so not built")
def test_deterministic_external_boundary_replay_l1_and_l3(tmp_path: Path) -> None:
    """Record live libc/syscall external boundaries (with outMemWrites) into EmuBundle,
    then replay deterministically on an emulator with totally different clock / TracerPid.
    """
    import vmp_cc

    # 1. L1 gettimeofday replay via EmuBundle + MCP dispatch_vmp_tool
    bundle_dir = tmp_path / "l1_bundle"
    EmuBundle.create(bundle_dir, platform="android", image_path=BENCH_SO_STRIPPED)

    rec1 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(BENCH_SO_STRIPPED),
            "bundle": str(bundle_dir),
            "symbol": "vmp_l1_sign",
            "fixed_time_sec": 1800000999,
            "record_boundaries": True,
            "args": [
                {"type": "bytes", "hex": b"replay_l1_payload".hex()},
                17,
                0,  # ts=0 triggers cached gettimeofday()!
                0x99887766,
                {"type": "cstr", "value": "DEV_REPLAY"},
                {"type": "outbuf", "size": 32},
            ],
        },
    )
    assert rec1["ok"] is True
    sig1 = rec1["outbufs"][0]["hex"]
    assert len(EmuBundle.load(bundle_dir).load_boundaries()) >= 1

    rep1 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(BENCH_SO_STRIPPED),
            "bundle": str(bundle_dir),
            "symbol": "vmp_l1_sign",
            "fixed_time_sec": 1000000001,  # completely different wall clock!
            "replay_boundaries": True,
            "args": [
                {"type": "bytes", "hex": b"replay_l1_payload".hex()},
                17,
                0,
                0x99887766,
                {"type": "cstr", "value": "DEV_REPLAY"},
                {"type": "outbuf", "size": 32},
            ],
        },
    )
    assert rep1["ok"] is True
    assert rep1["outbufs"][0]["hex"] == sig1
    assert rep1["boundaryReplay"]["matched"] >= 1
    assert rep1["boundaryReplay"]["missed"] == 0

    # 2. L3 direct svc #0 (openat/read/close /proc/self/status) replay:
    #    Record with tracer_pid=4242 -> replay onto tracer_pid=0 -> MUST reproduce poisoned sig!
    v0 = vmp_cc.emit_vectors(1)[0]
    p_bytes = v0["payload"].encode("ascii")

    emu_t = Arm64EmuWorkbench(BENCH_SO_STRIPPED, tracer_pid=4242)
    pt = emu_t.alloc_bytes(p_bytes)
    dt = emu_t.alloc_cstr(v0["device_id"])
    ot = emu_t.malloc(64)
    r_traced = emu_t.run_call("vmp_l3_sign", [pt, len(p_bytes), v0["ts"], v0["nonce"], dt, ot], record_boundaries=True)
    sig_poison = bytes(emu_t.uc.mem_read(ot, 32)).hex()
    assert sig_poison == v0["l3_poisoned"]

    emu_clean = Arm64EmuWorkbench(BENCH_SO_STRIPPED, tracer_pid=0)
    pc = emu_clean.alloc_bytes(p_bytes)
    dc = emu_clean.alloc_cstr(v0["device_id"])
    oc = emu_clean.malloc(64)
    r_replayed = emu_clean.run_call(
        "vmp_l3_sign",
        [pc, len(p_bytes), v0["ts"], v0["nonce"], dc, oc],
        replay_boundaries=r_traced["boundaries"],
    )
    assert bytes(emu_clean.uc.mem_read(oc, 32)).hex() == sig_poison
    assert r_replayed["boundaryReplay"]["matched"] == 3  # openat + read + close
    assert r_replayed["boundaryReplay"]["missed"] == 0


def test_ssa_mba_lifter_and_fast_aes_schedule_scanner(tmp_path: Path) -> None:
    """Verify SSA expression lifter simplifies ARM64 linear MBA + VM memory hops + constants,
    and verify endianness-invariant AES-128/256 schedule scanner on a 2 MiB buffer.
    """
    mba_rows = [
        {"seq": 0, "addr": "0x1000", "text": "eor w8, w0, w1"},
        {"seq": 1, "addr": "0x1004", "text": "and w9, w0, w1"},
        {"seq": 2, "addr": "0x1008", "text": "add w10, w8, w9, lsl #1"},  # MBA: x0 + x1
        {"seq": 3, "addr": "0x100c", "text": "str x10, [x27, #0x10]", "mem": [{"op": "w", "addr": "0x70001010", "size": 8, "val": "0x0"}]},
        {"seq": 4, "addr": "0x1010", "text": "ldr x11, [x27, #0x10]", "mem": [{"op": "r", "addr": "0x70001010", "size": 8, "val": "0x0"}]},
        {"seq": 5, "addr": "0x1014", "text": "orr x12, x11, x2"},
        {"seq": 6, "addr": "0x1018", "text": "and x13, x11, x2"},
        {"seq": 7, "addr": "0x101c", "text": "sub x14, x12, x13"},  # MBA: (x0 + x1) ^ x2
        {"seq": 8, "addr": "0x1020", "text": "mvn x15, x14"},
        {"seq": 9, "addr": "0x1024", "text": "mvn x16, x3"},
        {"seq": 10, "addr": "0x1028", "text": "orr x17, x15, x16"},
        {"seq": 11, "addr": "0x102c", "text": "mvn x18, x17"},  # De Morgan MBA: ((x0+x1)^x2) & x3
        {"seq": 12, "addr": "0x1030", "text": "eor x0, x18, #0x5a"},
        {"seq": 13, "addr": "0x1034", "text": "eor x0, x0, #0x40"},  # Constant fold: ^ 0x1a
    ]
    trace_p = tmp_path / "mba_slice.jsonl"
    with trace_p.open("w", encoding="utf-8") as fh:
        for r in mba_rows:
            fh.write(json.dumps(r) + "\n")

    lifted = dispatch_vmp_tool("vmp_analyze_trace", {"path": str(trace_p), "mode": "lift", "register": "x0"})
    assert lifted["ok"] is True
    assert lifted["mbaSimplifications"] >= 3
    assert lifted["memoryHops"] == 2
    assert "0x1a" in lifted["constantsFound"]
    assert "x0 + x1" in lifted["finalExpr"]
    assert "^ x2" in lifted["finalExpr"]
    assert "& x3" in lifted["finalExpr"]
    assert "^ 0x1a" in lifted["finalExpr"]

    # Fast AES-128 + AES-256 scanner accuracy (LE & BE) + speed on 2 MiB buffer
    import os
    import struct
    from decrypthub_vmp_core.emu_workbench import _AES_RCON, _rotword, _subword

    key128 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    w128 = list(struct.unpack(">4I", key128))
    for i in range(4, 44):
        prev = w128[i - 1]
        x = (_subword(_rotword(prev)) ^ _AES_RCON[i // 4 - 1]) if (i % 4 == 0) else prev
        w128.append(w128[i - 4] ^ x)
    sched128_le = struct.pack("<44I", *w128)
    sched128_be = struct.pack(">44I", *w128)

    key256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    w256 = list(struct.unpack(">8I", key256))
    for i in range(8, 60):
        prev = w256[i - 1]
        if i % 8 == 0:
            x = _subword(_rotword(prev)) ^ _AES_RCON[i // 8 - 1]
        elif i % 8 == 4:
            x = _subword(prev)
        else:
            x = prev
        w256.append(w256[i - 8] ^ x)
    sched256_le = struct.pack("<60I", *w256)

    hay = bytearray(os.urandom(2 * 1024 * 1024))
    hay[0x1000:0x1000 + len(sched128_le)] = sched128_le
    hay[0x50000:0x50000 + len(sched128_be)] = sched128_be
    hay[0x120000:0x120000 + len(sched256_le)] = sched256_le

    t0 = time.perf_counter()
    h128 = scan_buffer_aes128_schedules(bytes(hay), 0x400000000)
    h256 = scan_buffer_aes256_schedules(bytes(hay), 0x400000000)
    dt = time.perf_counter() - t0
    assert dt < 1.0, f"2 MiB AES-128+256 scan too slow: {dt:.3f}s"
    assert {(h["wordEndian"], h["keyHex"]) for h in h128} >= {("le32", key128.hex()), ("be32", key128.hex())}
    assert {(h["wordEndian"], h["keyHex"]) for h in h256} >= {("le32", key256.hex())}


@pytest.mark.skipif(not _has_stripped_bench(), reason="compiled libadhvmp_bench_stripped.so not built")
def test_real_compiled_l1_mem_write_recording_and_rc4_delta_slice() -> None:
    """Regression for Unicorn UC_MEM_WRITE (17) vs UC_HOOK_MEM_WRITE (2048), Android stack-canary
    `mrs x8, tpidr_el0` non-barrier, and stepped-into `bl` slicing on real compiled stripped L1.
    """
    from decrypthub_vmp_core.trace_analysis import slice_trace_rows

    emu = Arm64EmuWorkbench(BENCH_SO_STRIPPED)
    p = emu.alloc_bytes(b"test_l1_lift")
    d = emu.alloc_cstr("DEV_LIFT")
    o = emu.malloc(64)
    r = emu.run_call(
        "vmp_l1_sign",
        [p, 12, 1798300000, 0x11223344, d, o],
        record_trace=True,
        record_mem=True,
        max_trace_rows=200000,
    )
    rows = r["traceRows"]
    assert r["completed"] is True and r["returnX0"] == 32
    # Must record real 'w' memory accesses (regression against UC_HOOK_MEM_WRITE bug!)
    writes_to_out = [
        row for row in rows
        if any(m["op"] == "w" and m["addr"] == hex(o) for m in (row.get("mem") or ()))
    ]
    assert len(writes_to_out) >= 1, "Expected op='w' write to out32[0] in Unicorn record_mem trace"

    # Lifting out32[0] must pass stack-canary `mrs` and recover `keystream ^ digest[0]`
    lifted = lift_trace_slice(rows, mem_addr=hex(o), mem_size=1, max_scan=32768)
    assert "^" in lifted["finalExpr"]
    assert lifted["memoryHops"] >= 2

    # Including address deps must isolate Pinduoduo-style modified RC4 `+0x1a` PRGA delta instruction!
    sliced_addr = slice_trace_rows(rows, mem_addr=hex(o), mem_size=1, max_scan=32768, include_address_deps=True)
    assert any("0x1a" in row["text"].lower() for row in sliced_addr["selected"])


@pytest.mark.skipif(not _has_bench(), reason="compiled libadhvmp_bench.so not built")
def test_real_compiled_jni_l4_dynamic_and_external_so_boundary_replay(tmp_path: Path) -> None:
    """Verify full JNIEnv output-buffer recording/replay on real compiled `l4_sign_dynamic_impl`
    (GetByteArrayElements, GetByteArrayRegion, CallStaticObjectMethod, GetStringUTFChars,
    NewByteArray, SetByteArrayRegion) AND built-in + custom external `.so` stub boundary replay.
    """
    import hashlib
    import struct
    import zlib
    import vmp_cc

    payload = b"jni_boundary_replay_payload_2026"
    dev_id = "JNI_DEV_01"
    ts_sec = 1798300777
    nonce = 0x55AA1234
    salt = "LIVE_JAVA_SALT_2026"
    tok = vmp_cc.compute_l4_register(b"JNI_SEED")
    expected_l4 = vmp_cc.compute_l4(payload, ts_sec, nonce, dev_id.encode("ascii"), tok, salt.encode("ascii"))

    # 1. Record run with live Java callbacks on compiled `l4_sign_dynamic_impl`
    wb_rec = Arm64EmuWorkbench(BENCH_SO)
    env_rec = wb_rec.setup_jni_env({"com/adh/sandbox/VmpBenchHost.getRuntimeSalt": salt})
    cls_h = wb_rec.jni_register_object(("class", "com/adh/sandbox/VmpBenchmark"))
    jpayload = wb_rec.jni_register_object(bytearray(payload))
    jdev = wb_rec.jni_register_object(dev_id)
    jtok = wb_rec.jni_register_object(bytearray(tok))

    rec = wb_rec.run_call(
        "l4_sign_dynamic_impl",
        [env_rec, cls_h, jpayload, ts_sec, nonce, jdev, jtok],
        record_boundaries=True,
    )
    assert rec["completed"] is True
    out_arr_rec = bytes(wb_rec.jni_get_object(rec["returnX0"]))
    assert out_arr_rec == expected_l4

    b_events = rec["boundaries"]
    b_names = [e["name"] for e in b_events]
    assert "JNIEnv::GetByteArrayElements" in b_names
    assert "JNIEnv::GetByteArrayRegion" in b_names
    assert "JNIEnv::CallStaticObjectMethod" in b_names
    assert "JNIEnv::GetStringUTFChars" in b_names
    # Ensure GetByteArrayRegion recorded exact outMemWrites and GetStringUTFChars recorded returnCstrHex
    region_ev = next(e for e in b_events if e["name"] == "JNIEnv::GetByteArrayRegion")
    assert region_ev["outMemWrites"][0]["argIndex"] == 4
    assert region_ev["outMemWrites"][0]["hex"] == tok.hex()
    assert any("returnCstrHex" in e for e in b_events if e["name"] == "JNIEnv::GetStringUTFChars")

    # 2. Replay onto a brand-new workbench with ZERO jni_callbacks and DUMMY inputs!
    wb_rep = Arm64EmuWorkbench(BENCH_SO)
    env_rep = wb_rep.setup_jni_env()  # NO callbacks at all!
    dummy_cls = wb_rep.jni_register_object(("class", "dummy"))
    dummy_p = wb_rep.jni_register_object(bytearray(b"WRONG"))
    dummy_d = wb_rep.jni_register_object("WRONG_DEV")
    dummy_t = wb_rep.jni_register_object(bytearray(b"\x00" * 32))

    rep = wb_rep.run_call(
        "l4_sign_dynamic_impl",
        [env_rep, dummy_cls, dummy_p, ts_sec, nonce, dummy_d, dummy_t],
        replay_boundaries=b_events,
    )
    assert rep["completed"] is True
    assert rep["boundaryReplay"]["matched"] >= 9
    assert rep["boundaryReplay"]["missed"] == 0
    out_arr_rep = bytes(wb_rep.jni_get_object(rep["returnX0"]))
    assert out_arr_rep == expected_l4, "Zero-callback JNI boundary replay must reproduce byte-identical L4 signature!"

    # 3. MCP vmp_emu_run with typed jni_env / jbytearray / jstring args on Java_com_adh_sandbox_VmpBenchmark_signNative
    v0 = vmp_cc.emit_vectors(1)[0]
    p0 = v0["payload"].encode("ascii")
    mcp_jni = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(BENCH_SO_STRIPPED),
            "symbol": "Java_com_adh_sandbox_VmpBenchmark_signNative",
            "args": [
                {"type": "jni_env"},
                0,
                3,  # level 3
                {"type": "jbytearray", "hex": p0.hex()},
                v0["ts"],
                v0["nonce"],
                {"type": "jstring", "value": v0["device_id"]},
            ],
            "record_boundaries": True,
        },
    )
    assert mcp_jni["ok"] is True and mcp_jni["completed"] is True and mcp_jni["returnX0"] > 0

    # 4. Built-in external crypto/zlib stubs + custom `register_external_stub` boundary record & replay!
    wb_ext = Arm64EmuWorkbench()
    data_ptr = wb_ext.alloc_bytes(b"hello_external_so")
    md_ptr = wb_ext.malloc(32)
    r_sha = wb_ext.run_call(wb_ext._stub_by_name["SHA256"], [data_ptr, 17, md_ptr], record_boundaries=True)
    assert r_sha["completed"] is True
    assert bytes(wb_ext.uc.mem_read(md_ptr, 32)) == hashlib.sha256(b"hello_external_so").digest()

    r_crc = wb_ext.run_call(wb_ext._stub_by_name["crc32"], [0, data_ptr, 17])
    assert r_crc["returnX0"] == (zlib.crc32(b"hello_external_so") & 0xFFFFFFFF)

    comp_buf = wb_ext.malloc(256)
    comp_len_p = wb_ext.alloc_bytes(struct.pack("<Q", 256))
    assert wb_ext.run_call(wb_ext._stub_by_name["compress2"], [comp_buf, comp_len_p, data_ptr, 17, 6])["returnX0"] == 0
    comp_len = struct.unpack("<Q", bytes(wb_ext.uc.mem_read(comp_len_p, 8)))[0]
    dec_buf = wb_ext.malloc(256)
    dec_len_p = wb_ext.alloc_bytes(struct.pack("<Q", 256))
    assert wb_ext.run_call(wb_ext._stub_by_name["uncompress"], [dec_buf, dec_len_p, comp_buf, comp_len])["returnX0"] == 0
    assert bytes(wb_ext.uc.mem_read(dec_buf, 17)) == b"hello_external_so"

    # Custom external `.so` stub with outMemWrites + returnCstr recorded & deterministically replayed!
    ext_addr = wb_ext.register_external_stub(
        "libhelper.so!fetch_token",
        {"returnCstr": "EXT_TOK_42", "outMemWrites": [{"argIndex": 0, "offset": 0, "hex": "deadbeefcafebabe"}]},
    )
    out_slot = wb_ext.malloc(16)
    r_ext_rec = wb_ext.run_call(ext_addr, [out_slot], record_boundaries=True)
    assert wb_ext.read_cstr(r_ext_rec["returnX0"]) == b"EXT_TOK_42"
    assert bytes(wb_ext.uc.mem_read(out_slot, 8)).hex() == "deadbeefcafebabe"

    # Replay into a fresh workbench where `libhelper.so!fetch_token` is registered as an empty no-op stub!
    wb_ext2 = Arm64EmuWorkbench()
    ext_addr2 = wb_ext2.register_external_stub("libhelper.so!fetch_token", {"return": 0})
    out_slot2 = wb_ext2.malloc(16)
    r_ext_rep = wb_ext2.run_call(ext_addr2, [out_slot2], replay_boundaries=r_ext_rec["boundaries"])
    assert r_ext_rep["boundaryReplay"] == {"matched": 1, "missed": 0, "skipped": 0}
    assert wb_ext2.read_cstr(r_ext_rep["returnX0"]) == b"EXT_TOK_42"
    assert bytes(wb_ext2.uc.mem_read(out_slot2, 8)).hex() == "deadbeefcafebabe"


def test_audit_deoverfitting_packed_risc_vm_64b_rotate_and_aapcs64_jni_w32(tmp_path: Path) -> None:
    """Audit regression suite proving zero benchmark overfitting and strict ABI/protocol invariants:
      1. Packed 32-bit RISC/DroidGuard-style VM (4B instruction word decoded via `ldr w8, [x20], #4`
         + `ubfx` / `sbfx` bitfields), non-`x19` 32-bit VRF (`x21` with `uxtw #2`), 32-bit `rol32`
         (`neg w12, w12; ror w8, w8, w12`), and compiler-emitted signed `cmp w8, w9; b.ge skip; add x20, ...`
         loop branch lifts cleanly into `uint32_t` C with `(int32_t)` signed comparison and `rol32`!
      2. 64-bit double-rotate composition masks modulo 64 (`40 + 8 = 48 = 0x30`, NOT `48 & 31 = 0x10`).
      3. Multi-caller ordinary `ret` in `full + recordRegs=True` trace is NEVER misclassified as a VMP dispatcher,
         and `export_tracedb` on `onlyAtPcs + recordRegs` emits real `dispPc -> handlerPc` edges (zero self-loops).
      4. `Arm64EmuWorkbench` masks/sign-extends 32-bit `wN` (`jint`/`jsize`) arguments when upper 32 bits of `xN`
         contain caller scratch garbage (`0xdeadbeef_00000010`), and bounds replay lookahead without runaway cursor loss.
    """
    import struct

    # --- 1. Build a minimal synthetic ARM64 ELF in-memory / on-disk for a packed 32-bit RISC VM! ---
    # Encoding (32-bit LE word, VPC=x20, 32-bit VRF=x21, jump-table=x22):
    #   bits [7:0]   = opcode (0=XOR32, 1=ROL32_IMM, 2=ADDI32, 3=BLT_SIGNED_REL, 4=RET_VR0)
    #   bits [12:8]  = dst reg (w10)
    #   bits [17:13] = srcA reg (w11)
    #   bits [31:18] = signed 14-bit imm / srcB reg (x12 via sbfx)
    def _enc_arm64_elf(code_va: int, insn_words: list[int]) -> bytes:
        code_bytes = b"".join(struct.pack("<I", w) for w in insn_words)
        ehdr_sz, phdr_sz = 64, 56
        file_off = 0x1000
        ehdr = struct.pack(
            "<4sBBBB8sHHIQQQIHHHHHH",
            b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
            3, 183, 1, code_va, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, 1, 0, 0, 0,
        )
        phdr = struct.pack(
            "<IIQQQQQQ",
            1, 5, file_off, code_va, code_va, len(code_bytes), len(code_bytes), 0x1000,
        )
        pad = b"\x00" * (file_off - len(ehdr) - len(phdr))
        return ehdr + phdr + pad + code_bytes

    # Assemble exact ARM64 machine words for dispatcher @ 0x10000 and 5 handlers @ 0x10100..0x10500:
    # Dispatcher prelude @ 0x10000..0x10018:
    #   0x10000: ldr  w8, [x20], #4          -> 0xb8404688
    #   0x10004: and  w9, w8, #0xff          -> 0x12001d09
    #   0x10008: ubfx w10, w8, #8, #5        -> 0x5308310a
    #   0x1000c: ubfx w11, w8, #13, #5       -> 0x530d450b
    #   0x10010: sbfx x12, x8, #18, #14      -> 0x93527d0c
    #   0x10014: ldr  x13, [x22, w9, uxtw #3]-> 0xf8695ac0 | 13 = 0xf8695acd
    #   0x10018: br   x13                    -> 0xd61f01a0
    # Handler 0 (ROL32_IMM) @ 0x10100:
    #   ldr w8, [x21, w11, uxtw #2]          -> 0xb86b5aa8
    #   neg w12, w12 (sub w12, wzr, w12)     -> 0x4b0c03ec
    #   ror w8, w8, w12 (rorv w8, w8, w12)   -> 0x1acc2d08
    #   str w8, [x21, w10, uxtw #2]          -> 0xb82a5aa8
    #   b   0x10000                          -> 0x17ffffbf
    # Handler 1 (ADDI32) @ 0x10120:
    #   ldr w8, [x21, w11, uxtw #2]          -> 0xb86b5aa8
    #   add w8, w8, w12                      -> 0x0b0c0108
    #   str w8, [x21, w10, uxtw #2]          -> 0xb82a5aa8
    #   b   0x10000                          -> 0x17ffffb8
    # Handler 2 (BLT_SIGNED_REL: cmp + b.ge skip + add x20, x20, x12, lsl #2) @ 0x10140:
    #   0x10140: ldr w8, [x21, w10, uxtw #2] -> 0xb86a5aa8
    #   0x10144: ldr w9, [x21, w11, uxtw #2] -> 0xb86b5aa9
    #   0x10148: cmp w8, w9                  -> 0x6b09011f
    #   0x1014c: b.ge #0x10154 (+8 bytes)    -> 0x5400004a
    #   0x10150: add x20, x20, x12, lsl #2   -> 0x8b0c0a94
    #   0x10154: b   0x10000                 -> 0x17ffffab
    # Handler 3 (RET_VR0 fixed offset [x21, #0]!) @ 0x10160:
    #   ldr w0, [x21]                        -> 0xb94002a0
    #   ret                                  -> 0xd65f03c0
    words = [0xD503201F] * (0x200 // 4)  # fill with NOPs
    disp_insns = [0xB8404688, 0x12001D09, 0x5308310A, 0x530D450B, 0x93527D0C, 0xF8695ACD, 0xD61F01A0]
    words[0:len(disp_insns)] = disp_insns
    h0 = [0xB86B5AA8, 0x4B0C03EC, 0x1ACC2D08, 0xB82A5AA8, 0x17FFFFBF]
    words[0x100 // 4 : 0x100 // 4 + len(h0)] = h0
    h1 = [0xB86B5AA8, 0x0B0C0108, 0xB82A5AA8, 0x17FFFFB8]
    words[0x120 // 4 : 0x120 // 4 + len(h1)] = h1
    h2 = [0xB86A5AA8, 0xB86B5AA9, 0x6B09011F, 0x5400004A, 0x8B0C0A94, 0x17FFFFAB]
    words[0x140 // 4 : 0x140 // 4 + len(h2)] = h2
    h3 = [0xB94002A0, 0xD65F03C0]
    words[0x160 // 4 : 0x160 // 4 + len(h3)] = h3

    risc_so = tmp_path / "libpacked_risc_vm.so"
    risc_so.write_bytes(_enc_arm64_elf(0x10000, words))

    def _pack_vm_op(op: int, dst: int, src: int, imm14: int) -> bytes:
        w = (op & 0xFF) | ((dst & 0x1F) << 8) | ((src & 0x1F) << 13) | ((imm14 & 0x3FFF) << 18)
        return struct.pack("<I", w)

    # 4-insn VM loop @ VPC 0x800000..0x80000c (3 iterations):
    #   0x800000: ROL32 vr[0], vr[0], 7
    #   0x800004: ADDI32 vr[1], vr[1], 1
    #   0x800008: BLT_SIGNED vr[1], vr[2], -3 (jumps back to 0x800000: (0x800008+4) + (-3<<2) = 0x800000)
    #   0x80000c: RET vr[0]
    prog_words = [
        (0x800000, "0x10100", _pack_vm_op(0, 0, 0, 7), (0, 0, 0, 7)),
        (0x800004, "0x10120", _pack_vm_op(1, 1, 1, 1), (1, 1, 1, 1)),
        (0x800008, "0x10140", _pack_vm_op(2, 1, 2, -3), (2, 1, 2, -3)),
    ] * 3 + [
        (0x80000C, "0x10160", _pack_vm_op(3, 0, 0, 0), (3, 0, 0, 0)),
    ]
    risc_rows = []
    for idx, (vpc, hpc, raw4, (op_v, d_v, s_v, im_v)) in enumerate(prog_words):
        regs = ["0x0"] * 31
        regs[8] = hex(int.from_bytes(raw4, "little"))
        regs[9] = hex(op_v)
        regs[10] = hex(d_v)
        regs[11] = hex(s_v)
        regs[12] = hex(im_v & 0xFFFFFFFFFFFFFFFF)
        regs[13] = hpc
        regs[20] = hex(vpc + 4)  # post-incremented VPC at `br x13`!
        regs[21] = "0x900000"    # VRF in x21 (NOT x19!)
        regs[22] = "0x700000"    # jump table in x22
        risc_rows.append({
            "seq": idx * 8,
            "addr": "0x10018",
            "text": "br x13",
            "sp": "0x7fff0000",
            "regs": regs,
        })

    prof_risc = profile_vm_architecture(risc_rows, binary_path=risc_so)
    assert prof_risc["dispatcherPrelude"]["vrfBaseReg"] == "x21"
    assert prof_risc["dispatcherPrelude"]["vrfSlotBits"] == 32
    assert prof_risc["dispatcherPrelude"]["decodedFields"]["x10"] == "u32[+0][12:8]"
    assert prof_risc["dispatcherPrelude"]["decodedFields"]["x11"] == "u32[+0][17:13]"
    pc_code = prof_risc["virtualPseudoC"]
    assert "uint32_t vm_program_devirt(void *vm_state, uint32_t *vr)" in pc_code
    assert "rol32(vr[0], 7)" in pc_code
    assert "if ((int32_t)(vr[1]) < (int32_t)(vr[2])) goto VB00;" in pc_code
    assert "return vr[0];" in pc_code
    fn_body = pc_code.split("vm_program_devirt", 1)[1].split("{", 1)[1]
    assert "vm_state" not in fn_body, "must not leak hardcoded x19->vm_state into body"

    # Also verify export_tracedb on `onlyAtPcs + recordRegs` emits all 10 edges and 0 self-loops!
    db_risc = export_tracedb(risc_rows, tmp_path / "risc_db", module_base=0x10000, module_end=0x20000)
    assert db_risc["edgeCount"] == len(risc_rows)
    flow_txt = Path(db_risc["files"]["flow"]).read_text(encoding="utf-8")
    assert "0x10018\t0x10018" not in flow_txt

    # --- 2. 64-bit double rotate > 31 bits (`40 + 8 = 48 = 0x30`, NOT `0x10`) ---
    rot64_rows = [
        {"seq": 0, "addr": "0x1000", "text": "ror x8, x0, #40"},
        {"seq": 1, "addr": "0x1004", "text": "ror x0, x8, #8"},
    ]
    lifted_rot64 = lift_trace_slice(rot64_rows, register="x0")
    assert lifted_rot64["finalExpr"] == "ror(x0, 0x30)"

    rot32_rows = [
        {"seq": 0, "addr": "0x1000", "text": "ror w8, w0, #20"},
        {"seq": 1, "addr": "0x1004", "text": "ror w0, w8, #20"},
    ]
    lifted_rot32 = lift_trace_slice(rot32_rows, register="x0")
    assert lifted_rot32["finalExpr"] == "ror32(x0, 8)"

    # --- 3. Ordinary multi-caller `ret` in full+recordRegs trace is NOT a VMP dispatcher ---
    helper_rows = []
    seq_n = 0
    for caller in (0x2000, 0x2020, 0x2040, 0x2060) * 3:
        ret_va = caller + 4
        r_snap = ["0x0"] * 31
        r_snap[30] = hex(ret_va)
        helper_rows.extend([
            {"seq": seq_n, "addr": hex(caller), "text": "bl #0x3000", "regs": r_snap},
            {"seq": seq_n + 1, "addr": "0x3000", "text": "ldr x30, [sp], #0x10", "regs": r_snap},
            {"seq": seq_n + 2, "addr": "0x3004", "text": "ret", "regs": r_snap},
            {"seq": seq_n + 3, "addr": hex(ret_va), "text": "nop", "regs": r_snap},
        ])
        seq_n += 4
    assert analyze_vmp_rows(helper_rows)["likelyVmpDispatchers"] == []
    assert profile_vm_architecture(helper_rows)["likelyVmpDispatchers"] == []

    # --- 4. AAPCS64 32-bit `wN` dirty upper bits in JNIEnv + bounded boundary replay lookahead ---
    wb = Arm64EmuWorkbench()
    env_p = wb.setup_jni_env()
    arr_h = wb.jni_register_object(bytearray(b"0123456789abcdef"))
    dst_buf = wb.malloc(32)
    fn_get_region = wb._stub_by_name["JNIEnv::GetByteArrayRegion"]
    # Pass dirty upper 32 bits in X2 (start = 0xdeadbeef_00000004) and X3 (len = 0xcafebabe_00000008)!
    r_jni32 = wb.run_call(
        fn_get_region,
        [env_p, arr_h, 0xDEADBEEF00000004, 0xCAFEBABE00000008, dst_buf],
        record_boundaries=True,
    )
    assert r_jni32["completed"] is True
    assert bytes(wb.uc.mem_read(dst_buf, 8)) == b"456789ab"
    assert r_jni32["boundaries"][0]["outMemWrites"][0]["hex"] == b"456789ab".hex()

    # Bounded replay lookahead: 10 unmatched leading events must NOT get swallowed by a single call!
    queue = [{"kind": "external_stub", "name": f"other_fn_{k}", "returnX0": "0x1"} for k in range(10)]
    queue.append({"kind": "external_stub", "name": "target_fn", "returnX0": "0x777"})
    fn_t = wb.register_external_stub("target_fn", {"return": 0x111})
    r_bounded = wb.run_call(fn_t, [], replay_boundaries=queue)
    assert r_bounded["returnX0"] == 0x111  # beyond _MAX_REPLAY_LOOKAHEAD=6 -> live fallback, queue NOT drained!
    assert r_bounded["boundaryReplay"] == {"matched": 0, "missed": 1, "skipped": 0}


def test_stack_vm_vsp_lifting_and_complex_handler_ssa_temp_decomposition(tmp_path: Path) -> None:
    """Verify:
      1. Stack-VM (`VSP` push/pop virtual stack machine without any indexed VRF) automatically
         detects `vspBaseReg='x21'` (`vspSlotBits=64`) and lifts `PUSH_IMM`, `STACK_XOR`,
         `STACK_ADD`, and `STACK_RET` into clean `vsp[slot]` + `vsp += / -= 1` C code!
      2. Jumbo multi-op ARX/mix VM handlers automatically factor nested sub-expressions into
         local SSA temporaries (`uint64_t t0 = ...;`) with common-subexpression elimination.
    """
    import struct
    from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, _sym_e, factor_complex_expr_temps

    def _enc_arm64_elf(code_va: int, insn_words: list[int]) -> bytes:
        code_bytes = b"".join(struct.pack("<I", w) for w in insn_words)
        ehdr_sz, phdr_sz, file_off = 64, 56, 0x1000
        ehdr = struct.pack(
            "<4sBBBB8sHHIQQQIHHHHHH",
            b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
            3, 183, 1, code_va, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, 1, 0, 0, 0,
        )
        phdr = struct.pack(
            "<IIQQQQQQ",
            1, 5, file_off, code_va, code_va, len(code_bytes), len(code_bytes), 0x1000,
        )
        return ehdr + phdr + b"\x00" * (file_off - len(ehdr) - len(phdr)) + code_bytes

    # 9-byte Stack-VM instruction format (stride=16B, VPC=x20, VSP=x21, JmpTable=x22):
    # Dispatcher prelude @ 0x20000..0x20010:
    #   0x20000: ldrb w9, [x20]               -> 0x39400289  (opcode u8[+0])
    #   0x20004: ldr  x10, [x20, #8]          -> 0xf940068a  (imm64 u64[+8])
    #   0x20008: add  x20, x20, #0x10         -> 0x91004294  (vpc += 16)
    #   0x2000c: ldr  x13, [x22, w9, uxtw #3] -> 0xf8695acd
    #   0x20010: br   x13                     -> 0xd61f01a0
    # H0 PUSH_IMM64 @ 0x20100:
    #   str x10, [x21], #8                    -> 0xf80086aa
    #   b   0x20000                           -> 0x17ffffbf
    # H1 STACK_XOR (pop b; pop a; push a^b) @ 0x20120:
    #   ldr x8, [x21, #-8]!                   -> 0xf85f8ea8
    #   ldr x9, [x21, #-8]!                   -> 0xf85f8ea9
    #   eor x8, x9, x8                        -> 0xca080128
    #   str x8, [x21], #8                     -> 0xf80086a8
    #   b   0x20000                           -> 0x17ffffb7
    # H2 STACK_ADD (pop b; pop a; push a+b) @ 0x20140:
    #   ldr x8, [x21, #-8]!                   -> 0xf85f8ea8
    #   ldr x9, [x21, #-8]!                   -> 0xf85f8ea9
    #   add x8, x9, x8                        -> 0x8b080128
    #   str x8, [x21], #8                     -> 0xf80086a8
    #   b   0x20000                           -> 0x17ffffaf
    # H3 STACK_RET (pop x0; ret) @ 0x20160:
    #   ldr x0, [x21, #-8]!                   -> 0xf85f8ea0
    #   ret                                   -> 0xd65f03c0
    words = [0xD503201F] * (0x200 // 4)
    words[0:5] = [0x39400289, 0xF940068A, 0x91004294, 0xF8695ACD, 0xD61F01A0]
    words[0x100 // 4 : 0x100 // 4 + 2] = [0xF80086AA, 0x17FFFFBF]
    words[0x120 // 4 : 0x120 // 4 + 5] = [0xF85F8EA8, 0xF85F8EA9, 0xCA080128, 0xF80086A8, 0x17FFFFB7]
    words[0x140 // 4 : 0x140 // 4 + 5] = [0xF85F8EA8, 0xF85F8EA9, 0x8B080128, 0xF80086A8, 0x17FFFFAF]
    words[0x160 // 4 : 0x160 // 4 + 2] = [0xF85F8EA0, 0xD65F03C0]

    stack_so = tmp_path / "libstack_vm.so"
    stack_so.write_bytes(_enc_arm64_elf(0x20000, words))

    def _mk_word(op: int, imm: int = 0) -> str:
        return struct.pack("<B7xQ", op, imm).hex()

    # Program: PUSH A; PUSH B; XOR; PUSH C; ADD; RET
    events_spec = [
        (0x500000, "0x20100", 0, 0x1122334455667788, 0x600000),
        (0x500010, "0x20100", 0, 0x9E3779B97F4A7C15, 0x600008),
        (0x500020, "0x20120", 1, 0, 0x600010),
        (0x500030, "0x20100", 0, 0xCAFEBABE12345678, 0x600008),
        (0x500040, "0x20140", 2, 0, 0x600010),
        (0x500050, "0x20160", 3, 0, 0x600008),
    ]
    stack_rows = []
    for idx, (vpc, hpc, op_v, imm_v, vsp_v) in enumerate(events_spec):
        regs = ["0x0"] * 31
        regs[9] = hex(op_v)
        regs[10] = hex(imm_v)
        regs[13] = hpc
        regs[20] = hex(vpc + 16)
        regs[21] = hex(vsp_v)
        regs[22] = "0x700000"
        stack_rows.append({
            "seq": idx * 6,
            "dispatchPc": "0x20010",
            "handlerPc": hpc,
            "vpcAddr": hex(vpc),
            "vpcBytesHex": _mk_word(op_v, imm_v),
            "regs": regs,
        })

    prof_stack = profile_vm_architecture(stack_rows, binary_path=stack_so)
    assert prof_stack["dispatcherPrelude"]["vspBaseReg"] == "x21"
    assert prof_stack["dispatcherPrelude"]["vspSlotBits"] == 64
    assert "vrfBaseReg" not in prof_stack["dispatcherPrelude"]
    sc = prof_stack["virtualPseudoC"]
    assert "uint64_t vm_program_devirt(void *vm_state, uint64_t *vsp)" in sc
    assert "vsp[0] = 0x1122334455667788ULL; vsp += 1;" in sc
    assert "vsp[-2] = vsp[-1] ^ vsp[-2]; vsp -= 1;" in sc
    assert "vsp[-2] = vsp[-1] + vsp[-2]; vsp -= 1;" in sc
    assert "return vsp[-1];" in sc

    # 2. Verify complex expression multi-temp SSA decomposition with CSE
    mba = [0]
    shared_mix = _bin_e("^", _bin_e("+", _sym_e("vr[0]"), _sym_e("vr[1]"), mba), _const_e(0x9E3779B97F4A7C15), mba)
    branch_a = _bin_e("rol", shared_mix, _const_e(17), mba)
    branch_b = _bin_e("*", shared_mix, _bin_e("^", _sym_e("vr[2]"), _bin_e(">>", _sym_e("vr[3]"), _const_e(11), mba), mba), mba)
    jumbo = _bin_e("+", branch_a, branch_b, mba)
    t_ctr = [0]
    binds, reduced = factor_complex_expr_temps(jumbo, t_ctr)
    assert len(binds) >= 2
    # `shared_mix` appeared twice in `jumbo` and MUST be CSE-factored into a single temporary `t0`!
    assert binds[0][0] == "t0"
    assert sum(1 for _, sub_e in binds if sub_e == shared_mix) == 1





