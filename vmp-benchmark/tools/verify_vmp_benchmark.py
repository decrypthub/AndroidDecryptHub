#!/usr/bin/env python3
"""End-to-end verification of the compiled ARM64 VMP benchmark (L1 / L2 / L3)
using the shared PC-side `binary_vmp` static analyzer and `Arm64EmuWorkbench`.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADH_CLI_SRC = ROOT.parent / "cli" / "src"
sys.path.insert(0, str(ADH_CLI_SRC))
sys.path.insert(0, str(ROOT / "tools"))

from adh.binary_vmp import analyze_binary_vmp
from adh.emu_workbench import Arm64EmuWorkbench
import vmp_cc


def main() -> int:
    so = ROOT / "build" / "libadhvmp_bench.so"
    if not so.exists():
        print(f"MISSING binary: {so} (run bash build.sh first)")
        return 2

    print("=== 1. STATIC BINARY VMP ANALYSIS ===")
    rep = analyze_binary_vmp(so)
    print(f"format={rep['format']} symbols={rep['symbolCount']}")
    assert rep["format"] == "elf"
    assert len(rep["x30InlineDispatchers"]) >= 1, "Failed to detect L2 x30 inline dispatcher!"
    d0 = rep["x30InlineDispatchers"][0]
    assert len(d0["callSites"]) >= 1, "Failed to detect L2 x30 call site!"
    cs0 = d0["callSites"][0]
    print(f"  x30 disp={d0['dispatcherVa']} ({d0['symbol']}) bl={cs0['blVa']} states={cs0['stateCount']} blocks={len(cs0['blocks'])} start={cs0['startState']}")
    assert cs0["stateCount"] == 4, f"Expected 4 x30 states, got {cs0['stateCount']}"
    assert len(cs0["blocks"]) == 4, f"Expected 4 BFS blocks, got {len(cs0['blocks'])}"

    assert len(rep["indirectBranches"]) >= 1, "Failed to detect L3 computed-goto indirect branch!"
    print(f"  indirectBranches={len(rep['indirectBranches'])} ({[b['va'] + ':' + b['reg'] for b in rep['indirectBranches'][:4]]})")

    svc_nrs = [s["syscallNr"] for s in rep["directSyscalls"]]
    print(f"  directSyscalls={[(s['va'], s['syscallNr']) for s in rep['directSyscalls']]}")
    assert 56 in svc_nrs and 63 in svc_nrs and 57 in svc_nrs, f"Missing openat/read/close direct svc: {svc_nrs}"

    wb_luts = rep["whiteboxLutCandidates"]
    print(f"  whiteboxLutCandidates={wb_luts}")
    assert wb_luts and wb_luts[0]["sizeBytes"] >= 140000, f"Failed to locate 151KB white-box AES table: {wb_luts}"

    print("\n=== 2. UNICORN ARM64 EXECUTION vs GROUND TRUTH ORACLE ===")
    emu = Arm64EmuWorkbench(so)
    vecs = vmp_cc.emit_vectors(5)
    for idx, v in enumerate(vecs):
        p_bytes = v["payload"].encode("ascii")
        p_ptr = emu.alloc_bytes(p_bytes)
        d_ptr = emu.alloc_cstr(v["device_id"])
        out_ptr = emu.malloc(64)
        for lvl, fn in [("l1", "vmp_l1_sign"), ("l2", "vmp_l2_sign"), ("l3", "vmp_l3_sign")]:
            res = emu.run_call(fn, [p_ptr, len(p_bytes), v["ts"], v["nonce"], d_ptr, out_ptr])
            got = bytes(emu.uc.mem_read(out_ptr, 32)).hex()
            exp = v[lvl]
            rc = res["returnX0"]
            assert rc == 32, f"vec[{idx}] {fn} rc={rc}"
            assert got == exp, f"vec[{idx}] {lvl} MISMATCH: got={got} exp={exp}"
        emu.free(p_ptr)
        emu.free(d_ptr)
        emu.free(out_ptr)
    print("  ALL 5x3 = 15 VECTORS (L1, L2 x30+WB, L3 heap-CTR+perm-VM) EXACT MATCH 100%!")

    captured_keys = {k["keyHex"] for k in emu.scan_live_aes_schedules()}
    print(f"  Captured live AES-128 schedules ({len(captured_keys)}): {sorted(captured_keys)}")
    assert vmp_cc.L3_STREAM_KEY.hex() in captured_keys, "Missed L3 AES-CTR stream key schedule!"
    assert vmp_cc.L3_VM_MIX_KEY.hex() in captured_keys, "Missed L3 AES mix key schedule!"

    print("\n=== 3. L3 SILENT ANTI-TAMPER POISON VERIFICATION ===")
    # Test 3A: TracerPid != 0 via direct svc #0
    emu_traced = Arm64EmuWorkbench(so, tracer_pid=4242)
    v0 = vecs[0]
    p_bytes = v0["payload"].encode("ascii")
    p_ptr = emu_traced.alloc_bytes(p_bytes)
    d_ptr = emu_traced.alloc_cstr(v0["device_id"])
    out_ptr = emu_traced.malloc(64)
    res_t = emu_traced.run_call("vmp_l3_sign", [p_ptr, len(p_bytes), v0["ts"], v0["nonce"], d_ptr, out_ptr])
    got_t = bytes(emu_traced.uc.mem_read(out_ptr, 32)).hex()
    assert res_t["returnX0"] == 32
    assert got_t == v0["l3_poisoned"], f"TracerPid poison mismatch: got={got_t} exp={v0['l3_poisoned']}"
    tamper_bits = emu_traced.run_call("vmp_l3_tamper_status")["returnX0"]
    print(f"  3A TracerPid=4242 -> silent poisoned sig OK (tamper_bits={tamper_bits:#x})")
    assert tamper_bits == 2

    # Test 3B: Prologue inline-patch tamper (after clean baseline call establishes expected CRC)
    emu_patch = Arm64EmuWorkbench(so, tracer_pid=0)
    p_ptr = emu_patch.alloc_bytes(p_bytes)
    d_ptr = emu_patch.alloc_cstr(v0["device_id"])
    out_ptr = emu_patch.malloc(64)
    emu_patch.run_call("vmp_l3_sign", [p_ptr, len(p_bytes), v0["ts"], v0["nonce"], d_ptr, out_ptr])
    assert bytes(emu_patch.uc.mem_read(out_ptr, 32)).hex() == v0["l3"]
    # Patch byte +12 of vmp_l3_op_prologue? Inspect its prologue insns and flip an innocuous bit or overwrite insn with equivalent `orr xzr, xzr, xzr` (nop) if safe;
    # Wait: even simpler, check vmp_l3_op_prologue size and patch a `nop` only if it's after ret or replace `x2` harmlessly, OR patch 1st insn with `mov x16, x16` (0xaa1003f0) — wait, 1st insn does work!
    # Instead, let's check disassembly of vmp_l3_op_prologue and just verify tamper check fires when a harmless reg-nop replaces padding or after ret (still inside 16 bytes)!
    prol_va = emu_patch.resolve_symbol("vmp_l3_op_prologue")
    prol_insns = list(emu_patch.md.disasm(bytes(emu_patch.uc.mem_read(prol_va, 32)), prol_va))
    print("  vmp_l3_op_prologue insns:", [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in prol_insns[:6]])
    # Temporarily patch byte 12 only if insn at +12 is past ret, else test `check_tamper` via swapping byte and seeing CRC mismatch:
    ret_idx = next((idx for idx, ins in enumerate(prol_insns[:4]) if ins.mnemonic == "ret"), None)
    if ret_idx is not None and ret_idx < 3:
        patch_off = (ret_idx + 1) * 4
        emu_patch.patch_bytes(prol_va + patch_off, b"\x1f\x20\x03\xd5")
    else:
        # Patch `vmp_l3_op_prologue` to a stub that still copies VR[0..7]->VR[24..31] (simulating a real Dobby trampoline!)
        # Actually, a real Dobby hook jumps to a trampoline that executes the original prologue; we can simulate that directly!
        tramp = emu_patch.malloc(64)
        orig_16 = bytes(emu_patch.uc.mem_read(prol_va, 16))
        # Build tiny trampoline: wait, heap isn't exec unless mapped exec — use stub space or just write `b` to original+4?
        # Even cleaner: copy all 32 bytes to stub space and branch there!
        import struct
        stub_addr = emu_patch._stub_cursor + 0x1000
        emu_patch.uc.mem_write(stub_addr, bytes(emu_patch.uc.mem_read(prol_va, 64)))
        # Patch prol_va with `ldr x16, #8; br x16; .quad stub_addr` (16-byte Dobby-style absolute branch!)
        dobby_patch = struct.pack("<IIQ", 0x58000050, 0xD61F0200, stub_addr)
        emu_patch.patch_bytes(prol_va, dobby_patch)

    res_p = emu_patch.run_call("vmp_l3_sign", [p_ptr, len(p_bytes), v0["ts"], v0["nonce"], d_ptr, out_ptr])
    got_p = bytes(emu_patch.uc.mem_read(out_ptr, 32)).hex()
    tamper_bits_p = emu_patch.run_call("vmp_l3_tamper_status")["returnX0"]
    print(f"  3B Dobby 16B inline-patch -> rc={res_p['returnX0']} tamper_bits={tamper_bits_p:#x} sig={got_p}")
    assert res_p["returnX0"] == 32
    assert tamper_bits_p == 1
    assert got_p == v0["l3_poisoned"], f"Inline-patch poison mismatch: got={got_p} exp={v0['l3_poisoned']}"
    print("  3B CONFIRMED: 16B Dobby-style inline hook runs WITHOUT crashing and silently returns exact poisoned fake signature!")

    print("\n=== 4. L2 MULTI-PROGRAM CLUSTERING + ARMV8 CRYPTO + L4 CHAIN (>128KB) ===")
    rep_mp = analyze_binary_vmp(so, cluster_interpreter="vmp_l2_multiprog_interp")
    mp_groups = rep_mp["interpreterClusters"]["uniqueProgramGroups"]
    print(f"  L2 multiprog callsites={rep_mp['interpreterClusters']['totalCallsites']} uniqueGroups={mp_groups}")
    assert mp_groups >= 3, f"Expected >=3 distinct (prog,len,meta) clusters, got {mp_groups}"
    assert len(rep["armv8CryptoPages"]) >= 1, f"Expected ARMv8 crypto page from vmp_l2_armv8_mix: {rep['armv8CryptoPages']}"
    print(f"  ARMv8 crypto pages detected: {rep['armv8CryptoPages']}")

    # L4 multi-hop registration + >128KB payload signing vs Ground-Truth Oracle
    emu4 = Arm64EmuWorkbench(so)
    seed_ptr = emu4.alloc_bytes(b"BENCH_SEED")
    tok_ptr = emu4.malloc(64)
    rt = emu4.run_call("vmp_l4_register_session", [seed_ptr, 10, tok_ptr])["returnX0"]
    assert rt == 32
    got_tok = bytes(emu4.uc.mem_read(tok_ptr, 32))
    exp_tok = vmp_cc.compute_l4_register(b"BENCH_SEED")
    assert got_tok == exp_tok, f"L4 token mismatch: {got_tok.hex()} != {exp_tok.hex()}"

    big_payload = bytes(((i * 31 + 7) & 0xFF) for i in range(131072))  # 128 KiB payload!
    bp_ptr = emu4.alloc_bytes(big_payload)
    dev_ptr = emu4.alloc_cstr("DEV_BIG_128K")
    out4_ptr = emu4.malloc(64)
    r4 = emu4.run_call("vmp_l4_sign", [bp_ptr, len(big_payload), 1798300123, 0xCAFE1234, dev_ptr, tok_ptr, 0, 0, out4_ptr])
    assert r4["returnX0"] == 32, f"vmp_l4_sign 128KB failed rc={r4['returnX0']}"
    got4 = bytes(emu4.uc.mem_read(out4_ptr, 32)).hex()
    exp4 = vmp_cc.compute_l4(big_payload, 1798300123, 0xCAFE1234, b"DEV_BIG_128K", exp_tok, b"DEFAULT_L4_SALT").hex()
    assert got4 == exp4, f"L4 128KB MISMATCH: got={got4} exp={exp4}"
    print(f"  L4 multi-hop token + 131,072B payload EXACT MATCH 100%! (sig={got4[:24]}...)")

    print("\nALL VMP BENCHMARK (L1-L4) VERIFICATIONS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
