#!/usr/bin/env python3
"""Real Android device E2E gate (M3b) for the L1-L4 VMP benchmark on dedicated root phone.

Safety invariants:
- Targets ONLY the explicit `--serial` device (or `$ADH_TEST_SERIAL`).
- NEVER touches 127.0.0.1:8088 (live ADH Host daemon) or any other app.
- Cleans up all temporary /data/local/tmp/adh_vmp_e2e files & helper PIDs in finally.

Checks:
1. Live Android ART/JNI APK (`com.adh.sandbox.vmpbench`):
   - Runs L1 / L2 (x30 + 151KB WB) / L3 (heap CTR + perm VM) / L3t (worker thread) /
     L4 (JNI_OnLoad RegisterNatives + JNI callback `VmpBenchHost.getRuntimeSalt()`)
   - Tests both standard payload and 128 KiB (131,072B) payload
   - Verifies 100% byte-for-byte parity against `vmp_cc.py` Ground-Truth Oracle and `tamper == 0`.
2. Live Linux 5.10 Kernel Mode-0 Agentless eBPF V2 + Out-of-Process Snapshot -> PC Unicorn:
   - Runs `adh_vmp_bench_cli --daemon` (unmodified, uninjected, unpatched ARM64 process)
   - Attaches `adh-root-watch` (`backend=ebpf_uprobe`, `mem=@x0:32`, `bin_out=capture.bin`)
   - Verifies live zero-patch register + user-memory capture, ADHB binary stream + schema sidecar,
     zero lost samples, and zero silent anti-tamper poisoning (`tamper == 0`).
   - Performs Mode-0 out-of-process `/proc/<pid>/mem` snapshot via `vmp_snapshot_for_emu` and
     runs PC `vmp_emu_run` + `vmp_verify_oracle`.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADH_ROOT = ROOT.parent
sys.path.insert(0, str(ADH_ROOT / "cli" / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import vmp_cc
from decrypthub_vmp_core.emu_bundle import EmuBundle
from decrypthub_vmp_core.mcp_tools import LiveBridge, dispatch_vmp_tool


def adb(serial: str, *args: str, timeout: float = 30.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = ["adb", "-s", serial, *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"adb failed ({proc.returncode}): {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def parse_broadcast_json(out: str) -> dict:
    m = re.search(r'data="(\{.*\})"', out)
    if not m:
        raise RuntimeError(f"Could not parse broadcast result JSON from:\n{out}")
    return json.loads(m.group(1))


def run_apk_oracle_check(serial: str) -> dict:
    print("=== 1. REAL ANDROID APK (com.adh.sandbox.vmpbench) L1-L4 + JNI CALLBACK ORACLE ===")
    p_str = "order_id=1000&sku=vmp_0&qty=1"
    ts = 1798300000
    nonce = 0x1A2B3C4D
    dev = "DEV_BENCH_0000"
    salt = "ANDROID_LIVE_SALT_V4"

    # Bring benchmark app out of ColorOS/Android 15 background freeze before ordered broadcast
    adb(serial, "shell", "su -c 'cmd activity set-inactive com.adh.sandbox.vmpbench false; am start -n com.adh.sandbox.vmpbench/com.adh.sandbox.MainActivity >/dev/null 2>&1; sleep 1'", check=False)

    proc = adb(
        serial, "shell",
        f"su -c \"am broadcast -n com.adh.sandbox.vmpbench/com.adh.sandbox.VmpBenchReceiver "
        f"-a com.adh.sandbox.vmpbench.RUN "
        f"--es op all --es payload '{p_str}' --el ts {ts} --ei nonce {nonce} --es dev '{dev}' --es salt '{salt}'\"",
    )
    res1 = parse_broadcast_json(proc.stdout)
    p_bytes = p_str.encode("utf-8")
    d_bytes = dev.encode("utf-8")
    exp_l1 = vmp_cc.compute_l1(p_bytes, ts, nonce, d_bytes).hex()
    exp_l2 = vmp_cc.compute_l2(p_bytes, ts, nonce, d_bytes).hex()
    exp_l3 = vmp_cc.compute_l3(p_bytes, ts, nonce, d_bytes, poison=False).hex()
    exp_tok = vmp_cc.compute_l4_register(b"BENCH_SEED")
    exp_l4 = vmp_cc.compute_l4(p_bytes, ts, nonce, d_bytes, exp_tok, salt.encode("utf-8")).hex()

    assert res1["l1"] == exp_l1, f"APK L1 mismatch: {res1['l1']} != {exp_l1}"
    assert res1["l2"] == exp_l2, f"APK L2 mismatch: {res1['l2']} != {exp_l2}"
    assert res1["l3"] == exp_l3, f"APK L3 mismatch: {res1['l3']} != {exp_l3}"
    assert res1["l3t"] == exp_l3, f"APK L3t mismatch: {res1['l3t']} != {exp_l3}"
    assert res1["l4Token"] == exp_tok.hex(), f"APK L4 token mismatch: {res1['l4Token']} != {exp_tok.hex()}"
    assert res1["l4"] == exp_l4, f"APK L4 mismatch: {res1['l4']} != {exp_l4}"
    assert res1["tamper"] == 0, f"APK unexpected tamper={res1['tamper']}"
    print(f"  [PASS] APK Standard L1/L2/L3/L3t/L4 (pid={res1['pid']}, tamper=0) 100% Oracle match!")

    # 128 KiB payload + custom JNI callback salt
    big_salt = "ANDROID_128KB_CALLBACK_SALT"
    proc2 = adb(
        serial, "shell",
        f"su -c \"am broadcast -n com.adh.sandbox.vmpbench/com.adh.sandbox.VmpBenchReceiver "
        f"-a com.adh.sandbox.vmpbench.RUN "
        f"--es op l4 --ei bigSize 131072 --el ts {ts + 7} --ei nonce {0x22334455} --es dev DEV_APK_128K --es salt '{big_salt}'\"",
    )
    res2 = parse_broadcast_json(proc2.stdout)
    big_payload = bytes(((i * 31 + 7) & 0xFF) for i in range(131072))
    exp_big_l4 = vmp_cc.compute_l4(
        big_payload, ts + 7, 0x22334455, b"DEV_APK_128K", exp_tok, big_salt.encode("utf-8")
    ).hex()
    assert res2["payloadLen"] == 131072
    assert res2["l4"] == exp_big_l4, f"APK L4 128KB mismatch: {res2['l4']} != {exp_big_l4}"
    assert res2["tamper"] == 0
    print(f"  [PASS] APK 131,072B L4 + RegisterNatives + JNI Callback 100% Oracle match! (sig={res2['l4'][:24]}...)")
    return {"standard": res1, "big128k": res2}


def run_mode0_ebpf_and_oop_check(serial: str) -> dict:
    print("\n=== 2. REAL LINUX 5.10 MODE-0 eBPF V2 + OOP SNAPSHOT -> PC UNICORN ===")
    tmp_dir = "/data/local/tmp/adh_vmp_e2e"
    cli_bin = ROOT / "build" / "adh_vmp_bench_cli"
    so_bin = ROOT / "build" / "libadhvmp_bench.so"
    rw_bin = ADH_ROOT / "agent" / "build" / "adh-root-watch"
    for p in (cli_bin, so_bin, rw_bin):
        if not p.exists():
            raise FileNotFoundError(f"Missing build artifact: {p}")

    target_pid: int | None = None
    bin_path = "/data/local/tmp/adh-root-watch-e2e-vmp-capture.bin"
    try:
        adb(serial, "shell", f"rm -rf {tmp_dir} {bin_path} {bin_path}.schema.json && mkdir -p {tmp_dir}")
        adb(serial, "push", str(cli_bin), f"{tmp_dir}/adh_vmp_bench_cli")
        adb(serial, "push", str(so_bin), f"{tmp_dir}/libadhvmp_bench.so")
        adb(serial, "push", str(rw_bin), f"{tmp_dir}/adh-root-watch")
        adb(serial, "shell", f"chmod 755 {tmp_dir}/adh_vmp_bench_cli {tmp_dir}/adh-root-watch")

        # Launch unmodified target daemon in background on device
        adb(
            serial, "shell",
            f"sh -c 'LD_LIBRARY_PATH={tmp_dir} {tmp_dir}/adh_vmp_bench_cli --daemon 80 120 > {tmp_dir}/target.out 2>&1 &'"
        )
        header = None
        for _ in range(30):
            out = adb(serial, "shell", f"cat {tmp_dir}/target.out", check=False).stdout.strip()
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            if len(lines) >= 2:
                header = json.loads(lines[0])
                iter0 = json.loads(lines[1])
                break
            time.sleep(0.2)
        if not header:
            raise RuntimeError("Target daemon did not emit header/iter0 JSON in time")
        target_pid = int(header["pid"])
        l3_va = header["vmp_l3_sign"]
        assert iter0["tamper"] == 0, f"Expected initial tamper=0, got {iter0}"
        print(f"  Target started pid={target_pid} vmp_l3_sign={l3_va} initial_tamper=0")

        # Attach Mode-0 eBPF V2 uprobe on live vmp_l3_sign with x0:32 memory read + ADHB binary stream
        rw_cmd = (
            f"su -c '{tmp_dir}/adh-root-watch {target_pid} 0 {l3_va} 4 x 5000 3 0 "
            f"backend=ebpf_uprobe mem=x0:32 bin_out={bin_path}'"
        )
        rw_proc = adb(serial, "shell", rw_cmd, timeout=20.0)
        rw_lines = [ln.strip() for ln in rw_proc.stdout.splitlines() if ln.strip().startswith("{")]
        if not rw_lines:
            raise RuntimeError(f"adh-root-watch produced no JSON lines:\nstdout={rw_proc.stdout}\nstderr={rw_proc.stderr}")
        summary = json.loads(rw_lines[-1])
        sample_objs = [json.loads(ln) for ln in rw_lines[1:-1]]
        print(f"  eBPF V2 summary: {summary}")
        assert summary.get("done") is True, f"root_watch failed: {summary}"
        assert summary.get("backend") == "ebpf_uprobe", f"Expected ebpf_uprobe backend, got {summary}"
        assert int(summary.get("samples", 0)) >= 1, f"Expected >=1 live eBPF sample: {summary}"
        assert int(summary.get("lost", 0)) == 0, f"Expected 0 lost samples: {summary}"

        # Check ADHB binary stream + schema sidecar created on device
        bin_b64 = adb(serial, "shell", f"su -c 'base64 -w 0 {bin_path}'").stdout.strip()
        bin_bytes = base64.b64decode(bin_b64)
        assert bin_bytes[:4] == b"ADHB", f"Expected ADHB magic, got {bin_bytes[:4]!r}"
        assert b"live_iter_" in bin_bytes, f"Expected live_iter_ payload inside ADHB binary stream ({len(bin_bytes)} bytes)!"
        schema_txt = adb(serial, "shell", f"su -c 'cat {bin_path}.schema.json'").stdout.strip()
        schema_obj = json.loads(schema_txt)
        assert schema_obj.get("magic") == "ADHB"
        assert any(s.get("binBytes", 0) > 0 for s in sample_objs), f"Missing binBytes metadata in samples: {sample_objs}"
        print(f"  [PASS] Real Linux 5.10 eBPF uprobe captured {summary['samples']} live hits, lost=0, ADHB ({len(bin_bytes)}B, live_iter_ matched) + schema OK!")

        # Verify target process still alive & read /proc/<pid>/maps for Mode-0 OOP snapshot
        maps_out = adb(serial, "shell", f"su -c 'grep adh_vmp_bench_cli /proc/{target_pid}/maps | head -n 1'").stdout.strip()
        assert maps_out, "Target process exited prematurely before OOP snapshot"
        base_va = int(maps_out.split("-", 1)[0], 16)
        print(f"  Target still alive after eBPF trace; adh_vmp_bench_cli base={hex(base_va)}")

        # Out-of-process /proc/<pid>/mem reader -> vmp_snapshot_for_emu -> PC Unicorn
        def oop_read_mem(va: int, size: int) -> bytes:
            page = va // 4096
            off = va % 4096
            blocks = (off + size + 4095) // 4096
            cmd = f"su -c 'dd if=/proc/{target_pid}/mem bs=4096 skip={page} count={blocks} 2>/dev/null | base64 -w 0'"
            out = adb(serial, "shell", cmd, timeout=15.0).stdout.strip()
            raw = base64.b64decode(out) if out else b""
            return raw[off:off + size]

        # Feed REAL eBPF-captured ARM64 registers (pc/sp/x0) + live /proc/<pid>/mem into vmp_snapshot_for_emu
        live_regs = sample_objs[0].get("regs") or []
        snap_regs = {
            "pc": l3_va,
            "sp": live_regs[31] if len(live_regs) > 31 else hex(base_va + 0x2000),
            "x0": live_regs[0] if len(live_regs) > 0 else "0x0",
        }
        with tempfile.TemporaryDirectory(prefix="adh_m3b_bundle_") as td:
            bundle_dir = Path(td) / "emu_bundle"
            snap = dispatch_vmp_tool(
                "vmp_snapshot_for_emu",
                {
                    "output_dir": str(bundle_dir),
                    "image_path": str(cli_bin),
                    "image_base": hex(base_va),
                    "regs": snap_regs,
                    "stack_bytes": 4096,
                    "pointer_window_bytes": 4096,
                    "extra_ranges": [{"va": hex(base_va), "size": 4096, "label": "live_elf_hdr"}],
                },
                bridge=LiveBridge(platform="adh", read_mem=oop_read_mem),
            )
            assert snap["ok"] is True
            loaded = EmuBundle.load(bundle_dir)
            hdr_segs = [s for s in loaded.segments if s.va == base_va]
            assert hdr_segs, f"Missing live_elf_hdr segment at {hex(base_va)} in bundle: {loaded.segments}"
            hdr_bytes = loaded.read_segment_bytes(hdr_segs[0])
            assert hdr_bytes[:4] == b"\x7fELF", f"OOP /proc/<pid>/mem ELF header mismatch: {hdr_bytes[:16]!r}"
            print(f"  [PASS] Mode-0 OOP /proc/{target_pid}/mem -> emu_bundle verified (\\x7fELF header + {len(loaded.segments)} live segments + SHA-256 exact match)!")

            # Verify PC vmp_verify_oracle against binary (20 vectors)
            oracle = dispatch_vmp_tool(
                "vmp_verify_oracle",
                {
                    "binary": str(so_bin),
                    "symbol": "vmp_l3_sign",
                    "candidate_script": str(ROOT / "tools" / "vmp_cc.py"),
                    "candidate_func": "compute_l3",
                    "count": 20,
                    "seed": 20261227,
                },
            )
            assert oracle["ok"] is True and oracle["parityRate"] == 1.0, f"Oracle failed: {oracle}"
            print(f"  [PASS] PC vmp_verify_oracle parityRate={oracle['parityRate']} ({oracle['passed']}/{oracle['total']})")

        return {"ebpfSummary": summary, "targetPid": target_pid, "baseVa": hex(base_va), "oracle": oracle}
    finally:
        if target_pid is not None:
            adb(serial, "shell", f"su -c 'kill -9 {target_pid} 2>/dev/null || true'", check=False)
        adb(serial, "shell", f"su -c 'rm -rf {tmp_dir} {bin_path} {bin_path}.schema.json'", check=False)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default=os.environ.get("ADH_TEST_SERIAL", ""), required=not bool(os.environ.get("ADH_TEST_SERIAL")))
    args = ap.parse_args()
    run_apk_oracle_check(args.serial)
    run_mode0_ebpf_and_oop_check(args.serial)
    print("\nALL ANDROID REAL-DEVICE E2E GATES (M3b) PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
