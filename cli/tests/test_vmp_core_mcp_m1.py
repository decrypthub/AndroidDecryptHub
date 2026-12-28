"""M1 End-to-End Tests for unified `vmp_core` + all 8 native `vmp_*` MCP tools (ADH TransparentProxy)."""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from adh.endpoint import HostEndpoint
from adh.stdio import TransparentProxy
from adh.vmp_core import (
    Arm64EmuWorkbench,
    EmuBundle,
    scan_buffer_aes256_schedules,
    strip_arm64_pac,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_ENV_BENCH_SO = os.environ.get("ADH_VMP_BENCH_SO") or os.environ.get("VMP_BENCH_SO")
_ENV_ORACLE = os.environ.get("ADH_VMP_BENCH_ORACLE") or os.environ.get("VMP_BENCH_ORACLE")
_ENV_IDH = os.environ.get("ADH_IDH_VMP_DIR") or os.environ.get("IDH_VMP_DIR")
BENCH_SO = Path(_ENV_BENCH_SO or (REPO_ROOT / "vmp-benchmark/build/libadhvmp_bench.so")).expanduser()
BENCH_ORACLE = Path(_ENV_ORACLE or (REPO_ROOT / "vmp-benchmark/tools/vmp_cc.py")).expanduser()
SYNC_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sync_vmp_core.py"
IDH_VMP_DIR = Path(_ENV_IDH).expanduser() if _ENV_IDH else None


def _make_aes256_schedule_le(key32: bytes) -> bytes:
    from adh.vmp_core.emu_workbench import _AES_RCON, _rotword, _subword

    words = list(struct.unpack(">8I", key32))
    for i in range(8, 60):
        prev = words[i - 1]
        if i % 8 == 0:
            prev = _subword(_rotword(prev)) ^ _AES_RCON[i // 8 - 1]
        elif i % 8 == 4:
            prev = _subword(prev)
        words.append(words[i - 8] ^ prev)
    return struct.pack("<60I", *words)


@pytest.fixture
def mock_adh_host():
    mem_pages = {
        0x55550000: b"LAZY_LIVE_FETCH_MAGIC_OK\x00" + b"\xAB" * (4096 - 25),
        0x70000000: b"\x11" * 4096,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = req.get("method")
            if method == "tools/list":
                res = {"tools": [{"name": "quick_triage", "description": "Triage", "inputSchema": {"type": "object"}}]}
            elif method == "tools/call" and req["params"]["name"] == "memory_read":
                a = req["params"]["arguments"]
                va = int(a["addr"], 0)
                sz = int(a["size"])
                page = va & ~0xFFF
                blob = mem_pages.get(page)
                if blob is None:
                    res = {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "unmapped"})}]}
                else:
                    off = va - page
                    chunk = blob[off:off + sz]
                    res = {"content": [{"type": "text", "text": json.dumps({"ok": True, "hex": chunk.hex()})}]}
            else:
                res = {"content": [{"type": "text", "text": json.dumps({"ok": True})}]}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode())

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    th = Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(3)


def test_vmp_core_aes256_and_pac():
    assert strip_arm64_pac(0x0082_0001_0002_3456) == 0x0000_0001_0002_3456

    key32 = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    sched = b"\x00" * 12 + _make_aes256_schedule_le(key32) + b"\xFF" * 16
    hits = scan_buffer_aes256_schedules(sched, 0x4000_0000)
    assert any(h["keyHex"] == key32.hex() and h["keyBits"] == 256 for h in hits)


@pytest.mark.skipif(
    IDH_VMP_DIR is None or not IDH_VMP_DIR.is_dir(),
    reason="IDH sibling vmp_core not available; set ADH_IDH_VMP_DIR to run ADH/IDH parity sync check",
)
def test_vmp_core_sync_parity():
    proc = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        env={**os.environ, "ADH_IDH_VMP_DIR": str(IDH_VMP_DIR)},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_lazy_live_fetch_and_jni_env_stub(tmp_path):
    # 1. Lazy Live-Fetch: ARM64 code reads [x0] from unmapped VA 0x55550000 -> fetched & cached into EmuBundle!
    fetched_calls: list[int] = []
    target_page = 0x55550000
    secret_val = 0xCAFE_BABE_1234_5678
    page_blob = struct.pack("<Q", secret_val) + b"\x00" * (4096 - 8)

    def _fetcher(page: int, size: int) -> bytes | None:
        fetched_calls.append(page)
        return page_blob if page == target_page else None

    bundle_dir = tmp_path / "lazy_bundle"
    # Tiny ARM64 code: `ldr x0, [x0]; ret`
    code = struct.pack("<II", 0xF9400000, 0xD65F03C0)
    EmuBundle.create(
        bundle_dir,
        platform="android",
        raw_segments=[{"va": 0x20000000, "data": code, "perms": "r-x", "label": "code"}],
        regs={"pc": 0x20000000},
    )
    wb = Arm64EmuWorkbench(page_fetcher=_fetcher)
    wb.load_snapshot_bundle(bundle_dir)
    res = wb.run_call(0x20000000, [target_page])
    assert res["returnX0"] == secret_val
    assert fetched_calls == [target_page]
    assert len(res["lazyPagesFetched"]) == 1

    # Re-run completely offline (page_fetcher=None): page must load from bundle's lazy_pages/ cache!
    wb2 = Arm64EmuWorkbench(page_fetcher=None)
    wb2.load_snapshot_bundle(bundle_dir)
    res2 = wb2.run_call(0x20000000, [target_page])
    assert res2["returnX0"] == secret_val

    # 2. JNIEnv stub: ARM64 code calls `(*env)->GetVersion(env)` (slot 4 -> offset 32)
    #   ldr x9, [x0]; ldr x9, [x9, #32]; br x9
    jni_code = struct.pack("<III", 0xF9400009, 0xF9401129, 0xD61F0120)
    wb_jni = Arm64EmuWorkbench()
    code_va = 0x21000000
    wb_jni.uc.mem_map(code_va, 4096)
    wb_jni.uc.mem_write(code_va, jni_code)
    env_ptr = wb_jni.setup_jni_env({"Demo.getToken": "TOK_999"})
    res_jni = wb_jni.run_call(code_va, [env_ptr])
    assert res_jni["returnX0"] == 0x00010006  # JNI_VERSION_1_6


@pytest.mark.skipif(
    not BENCH_SO.is_file(),
    reason=f"compiled ARM64 VMP benchmark .so not present at {BENCH_SO} (build vmp-benchmark or set ADH_VMP_BENCH_SO)",
)
def test_all_9_vmp_mcp_tools_over_adh_proxy(mock_adh_host, tmp_path):
    proxy = TransparentProxy(HostEndpoint.from_url(mock_adh_host), profile="focused")

    # 1. tools/list exposes all 9 vmp_* tools
    listed = proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    names = {t["name"] for t in listed}
    for req_tool in (
        "vmp_analyze_binary",
        "vmp_disasm",
        "vmp_snapshot_for_emu",
        "vmp_emu_run",
        "vmp_emu_dispatch",
        "vmp_emu_diff",
        "vmp_analyze_trace",
        "vmp_probe_crypto",
        "vmp_verify_oracle",
    ):
        assert req_tool in names

    def _call(tool: str, args: dict) -> dict:
        resp = proxy.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}})
        assert resp["result"].get("isError") is not True, resp
        return resp["result"]["structuredContent"]

    # 2. vmp_analyze_binary (SQLite cache miss -> hit + symbols + syscallName + x30 + whitebox)
    so_copy = tmp_path / "libadhvmp_bench.so"
    so_copy.write_bytes(BENCH_SO.read_bytes())
    bin_r1 = _call("vmp_analyze_binary", {"path": str(so_copy), "use_cache": True})
    assert bin_r1["ok"] is True and bin_r1["fromCache"] is False
    assert len(bin_r1["x30InlineDispatchers"]) >= 1
    assert any(s["name"] == "vmp_l3_sign" for s in bin_r1["symbols"])
    assert any(sc.get("syscallName") == "openat" for sc in bin_r1["directSyscalls"])
    assert bin_r1["whiteboxLutCandidates"][0]["sizeBytes"] == 151552
    bin_r2 = _call("vmp_analyze_binary", {"path": str(so_copy), "use_cache": True})
    assert bin_r2["fromCache"] is True

    # 2b. vmp_disasm across all 4 modes + auto-stripping Unicorn PIE runtime slide (0x100000000+)
    dis_r = _call("vmp_disasm", {"path": str(BENCH_SO), "mode": "disasm", "target": "vmp_l3_sign", "count": 40})
    assert dis_r["ok"] is True and dis_r["instructionCount"] >= 20
    # Passing Unicorn runtime VA auto-normalizes cleanly
    fva = int(dis_r["startVa"], 16)
    dis_rt = _call("vmp_disasm", {"path": str(BENCH_SO), "mode": "disasm", "target": hex(0x1_0000_0000 + fva), "count": 10})
    assert dis_rt["normalizedFrom"] == hex(0x1_0000_0000 + fva)
    assert dis_rt["startVa"] == dis_r["startVa"]
    sym_r = _call("vmp_disasm", {"path": str(BENCH_SO), "mode": "symbols", "filter": "vmp_l3"})
    assert any(s["name"] == "vmp_l3_sign" for s in sym_r["symbols"])
    str_r = _call("vmp_disasm", {"path": str(BENCH_SO), "mode": "strings", "filter": "/proc/self/status"})
    assert str_r["totalMatches"] >= 1
    bytes_r = _call("vmp_disasm", {"path": str(BENCH_SO), "mode": "bytes", "target": str_r["strings"][0]["va"], "size": 32})
    assert "/proc/self/status" in bytes_r["asciiPreview"]
    # R_AARCH64_RELATIVE relocation resolution in .data.rel.ro (computed-goto handler jump table!)
    relro_sec = next((s for s in bin_r1["sectionsDetail"] if s["name"] == ".data.rel.ro"), None)
    if relro_sec:
        jt_r = _call("vmp_disasm", {"path": str(BENCH_SO), "mode": "bytes", "target": relro_sec["va"], "size": 160})
        assert len(jt_r.get("relocatedTargets") or []) >= 10

    # 3. vmp_snapshot_for_emu via live bridge
    snap_dir = tmp_path / "snap_out"
    snap = _call("vmp_snapshot_for_emu", {
        "output_dir": str(snap_dir),
        "regs": {"sp": "0x70000100", "x0": "0x55550000"},
        "stack_bytes": 4096,
    })
    assert snap["ok"] is True and snap["segmentCount"] >= 2

    # 4. vmp_emu_run (with hook_pcs + memoryMap + syscall names + region labels + trace export)
    br_disp = bin_r1["indirectBranches"][0]["va"]
    trace_file = tmp_path / "l3_trace.jsonl"
    emu_r = _call("vmp_emu_run", {
        "binary": str(BENCH_SO),
        "symbol": "vmp_l3_sign",
        "args": [
            {"type": "bytes", "hex": b"hello-vmp".hex()},
            9,
            1798300100,
            0x12345678,
            {"type": "cstr", "value": "dev_mcp_1"},
            {"type": "outbuf", "size": 32},
        ],
        "hook_pcs": [{"pc": br_disp, "max_hits": 2, "regs": ["x0", "x23"], "deref": [{"reg": "x23", "size": 32}]}],
        "record_trace": True,
        "record_mem": True,
        "trace_out": str(trace_file),
    })
    assert emu_r["returnX0"] == 32
    assert emu_r["executedInsns"] > 1000
    assert emu_r["memoryMap"]["heapBase"] == "0x400000000"
    assert any(sc.get("name") == "openat" for sc in emu_r["syscalls"])
    assert len(emu_r["aesSchedules"]) >= 2
    assert all("region" in s for s in emu_r["aesSchedules"])
    assert len(emu_r["hookHits"]) == 2
    assert len(emu_r["hookHits"][0]["deref"][0]["hex"]) == 64
    assert trace_file.is_file()

    tr_r = _call("vmp_analyze_trace", {"path": str(trace_file), "mode": "vmp"})
    assert tr_r["ok"] is True
    assert len(tr_r["likelyVmpDispatchers"]) >= 1
    assert len(tr_r["vmStream"]) >= 1

    # 5. vmp_emu_dispatch with active 0..3 state probing + handlerDisasm on L2 x30 dispatcher!
    x30_disp = bin_r1["x30InlineDispatchers"][0]["dispatcherVa"]
    disp_r = _call("vmp_emu_dispatch", {
        "binary": str(BENCH_SO),
        "symbol": "vmp_l2_sign",
        "dispatch_pc": x30_disp,
        "opcode_reg": "x0",
        "probe_opcodes": True,
        "probe_range": 4,
        "args": [
            {"type": "bytes", "hex": b"abc".hex()},
            3,
            1798300100,
            0x22334455,
            {"type": "cstr", "value": "dev_disp"},
            {"type": "outbuf", "size": 32},
        ],
    })
    assert disp_r["totalDispatchHits"] == 4
    assert len(disp_r["probedOpcodeMap"]) == 4
    assert len(disp_r["handlerDisasm"]) >= 1

    # 6. vmp_emu_diff (1 flipped payload byte on L1)
    diff_r = _call("vmp_emu_diff", {
        "binary": str(BENCH_SO),
        "symbol": "vmp_l1_sign",
        "args_a": [{"type": "bytes", "hex": b"AAAA".hex()}, 4, 1798300000, 1, {"type": "cstr", "value": "d"}, {"type": "outbuf", "size": 32}],
        "args_b": [{"type": "bytes", "hex": b"BAAA".hex()}, 4, 1798300000, 1, {"type": "cstr", "value": "d"}, {"type": "outbuf", "size": 32}],
    })
    assert diff_r["outputByteDiffCount"] > 0
    assert diff_r["firstMemDivergence"] is not None

    # 7. vmp_probe_crypto on L3 (including extraArgSensitivity + silentAntiTamperDetected!)
    probe_r = _call("vmp_probe_crypto", {
        "binary": str(BENCH_SO),
        "symbol": "vmp_l3_sign",
        "payload_hex": b"0123456789abcdef".hex(),
        "max_probe_bytes": 4,
    })
    assert probe_r["classification"] == "full-avalanche-hash-or-wide-cipher"
    assert probe_r["silentAntiTamperDetected"] is True
    assert probe_r["extraArgSensitivity"]["ts_plus_1"]["changedOutBytes"] > 0

    # 8. vmp_verify_oracle (25 random vectors L3 100% parity against Ground-Truth Oracle!)
    ver_r = _call("vmp_verify_oracle", {
        "binary": str(BENCH_SO),
        "symbol": "vmp_l3_sign",
        "candidate_script": str(BENCH_ORACLE),
        "candidate_func": "compute_l3",
        "count": 25,
    })
    assert ver_r["ok"] is True
    assert ver_r["passed"] == 25
    assert ver_r["parityRate"] == 1.0
