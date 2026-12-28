"""Regression tests for 2026-12-27 code review Batch 4 CLI/vmp_core findings (M45-M56)."""
from __future__ import annotations

import io
import json
import os
import struct
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError, URLError

import pytest

from adh import cli
from adh.config import clear_endpoints, load_saved_endpoints
from adh.endpoint import HostEndpoint
from adh.http_mcp import MCPHTTPClient, MCPTransportError
from adh.stdio import TransparentProxy
from adh.vmp_core import binary_vmp, emu_workbench, oracle_verifier, stdio_server, trace_analysis
from adh.vmp_core.binary_vmp import LoadedImage, Section, load_binary, scan_indirect_and_syscalls
from adh.vmp_core.emu_workbench import Arm64EmuWorkbench, EmuEmulationError
from adh.vmp_core.oracle_verifier import load_python_candidate, verify_oracle_parity

REPO_ROOT = Path(__file__).resolve().parents[2]
SYNC_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sync_vmp_core.py"


# ---------------------------------------------------------------------------
# Minimal synthetic ARM64 ELF / Mach-O fixtures
# ---------------------------------------------------------------------------

def _make_elf(path: Path, *, e_type: int, base: int = 0x1000, code: bytes = b"\xc0\x03\x5f\xd6", symbol: str = "f") -> Path:
    """Build a tiny ELF64 ARM64 file with one PT_LOAD, .text, .symtab and .strtab."""
    code_off = 0x1000
    strtab = b"\x00" + symbol.encode() + b"\x00"
    name_off = 1
    symtab = b"\x00" * 24 + struct.pack(
        "<IBBHQQ", name_off, (1 << 4) | 2, 0, 1, base, len(code)
    )
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    sh_name_text = 1
    sh_name_symtab = shstrtab.index(b".symtab")
    sh_name_strtab = shstrtab.index(b".strtab")
    sh_name_shstrtab = shstrtab.index(b".shstrtab")

    sym_off = (code_off + len(code) + 7) & ~7
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    shoff = (shstr_off + len(shstrtab) + 7) & ~7

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type, 183, 1, base, 64, shoff, 0, 64, 56, 1, 64, 5, 4,
    )
    phdr = struct.pack(
        "<IIQQQQQQ", 1, 5, code_off, base, base, len(code), len(code), 0x1000
    )

    def shdr(name: int, stype: int, flags: int, addr: int, off: int, size: int,
             link: int = 0, info: int = 0, align: int = 1, entsize: int = 0) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ", name, stype, flags, addr, off, size, link, info, align, entsize
        )

    shdrs = b"".join([
        b"\x00" * 64,
        shdr(sh_name_text, 1, 6, base, code_off, len(code), align=4),
        shdr(sh_name_symtab, 2, 0, 0, sym_off, len(symtab), link=3, info=1, align=8, entsize=24),
        shdr(sh_name_strtab, 3, 0, 0, str_off, len(strtab), align=1),
        shdr(sh_name_shstrtab, 3, 0, 0, shstr_off, len(shstrtab), align=1),
    ])
    data = bytearray(shoff + len(shdrs))
    data[0:len(ehdr)] = ehdr
    data[64:64 + len(phdr)] = phdr
    data[code_off:code_off + len(code)] = code
    data[sym_off:sym_off + len(symtab)] = symtab
    data[str_off:str_off + len(strtab)] = strtab
    data[shstr_off:shstr_off + len(shstrtab)] = shstrtab
    data[shoff:shoff + len(shdrs)] = shdrs
    path.write_bytes(bytes(data))
    return path


def _macho_segment_cmd(name: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
                       maxprot: int = 7, initprot: int = 7) -> bytes:
    segname = name[:16].ljust(16, b"\x00")
    return struct.pack("<II16sQQQQIIII", 0x19, 72, segname, vmaddr, vmsize,
                       fileoff, filesize, maxprot, initprot, 0, 0)


def _make_macho(path: Path, *, filetype: int = 2, flags: int = 0x200000,
                text_va: int = 0x1_0000_0000, code: bytes = b"\xc0\x03\x5f\xd6",
                pagezero: bool = True) -> tuple[Path, int]:
    """Build a tiny 64-bit Mach-O with optional __PAGEZERO and one executable __TEXT segment."""
    cmds: list[bytes] = []
    if pagezero:
        cmds.append(_macho_segment_cmd(b"__PAGEZERO", 0, 0x1_0000_0000, 0, 0, 0, 0))
    header_size = 32
    text_fileoff = 0x400
    cmds.append(_macho_segment_cmd(b"__TEXT", text_va, 0x1000, text_fileoff, len(code), 5, 5))
    sizeofcmds = sum(len(c) for c in cmds)
    header = struct.pack(
        "<I7I", 0xFEEDFACF, 0x0100000C, 0, filetype, len(cmds), sizeofcmds, flags, 0
    )
    assert len(header) == header_size
    data = bytearray(max(text_fileoff + len(code), header_size + sizeofcmds))
    data[:header_size] = header
    pos = header_size
    for c in cmds:
        data[pos:pos + len(c)] = c
        pos += len(c)
    data[text_fileoff:text_fileoff + len(code)] = code
    path.write_bytes(bytes(data))
    return path, text_va


# ---------------------------------------------------------------------------
# M45: candidate Python stdout/BaseException isolation
# ---------------------------------------------------------------------------

def test_m45_candidate_print_and_sys_exit_are_isolated(tmp_path: Path, capsys) -> None:
    noisy = tmp_path / "noisy_candidate.py"
    noisy.write_text(
        "print('IMPORT_NOISE_TO_STDOUT')\n"
        "def compute(payload, ts, nonce, device_id):\n"
        "    print('CALL_NOISE_TO_STDOUT')\n"
        "    return payload\n",
        encoding="utf-8",
    )
    fn = load_python_candidate(noisy, "compute")
    try:
        assert fn(b"hello", 1, 2, "dev") == b"hello"
        assert capsys.readouterr().out == ""
    finally:
        fn.close()

    exiting = tmp_path / "exiting_candidate.py"
    exiting.write_text(
        "import sys\n"
        "def compute(payload, ts, nonce, device_id):\n"
        "    sys.exit(1)\n",
        encoding="utf-8",
    )
    bad = load_python_candidate(exiting, "compute")
    try:
        with pytest.raises(RuntimeError, match="SystemExit"):
            bad(b"x", 1, 2, "dev")
        # Worker is not stranded: a subsequent call still returns a controlled error.
        with pytest.raises(RuntimeError, match="SystemExit"):
            bad(b"y", 1, 2, "dev")
    finally:
        bad.close()

    import_exit = tmp_path / "import_exit_candidate.py"
    import_exit.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
    with pytest.raises(ValueError, match="SystemExit"):
        load_python_candidate(import_exit, "compute")


def test_m45_gateway_jsonrpc_stays_valid_with_noisy_exiting_candidate(tmp_path: Path, capsys) -> None:
    elf = _make_elf(tmp_path / "tiny_pie.elf", e_type=3, base=0x1000, symbol="f")
    candidate = tmp_path / "candidate.py"
    candidate.write_text(
        "import sys\n"
        "print('IMPORT NOISE')\n"
        "def compute(payload, ts, nonce, device_id):\n"
        "    print('CALL NOISE')\n"
        "    sys.exit(1)\n",
        encoding="utf-8",
    )
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:1"))
    message = {
        "jsonrpc": "2.0",
        "id": "original-id-m45",
        "method": "tools/call",
        "params": {
            "name": "vmp_verify_oracle",
            "arguments": {
                "binary": str(elf),
                "symbol": "f",
                "candidate_script": str(candidate),
                "candidate_func": "compute",
                "count": 1,
            },
        },
    }
    response = proxy.handle(message)
    assert response["id"] == "original-id-m45"
    assert response["result"]["isError"] is True
    assert capsys.readouterr().out == ""

    # Direct parity helper records BaseException-based candidate failure as a mismatch.
    class _BadCandidate:
        def __call__(self, payload, ts, nonce, device_id):
            raise SystemExit(9)
    res = verify_oracle_parity(
        _BadCandidate(), lambda p, t, n, d: p,
        [{"index": 0, "payloadHex": "00", "ts": 1, "nonce": 2, "deviceId": "d"}],
    )
    assert res["ok"] is False and "SystemExit" in res["mismatches"][0]["error"]


# ---------------------------------------------------------------------------
# M46: Mach-O parser infinite-loop and bounds
# ---------------------------------------------------------------------------

def test_m46_macho_zero_cmdsize_and_huge_ncmds_error_fast(tmp_path: Path) -> None:
    header = struct.pack("<I7I", 0xFEEDFACF, 0x0100000C, 0, 2, 0xFFFFFFFF, 0, 0, 0)
    data = header + struct.pack("<II", 0, 0) + b"\x00" * 4
    assert len(data) == 44
    path = tmp_path / "bad44.macho"
    path.write_bytes(data)
    started = time.monotonic()
    with pytest.raises(ValueError):
        load_binary(path)
    assert time.monotonic() - started < 2.0


def test_m46_macho_load_command_and_symtab_bounds(tmp_path: Path) -> None:
    # Unaligned cmdsize
    header = struct.pack("<I7I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 12, 0, 0)
    p1 = tmp_path / "bad_cmdsize.macho"
    p1.write_bytes(header + struct.pack("<II", 0x19, 12) + b"\x00" * 4)
    with pytest.raises(ValueError):
        load_binary(p1)

    # LC_SEGMENT_64 smaller than its fixed header
    header = struct.pack("<I7I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 8, 0, 0)
    p2 = tmp_path / "small_segment.macho"
    p2.write_bytes(header + struct.pack("<II", 0x19, 8))
    with pytest.raises(ValueError):
        load_binary(p2)

    # LC_SYMTAB pointing outside the file
    symtab = struct.pack("<IIII", 0x10000, 10, 0x10000, 10)
    cmdsize = 24
    header = struct.pack("<I7I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, cmdsize, 0, 0)
    p3 = tmp_path / "bad_symtab.macho"
    p3.write_bytes(header + struct.pack("<II", 0x2, cmdsize) + symtab)
    with pytest.raises(ValueError):
        load_binary(p3)

    # cfstring section whose file range lies past EOF is bounded/skipped safely
    img = LoadedImage(path="fixture", fmt="macho", data=b"\x00" * 16)
    img.sections.append(Section("__cfstring", "__DATA", 0x1000, 0x1000, 0xFFFF, False, False))
    assert binary_vmp.index_macho_cfstrings(img) == []


# ---------------------------------------------------------------------------
# M47: emulator libc/JNI raw guest size bounds
# ---------------------------------------------------------------------------

def test_m47_huge_guest_sizes_raise_bounded_emulation_error() -> None:
    wb = Arm64EmuWorkbench()
    dst = wb.malloc(64)
    start = time.monotonic()
    with pytest.raises(EmuEmulationError):
        wb.run_call(wb._stub_by_name["memset"], [dst, 0x41, 0xFFFFFFFFFFFFFFFF])
    with pytest.raises(EmuEmulationError):
        wb.run_call(wb._stub_by_name["memcpy"], [dst, dst + 32, 1 << 62])
    with pytest.raises(EmuEmulationError):
        wb.run_call(wb._stub_by_name["calloc"], [1 << 40, 2])
    assert time.monotonic() - start < 2.0

    env_ptr = wb.setup_jni_env()
    vtable = struct.unpack("<Q", bytes(wb.uc.mem_read(env_ptr, 8)))[0]
    new_byte_array = struct.unpack("<Q", bytes(wb.uc.mem_read(vtable + 176 * 8, 8)))[0]
    with pytest.raises(EmuEmulationError, match="NewByteArray"):
        wb.run_call(new_byte_array, [0, 1 << 40])

    fmt = wb.alloc_cstr(b"%999999999s")
    out = wb.malloc(64)
    with pytest.raises(EmuEmulationError, match="format width"):
        wb.run_call(wb._stub_by_name["snprintf"], [out, 64, fmt, 0])


def test_m47_huge_memset_arm64_fixture_returns_bounded_error(tmp_path: Path) -> None:
    # Tiny ARM64 stub-call fixture: x0=dst, x2=huge, then branch to memset through a literal.
    wb = Arm64EmuWorkbench()
    code_va = 0x24000000
    wb.uc.mem_map(code_va, 0x1000)
    stub = wb._stub_by_name["memset"]
    # ldr x9, [pc, #8] (literal at code_va+8); br x9; .quad stub
    code = struct.pack("<IIQ", 0x58000049, 0xD61F0120, stub)
    wb.uc.mem_write(code_va, code)
    dst = wb.malloc(64)
    with pytest.raises(EmuEmulationError, match="memset"):
        wb.run_call(code_va, [dst, 0, 0x7FFFFFFFFFFFFFFF])


# ---------------------------------------------------------------------------
# M48: static scan ranges include the final instruction/stub
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "code",
    [
        struct.pack("<I", 0xD61F0000),              # br x0 (single final instruction)
        struct.pack("<II", 0xD503201F, 0xD61F0000), # nop; br x0
    ],
)
def test_m48_scan_includes_last_indirect_branch(code: bytes) -> None:
    img = LoadedImage(
        path="fixture", fmt="elf", data=code,
        sections=[Section(".text", "", 0x1000, len(code), 0, True, False)],
    )
    res = scan_indirect_and_syscalls(img)
    assert len(res["indirectBranches"]) == 1


# ---------------------------------------------------------------------------
# M49: resolve_symbol / run_call normalize file VAs onto PIE slide
# ---------------------------------------------------------------------------

def test_m49_resolve_symbol_and_run_call_normalize_pie_file_va(tmp_path: Path) -> None:
    elf = _make_elf(tmp_path / "pie.elf", e_type=3, base=0x1000, symbol="f")
    wb = Arm64EmuWorkbench(elf)
    assert wb.image_slide == 0x1_0000_0000
    assert wb.resolve_symbol("f") == 0x1_0000_1000
    assert wb.resolve_symbol(0x1000) == 0x1_0000_1000
    assert wb.resolve_symbol("0x1000") == 0x1_0000_1000
    assert wb.resolve_symbol(0x1_0000_1000) == 0x1_0000_1000
    assert wb.run_call(0x1000, [])["completed"] is True
    assert wb.run_call("0x1000", [])["completed"] is True


# ---------------------------------------------------------------------------
# M50: standalone VMP stdio server malformed params resilience
# ---------------------------------------------------------------------------

def test_m50_standalone_stdio_server_survives_malformed_params(monkeypatch) -> None:
    lines = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": "oops"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "vmp_analyze_binary", "arguments": []}}),
        "{not-json",
        json.dumps({"jsonrpc": "2.0", "id": "alive", "method": "ping"}),
    ]) + "\n"
    out = io.StringIO()
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(lines))
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    assert stdio_server.serve_stdio() == 0
    responses = [json.loads(line) for line in out.getvalue().splitlines()]
    by_id = {r["id"]: r for r in responses}
    assert by_id[1]["error"]["code"] == -32602
    assert by_id[2]["error"]["code"] == -32602
    assert by_id[3]["error"]["code"] == -32602
    assert by_id["alive"] == {"jsonrpc": "2.0", "id": "alive", "result": {}}
    parse_errors = [r for r in responses if r["id"] is None]
    assert len(parse_errors) == 1 and parse_errors[0]["error"]["code"] == -32700


# ---------------------------------------------------------------------------
# M51: Mach-O __PAGEZERO / ET_EXEC slide and Darwin syscall ABI
# ---------------------------------------------------------------------------

def test_m51_macho_pagezero_excluded_and_no_4gb_mapping(tmp_path: Path) -> None:
    path, code_va = _make_macho(tmp_path / "tiny.macho", pagezero=True)
    wb = Arm64EmuWorkbench(path)
    assert wb.image_slide == 0
    regions = list(wb.uc.mem_regions())
    image_regions = [r for r in regions if r[0] == 0x1_0000_0000]
    assert image_regions and (image_regions[0][1] - image_regions[0][0] + 1) < 0x100000
    assert all((end - begin + 1) < 0x10000000 for begin, end, _perms in regions)
    assert wb.run_call(code_va, [])["completed"] is True


def test_m51_et_exec_low_address_has_no_slide(tmp_path: Path) -> None:
    elf = _make_elf(tmp_path / "exec.elf", e_type=2, base=0x400000, symbol="f")
    wb = Arm64EmuWorkbench(elf)
    assert wb.image_slide == 0
    assert wb.resolve_symbol("f") == 0x400000
    assert wb.resolve_symbol(0x400000) == 0x400000
    assert any(begin == 0x400000 for begin, _end, _perms in wb.uc.mem_regions())
    assert wb.run_call(0x400000, [])["completed"] is True


def test_m51_darwin_syscall_reads_x16_and_names_darwin_numbers() -> None:
    wb = Arm64EmuWorkbench()
    code_va = 0x25000000
    wb.uc.mem_map(code_va, 0x1000)
    # mov x16, #20 (getpid); svc #0x80; ret
    code = struct.pack("<III", 0xD2800290, 0xD4001001, 0xD65F03C0)
    wb.uc.mem_write(code_va, code)
    res = wb.run_call(code_va, [])
    assert res["completed"] is True
    assert res["returnX0"] == 12345
    assert res["syscalls"][-1]["nr"] == 20
    assert res["syscalls"][-1]["name"] == "getpid"
    assert res["syscalls"][-1]["abi"] == "darwin"


# ---------------------------------------------------------------------------
# M52: diff_trace_rows compares SP even without regs arrays
# ---------------------------------------------------------------------------

def test_m52_diff_trace_rows_compares_sp_without_regs() -> None:
    rows_a = [{"seq": 0, "addr": "0x1000", "text": "sub sp, sp, #16", "sp": "0x7000"}]
    rows_b = [{"seq": 0, "addr": "0x1000", "text": "sub sp, sp, #16", "sp": "0x6ff0"}]
    res = trace_analysis.diff_trace_rows(rows_a, rows_b)
    assert res["firstDataDivergence"] is not None
    assert res["firstDataDivergence"]["regDiffs"] == [
        {"reg": "sp", "valA": "0x7000", "valB": "0x6ff0"}
    ]


# ---------------------------------------------------------------------------
# M53: HTTP MCP client validates response id correlation
# ---------------------------------------------------------------------------

@pytest.fixture
def wrong_id_server():
    state = {"response": {"jsonrpc": "2.0", "id": 999, "result": {}}, "status": 200}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            raw = json.dumps(state["response"]).encode()
            self.send_response(state["status"])
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    th = Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        state["url"] = f"http://127.0.0.1:{srv.server_port}"
        yield state
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(3)


@pytest.mark.parametrize(
    "response_id",
    [999, "7", True, None],
)
def test_m53_wrong_or_mistyped_response_id_is_transport_error(wrong_id_server, response_id) -> None:
    wrong_id_server["response"] = {"jsonrpc": "2.0", "id": response_id, "result": {}}
    client = MCPHTTPClient(HostEndpoint.from_url(wrong_id_server["url"]))
    with pytest.raises(MCPTransportError, match="id mismatch"):
        client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})


def test_m53_missing_id_and_notification_response_rejected(wrong_id_server) -> None:
    wrong_id_server["response"] = {"jsonrpc": "2.0", "result": {}}
    client = MCPHTTPClient(HostEndpoint.from_url(wrong_id_server["url"]))
    with pytest.raises(MCPTransportError, match="missing id"):
        client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})

    wrong_id_server["response"] = {"jsonrpc": "2.0", "id": None, "result": {}}
    with pytest.raises(MCPTransportError, match="notification"):
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    wrong_id_server["response"] = None
    wrong_id_server["status"] = 202
    # 202 with JSON body still counts as an unexpected notification response
    with pytest.raises(MCPTransportError):
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})


def test_m53_mismatched_id_through_proxy_preserves_original_id(wrong_id_server) -> None:
    wrong_id_server["response"] = {"jsonrpc": "2.0", "id": "someone-else", "result": {"ok": True}}
    proxy = TransparentProxy(HostEndpoint.from_url(wrong_id_server["url"]))
    resp = proxy.handle({"jsonrpc": "2.0", "id": "mine", "method": "_adh_mcp_fixture"})
    # Unknown local method is forwarded; transport correlation failure must preserve "mine".
    assert resp["id"] == "mine"
    assert resp["error"]["code"] == -32000
    assert "id mismatch" in resp["error"]["message"]


# ---------------------------------------------------------------------------
# M54: auto-control guard uses real Host snapshot fields
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "snapshot",
    [
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "ai",
         "holders": [{"resource": "target:s1", "owner": "operator", "paused": False}],
         "uncertainResources": []},
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "ai",
         "holders": [], "uncertainResources": [{"resource": "target:s1", "operationId": "op1"}]},
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "operator",
         "holders": [], "uncertainResources": []},
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "ai",
         "paused": True, "holders": [], "uncertainResources": []},
    ],
)
def test_m54_auto_control_guard_blocks_real_snapshot_fields(snapshot: dict) -> None:
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:1"), auto_control=True)
    calls: list[dict] = []

    def fake_send(msg: dict) -> dict:
        calls.append(msg)
        if msg["params"]["name"] == "native_hook":
            return {
                "jsonrpc": "2.0", "id": msg["id"],
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": json.dumps(
                        {"ok": False, "code": "CONTROL_REQUIRED", "error": "need _operation"}
                    )}],
                },
            }
        return {
            "jsonrpc": "2.0", "id": msg["id"],
            "result": {"content": [{"type": "text", "text": json.dumps(snapshot)}]},
        }

    proxy._client.send = fake_send  # type: ignore[method-assign]
    res = proxy.handle({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": "native_hook", "arguments": {"session": "s1"}},
    })
    assert res["result"]["isError"] is True
    assert json.loads(res["result"]["content"][0]["text"])["code"] == "CONTROL_REQUIRED"
    assert [c["params"]["name"] for c in calls] == ["native_hook", "operations"]


# ---------------------------------------------------------------------------
# M55: corrupt connections.json handling
# ---------------------------------------------------------------------------

def test_m55_corrupt_config_clear_backs_up_and_cli_reports_error(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("{ definitely not json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_saved_endpoints(cfg)

    assert clear_endpoints(cfg) == 0
    assert json.loads(cfg.read_text(encoding="utf-8")) == {"version": 1, "endpoints": []}
    assert list(cfg.parent.glob("connections.json.corrupt*.bak"))

    cfg.write_text("[]", encoding="utf-8")  # valid JSON but unsupported shape
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    rc = cli.main(["devices"])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "connection config" in captured.err
    assert "Traceback" not in captured.err

    rc_all = cli.main(["disconnect", "--all"])
    assert rc_all == 0
    assert "removed 0" in capsys.readouterr().out
    assert json.loads(cfg.read_text(encoding="utf-8")) == {"version": 1, "endpoints": []}


# ---------------------------------------------------------------------------
# M56: VMP sync script path confinement and explicit workspace/env
# ---------------------------------------------------------------------------

def test_m56_sync_script_refuses_outside_paths_and_workspace_escape(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items()
           if k not in ("ADH_IDH_VMP_DIR", "ADH_VMP_WORKSPACE")}
    default = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), "--check"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert default.returncode == 2
    assert "refusing" in default.stderr.lower() and "outside" in default.stderr.lower()

    ws = tmp_path / "ws"
    source_dir = ws / "ADH/AndroidDecryptHub/cli/src/adh/vmp_core"
    source_dir.mkdir(parents=True)
    (source_dir / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    outside = tmp_path / "outside_idh"
    outside.mkdir()
    (outside / "mod.py").write_text("SECRET = 9\n", encoding="utf-8")
    idh_parent = ws / "IDH/IOSDecryptHub/cli/src/idh"
    idh_parent.mkdir(parents=True)
    (idh_parent / "vmp_core").symlink_to(outside, target_is_directory=True)
    escaped = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), "--check", "--workspace", str(ws)],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert escaped.returncode == 2
    assert "refusing" in escaped.stderr.lower()
    assert (outside / "mod.py").read_text(encoding="utf-8") == "SECRET = 9\n"


def test_m56_sync_script_explicit_workspace_and_env_work(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items()
           if k not in ("ADH_IDH_VMP_DIR", "ADH_VMP_WORKSPACE")}
    ws = tmp_path / "ws"
    source_dir = ws / "ADH/AndroidDecryptHub/cli/src/adh/vmp_core"
    source_dir.mkdir(parents=True)
    (source_dir / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    dest_dir = ws / "IDH/IOSDecryptHub/cli/src/idh/vmp_core"
    dest_dir.mkdir(parents=True)
    (dest_dir / "stale.py").write_text("OLD = 1\n", encoding="utf-8")

    sync = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), "--workspace", str(ws)],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert sync.returncode == 0, sync.stderr
    assert "SYNC_OK" in sync.stdout
    assert (dest_dir / "mod.py").read_text(encoding="utf-8") == "VALUE = 1\n"
    assert not (dest_dir / "stale.py").exists()
    check = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), "--check", "--workspace", str(ws)],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert check.returncode == 0, check.stderr
    assert "PARITY_OK" in check.stdout

    # Explicit ADH_IDH_VMP_DIR env allows an outside-repo destination.
    outside_idh = tmp_path / "outside_env_idh"
    env2 = {**env, "ADH_IDH_VMP_DIR": str(outside_idh)}
    sync_env = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT)],
        capture_output=True, text=True, env=env2, timeout=10,
    )
    assert sync_env.returncode == 0, sync_env.stderr
    assert (outside_idh / "binary_vmp.py").is_file()
    check_env = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), "--check"],
        capture_output=True, text=True, env=env2, timeout=10,
    )
    assert check_env.returncode == 0, check_env.stderr
