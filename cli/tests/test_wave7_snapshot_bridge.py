"""Wave-7D regression tests for Android vmp_snapshot_for_emu LiveBridge upgrades.

Covers:
1. Android 15 ARM64 MTE/TBI top-byte (0xb4...) stripping in memory reads, batch reads,
   Mode-0 OOP fallback, regs, extra_ranges, and image_base.
2. Auto-restoring active & soft-unhooked inline native_hook trampoline bytes via
   `origBytesHex` (plus clean ELF PT_LOAD fallback for older agents and caller overrides).
3. Auto-populating & per-session caching of core Android `libc.so` `live_symbols` via
   `native_symbols`, plus `inspect.signature` backward-compat guard.
"""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path
from typing import Any
from unittest.mock import patch

from adh.endpoint import HostEndpoint
from adh.stdio import (
    _ANDROID_EMU_CORE_LIBC_SYMBOLS,
    TransparentProxy,
    _read_elf_clean_bytes,
    _strip_arm64_tbi,
    _strip_arm64_tbi_reg_value,
)


class _FakeClient:
    def __init__(self, handler):
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def send(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(msg)
        return self._handler(msg)


def _tool_ok(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": False,
        },
    }


def _tool_err(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": True,
        },
    }


def _make_minimal_elf64(path: Path, *, vaddr: int, file_off: int, payload: bytes) -> Path:
    """Create a tiny valid 64-bit LE ELF with one PT_LOAD segment for ELF fallback tests."""
    e_phoff = 64
    e_phentsize = 56
    e_phnum = 1
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 3, 183, 1, 0, e_phoff, 0, 0, 64, e_phentsize, e_phnum, 0, 0, 0)
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        file_off,
        vaddr,
        vaddr,
        len(payload),
        len(payload),
        0x1000,
    )
    buf = bytearray(file_off + len(payload))
    buf[0:64] = ehdr
    buf[e_phoff : e_phoff + 56] = phdr
    buf[file_off : file_off + len(payload)] = payload
    path.write_bytes(bytes(buf))
    return path


def test_strip_arm64_tbi_helpers_and_bridge_reads() -> None:
    # Scudo / MTE tagged user pointers are stripped cleanly
    assert _strip_arm64_tbi(0xB4000075DAB613E0) == 0x00000075DAB613E0
    assert _strip_arm64_tbi(0x00000075DAB613E0) == 0x00000075DAB613E0
    # Kernel addresses and non-pointer bit patterns are untouched
    assert _strip_arm64_tbi(0xFFFFFF8012345678) == 0xFFFFFF8012345678
    assert _strip_arm64_tbi(0xDEADBEEFCAFEBABE) == 0xDEADBEEFCAFEBABE
    # Register-aware helper leaves small non-pointer ints in x0 untouched while untagging sp/x0 pointers
    assert _strip_arm64_tbi_reg_value("x0", 0xB4000075DAB613E0) == 0x75DAB613E0
    assert _strip_arm64_tbi_reg_value("sp", 0xB400007FF0001000) == 0x7FF0001000
    assert _strip_arm64_tbi_reg_value("x1", 0x0100000000000042) == 0x0100000000000042
    assert _strip_arm64_tbi_reg_value("x2", 0xDEADBEEFCAFEBABE) == 0xDEADBEEFCAFEBABE

    seen_addrs: list[tuple[str, str]] = []

    def fake_send(msg: dict[str, Any]) -> dict[str, Any]:
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "memory_read":
            seen_addrs.append(("memory_read", str(args.get("addr"))))
            # Fail one address to verify Mode-0 oop_read fallback also strips TBI
            if args.get("addr") == "0x75dab70000":
                return _tool_err({"ok": False, "error": "unreadable"})
            sz = int(args.get("size", 0))
            return _tool_ok({"ok": True, "b64": base64.b64encode(b"\x55" * sz).decode("ascii")})
        if name == "runtime_diagnostics" and args.get("action") == "oop_read":
            seen_addrs.append(("oop_read", str(args.get("addr"))))
            sz = int(args.get("size", 0))
            return _tool_ok({"ok": True, "base64": base64.b64encode(b"\xAA" * sz).decode("ascii")})
        return _tool_ok({"ok": True})

    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))
    proxy._client = _FakeClient(fake_send)  # type: ignore[assignment]
    bridge = proxy._build_live_bridge({"session": "s-tbi"})

    assert bridge.read_mem is not None
    assert bridge.read_mem_batch is not None
    assert bridge.read_mem(0xB4000075DAB613E0, 16) == b"\x55" * 16
    assert bridge.read_mem(0xB4000075DAB70000, 8) == b"\xAA" * 8
    # Batch coalescing should untag BEFORE sorting/coalescing
    batch = bridge.read_mem_batch([(0xB4000075DAB62000, 16), (0x00000075DAB62010, 16)])
    assert batch == [b"\x55" * 16, b"\x55" * 16]
    assert ("memory_read", "0x75dab613e0") in seen_addrs
    assert ("memory_read", "0x75dab70000") in seen_addrs
    assert ("oop_read", "0x75dab70000") in seen_addrs
    assert ("memory_read", "0x75dab62000") in seen_addrs
    assert all(not addr.startswith("0xb4") for _, addr in seen_addrs)


def test_snapshot_for_emu_strips_tbi_restores_inline_hooks_and_caches_libc_symbols(tmp_path: Path) -> None:
    hook_va = 0x761AB53000
    soft_hook_va = 0x761AB53400
    retired_hook_va = 0x761AB53800
    libc_base = 0x7700000000

    # Original pre-hook ARM64 instructions vs live Dobby ldr x16,#8; br x16 trampoline bytes
    orig_prologue_1 = bytes.fromhex("ff8301d1fd7b04a9fd030191f44f05a9f30300aaf50301aa")
    orig_prologue_2 = bytes.fromhex("ffc300d1fd7b02a9fd830091e00300aa1f2003d5c0035fd6")
    dobby_trampoline = bytes.fromhex("5000005800021fd688776655443322110000000000000000")

    # Live process memory image: code page currently contains Dobby trampolines at hook_va & soft_hook_va
    code_page = bytearray(b"\x1f\x20\x03\xd5" * 1024)
    code_page[0 : len(dobby_trampoline)] = dobby_trampoline
    code_page[0x400 : 0x400 + len(dobby_trampoline)] = dobby_trampoline
    code_page[0x800 : 0x800 + len(dobby_trampoline)] = dobby_trampoline
    stack_mem = b"\x11" * 0x8000
    heap_mem = b"JD_MTGUARD_PAYLOAD" + b"\x00" * (0x1000 - 18)

    libc_rows = [
        {"name": sym, "offset": hex(0x10000 + idx * 0x100), "size": "0x80", "sizeBytes": 128, "kind": "func"}
        for idx, sym in enumerate(_ANDROID_EMU_CORE_LIBC_SYMBOLS)
    ]
    libc_rows.append({"name": "unrelated_internal_fn", "offset": "0x99000", "size": "0x20", "sizeBytes": 32, "kind": "func"})

    native_sym_calls = 0
    mem_read_addrs: list[str] = []

    def fake_send(msg: dict[str, Any]) -> dict[str, Any]:
        nonlocal native_sym_calls
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "native_hook" and args.get("action") == "status":
            return _tool_ok({
                "ok": True,
                "status": {
                    "hooks": [
                        {
                            "id": 1,
                            "mode": "inline",
                            "module": "libmtguard.so",
                            "symbol": "mt_sign",
                            "target": hex(hook_va),
                            "origBytesHex": orig_prologue_1.hex(),
                        },
                        {
                            "id": 2,
                            "mode": "got",
                            "module": "libmtguard.so",
                            "symbol": "malloc",
                            "target": hex(libc_base + 0x10000),
                            "origBytesHex": "00" * 8,
                        },
                    ],
                    "inactive": [
                        {
                            "id": 3,
                            "mode": "inline",
                            "module": "libmtguard.so",
                            "symbol": "soft_hooked_fn",
                            "target": hex(soft_hook_va),
                            "patched": True,
                            "patchesRestored": False,
                            "state": "soft-unhooked",
                            "origBytesHex": orig_prologue_2.hex(),
                        },
                        {
                            "id": 4,
                            "mode": "inline",
                            "module": "libmtguard.so",
                            "symbol": "retired_fn",
                            "target": hex(retired_hook_va),
                            "patched": False,
                            "patchesRestored": True,
                            "state": "retired",
                            "origBytesHex": "99" * 24,
                        },
                    ],
                },
            })
        if name == "native_symbols" and args.get("module") == "libc.so":
            native_sym_calls += 1
            return _tool_ok({
                "ok": True,
                "module": "libc.so",
                "base": hex(libc_base),
                "total": len(libc_rows),
                "returned": len(libc_rows),
                "nextOffset": None,
                "symbols": libc_rows,
            })
        if name == "memory_read":
            addr_s = str(args.get("addr"))
            mem_read_addrs.append(addr_s)
            addr_i = int(addr_s, 16)
            sz = int(args.get("size", 0))
            if addr_i == hook_va:
                return _tool_ok({"ok": True, "b64": base64.b64encode(bytes(code_page[:sz])).decode("ascii")})
            if addr_i == 0x7FF0000000:
                return _tool_ok({"ok": True, "b64": base64.b64encode(stack_mem[:sz]).decode("ascii")})
            if addr_i == 0x75DAB61000:
                return _tool_ok({"ok": True, "b64": base64.b64encode(heap_mem[:sz]).decode("ascii")})
            return _tool_err({"ok": False, "error": f"unmapped {addr_s}"})
        return _tool_ok({"ok": True})

    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))
    proxy._client = _FakeClient(fake_send)  # type: ignore[assignment]

    out_dir_1 = tmp_path / "bundle_1"
    req_1 = {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "vmp_snapshot_for_emu",
            "arguments": {
                "session": "sess-meituan",
                "output_dir": str(out_dir_1),
                "regs": {
                    "pc": hex(hook_va),
                    "sp": "0xb400007ff0001000",
                    "x0": "0xb4000075dab613e0",
                    "x1": 42,
                },
                "extra_ranges": [{"va": hex(hook_va), "size": 4096, "label": "code_page"}],
                "live_symbols": {"custom_helper": "0xb400007700050000"},
            },
        },
    }
    resp_1 = proxy.handle(req_1)
    assert resp_1 is not None
    assert resp_1["result"]["isError"] is False
    payload_1 = resp_1["result"]["structuredContent"]
    assert payload_1["ok"] is True
    assert payload_1["restoredHookPatches"] == 2
    assert payload_1["liveSymbolsCount"] == len(_ANDROID_EMU_CORE_LIBC_SYMBOLS) + 1
    assert payload_1["strippedTbiRegs"] == {
        "sp": {"raw": "0xb400007ff0001000", "clean": "0x7ff0001000"},
        "x0": {"raw": "0xb4000075dab613e0", "clean": "0x75dab613e0"},
    }
    # Every memory read sent to Host had TBI stripped
    assert all(not a.startswith("0xb4") for a in mem_read_addrs)

    # Verify saved regs.json has canonical untagged pointers
    regs_saved = json.loads((out_dir_1 / "regs.json").read_text(encoding="utf-8"))
    assert regs_saved["x0"] == "0x75dab613e0"
    assert regs_saved["sp"] == "0x7ff0001000"
    assert regs_saved["x1"] == "0x2a"

    # Verify captured code segment has BOTH active & soft-unhooked trampolines restored to original bytes,
    # while retired hook was NOT touched
    manifest = json.loads((out_dir_1 / "manifest.json").read_text(encoding="utf-8"))
    code_seg = next(s for s in manifest["segments"] if int(s["va"], 16) == hook_va)
    seg_bytes = (out_dir_1 / code_seg["file"]).read_bytes()
    assert seg_bytes[0 : len(orig_prologue_1)] == orig_prologue_1
    assert seg_bytes[0x400 : 0x400 + len(orig_prologue_2)] == orig_prologue_2
    assert seg_bytes[0x800 : 0x800 + len(dobby_trampoline)] == dobby_trampoline

    # Verify manifest.json persisted all 14 core libc symbols + untagged caller override
    live_syms = manifest.get("liveSymbols") or manifest.get("meta", {}).get("liveSymbols")
    assert isinstance(live_syms, dict)
    for sym in _ANDROID_EMU_CORE_LIBC_SYMBOLS:
        assert sym in live_syms
    assert int(live_syms["malloc"], 16) == libc_base + 0x10000
    assert int(live_syms["custom_helper"], 16) == 0x7700050000
    assert native_sym_calls == 1

    # Second snapshot on same session reuses cached libc symbols (0 additional native_symbols calls)
    out_dir_2 = tmp_path / "bundle_2"
    req_2 = {
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "vmp_snapshot_for_emu",
            "arguments": {
                "session": "sess-meituan",
                "output_dir": str(out_dir_2),
                "regs": {"pc": hex(hook_va), "sp": "0x7ff0001000"},
            },
        },
    }
    resp_2 = proxy.handle(req_2)
    assert resp_2 is not None
    assert resp_2["result"]["isError"] is False
    assert native_sym_calls == 1
    assert resp_2["result"]["structuredContent"]["liveSymbolsCount"] == len(_ANDROID_EMU_CORE_LIBC_SYMBOLS)


def test_elf_fallback_when_older_agent_omits_orig_bytes_hex(tmp_path: Path) -> None:
    image_base = 0x761AB00000
    hook_rva = 0x1000
    hook_va = image_base + hook_rva
    clean_bytes = bytes.fromhex("ff8301d1fd7b04a9fd030191f44f05a9f30300aaf50301aa")
    elf_path = _make_minimal_elf64(tmp_path / "libtarget.so", vaddr=0x1000, file_off=0x200, payload=clean_bytes + b"\x00" * 64)

    assert _read_elf_clean_bytes(elf_path, image_base, hook_va, 24) == clean_bytes

    def fake_send(msg: dict[str, Any]) -> dict[str, Any]:
        params = msg.get("params") or {}
        if params.get("name") == "native_hook":
            return _tool_ok({
                "ok": True,
                "status": {
                    "hooks": [
                        {
                            "id": 7,
                            "mode": "inline",
                            "module": "libtarget.so",
                            "symbol": "sub_1000",
                            "target": hex(hook_va),
                            # Older agent without origBytesHex
                        }
                    ],
                },
            })
        return _tool_ok({"ok": True})

    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))
    proxy._client = _FakeClient(fake_send)  # type: ignore[assignment]
    patch_dicts, patch_tuples = proxy._collect_inline_restore_patches({
        "session": "s-old-agent",
        "image_path": str(elf_path),
        "image_base": hex(image_base),
    })
    assert patch_tuples == [(hook_va, clean_bytes)]
    assert patch_dicts == [{"va": hex(hook_va), "bytes_hex": clean_bytes.hex(), "hookId": 7, "symbol": "sub_1000"}]


def test_signature_guard_for_older_vmp_core_without_restore_patches_or_live_symbols(tmp_path: Path) -> None:
    orig_bytes = bytes.fromhex("fd7bbfa9fd030091e00300aa00008052fd7bc1a8c0035fd6")
    hook_va = 0x761AB53000
    libc_base = 0x7700000000

    def fake_send(msg: dict[str, Any]) -> dict[str, Any]:
        params = msg.get("params") or {}
        name = params.get("name")
        if name == "native_hook":
            return _tool_ok({
                "ok": True,
                "status": {
                    "hooks": [
                        {"id": 1, "mode": "inline", "target": hex(hook_va), "origBytesHex": orig_bytes.hex()}
                    ]
                },
            })
        if name == "native_symbols":
            return _tool_ok({
                "ok": True,
                "base": hex(libc_base),
                "symbols": [{"name": "malloc", "offset": "0x2000", "kind": "func"}],
                "nextOffset": None,
            })
        return _tool_ok({"ok": True})

    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))
    proxy._client = _FakeClient(fake_send)  # type: ignore[assignment]

    captured_args: dict[str, Any] = {}
    out_dir = tmp_path / "old_core_bundle"
    out_dir.mkdir()
    (out_dir / "manifest.json").write_text(json.dumps({"schemaVersion": 1, "meta": {}}), encoding="utf-8")

    def fake_dispatch(tool_name: str, args: dict[str, Any], *, bridge: Any = None) -> dict[str, Any]:
        assert tool_name == "vmp_snapshot_for_emu"
        captured_args.update(args)
        assert bridge is not None
        return {"ok": True, "bundleDir": str(out_dir), "segmentCount": 1}

    old_params = frozenset({"out_dir", "platform", "regs", "read_mem", "image_path", "image_base"})
    with patch("adh.stdio._vmp_snapshot_core_params", return_value=old_params), patch(
        "adh.stdio.dispatch_vmp_tool", side_effect=fake_dispatch
    ):
        res = proxy._dispatch_vmp_snapshot_for_emu({
            "session": "s-compat",
            "output_dir": str(out_dir),
            "regs": {"x0": "0xb4000075dab613e0"},
        })

    assert res["ok"] is True
    # Older vmp-core signature guard omits new kwargs when unsupported
    assert "restore_patches" not in captured_args
    assert "live_symbols" not in captured_args
    # Manifest fallback still persists liveSymbols, restorePatches, and strippedTbiRegs
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["liveSymbols"] == {"malloc": hex(libc_base + 0x2000)}
    assert manifest["meta"]["restorePatches"][0]["va"] == hex(hook_va)
    assert manifest["meta"]["strippedTbiRegs"]["x0"]["clean"] == "0x75dab613e0"
