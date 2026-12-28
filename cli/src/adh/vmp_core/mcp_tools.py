"""Unified MCP Tool Definitions & Dispatcher for the shared PC-side VMP Workbench (`vmp_*`).

Exposed identically through BOTH:
  - ADH `adh mcp` (`TransparentProxy` in `adh/stdio.py`)
  - IDH `idh mcp` (`DeviceMCPServer` in `idh/device_mcp.py`)

All 8 tools work cleanly offline on local ELF/Mach-O binaries, traces, and `emu_bundle/`
snapshots, and seamlessly upgrade to live-assisted mode (`vmp_snapshot_for_emu`,
Lazy Live-Fetch during `vmp_emu_run`, and live secondary Oracle in `vmp_verify_oracle`)
when a `LiveBridge` is provided.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .binary_vmp import analyze_binary_vmp, inspect_binary_vmp
from .emu_bundle import snapshot_bundle_via_reader
from .emu_workbench import (
    Arm64EmuWorkbench,
    MAX_ARG_BYTES,
    MAX_CSTR_BYTES,
    MAX_DIFF_INSNS,
    MAX_DISPATCH_INSNS,
    MAX_EMU_ARGS,
    MAX_EMU_INSNS,
    MAX_EXTRA_RANGE_BYTES,
    MAX_EXTRA_RANGES,
    MAX_JNI_CALLBACKS,
    MAX_OUT_SIZE,
    MAX_OUTBUF_BYTES,
    MAX_POINTER_WINDOW_BYTES,
    MAX_SKIP_INSNS,
    MAX_SNAPSHOT_STACK_BYTES,
    MAX_TRACE_ROWS,
    MIN_POINTER_WINDOW_BYTES,
    MIN_SNAPSHOT_STACK_BYTES,
    U64_MAX,
    I64_MIN,
    I64_MAX,
    decode_hex_arg,
    invalid_argument,
    parse_int_arg,
    require_bool_arg,
    require_int_arg,
    require_str_arg,
    validate_emu_arg_specs,
    validate_hook_pcs,
    validate_symbol_ref,
)
from .oracle_verifier import (
    generate_test_vectors,
    load_python_candidate,
    verify_oracle_parity,
)
from .trace_analysis import analyze_vmp_rows, diff_trace_rows, load_trace_file, slice_trace_rows


@dataclass
class LiveBridge:
    """Platform-agnostic live-device callbacks injected by ADH or IDH MCP host."""
    platform: str  # "android" | "ios"
    read_mem: Callable[[int, int], bytes | None] | None = None
    live_oracle: Callable[[bytes, int, int, str], bytes] | None = None


VMP_TOOL_NAMES: tuple[str, ...] = (
    "vmp_analyze_binary",
    "vmp_disasm",
    "vmp_snapshot_for_emu",
    "vmp_emu_run",
    "vmp_emu_dispatch",
    "vmp_emu_diff",
    "vmp_analyze_trace",
    "vmp_probe_crypto",
    "vmp_verify_oracle",
)


def vmp_tool_definitions() -> list[dict[str, Any]]:
    """Return MCP tool definitions for all 9 shared PC-side VMP analysis & emulation tools."""
    return [
        {
            "name": "vmp_analyze_binary",
            "description": (
                "PC-side high-speed ARM64 ELF/Mach-O VMP static analyzer with optional SQLite index cache. "
                "Lists sections & exported symbols, detects x30-relative inline jump-table dispatchers (+ BFS devirtualization), "
                "indirect `br`/`braa` dispatchers, direct `svc #0/#0x80` syscalls (with syscall names), ARM64e PAC usage, "
                "ARMv8 crypto clusters, crypto constants, 8KB-512KB white-box LUT entropy spans, Mach-O __cfstring, "
                "and multi-program interpreter callsites."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Local path to ELF (.so) or Mach-O binary on PC"},
                    "use_cache": {"type": "boolean", "description": "Persist/reuse <binary>.dhidx.sqlite cache beside the binary (default false; opt-in filesystem write)"},
                    "cluster_interpreter": {"type": ["string", "integer"], "description": "Optional interpreter symbol or hex VA to cluster all bl callsites"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_disasm",
            "description": (
                "Static ARM64 ELF/Mach-O binary inspector & disassembler. Supports four modes: "
                "`disasm` (annotated ARM64 disassembly resolving symbols, PLT stubs, adrp+add/ldr data/strings, and syscall names; "
                "auto-normalizes Unicorn runtime VAs like 0x100029464 to file VAs), "
                "`bytes` (hex + ASCII + u32/u64 word dump of rodata/tables/bytecode blobs), "
                "`symbols` (search/list defined symbols), and `strings` (search printable ASCII strings in data sections)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Local path to ELF (.so) or Mach-O binary"},
                    "mode": {"type": "string", "enum": ["disasm", "bytes", "symbols", "strings"], "description": "Inspection mode (default 'disasm')"},
                    "target": {"type": ["string", "integer"], "description": "Symbol name or VA (file VA or 0x100000000+ runtime VA); required for mode='disasm' or 'bytes'"},
                    "count": {"type": "integer", "minimum": 1, "maximum": 400, "description": "Instruction count for mode='disasm' (default 80)"},
                    "size": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Byte length for mode='bytes' (default 256)"},
                    "filter": {"type": "string", "description": "Optional case-insensitive substring filter for mode='symbols' or 'strings'"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Max items returned for mode='symbols' or 'strings' (default 200)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_snapshot_for_emu",
            "description": (
                "Freeze/capture live target registers, stack, register-pointed heap windows, and optional extra "
                "ranges from the connected device into a portable `emu_bundle/` directory for offline Unicorn emulation "
                "and Lazy Live-Fetch."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["output_dir", "regs"],
                "properties": {
                    "output_dir": {"type": "string", "description": "Local directory path to create the emu_bundle/"},
                    "regs": {"type": "object", "description": "Register map (x0..x30, sp, pc, tpidr_el0) as hex strings or ints"},
                    "image_path": {"type": "string", "description": "Optional local pulled .so / Mach-O image path"},
                    "image_base": {"type": ["string", "integer"], "description": "Runtime base VA of image (default 0x100000000)"},
                    "stack_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144, "description": "Stack window bytes to snapshot (default 32768)"},
                    "pointer_window_bytes": {"type": "integer", "minimum": 4096, "maximum": 65536, "description": "Bytes around each pointer-like x0..x28 register (default 4096)"},
                    "extra_ranges": {
                        "type": "array",
                        "maxItems": 32,
                        "items": {
                            "type": "object",
                            "required": ["va", "size"],
                            "properties": {
                                "va": {"type": ["string", "integer"]},
                                "size": {"type": "integer", "minimum": 1, "maximum": 1048576},
                                "label": {"type": "string"},
                            },
                        },
                        "description": "Extra memory ranges to include (e.g., anonymous mmap VM bytecode or white-box table)",
                    },
                    "session": {"type": "string", "description": "Optional ADH session ID (when multiple Android sessions are active)"},
                    "bundleId": {"type": "string", "description": "Optional IDH bundleId"},
                    "processGeneration": {"type": "string", "description": "Optional IDH processGeneration"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
        },
        {
            "name": "vmp_emu_run",
            "description": (
                "Run an ARM64 function inside the built-in Unicorn emulation workbench over a local ELF/Mach-O "
                "binary and/or `emu_bundle/` snapshot. Supports configurable libc/JNI/syscall stubs, Lazy Live-Fetch "
                "(pulling unmapped pages from the live device on demand), instruction+memory trace export (JSONL), "
                "and automatic live heap+stack+pre-zeroize FIPS AES-128/256 key-schedule extraction."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["symbol"],
                "properties": {
                    "binary": {"type": "string", "description": "Local ELF/Mach-O path (optional if bundle provides imagePath)"},
                    "bundle": {"type": "string", "description": "Optional emu_bundle/ directory captured via vmp_snapshot_for_emu"},
                    "symbol": {"type": ["string", "integer"], "description": "Export symbol name or hex VA to invoke"},
                    "args": {
                        "type": "array",
                        "maxItems": 8,
                        "description": (
                            "Up to 8 call arguments. Each item may be an integer/hex int OR a typed object: "
                            "{type:'bytes', hex:'...'} (max 1 MiB decoded) | {type:'cstr', value:'...'} (max 64 KiB) | "
                            "{type:'outbuf', size:32} (size 1..65536) | {type:'jni_env'}"
                        ),
                    },
                    "tracer_pid": {"type": "integer", "minimum": 0, "description": "Simulated /proc/self/status TracerPid (default 0)"},
                    "fixed_time_sec": {"type": "integer", "description": "Deterministic unix timestamp for gettimeofday/clock_gettime"},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 50000000, "description": "Instruction budget (default 5000000)"},
                    "record_trace": {"type": "boolean", "description": "Record ARM64 instruction trace (default false)"},
                    "record_mem": {"type": "boolean", "description": "Include per-instruction memory reads/writes when record_trace=true"},
                    "max_trace_rows": {"type": "integer", "minimum": 1, "maximum": 1000000, "description": "Max recorded trace rows (default 262144)"},
                    "skip_insns": {"type": "integer", "minimum": 0, "description": "Skip initial N instructions before recording trace rows (default 0)"},
                    "trace_out": {"type": "string", "description": "Optional local JSONL path to write recorded trace"},
                    "lazy_live_fetch": {"type": "boolean", "description": "Fetch unmapped 4KB pages from connected live device on demand (default false)"},
                    "jni_callbacks": {"type": "object", "description": "Optional map of 'Class.method' or 'method' -> constant string/int return values for JNIEnv stub"},
                    "patch_hex": {
                        "type": "object",
                        "properties": {
                            "target": {"type": ["string", "integer"]},
                            "hex": {"type": "string"},
                        },
                        "description": "Optional byte patch applied before execution (e.g., testing anti-tamper CRC trap)",
                    },
                    "hook_pcs": {
                        "type": "array",
                        "maxItems": 8,
                        "description": (
                            "Optional exact-PC breakpoints (zero slowdown elsewhere!) capturing registers and dereferenced "
                            "memory buffers on hit — ideal for dumping decrypted VM bytecode in heap or tracing host-bridge calls. "
                            "NOTE: Hooks fire BEFORE the instruction at `pc` executes (to inspect an instruction's output register, hook `pc + 4`)."
                        ),
                        "items": {
                            "type": "object",
                            "required": ["pc"],
                            "properties": {
                                "pc": {"type": ["string", "integer"], "description": "Symbol name, file VA, or runtime VA"},
                                "label": {"type": "string"},
                                "max_hits": {"type": "integer", "minimum": 1, "maximum": 128, "description": "Default 16"},
                                "regs": {"type": "array", "items": {"type": "string"}, "description": "Register names to log (default x0..x7,sp,lr)"},
                                "deref": {
                                    "type": "array",
                                    "maxItems": 6,
                                    "items": {
                                        "type": "object",
                                        "required": ["reg"],
                                        "properties": {
                                            "reg": {"type": "string", "description": "Pointer register to dereference (e.g. 'x0', 'x23')"},
                                            "size": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Bytes to read (default 64)"},
                                            "offset": {"type": "integer", "description": "Signed byte offset added to register (default 0)"},
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
        },
        {
            "name": "vmp_emu_dispatch",
            "description": (
                "Trace a VMP indirect dispatcher inside Unicorn (`dispatch_pc`) to capture executed handler frequencies, "
                "observed opcode->handler mappings, and optionally snapshot state at first hit to actively probe "
                "opcodes 0..255 (productized DroidGuard `sim_dispatch.py`)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "dispatch_pc"],
                "properties": {
                    "binary": {"type": "string"},
                    "bundle": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "dispatch_pc": {"type": ["string", "integer"], "description": "Dispatcher VA (file VA or runtime VA)"},
                    "args": {"type": "array", "maxItems": 8},
                    "opcode_reg": {"type": "string", "description": "Register holding opcode/state index at dispatch_pc (e.g. 'x0', 'x8')"},
                    "target_reg": {"type": "string", "description": "Optional branch target register at dispatch_pc (e.g. 'x13')"},
                    "probe_opcodes": {"type": "boolean", "description": "Actively snapshot at first hit and probe opcodes 0..probe_range-1 (default false)"},
                    "probe_range": {"type": "integer", "minimum": 1, "maximum": 256},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 20000000},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_emu_diff",
            "description": (
                "Differential Unicorn execution on two inputs (args_a vs args_b): finds exact first PC divergence, "
                "first memory access divergence, and byte-level output diff."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "args_a", "args_b"],
                "properties": {
                    "binary": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "args_a": {"type": "array", "maxItems": 8},
                    "args_b": {"type": "array", "maxItems": 8},
                    "out_arg_index": {"type": "integer", "minimum": 0, "maximum": 7, "description": "Index of {type:'outbuf'} arg to compare (auto-detected if omitted)"},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 10000000},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_analyze_trace",
            "description": (
                "Pure PC-side VMP trace analyzer over JSONL/JSON instruction traces. Supports mode='vmp' "
                "(x30-ret-table & br dispatchers, handler folding + compact logical vmStream, 512KB white-box LUT "
                "detection, 1024-offset VM state regions, crypto hotspots), mode='slice' (memory+SIMD+flag backward "
                "taint slicing), and mode='diff' (dual-trace PC/data divergence)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string"},
                    "mode": {"type": "string", "enum": ["vmp", "slice", "diff"]},
                    "other_path": {"type": "string"},
                    "register": {"type": "string"},
                    "mem_addr": {"type": "string"},
                    "mem_size": {"type": "integer", "minimum": 1, "maximum": 64},
                    "before_seq": {"type": "integer", "minimum": 0},
                    "max_scan": {"type": "integer", "minimum": 1, "maximum": 131072},
                    "max_preview": {"type": "integer", "minimum": 8, "maximum": 256, "description": "Max entries in vmStream (default 64; sequencePreview capped at 32)"},
                    "include_address_deps": {"type": "boolean"},
                    "track_simd": {"type": "boolean", "description": "Track ARMv8 crypto/NEON v0..v31/q0..q31 taint (default false)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_probe_crypto",
            "description": (
                "Differential black-box/white-box crypto probe inside Unicorn: flips individual payload bytes to measure "
                "output avalanche/dependency matrix, classifies cipher structure (hash/block/stream), and captures all "
                "live AES-128/256 key schedules."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "payload_hex"],
                "properties": {
                    "binary": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "payload_hex": {"type": "string", "description": "Base payload bytes as hex"},
                    "ts": {"type": "integer", "description": "Timestamp argument (default 1798300000)"},
                    "nonce": {"type": "integer", "description": "Nonce argument (default 0x11223344)"},
                    "device_id": {"type": "string", "description": "Device ID string argument (default 'probe_dev')"},
                    "out_size": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Output buffer length in bytes (default 32)"},
                    "max_probe_bytes": {"type": "integer", "minimum": 1, "maximum": 64, "description": "How many payload bytes to flip (default 16)"},
                    "probe_extra_args": {"type": "boolean", "description": "Also perturb ts (+1), nonce (^1), device_id, and tracer_pid (0 vs 4242) to detect silent anti-tamper (default true)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_verify_oracle",
            "description": (
                "Closed-loop Stage-4 algorithm verifier: tests a candidate Python implementation file+function against "
                "N random vectors (default 100) comparing byte-for-byte against the local Unicorn ARM64 binary oracle "
                "(and optionally a live device RPC oracle), reporting exact parityRate and first diff."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "candidate_script", "candidate_func"],
                "properties": {
                    "binary": {"type": "string", "description": "Local ELF/Mach-O target binary"},
                    "symbol": {"type": ["string", "integer"], "description": "Target sign function symbol/VA taking (payload, len, ts, nonce, dev_cstr, out_buf)"},
                    "candidate_script": {"type": "string", "description": "Path to candidate Python re-implementation .py file"},
                    "candidate_func": {"type": "string", "description": "Callable name in candidate_script with signature (payload: bytes, ts: int, nonce: int, device_id: str) -> bytes|hex"},
                    "out_size": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Expected output length in bytes (default 32)"},
                    "count": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Number of test vectors (default 100)"},
                    "seed": {"type": "integer", "description": "Deterministic PRNG seed (default 20261227)"},
                    "use_live_oracle": {"type": "boolean", "description": "Also compare against connected live device oracle if configured"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
        },
    ]


def _materialize_args(
    wb: Arm64EmuWorkbench,
    raw_args: list[Any] | None,
) -> tuple[list[int], list[tuple[int, int, int]]]:
    """Convert validated typed MCP argument specs into GPR values and track outbufs `(arg_idx, ptr, size)`."""
    validate_emu_arg_specs(raw_args)
    vals: list[int] = []
    outbufs: list[tuple[int, int, int]] = []
    for idx, item in enumerate(raw_args or []):
        if isinstance(item, bool):
            invalid_argument(f"args[{idx}] must not be bool")
        if isinstance(item, int):
            vals.append(item)
        elif isinstance(item, str):
            vals.append(parse_int_arg(item, f"args[{idx}]", minimum=I64_MIN, maximum=U64_MAX))
        elif isinstance(item, dict):
            kind = str(item.get("type") or "").lower()
            if kind == "bytes":
                hex_val = item.get("hex")
                if hex_val is None:
                    hex_val = ""
                raw = decode_hex_arg(hex_val, f"args[{idx}].hex", max_bytes=MAX_ARG_BYTES)
                vals.append(wb.alloc_bytes(raw))
            elif kind == "cstr":
                val = item.get("value", "")
                if val is None:
                    val = ""
                vals.append(wb.alloc_cstr(str(val)))
            elif kind == "outbuf":
                sz = require_int_arg(item.get("size", 32), f"args[{idx}].size", minimum=1, maximum=MAX_OUTBUF_BYTES)
                ptr = wb.alloc_bytes(b"\x00" * sz)
                vals.append(ptr)
                outbufs.append((idx, ptr, sz))
            elif kind == "jni_env":
                vals.append(wb.setup_jni_env())
            elif kind == "int":
                v = item.get("value", 0)
                vals.append(parse_int_arg(v, f"args[{idx}].value", minimum=I64_MIN, maximum=U64_MAX))
            else:
                invalid_argument(f"unsupported args[{idx}] type: {kind!r}")
        else:
            invalid_argument(f"unsupported args[{idx}] value type: {type(item).__name__}")
    return vals, outbufs


def _standard_sign_call(
    wb: Arm64EmuWorkbench,
    payload: bytes,
    ts: int,
    nonce: int,
    device_id: str,
    out_size: int,
) -> tuple[list[int], Callable[[Arm64EmuWorkbench], bytes]]:
    if not isinstance(payload, (bytes, bytearray)):
        invalid_argument("payload must be bytes")
    payload_bytes = bytes(payload)
    if len(payload_bytes) > MAX_ARG_BYTES:
        invalid_argument(f"payload exceeds maximum size of {MAX_ARG_BYTES} bytes")
    ts = require_int_arg(ts, "ts", minimum=I64_MIN, maximum=I64_MAX)
    nonce = require_int_arg(nonce, "nonce", minimum=I64_MIN, maximum=U64_MAX)
    if not isinstance(device_id, str):
        invalid_argument("device_id must be a string")
    if len(device_id.encode("utf-8")) > MAX_CSTR_BYTES:
        invalid_argument(f"device_id exceeds {MAX_CSTR_BYTES} bytes")
    out_size = require_int_arg(out_size, "out_size", minimum=1, maximum=MAX_OUTBUF_BYTES)
    p_ptr = wb.alloc_bytes(payload_bytes)
    d_ptr = wb.alloc_cstr(device_id)
    o_ptr = wb.alloc_bytes(b"\x00" * out_size)
    return [p_ptr, len(payload_bytes), ts, nonce, d_ptr, o_ptr], (
        lambda w: bytes(w.uc.mem_read(o_ptr, out_size))
    )


def _validate_bool_optional(args: dict[str, Any], name: str, default: bool) -> bool:
    value = args.get(name, default)
    return require_bool_arg(value, name)


def _validate_jni_callbacks(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        invalid_argument("jni_callbacks must be an object")
    if len(raw) > MAX_JNI_CALLBACKS:
        invalid_argument(f"jni_callbacks supports at most {MAX_JNI_CALLBACKS} entries")
    out: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or len(key) > 256:
            invalid_argument("jni_callbacks keys must be non-empty strings up to 256 chars")
        if isinstance(value, bool):
            out[key] = value
        elif isinstance(value, int):
            require_int_arg(value, f"jni_callbacks.{key}", minimum=I64_MIN, maximum=U64_MAX)
            out[key] = value
        elif isinstance(value, str):
            if len(value) > 4096:
                invalid_argument(f"jni_callbacks.{key} exceeds 4096 chars")
            out[key] = value
        else:
            invalid_argument(f"jni_callbacks.{key} must be a string or integer constant")
    return out


def _parse_patch(raw: Any) -> tuple[str | int, bytes] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        invalid_argument("patch_hex must be an object")
    if raw.get("target") is None:
        invalid_argument("patch_hex.target is required")
    target = validate_symbol_ref(raw.get("target"), "patch_hex.target")
    patch_hex = raw.get("hex")
    if patch_hex is None:
        invalid_argument("patch_hex.hex is required")
    return target, decode_hex_arg(patch_hex, "patch_hex.hex", max_bytes=MAX_ARG_BYTES)


def dispatch_vmp_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    bridge: LiveBridge | None = None,
) -> dict[str, Any]:
    """Execute one `vmp_*` tool and return a structured JSON-serializable dict."""
    if arguments is None:
        args: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        args = dict(arguments)
    else:
        invalid_argument("tool arguments must be an object")

    if name == "vmp_analyze_binary":
        path = require_str_arg(args.get("path"), "path")
        use_cache = _validate_bool_optional(args, "use_cache", False)
        cluster = args.get("cluster_interpreter")
        if cluster is not None:
            if isinstance(cluster, bool):
                invalid_argument("cluster_interpreter must be a symbol name or integer address, not bool")
            if isinstance(cluster, int):
                if cluster < I64_MIN or cluster > U64_MAX:
                    invalid_argument("cluster_interpreter integer address out of 64-bit range")
            elif isinstance(cluster, str):
                require_str_arg(cluster, "cluster_interpreter", max_len=256)
            else:
                invalid_argument("cluster_interpreter must be a symbol name or integer address")
        return {
            "ok": True,
            **analyze_binary_vmp(
                path,
                use_cache=use_cache,
                cluster_interpreter=cluster,
            ),
        }

    if name == "vmp_disasm":
        path = require_str_arg(args.get("path"), "path")
        mode_raw = args.get("mode", "disasm")
        mode = require_str_arg(mode_raw, "mode", max_len=32)
        if mode not in ("disasm", "bytes", "symbols", "strings"):
            invalid_argument("mode must be one of 'disasm', 'bytes', 'symbols', 'strings'")
        target = args.get("target")
        if target is not None:
            validate_symbol_ref(target, "target")
        count = require_int_arg(args.get("count", 80), "count", minimum=1, maximum=400)
        size = require_int_arg(args.get("size", 256), "size", minimum=1, maximum=4096)
        limit = require_int_arg(args.get("limit", 200), "limit", minimum=1, maximum=500)
        filter_text = args.get("filter")
        if filter_text is not None:
            filter_text = require_str_arg(filter_text, "filter", allow_empty=True, max_len=256)
        return {
            "ok": True,
            **inspect_binary_vmp(
                path,
                mode=mode,
                target=target,
                count=count,
                size=size,
                filter_text=filter_text,
                limit=limit,
            ),
        }

    if name == "vmp_snapshot_for_emu":
        output_dir = require_str_arg(args.get("output_dir"), "output_dir")
        raw_regs = args.get("regs")
        if not isinstance(raw_regs, dict):
            invalid_argument("regs must be an object mapping registers to ints/hex strings")
        if len(raw_regs) > 64:
            invalid_argument("regs supports at most 64 registers")
        norm_regs: dict[str, int] = {}
        for k, v in raw_regs.items():
            if not isinstance(k, str) or not k or len(k) > 32:
                invalid_argument("regs keys must be non-empty strings up to 32 chars")
            norm_regs[k.lower()] = parse_int_arg(v, f"regs.{k}", minimum=0, maximum=U64_MAX)
        image_path = args.get("image_path")
        if image_path is not None:
            image_path = require_str_arg(image_path, "image_path")
        img_base = parse_int_arg(
            args.get("image_base", 0x1_0000_0000), "image_base", minimum=0, maximum=U64_MAX
        )
        stack_bytes = require_int_arg(
            args.get("stack_bytes", 32768),
            "stack_bytes",
            minimum=MIN_SNAPSHOT_STACK_BYTES,
            maximum=MAX_SNAPSHOT_STACK_BYTES,
        )
        pointer_window_bytes = require_int_arg(
            args.get("pointer_window_bytes", 4096),
            "pointer_window_bytes",
            minimum=MIN_POINTER_WINDOW_BYTES,
            maximum=MAX_POINTER_WINDOW_BYTES,
        )
        raw_extras = args.get("extra_ranges") or []
        if not isinstance(raw_extras, list):
            invalid_argument("extra_ranges must be an array")
        if len(raw_extras) > MAX_EXTRA_RANGES:
            invalid_argument(f"extra_ranges supports at most {MAX_EXTRA_RANGES} entries")
        extras: list[tuple[int, int, str]] = []
        for idx, item in enumerate(raw_extras):
            if not isinstance(item, dict):
                invalid_argument(f"extra_ranges[{idx}] must be an object")
            if item.get("va") is None:
                invalid_argument(f"extra_ranges[{idx}].va is required")
            va = parse_int_arg(item.get("va"), f"extra_ranges[{idx}].va", minimum=0, maximum=U64_MAX)
            if item.get("size") is None:
                invalid_argument(f"extra_ranges[{idx}].size is required")
            size = require_int_arg(
                item.get("size"),
                f"extra_ranges[{idx}].size",
                minimum=1,
                maximum=MAX_EXTRA_RANGE_BYTES,
            )
            label = item.get("label")
            if label is None:
                label = "extra"
            else:
                label = require_str_arg(label, f"extra_ranges[{idx}].label", allow_empty=True, max_len=256)
            extras.append((va, size, label or "extra"))
        for field_name in ("session", "bundleId", "processGeneration"):
            field_val = args.get(field_name)
            if field_val is not None:
                require_str_arg(field_val, field_name, allow_empty=True, max_len=256)
        if bridge is None or bridge.read_mem is None:
            raise RuntimeError("vmp_snapshot_for_emu requires an online ADH or IDH live device bridge")
        res = snapshot_bundle_via_reader(
            output_dir,
            platform=bridge.platform,
            regs=norm_regs,
            read_mem=bridge.read_mem,
            image_path=image_path,
            image_base=img_base,
            stack_bytes=stack_bytes,
            pointer_window_bytes=pointer_window_bytes,
            extra_ranges=extras,
            meta={"source": f"{bridge.platform}-mcp-snapshot"},
        )
        return {"ok": True, **res}

    if name == "vmp_emu_run":
        binary = args.get("binary")
        bundle = args.get("bundle")
        if binary is not None:
            binary = require_str_arg(binary, "binary")
        if bundle is not None:
            bundle = require_str_arg(bundle, "bundle")
        if not binary and not bundle:
            invalid_argument("vmp_emu_run requires at least one of `binary` or `bundle`")
        if args.get("symbol") is None:
            invalid_argument("symbol is required")
        symbol = validate_symbol_ref(args.get("symbol"), "symbol")
        tracer_pid = require_int_arg(args.get("tracer_pid", 0), "tracer_pid", minimum=0, maximum=0x7FFFFFFF)
        fixed_time_sec = require_int_arg(
            args.get("fixed_time_sec", 1798300000), "fixed_time_sec", minimum=I64_MIN, maximum=I64_MAX
        )
        max_insns = require_int_arg(
            args.get("max_insns", 25_000_000), "max_insns", minimum=1, maximum=MAX_EMU_INSNS
        )
        record_trace = _validate_bool_optional(args, "record_trace", False)
        record_mem = _validate_bool_optional(args, "record_mem", False)
        max_trace_rows = require_int_arg(
            args.get("max_trace_rows", 262144), "max_trace_rows", minimum=1, maximum=MAX_TRACE_ROWS
        )
        skip_insns = require_int_arg(
            args.get("skip_insns", 0), "skip_insns", minimum=0, maximum=MAX_SKIP_INSNS
        )
        trace_out = args.get("trace_out")
        if trace_out is not None:
            trace_out = require_str_arg(trace_out, "trace_out")
        use_lazy = _validate_bool_optional(args, "lazy_live_fetch", False)
        jni_callbacks = _validate_jni_callbacks(args.get("jni_callbacks"))
        patch = _parse_patch(args.get("patch_hex"))
        hook_pcs = validate_hook_pcs(args.get("hook_pcs"))
        raw_call_args = validate_emu_arg_specs(args.get("args"))

        fetcher = bridge.read_mem if (use_lazy and bridge is not None) else None
        wb = Arm64EmuWorkbench(
            binary,
            tracer_pid=tracer_pid,
            fixed_time_sec=fixed_time_sec,
            page_fetcher=fetcher,
        )
        if bundle:
            wb.load_snapshot_bundle(bundle)
        if jni_callbacks:
            wb.setup_jni_env(jni_callbacks)
        if patch is not None:
            wb.patch_bytes(patch[0], patch[1])
        call_vals, outbufs = _materialize_args(wb, raw_call_args)
        res = wb.run_call(
            symbol,
            call_vals,
            max_insns=max_insns,
            record_trace=record_trace,
            record_mem=record_mem,
            max_trace_rows=max_trace_rows,
            skip_insns=skip_insns,
            count_insns=True,
            hook_pcs=hook_pcs,
        )
        trace_rows = res.pop("traceRows", [])
        if trace_out and trace_rows:
            out_p = Path(trace_out).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            with out_p.open("w", encoding="utf-8") as fh:
                for row in trace_rows:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            res["traceOut"] = str(out_p)
            res["traceRowCount"] = len(trace_rows)
        elif trace_rows:
            res["traceRowCount"] = len(trace_rows)
            res["tracePreview"] = trace_rows[:24]
            res["traceHint"] = "Pass trace_out='/path/to/trace.jsonl' to persist all rows for vmp_analyze_trace."
        if outbufs:
            res["outbufs"] = [
                {"argIndex": idx, "size": sz, "hex": bytes(wb.uc.mem_read(ptr, sz)).hex()}
                for idx, ptr, sz in outbufs
            ]
        return {"ok": True, **res}

    if name == "vmp_emu_dispatch":
        binary = require_str_arg(args.get("binary"), "binary")
        bundle = args.get("bundle")
        if bundle is not None:
            bundle = require_str_arg(bundle, "bundle")
        if args.get("symbol") is None:
            invalid_argument("symbol is required")
        symbol = validate_symbol_ref(args.get("symbol"), "symbol")
        if args.get("dispatch_pc") is None:
            invalid_argument("dispatch_pc is required")
        dispatch_pc = parse_int_arg(args.get("dispatch_pc"), "dispatch_pc", minimum=0, maximum=U64_MAX)
        for field_name in ("target_reg", "opcode_reg"):
            field_val = args.get(field_name)
            if field_val is not None:
                require_str_arg(field_val, field_name, max_len=16)
        probe_opcodes = _validate_bool_optional(args, "probe_opcodes", False)
        probe_range = require_int_arg(args.get("probe_range", 256), "probe_range", minimum=1, maximum=256)
        max_insns = require_int_arg(
            args.get("max_insns", MAX_DISPATCH_INSNS), "max_insns", minimum=1, maximum=MAX_DISPATCH_INSNS
        )
        raw_call_args = validate_emu_arg_specs(args.get("args"))

        wb = Arm64EmuWorkbench(binary)
        if bundle:
            wb.load_snapshot_bundle(bundle)
        call_vals, _ = _materialize_args(wb, raw_call_args)
        res = wb.trace_dispatch(
            symbol,
            call_vals,
            dispatch_pc=dispatch_pc,
            target_reg=args.get("target_reg"),
            opcode_reg=args.get("opcode_reg"),
            probe_opcodes=probe_opcodes,
            probe_range=probe_range,
            max_insns=max_insns,
        )
        return {"ok": True, **res}

    if name == "vmp_emu_diff":
        binary = require_str_arg(args.get("binary"), "binary")
        if args.get("symbol") is None:
            invalid_argument("symbol is required")
        symbol = validate_symbol_ref(args.get("symbol"), "symbol")
        if "args_a" not in args or "args_b" not in args:
            invalid_argument("args_a and args_b are required arrays")
        raw_args_a = validate_emu_arg_specs(args.get("args_a"))
        raw_args_b = validate_emu_arg_specs(args.get("args_b"))
        out_idx_opt = args.get("out_arg_index")
        if out_idx_opt is not None:
            out_idx_opt = require_int_arg(out_idx_opt, "out_arg_index", minimum=0, maximum=7)
        max_insns = require_int_arg(
            args.get("max_insns", 2_000_000), "max_insns", minimum=1, maximum=MAX_DIFF_INSNS
        )

        def _make_setup(raw_spec: list[Any]):
            def _setup(wb: Arm64EmuWorkbench):
                vals, outbufs = _materialize_args(wb, raw_spec)
                chosen = None
                if out_idx_opt is not None:
                    chosen = next((b for b in outbufs if b[0] == out_idx_opt), None)
                elif outbufs:
                    chosen = outbufs[-1]
                if chosen is not None:
                    _, ptr, sz = chosen
                    return vals, (lambda w, p=ptr, s=sz: bytes(w.uc.mem_read(p, s)))
                return vals, (lambda _w: b"")
            return _setup

        res = Arm64EmuWorkbench.diff_calls(
            binary,
            symbol,
            _make_setup(raw_args_a),
            _make_setup(raw_args_b),
            max_insns=max_insns,
        )
        return {"ok": True, **res}

    if name == "vmp_analyze_trace":
        path = require_str_arg(args.get("path"), "path")
        mode_raw = args.get("mode", "vmp")
        mode = require_str_arg(mode_raw, "mode", max_len=32)
        if mode not in ("vmp", "slice", "diff"):
            invalid_argument("mode must be one of 'vmp', 'slice', 'diff'")
        if mode == "vmp":
            max_preview = require_int_arg(args.get("max_preview", 64), "max_preview", minimum=8, maximum=256)
            rows = load_trace_file(path)
            out = analyze_vmp_rows(rows, max_preview=max_preview)
        elif mode == "slice":
            register = args.get("register")
            if register is not None:
                register = require_str_arg(register, "register", max_len=32)
            mem_addr = args.get("mem_addr")
            if mem_addr is not None:
                if isinstance(mem_addr, (int, str)) and not isinstance(mem_addr, bool):
                    parse_int_arg(mem_addr, "mem_addr", minimum=0, maximum=U64_MAX)
                else:
                    invalid_argument("mem_addr must be an integer or hex string")
            mem_size = require_int_arg(args.get("mem_size", 8), "mem_size", minimum=1, maximum=64)
            before_seq = args.get("before_seq")
            if before_seq is not None:
                before_seq = require_int_arg(before_seq, "before_seq", minimum=0, maximum=I64_MAX)
            max_scan = require_int_arg(args.get("max_scan", 16384), "max_scan", minimum=1, maximum=131072)
            include_address_deps = _validate_bool_optional(args, "include_address_deps", False)
            track_simd = _validate_bool_optional(args, "track_simd", False)
            rows = load_trace_file(path)
            out = slice_trace_rows(
                rows,
                register=register,
                mem_addr=mem_addr,
                mem_size=mem_size,
                before_seq=before_seq,
                max_scan=max_scan,
                include_address_deps=include_address_deps,
                track_simd=track_simd,
            )
        else:
            other_path = args.get("other_path")
            if other_path is None:
                invalid_argument("mode='diff' requires other_path")
            other_path = require_str_arg(other_path, "other_path")
            rows = load_trace_file(path)
            other_rows = load_trace_file(other_path)
            out = diff_trace_rows(rows, other_rows)
        return {"ok": True, "mode": mode, **out}

    if name == "vmp_probe_crypto":
        binary = require_str_arg(args.get("binary"), "binary")
        if args.get("symbol") is None:
            invalid_argument("symbol is required")
        symbol = validate_symbol_ref(args.get("symbol"), "symbol")
        if args.get("payload_hex") is None:
            invalid_argument("payload_hex is required")
        payload = decode_hex_arg(args.get("payload_hex"), "payload_hex", max_bytes=MAX_ARG_BYTES)
        ts = require_int_arg(args.get("ts", 1798300000), "ts", minimum=I64_MIN, maximum=I64_MAX)
        nonce = require_int_arg(args.get("nonce", 0x11223344), "nonce", minimum=I64_MIN, maximum=U64_MAX)
        dev_raw = args.get("device_id")
        if dev_raw is None:
            dev = "probe_dev"
        else:
            if not isinstance(dev_raw, str):
                invalid_argument("device_id must be a string")
            if len(dev_raw.encode("utf-8")) > MAX_CSTR_BYTES:
                invalid_argument(f"device_id exceeds {MAX_CSTR_BYTES} bytes")
            dev = dev_raw or "probe_dev"
        out_sz = require_int_arg(args.get("out_size", 32), "out_size", minimum=1, maximum=MAX_OUT_SIZE)
        max_probe_bytes = require_int_arg(
            args.get("max_probe_bytes", 16), "max_probe_bytes", minimum=1, maximum=64
        )
        probe_extra_args = _validate_bool_optional(args, "probe_extra_args", True)
        res = Arm64EmuWorkbench.probe_crypto_oracle(
            binary,
            symbol,
            payload,
            lambda wb, p: _standard_sign_call(wb, p, ts, nonce, dev, out_sz),
            max_probe_bytes=max_probe_bytes,
        )
        if probe_extra_args:
            base_out = bytes.fromhex(res["baseOutputHex"])
            extra: dict[str, Any] = {}
            mut_dev = (("X" if not dev.startswith("X") else "Y") + dev[1:]) if dev else "X"
            cases = [
                ("ts_plus_1", ts + 1, nonce, dev, 0),
                ("nonce_xor_1", ts, nonce ^ 1, dev, 0),
                ("device_id_flip", ts, nonce, mut_dev, 0),
                ("tracer_pid_4242", ts, nonce, dev, 4242),
            ]
            for label, c_ts, c_nonce, c_dev, c_tpid in cases:
                wb_e = Arm64EmuWorkbench(binary, tracer_pid=c_tpid)
                c_args, c_read = _standard_sign_call(wb_e, payload, c_ts, c_nonce, c_dev, out_sz)
                wb_e.run_call(symbol, c_args, max_insns=3_000_000)
                c_out = c_read(wb_e)
                diff_pos = [j for j in range(min(len(base_out), len(c_out))) if base_out[j] != c_out[j]]
                bit_flips = sum((base_out[j] ^ c_out[j]).bit_count() for j in diff_pos)
                extra[label] = {
                    "changedOutBytes": len(diff_pos),
                    "changedBitFlips": bit_flips,
                    "outputHex": c_out.hex(),
                }
            res["extraArgSensitivity"] = extra
            res["silentAntiTamperDetected"] = extra["tracer_pid_4242"]["changedOutBytes"] > 0
        return {"ok": True, **res}

    if name == "vmp_verify_oracle":
        binary = require_str_arg(args.get("binary"), "binary")
        if args.get("symbol") is None:
            invalid_argument("symbol is required")
        symbol = validate_symbol_ref(args.get("symbol"), "symbol")
        candidate_script = require_str_arg(args.get("candidate_script"), "candidate_script")
        candidate_func = require_str_arg(args.get("candidate_func"), "candidate_func", max_len=256)
        out_sz = require_int_arg(args.get("out_size", 32), "out_size", minimum=1, maximum=MAX_OUT_SIZE)
        count = require_int_arg(args.get("count", 100), "count", minimum=1, maximum=500)
        seed = require_int_arg(args.get("seed", 20261227), "seed", minimum=I64_MIN, maximum=I64_MAX)
        use_live_oracle = _validate_bool_optional(args, "use_live_oracle", False)
        candidate = load_python_candidate(candidate_script, candidate_func)
        try:
            vectors = generate_test_vectors(count, seed=seed)

            # Reusable Unicorn instance across vectors for high speed
            wb = Arm64EmuWorkbench(binary)

            def _emu_oracle(payload: bytes, ts: int, nonce: int, dev: str) -> bytes:
                call_args, reader = _standard_sign_call(wb, payload, ts, nonce, dev, out_sz)
                wb.run_call(symbol, call_args, max_insns=5_000_000)
                out = reader(wb)
                # Free temporary buffers to keep heap bounded across 100+ vectors
                wb.free(call_args[0])
                wb.free(call_args[4])
                wb.free(call_args[5])
                return out

            sec_oracle = bridge.live_oracle if (use_live_oracle and bridge is not None) else None
            res = verify_oracle_parity(
                candidate,
                _emu_oracle,
                vectors,
                secondary_oracle_fn=sec_oracle,
                secondary_label=f"{bridge.platform}-live" if bridge else "live",
            )
            return res
        finally:
            close = getattr(candidate, "close", None)
            if callable(close):
                close()

    invalid_argument(f"unknown vmp tool: {name!r}")
