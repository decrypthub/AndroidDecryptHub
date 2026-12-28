# ADH v3.6.0 — Three-layer collaborative analysis engine for complex VMP, eBPF V2 / Mode-0 zero-injection, and full-chain stability hardening

> Release date: 2026-12-28 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.6.0** (`versionCode 54`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.9.0**

## New capabilities and fixes in this release

### 1. Unified PC-side VMP static / emulation / verification loop (9 shared `vmp_*` MCP tools)

1. **Unified shared `vmp_core/` engine (byte-for-byte synchronized with IDH)**: exposes 9 PC-side MCP tools for complex commercial VMP natively inside `adh mcp` (including offline fallback when `:8088` is unreachable), so later-stage analysis is no longer forced away from ADH:
   - `vmp_analyze_binary`: static VMP inspection of ELF64 / Mach-O 64 ARM64 with SQLite index cache (`BinaryIndexCache`); automatically detects `x30`-relative inline jump-table dispatchers + BFS de-virtualization, indirect `br`/`braa` dispatchers, direct `svc #0/#0x80` (with syscall symbol names), ARMv8 encrypted pages, 8KB–512KB white-box high-entropy LUT regions, exported symbols/sections, and shared-interpreter call-site clustering across multiple programs;
   - `vmp_disasm`: static ARM64 disassembly and binary inspection (`disasm`/`bytes`/`symbols`/`strings` four modes), automatically resolving symbol/PLT/`adrp+add/ldr`/syscall annotations and Unicorn PIE `0x100000000+` address normalization, and resolving `R_AARCH64_RELATIVE` on `.data.rel.ro` to compute jump-table targets;
   - `vmp_snapshot_for_emu`: captures registers, stack, and pointer windows from an online device into a standard `emu_bundle/` snapshot directory;
   - `vmp_emu_run`: built-in Unicorn ARM64 hybrid emulation workbench (free-list heap/mmap, TLS canary, libc/AAPCS64 `va_list`/232-slot `JNIEnv` stubs, lazy live-fetch paging, zero-overhead precise breakpoints **`hook_pcs`** + pointer-dereference memory reads, `memoryMap` and `heap`/`stack` region labels, runtime automatic extraction of FIPS-197 AES-128/256 key schedules);
   - `vmp_emu_dispatch` / `vmp_emu_diff`: dynamic VMP dispatcher tracing and proactive opcode 0..255 probing (with automatic `handlerDisasm`), plus first-PC/first-memory-access divergence localization across two inputs;
   - `vmp_analyze_trace`: pure PC-side trace folding and analysis (`vmp`/`slice`/`diff` three modes, filtering `br x16/x17` PLT noise, `max_preview` controlling response size, supporting `x30-ret-table`, 512 KiB white-box table merging, and `--track-simd`);
   - `vmp_probe_crypto`: differential avalanche-matrix probing + multi-parameter sensitivity checks for `ts`/`nonce`/`device_id`/`tracer_pid` and silent anti-tamper detection (`silentAntiTamperDetected`);
   - `vmp_verify_oracle`: Stage-4 automated algorithm verification loop; runs N random vector sets against candidate Python implementations and compares byte-for-byte with local Unicorn / physical-device results for `parityRate`.

### 2. `root_watch` eBPF V2 and Mode-0 zero-injection out-of-process observation

2. **`root_watch` kernel-side eBPF V2 upgrade**: single-window read limit raised to **32KB** (total **64KB**, covering anonymous-heap decrypted bytecode and large state blocks); adds `filter=REG=0xLO..0xHI` range filtering, `gate=0xADDR:TTL_MS` cross-probe temporal gating, `post_filter=` (`aes128_sched`/`aes256_sched`/`zlib_magic`/`min_entropy`/`ascii_prefix`), compact `"ADHB"` binary output frames (`bin_out=` + `.schema.json`), and `fallback_perf=1` anonymous-heap/JIT fallback; self-tested on a real Linux 5.10 kernel and verified lossless on an uninjected process.
3. **Mode-0 Agentless observation and Android 15 parent-UID cgroup thaw**: adds `runtime.oopMaps`, `runtime.oopMemoryRead`, `runtime.thaw`; fixes Android 15 `CachedAppOptimizer` freezing the parent node `/sys/fs/cgroup/uid_<uid>/cgroup.freeze=1` making leaf-node thaw ineffective (`DeviceRuntimeDiagnostics.freezerPaths()` walks up child cgroup paths safely).

### 3. Full-stack deep audit fixes and compiled-VMP benchmark loop

4. **Native Agent / Host / Device / CLI stability fixes**:
   - Fixes `qbdi_trace.c` buffer underflow/memory leak, `java_call.cpp` detached race and U+0800+ Unicode escaping, `java_lsplant.cpp`/`jni.c` JNI local-reference leaks, `got.c` raw pointer dereference, `native_hooks.cpp` TBI tags and out-of-lock state reads, `root_watch.c` stop-drain and `tracked_tids` reclaim, and `post-fs-data.sh` leftover supervisor lock cleanup;
   - Fixes `devices.ts` error-field promotion regression, `operations.ts`/`task_store.ts` abnormal-path recovery metadata loss, `mcp.ts` synchronous tools bypassing `scopedCallback`, `java_hook_blobs.ts` cross-session chunk collision, `java_call_args.ts` raw array shape validation, and `DeviceRootWatch.kt` `ready:false` misclassified as `uncertain`;
   - Fixes `cli/host_manager.py` Windows native Win32 PID/port probing and `cli/stdio.py` UTF-8 lazy binding.
5. **Cross-platform compiled L1–L4 VMP benchmark and Claude Code / ACP black-box evaluation**: adds `vmp-benchmark/` (real L1–L4 ARM64 benchmarks, Android `vmpBench` sandbox, Layer-5 300/300 Oracle black-box gate, and the `run_claude_dogfood.py` Claude Code / ACP automated loop test).

## Upgrade notes

- **Phone side**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.6.0.zip` and reboot.
- **Desktop side**: download the matching `adh-host-v3.6.0-{windows-x64,darwin-arm64,linux-x64}.zip` (bundles `adh 0.9.0`), or run `pip install -U android-decrypt-hub`.
