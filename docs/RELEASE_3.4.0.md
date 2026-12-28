# ADH v3.4.0 — VMP-grade trace capture and offline analysis engine, `root_watch` 2.0, 64-slot precise filtering, and field stability hardening

> Release date: 2026-12-25 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.4.0** (`versionCode 51`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.7.0**

## New capabilities and fixes in this release

### I. VMP-grade QBDI trace capture and Host-side offline analysis engine

1. **QBDI capture fully upgraded (Agent + Host `trace_session`)**:
   - Added `recordMem` (enables `QBDI_MEMORY_READ_WRITE` and records each instruction's read/write memory address, width, and value in `QBDI_POSTINST`, at most 2 per instruction).
   - Added `recordRegs` (full `x0..x30 + sp`, up to 32,768 entries), `onlyAtPcs` (up to 16 checkpoint PCs, suitable for capturing only the VMP Dispatcher), `pcRanges` (up to 8 ranges), and `skipInsns`.
   - Single-execution budget raised to `5M` instructions / `30s`; bulk paged transfer switches to 60 KB adaptive grouping.
2. **Host-side VMP offline analysis engine (`trace_session` adds `slice` / `diff` / `vmp`)**:
   - `slice`: **memory-aware backward taint slicing**, supporting backward tracing from a register or `memAddr` and crossing `str -> ldr` virtual-register memory slots.
   - `diff`: **differential trace comparison**, giving in one call the first PC control-flow divergence point, the first register/memory data divergence point, and the differing memory write list.
   - `vmp`: **VMP structure and cryptography hotspot identification**, automatically detecting high-fan-out indirect-jump Dispatchers, folding Handler execution sequences, identifying read-only lookup-table areas (S-box / T-table / white-box AES LUT), VM state-area hotspots, and high-crypto-density windows.

### II. `root_watch` 2.0 (zero-instrumentation sampling + all threads + two-stage dynamic hardware watchpoints)

3. **Code-modification-free CPU hotspot sampling (`mode="profile"`)**: based on `PERF_COUNT_SW_CPU_CLOCK` and `periodUs` (`100..100000`, `maxEvents <= 8192`), it locates hotspot PCs and kernel call chains in heavily anti-debugging targets without instrumentation or `ptrace`.
4. **Whole-process + automatic attachment of new threads (`allThreads: true`)**: periodically scans `/proc/<pid>/task` and automatically attaches perf events to newly created threads.
5. **Two-stage dynamic hardware watchpoint (`dynamicWatch: { reg, offset?, width?, mode? }`)**: after a Stage-1 `mode="x"` hit, automatically attaches Stage-2 `HW_BREAKPOINT_{W|R|RW}` based on the hitting thread's live `regs[reg] + offset`, specifically solving the problem that dynamic heap Buffer addresses change each time.
6. Also fixes `root_watch.c` stop-file validation, compatible with both `/data/local/tmp/adh-root-watch-stop-<uuid>` and `<filesDir>/root-watch/<uuid>.stop`.

### III. High-frequency field fixes and filtering enhancements

7. **Raw kernel syscalls immune to target libc Hooks**: Agent adds `adh_raw_clock_gettime` and `adh_raw_getpid`, preventing target or user Hooks on `clock_gettime`/`getpid` from stalling the lease clock or corrupting identity checks.
8. **`native_hook` extended to 64 slots with filtering and import fallback**: supports import-symbol resolution fallback, caller filtering via `callerModule`/`returnAddressRange`, and hit-time safe memory filtering via `memFilter` (`[@]x<0-8>[+-off]:(prefix|contains|hex|hexcontains)=<pat>`); `got_enum` supports wildcard and substring matching.
9. **Precise caller filtering for `jni_env_hook`**: supports `tid` / `callerModule` / `returnAddressRange` filtering before quota deduction, and adds `tid` and `filtered` counts to `JNI_ENV` events.
10. **Control-plane and observation fixes**:
    - `operations(action="resolve", acknowledge=true)` on success now calls `clearResolvedRuntimeController` to clear in-memory `unknown` isolation, and supports locating existing resources for offline sessions via `session`.
    - `live_captures` adds `flush` (synchronously drains the device-side event queue), `kind`, and `func` filters; heartbeats record `lastStateRevision`; `operations(get)`/`tasks(get)` recognize each other's mistakenly passed IDs and give a correction hint; when `hw_watch` encounters SELinux `EACCES`, it directly suggests switching to `root_watch`.
    - `AppProcessControl.kt` on Android 14/15 prefers launching apps through `/system/bin/cmd activity start` to avoid silent BAL interception.
11. **CLI `0.7.0`**: supports the explicit `--auto-control` switch.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.4.0.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.4.0-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.7.0`), or run `pip install -U android-decrypt-hub`.
