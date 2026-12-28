# ADH v3.4.1 — `root_watch` 2.1 (all-core per-CPU instant capture + SIGSTOP atomic attachment), multi-slot GOT/hard-uninstall reinstall, and control-plane closeout fixes

> Release date: 2026-12-25 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.4.1** (`versionCode 52`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.7.1**

## New capabilities and fixes in this release

### I. `root_watch` 2.1 — completely solving short-lived worker-thread races and main-thread noise

1. **System-wide all-core hardware breakpoints (`perCpu: true`)**: automatically reads `/sys/devices/system/cpu/possible` and opens `perf_event_open(pid=-1, cpu)` on all CPU cores, with precise filtering by `sample_pid == target_pid`. A new worker thread that is created per request and lives only a few milliseconds is captured the instant it executes its first target instruction, completely eliminating `/proc/<pid>/task` periodic-scan latency.
2. **Main-thread noise filtering (`excludeMainThread: true`)**: skips main-thread hits (`sample_tid == pid`) directly before `stopOnHit`, two-stage `dynamicWatch`, and quota deduction, and truthfully reports `mainThreadFiltered` and `otherPidFiltered` in the summary.
3. **Instant freeze on hit and safe recovery (`stopOnHit: true`)**: on a Stage-1 hit, sends `SIGSTOP` to the target process, briefly confirms `TASK_STOPPED`, completes the `mem=` snapshot (annotated `source: "process-memory-sigstop-paused"` and `snapshotConsistent: true`) and Stage-2 watchpoint attachment while the target is frozen, then immediately resumes with `SIGCONT` before output I/O; registered signal handlers and an `atexit` safeguard ensure no frozen process is left behind even on abnormal exit.
4. **Two-stage dynamic watchpoint supports pointer dereference (`dynamicWatch: { reg, offset?, deref?: true, postOffset?, width?, mode? }`)**: after a Stage-1 hit at the VMP entry, it can directly dereference `*(reg + offset) + postOffset` from the VM context struct and attach a Stage-2 data-write watchpoint to the hitting thread.
5. **Built-in physical-device verification mode `--self-test-percpu`**: real-device kernel verification completed on Android 15 (API 35, 8-core ARM64 physical device) (8/8 CPUs enabled, main-thread filtering, poll-free capture of new threads, `SIGSTOP` freeze read and Stage-2 capture of target writes, normal exit with `SIGCONT`).

### II. Field pain-point fixes for `native_hook` and `capture_detail`

6. **`mode=got` multi-slot + full `R_AARCH64_ABS64` / APS2 coverage**: `adh_got_symbol_slots` uniformly scans `DT_JMPREL`, `DT_RELA`, and `DT_ANDROID_RELA` (APS2), covering all import slots for `JUMP_SLOT`, `GLOB_DAT`, and zero-addend `ABS64` (up to 8 slots, with synchronized unhook restore), solving missed GOT Hook captures when obfuscated libraries have multiple slots for the same import.
7. **`mode=inline` `hard: true` allows safe reinstall on the same target after hard uninstall**: after hard uninstall the target bytes are restored and the existing Dobby trampoline remains intact; when reinstalling the same target address with the same `memAfter` shape, it first verifies the live bytes still equal the restored original prologue (ownership protection), then directly writes back the saved patch bytes and restores the slot, without consuming a new slot or requiring an app restart.
8. **`native_hook` adds `excludeMainThread: true`**: filters main-thread hits via raw `SYS_getpid` before recording the hit, working with `mode=inline` + `traceInsns` to capture short-lived worker-thread calls without races.
9. **`capture_detail` / `live_captures` automatic symbolization and unified memory-window projection**: `capture_detail` automatically resolves registers for `NATIVE_HOOK` and, when the session is online, maps `addr`, `x30` (`lr`), and `bt[]` to `module+0xoffset`; for `NATIVE_HOOK_MEM` (and `live_captures(includeText=true)`) it automatically outputs a unified `windows[]` structure with readable `text`.

### III. Control-plane flow, observation, and CLI experience fixes

10. **Operator → AI control release synchronously clears the lease cache**: `operations(action="release")` and `resolve` both call `clearResolvedRuntimeController`, preventing the next AI write after a handover from hitting `STALE_CONTROL` jitter from an old epoch.
11. **`stateRevision` directly visible**: `devices(action="list")` outputs each device's `lastStateRevision` directly at the top level; when the Device side throws `STALE_DEVICE_STATE`, the error message directly includes `current stateRevision=<N>`.
12. **Clear errors and suggestions for `analyze_app` and `java_call`**: `analyze_app` supports `launch: false` for strict reuse and gives explicit `TARGET_OFFLINE` / `LAUNCH_FAILED` / `AGENT_CONNECT_TIMEOUT` hints; when synchronous `java_call` times out, it explicitly recommends switching to `detach: true` + `java_call_result` with recovery steps.
13. **CLI `0.7.1` adds `adh host restart-target --package <pkg> [--claim]`**: completes cold restart, waiting for injection to come online, and optional lease takeover in one command, replacing hand-assembled `force-stop` / `monkey` / `recover` scripts.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.4.1.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.4.1-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.7.1`), or run `pip install -U android-decrypt-hub`.
