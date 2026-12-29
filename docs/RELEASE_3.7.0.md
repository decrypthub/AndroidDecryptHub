# ADH v3.7.0 — million-scale binary paged tracing, VMP symbolic devirtualization, standalone `decrypthub-vmp-core`, and four-layer release hardening

> Release date: 2026-12-29 | Unified phone module / Manager / Device Daemon / Agent / Host version: **3.7.0** (`versionCode 55`, Binder24, `adh.device/1` `lan-open`) | Paired CLI: `android-decrypt-hub` **0.10.0** (depends on the standalone shared package `decrypthub-vmp-core >= 0.1.0`)

## New capabilities and fixes in this release

### 1. Million-scale QBDI binary paged tracing and end-to-end 60s long-trace budget

1. **Three-mode million-scale trace (C Agent -> Kotlin Device -> TypeScript Host)**: Agent QBDI supports `full` (<=262,144), `compact` (<=2,000,000 zero-disassembly 8B/record), and `edge` (<=1,000,000 non-sequential branch edges 24B/edge, covering 10M–50M instructions, `budget` <=50,000,000, `timeMs` <=60,000); `adh_qbdi_read_ex` and `agent.bulk.read` natively support Base64 binary paging (`format:"bin"` up to 4096 records/page, automatically falling back to 128-record JSON on older peers).
2. **60s budget forwarding and JSON page-width alignment**: Device Daemon adds `AgentRuntime.MAX_REQUEST_BUDGET_MS` (60s) and forwards the remaining RPC budget to the Agent socket, fixing VMP traces over 10s being force-killed into `UNKNOWN_EXECUTION`; `runtime_transfers.c` differentiates page budgets by format (`bin ? 60000 : 30000`), keeping `full + recordRegs` reliably within the `validateTracePage` 33,280B validation; `did-not-run` (`seen==0`) promptly frees 15–30 MiB paged buffers.
3. **TraceDB export/merge and bilingual golden parity**: Host adds modular `trace_slicer.ts` / `vmp_trace_analyzer.ts` / `tracedb_exporter.ts` (cross-4KB-page white-box LUT merging, NZCV flag slicing, non-GPR store barrier, `outDir` data-root traversal prevention, 7-column weighting, and `manifest.json` `rebased` address-computation scripts), kept 1:1 semantically consistent with the shared `decrypthub-vmp-core` package by `test_cross_lang_trace_parity.py`.

### 2. Standalone shared `decrypthub-vmp-core` package and VMP symbolic devirtualization hardening

4. **Standalone shared VMP core (`decrypthub-vmp-core 0.1.0`)**: extracted the 18-module PC-side VMP engine into a standalone PyPI package, providing Register-VM `VRF` + Stack-VM `VSP` symbolic lifting, SSA CSE temporary decomposition, Unicorn `edge`/`dispatcher` recording and deterministic `JNIEnv`/external `.so` boundary replay, along with fixes for `free()`/`memset()` transient AES-128/256 key capture, ARX/Feistel expression DAG exponential-blowup prevention, `sdiv`/`asr`/`wN` zero extension, path-traversal blocking, and `trace_dispatch` first-hit stack snapshots.

### 3. Android 15 compatibility, thread-pool protection, and control-plane debt cleanup

5. **Android 15 `jni_hook` `SIGILL` root-cause fix and RELRO concurrency lock**: `jni_hooks.c` switches to `JNINativeInterface` function-table slot atomic replacement (completely avoiding Android 15 `libart.so` near-branch `SIGILL`); `got.c` adds a process-wide `g_ro_page_lock` to serialize RELRO `mprotect` replacement and restore; `jni_hook(action="list")` adds a 60 KiB frame budget to prevent truncation.
6. **Thread-pool stability and ARM64 PAC / 16B VMP patch guard**: shares a single in-process `libQBDI.so` handle and caps `ADH_QTRACE_MAX_THREAD_VMS = 8` to fix multi-thread-pool OOM; `observationControlsVersion = 2` supports API 1-compatible `prctl(PR_GET_NAME)` 15B thread-name filtering and `live_captures(groupByThread:true)`; Agent-side `XPACLRI` + Host-side multi-VA mask cleaning sanitize Android 15 PAC stack frames; `vmp_patch_guard.ts` completes `STP [sp,#-imm]!`, register-offset `LDR [x30,...]`, `ADD x30 + RET`, and `x16` PLT mask validation.
7. **Declarative `TOOL_POLICIES` single source of truth and control-plane audit fixes**: converges 100 Host tool policies into a single `TOOL_POLICIES` table; fixes device-anchored `analyze_app(deviceId)` `checkpoint()` falsely reporting `TARGET_CHANGED`, `inspectSessionControlHealth()` correctly recognizing `uncertain`/`paused`, `installSymbolHooks` `excludeMainThread` boolean validation, `batch_ops` multi-session escalation to `global`, `describeHttp` `runtimeEffect` endpoints, and `adh host stop` managed-port detection.

## Upgrade notes

- **Phone**: update over OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.7.0.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.7.0-{windows-x64,darwin-arm64,linux-x64}.zip` (bundles `adh 0.10.0`), or run `pip install -U android-decrypt-hub`.
