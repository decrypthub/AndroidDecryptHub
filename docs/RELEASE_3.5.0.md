# ADH v3.5.0 — `root_watch` zero-stop in-kernel `ebpf_uprobe` backend, control-plane deadlocks, and full-pipeline field fixes

> Release date: 2026-12-26 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.5.0** (`versionCode 53`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.8.0**

## New capabilities and fixes in this release

### I. `root_watch` zero-stop in-kernel `ebpf_uprobe` backend and strong VMP hardening

1. **Zero-stop in-kernel `backend: "ebpf_uprobe"`**: built directly into the fixed SHA-pinned `adh-root-watch` collector (a fixed parameterized forward-DAG eBPF bytecode template, with no arbitrary bytecode upload or remote shell), automatically resolves file mapping paths and offsets via `/proc/<pid>/maps` (compatible with embedded `.so` files in split-APKs), and via `PERF_TYPE_UPROBE` + `BPF_PROG_TYPE_KPROBE` + `BPF_MAP_TYPE_ARRAY` synchronously completes, at the hit instant in kernel space, `bpf_probe_read_user` capture of all 33 ARM64 registers, up to **6 `mem=` windows** (up to 3 levels of pointer dereference, single window `<=1024 B`, total `<=4096 B`), and an optional user stack (`<=16384 B`), outputting `source: "ebpf-uprobe-in-kernel"` and `snapshotConsistent: true`, with zero `SIGSTOP` and zero user-space drift; Linux 5.12+ uses `BPF_ATOMIC | BPF_FETCH`, and Linux 5.10 automatically falls back smoothly to `BPF_XADD` counting.
2. **Break the 4-slot hardware breakpoint limit + return probes (`uretprobe`)**: `backend: "ebpf_uprobe"` supports a primary address + up to **15 additional `breakpoints`** (**16 uprobe/uretprobe addresses** attached at once), supports `mode: "x"` (function entry) and `mode: "ret"` (function return), with `tid` omitted/`0` automatically covering all existing and newly spawned threads in the process, and `maxEvents` up to `8192` with accurate `totalMatchedHits` reported.
3. **Cross-backend `regFilter` and `newThreadsOnly`**: the full stack adds hit-time register whitelist `regFilter: { reg, values }` (up to 16 hexadecimal values) and `newThreadsOnly: true` (snapshots `/proc/<pid>/task` before arming and captures only newly spawned worker threads); `ebpf_uprobe` filters in kernel space with zero wakeups, and `perf` filters before `SIGSTOP`/`dynamicWatch`/quota.
4. **`perf` collector robustness hardening**: the `perCpu` ring buffer is enlarged to `PAGES_PERCPU=128` (512 KiB/CPU) and `poll()` is shortened to `2ms`; `mem=` is relaxed to 6 windows / `<=1024 B` / total `<=4096 B`; registering `SIGPIPE` / `SIGHUP` handlers for `resume_target()` (`SIGCONT`) and an `ferror(stdout)` guard eliminate the risk of a broken pipe leaving the target process frozen by `SIGSTOP`; all `return 2` validation failures print explicit `stderr` diagnostics; added deterministic kernel self-test `--self-test-uprobe`.

### II. Control-plane deadlocks, reconciliation crashes, and ledger visibility fixes

5. **Fix crash when `devices(action="reconcile")` is passed a child `deviceOperationId`**: `recordDeviceReconciliation` and `inferDeviceIdForOperations` normalize to the canonical parent operation ID and deduplicate multiple IDs mapping to the same parent operation, completely eliminating `TypeError: Cannot read properties of undefined (reading 'reconciliations')`.
6. **Eliminate the device-side `"device has unresolved side effects"` blind deadlock**: `DeviceOperations` directly lists the blocking `operationId(method)` in its write-rejection error; `device.info` simultaneously exposes bounded `unresolvedCount` and `unresolvedOperations` (at most 16 entries); Host `errorHint` gives the complete precise recovery steps for `operations.resolve`.
7. **Eliminate the Operator → AI control handover `STALE_CONTROL` infinite loop**: `errorHint` distinguishes an invalid old runtime handle from a stale snapshot and points precisely to `capture_controls(action="recover", disposition="retain"|"cleanup")`; `operations(action="release")` clears offline/expired/unknown handles via `inspectReleasedRuntimeControllers` and explicitly reports still-online `staleControllers` with a recovery hint; adds `AUTH_FAILED` and `DEVICE_REQUIRED` hints and `deviceId` case normalization.
8. **`quick_triage` online counts and read-only route refresh**: separates online `connectedCount` from historical `totalConnections` and recommends only online connections; when `package` is passed and an online device exists, performs a read-only `agent.routes` refresh (can be disabled with `refresh: false`).
9. **`java_hook(action="batch")` stops immediately on fatal errors**: on control/session/device-level errors it short-circuits the remaining targets and returns `abortedRemaining`/`abortCode`/`abortError`, no longer spinning and hitting all 16 in vain.

### III. Agent native capabilities, memory search, watchdog, and CLI `0.8.0` upgrade

10. **Native memory read/search and GOT/QBDI improvements**:
    - `memory_search` adds `perm` (such as `"rw"`/`"rx"`) and `anonOnly: true` (directly scans anonymous/heap/stack, skipping framework mappings), with a serialized `hits` safety cap of `48 KiB` (`byteTruncated: true`);
    - `memory_read` supports automatic chunked reads of `>64 KiB` (up to `1 MiB`) on `device-runtime`, with `addr` and `size` included in errors;
    - `got_enum` adds `DT_ANDROID_RELA` (`APS2`) packed relocation decoding;
    - `native_hook(action="unhook")` strictly validates invalid/missing `hookId` and lists active IDs; unscoped filtering intercepts `clock_gettime`/`gettimeofday`/`nanosleep`/`futex` with `mode=inline` + `skipOriginal: true` under `UNSCOPED_CRITICAL_SKIP`;
    - `java_call` adds target-side `targetEnterWallMs`/`targetExitWallMs`/`invokeElapsedMs` (raw `adh_raw_clock_gettime`) and Host-side timing fields, supporting `detach: true` + `waitMs` single-round-trip adaptive backoff polling;
    - `qbdi` `compact` and overflow fallback retain `error` diagnostics; fixes `/api/jni/env_hook` omitting passthrough of `tid`/`returnAddressRange`/`callerModule`.
11. **`service.sh` daemon persistent watchdog**: removes the watchdog exit limit after 10 minutes (`300×2s`), changing to 2s quick checks within the first 60s after boot and low-overhead continuous guarding every 10s in steady state, resetting the crash-count budget after 5 minutes of healthy operation.
12. **CLI `0.8.0` usability upgrade**:
    - `adh call --unwrap` (`-u`) directly outputs the unwrapped inner tool JSON;
    - `adh host restart-target` adds `--release` (combined with `--operator` to release `host` and then `--claim` as AI), explicit pass-through of `triage: false`, structured `steps` output, and on older Hosts degrades to `warnings` when only non-core `triage` fails;
    - `adh tasks get <id>` automatically falls back to querying by `taskId` when a `taskId` is passed.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.5.0.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.5.0-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.8.0`), or run `pip install -U android-decrypt-hub`.
