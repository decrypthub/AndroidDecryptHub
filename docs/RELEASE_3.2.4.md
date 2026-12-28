# ADH v3.2.4 — Full hardening of Host control-chain/connection governance, Agent low-intrusion cleanliness optimization, and `got_enum` paging

> Release date: 2026-12-20 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.4** (`versionCode 46`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.2**

## Additions and fixes in this release

### I. Host control chain, capture control, and connection governance

1. **Legacy `local:*` wildcard control locks can be released + Host blockers made explicit (#1 / #2)**:
   - Allows the operator to run `snapshot` / `release` / `resolve` on exact `local:*` keys already present in the ledger (including `local:config:<deviceId>:*`) (creation is still strictly rejected, and they are never released automatically).
   - `operations(action="snapshot", resource="host")` separately returns `holders` (requires `release`) and `uncertainResources` (requires `resolve`); `CONTROL_HELD` and `UNKNOWN_EXECUTION` errors directly list the blocking resource keys.
2. **`capture_controls` `runtimeToken` stable across reconnects (#3)**:
   - `runtime.token` strips the volatile transport-layer `connectionId` and redundant `serial`, binding only to the target process generation (`agentInstanceId + pid + uid + starttimeTicks + deviceKey + package`) and the live Hook/policy snapshot; `get` / `discover` / `apply` remain consistent after connection rotation.
3. **Read-only data channel timeout reclamation and `capture_stop` drain warning (#4)**:
   - When a read-only bulk/events data stream hits `DEVICE_RPC_TIMEOUT`, `RPC_BACKPRESSURE`, or `INVALID_FRAME`, the Host immediately destroys that stuck data connection without disturbing the control channel, preventing a single session from being permanently stuck in `CAPTURE_DRAIN_FAILED`.
   - `capture_stop` synchronously pauses `RuntimeEventReceiver` and, when `drainedOk: false`, returns `warning` and `drainError` at the top level.
4. **`detect_summary` synchronization and fallback for unimported symbols in named modules (#5 / #6)**:
   - `capture_controls` writes `recordCaptureHooks` after `capture_start`/`capture_stop`, so `detect_summary` accurately reflects `armed: true/false`.
   - Unimported `not-found` symbols under a named `sysModule`/`fileModule` are downgraded to `notApplicable` when the same family has active usable symbols and there is no conflict; genuine partial failures return the explicit error code `CAPTURE_PARTIAL_METHODS` (no longer `UNKNOWN`); `capture_controls get` adds `pendingReason`.
5. **`earlyPlan` receipt exposure and Host-side isomorphic validation (#7 / #8 / #11)**:
   - `process_list` and `runtime_diagnostics` expose the `earlyPlan` receipt; `early-status` adds `consumptionStatus` (distinguishing `never-consumed` / `consumed-none-installed` / `applied`) and `earlyReceipt`.
   - `early-stage` adds Host-side isomorphic preflight (`cryptoModule` non-empty, module string ≤63 characters and ≤8 modules, steps ≤16), with risk hints for delayed loading of private `.so` files and fresh-process GOT; `STALE_PLAN_LIBRARY` from `hook_plans put` returns `currentRevision`.
6. **ADB connection idempotent reuse and dead-connection governance (#9 / #10)**:
   - `devices connect` idempotently reuses an online connection with the same `serial + transport + usbMode` (`reused: true`), no longer stacking duplicate connections that cause `CONNECTION_AMBIGUOUS`.
   - Limits the number of retained closed connections per device, annotates `active` state, logs connection open/close lifecycle events, and suggests the currently active `connectionId` for expired `connectionId` values.

### II. Agent low-intrusion cleanliness optimization and `got_enum` paging

7. **Reduce idle injection overhead and process side effects**:
   - Removed the default 10-second high-frequency JNI polling thread `reporter_watch_thread` (changed to on-demand binding by `java_capture`, or explicitly enabled with `debug.rt.reporter_watch=1`).
   - Agent-wide `LOGI`/`LLOGI` is silent by default (only `ERROR` is kept; `setprop debug.rt.verbose 1` enables debug logs), and the `adh_jni` tag is consolidated to `rt.jni`.
   - Merged `control`, `bulk`, and `wake_pipe` into a single `poll()` listener thread, reducing resident listener threads from 2 to 1.
   - The 5 MiB global event ring `g_events` is changed to a lazily allocated on-demand anonymous `mmap`; `libadh_agent.so` static `.bss` drops from ~3.48 MiB to **1.32 MiB** (idle session `eventBufferKiB: 0`).
8. **Extended `compat_probe` self-observation and `got_enum` 48 KiB paging**:
   - `compat_probe` adds `threads`, `openFds`, `runtimeListeners`, `vmRssKiB`, `eventBufferKiB`, `verboseLogging` and corresponding `baseline` / `delta`.
   - `got_enum` supports `offset`/`limit` paging with a 48 KiB single-page byte cap (returns `total`, `nextOffset`, `truncated`, `byteTruncated`), so unfiltered enumeration of large `.so` files no longer triggers `MAX_RESULT` overflow.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.4.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.4-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.2`), or run `pip install -U android-decrypt-hub`.
