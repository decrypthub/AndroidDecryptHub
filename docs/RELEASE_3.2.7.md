# ADH v3.2.7 — Large-process Maps paging to prevent frame overflow, automatic device ledger archiving, hardware breakpoint error passthrough, and operation-chain robustness

> Release date: 2026-12-23 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.7** (`versionCode 49`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.5**

## Fixes and enhancements in this release

### I. Safe paging and on-device filtering for large `/proc/self/maps`

1. **Completely fix the `AGENT_UNAVAILABLE` avalanche caused by oversized `maps` frames in large apps**:
   - Agent `cmd_maps` adds `build_maps_json_paged`, enforcing a 400 KiB safe byte budget per page (even after AOSP `JSONObject` `/` escaping it stays strictly below `AgentFrame.MAX_RESPONSE_BYTES` 768 KiB and `DeviceRpc.MAX_FRAME` 1 MiB), with on-device `offset`, `limit`, `path`, `perm`, and `addr` filtering plus paging metadata (`returned`, `nextOffset`, `hasMore`).
   - Device Daemon `AgentRequests` allows controlled optional scalar `maps` parameters; `AgentCapabilities` explicitly distinguishes `AgentFrameFault` and returns `AGENT_FRAME_TOO_LARGE`, no longer swallowing it into an opaque `AGENT_UNAVAILABLE`.
   - Host `sendCmd('maps')` transparently stitches multiple pages (up to 32 pages), making `maps_query`, `memory_maps`, `native_backtrace`, `native_symbols`, `memory_disasm`, `dump_so`, and `analyze_app` reliably usable on large commercial processes with thousands to tens of thousands of VMAs; `maps_query` / `memory_maps` push `path`/`perm`/`addr` down to the Agent for single-frame return, with automatic compatible fallback for older device sides.

### II. Automatic safe archiving of the device-side operation ledger

2. **Eliminate `LEDGER_FULL` write interruptions during long, heavy reverse engineering**:
   - When the record count reaches the 1024 limit, Device Daemon `DeviceOperations` atomically archives the oldest batch of terminal records (`succeeded` / `failed` / resolved `unknown`) in chronological order to `device-rpc/archive/operations-auto-<ts>-r<rev>.json`, while retaining the most recent 512 terminal records and all active `running` / unresolved `unknown` records, without modifying `revision` and without breaking the existing 8 MiB monolithic capacity red line; only when all records are unresolved and archiving is impossible does it still strictly reject with `LEDGER_FULL`.

### III. Hardware breakpoint error passthrough and Host diagnostics enhancements

3. **Fix `hw_watch` errors being swallowed as `DEVICE_OPERATION_FAILED (failed without detail)`**:
   - Agent `agent_cmds.c` adds top-level `ok` and `error` fields to the `hw_watch` response (keeping the original `result` for compatibility); Host `runtime_gateway.ts` also falls back to reading `result.error`, so the underlying failure reason can be reported accurately even when talking to an older Agent.
4. **Operation-chain and tool error prevention**:
   - When `devices(action="reconcile")` lacks `deviceId`, it first infers the unique `deviceId` from recorded operations, and returns an explicit `INVALID_ARGUMENT` if it cannot be determined, completely fixing the `Cannot read properties of undefined (reading 'toLowerCase')` crash.
   - `operations(action="get")` supports reverse lookup of the parent operation by a recorded exact device sub-operation ID (such as `<opId>-d1`) and marks `matchedByDeviceOperationId` (no suffix guessing).
   - `root_watch` now throws explicit `INVALID_ARGUMENT` / `TARGET_OFFLINE` for missing `id` / invalid `action` / offline sessions, no longer returning a generic `OPERATION_FAILED`.
   - `quick_triage` adds `sessions.versionMismatches` and `host.warnings`; when an online process's `agentVer` differs from the Host version, it actively warns and gives upgrade guidance.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.7.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.7-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.5`), or run `pip install -U android-decrypt-hub`.
