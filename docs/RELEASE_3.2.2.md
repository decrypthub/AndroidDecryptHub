# ADH v3.2.2 — Immediate offline on session death, argument-free auto-reconnect discovery, controller ownership diagnostics, and Hook generation tagging

> Release date: 2026-12-20 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.2** (`versionCode 44`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.1**

## Fixes and improvements in this release

1. **Immediate offline on process exit (`TARGET_NOT_FOUND`) and argument-free automatic rediscovery**:
   - Host-side `runtime_event_receiver`, `capture_service`, and `runtime_gateway` now treat `TARGET_NOT_FOUND` the same as `TARGET_CHANGED`; after the process is `force-stop`ped or exits, within the first poll they immediately close the receiver, release the controller handle, set the old session to `online: false`, and broadcast `agent.close`.
   - An argument-free `process_list({})` call now combines refreshing all known `device-runtime` packages (including offline packages) and the device injection allowlist `scope.json`, so a single cold start automatically discovers new PIDs/sessions without manually passing `package`.
   - The Device Daemon `agent.routes` adds a `processSnapshotComplete` field to distinguish "`/proc` scan complete" from "individual processes temporarily unreachable"; the Host performs a single-point liveness check for old sessions that are in neither `routes` nor `unavailable`.
2. **Controller ownership and Hook generation state are diagnosable**:
   - `java_hook(action="status")` adds `controllerEpoch`, `epochActive`, `ownedByCurrentController`, and `stale` fields for each hook, and `currentControllerEpoch`, `ownedCount`, `staleCount` at the top level, so when the Host restarts without the target restarting, current-generation hooks can be distinguished at a glance from leftover hooks from the previous generation.
   - `Java method already owned` / `unrevoked old controller` errors are now surfaced by the Agent with the owner's `hookId`, `owner`, `controllerEpoch`, `currentEpoch`, and `epochActive`, uniformly classified by the Host as `RESOURCE_OWNERSHIP` with a precise recovery `hint`.
   - `CONTROLLER_BUSY` now includes the just-observed `state`, `epoch`, `expiresInMs`, `inflight`, `unknown`, `resourceVersion`, and guidance to `capture_controls(action="recover", disposition="cleanup"|"retain")`; `RESOURCE_OWNERSHIP` no longer returns a bare error code.
3. **v3.2.1 retest polish merged in**:
   - `capture_start`'s `NO_HOOKS_INSTALLED` explicitly notes that `device-runtime` should prefer `capture_controls(action="discover" -> "apply")`.
   - `capture_controls(action="apply")` distinguishes missing/expired `runtimeToken` from configuration `revision` conflicts and attaches complete refresh steps.
   - `java_hook(action="batch")` returns `code: "PARTIAL"` on partial success and `code: "BATCH_FAILED"` on total failure; `capture_detail.blobs[]` annotates `artifactPathScope: "host-local"` and cross-side `readVia`; `live_captures` marks truncated-argument rows with `argTruncated: true` and `blobIds`.

## Operations and recovery notes

- **Reconnect devices explicitly after Host restart**: after the Host process restarts it does not automatically reconnect to the phone; first call `devices(action="connect", transport="adb", serial="<serial>")` (or a LAN connection), then call `process_list({})` to automatically discover running allowlisted sessions.
- **`java_hook status` call order after Host restart**: `java_hook(action="status")` is a controlled read (`controlledRead`); a new Host that has not yet taken over the controller returns `CONTROLLER_REQUIRED`; the correct order is to run `capture_controls(action="recover", ...)` or `claim` first, then query `java_hook(action="status")`.
- **Difference between `retain` and `cleanup` in `recover`**: `disposition="retain"` preserves the previous controller's evidence and existing hooks, but **does not release** method and capture registry ownership; to re-mount hooks on the same method or reconfigure capture, use `disposition="cleanup"` to clean up previous-generation residue and then re-mount immediately.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.2.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.2-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.1`), or run `pip install -U android-decrypt-hub`.
