# P3: Device Domain, Stable Identity, and USB RPC (2026-11-16)


> **2026-11-29 editorial note: historical slice**. This document's "not migrated/not implemented" list is outdated—agent routing/controller/bulk/files/runtime diagnostics/rootWatch/early+hook-plan cache have migrated into the Device capability domain, and `host.get/host.set` have been retired. Current capability source of truth: `capabilities()` in `device/daemon/.../DeviceOperations.kt`. The body is retained as 2026-11-16 round evidence.


Device control is split from transport: the phone's existing Device Daemon `DeviceOperations` is shared by signature-verified Binder and USB RPC, and Host `Devices` manages verified installation identity, capabilities and connections. AI has planning and execution authority by default; no fixed recipe or per-action human confirmation is needed. Human edits, pause and takeover continue to be constrained by the P1/P2 operation coordinator.

This round was developed and verified in an independent worktree `feat/adh-p3-device-domain-20261116`, without publishing, deploying, replacing the current process or static assets, executing any real ADB commands, adjusting existing reverse/forward, or associating/migrating running target sessions.

## Modules and Boundaries

| Module | Responsibility |
|---|---|
| `device/:core` `DeviceRpc` | `adh.device/1`, method effect table, frame codec; AIDL v19 appends identity/capability/scope snapshot and CAS methods at the end, preserving old transaction order |
| `device/:daemon` `AndroidDeviceBackend` | module, app, scope, process, certificate and Host address business; Binder no longer duplicates these implementations |
| `device/…/device/DeviceOperations` | single write lock, persistent revision, operation intent dedup, pre-persist, unknown isolation; old Manager writes also advance the same revision |
| `DeviceIdentity` / `DeviceFiles` | explicit initialization, persistent UUID/identity key, USB credential; atomic replace, file/dir fsync; no rebuild on corruption |
| `DeviceRpcSession` / `LocalDeviceRpcServer` | transport-independent dispatcher; currently adapts Android abstract UDS, restricts peer UID, frames and worker threads |
| `daemon/src/device_protocol.ts` | Node codec for the same protocol, signature verification, bounded pending, timeout and disconnect, no reconnect or replay |
| `daemon/src/transport/adb_device.ts` | explicit discovery, fixed transport, trusted USB bootstrap, create and clean up owned forward |
| `daemon/src/devices.ts` / `device_host.ts` | persistent device list, temporary connections, identity dedup, generation invalidation and explicit capability calls |
| MCP `devices` / REST `/api/devices` | same operation classification and executor; public Python CLI `call` / `run` needs no second business logic layer |

The phone adds no HTTP, MCP, database or reverse engineering analysis. Device operation log is a bounded JSON coordination record; capture, index, disassembly and task workflow remain in Host/Harness. Process RPC only provides existing third-party app control and does not restore retired UI automation.

## Identity and Trust Establishment

- `deviceId` is an installation UUID generated at first initialization, stored together with an RSA-2048 identity key in `/data/adb/adh/device-rpc/identity.json`. Directory 0700, file 0600; it does not use ADB serial, Android ID, model, target PID or session ID instead of device identity.
- `/data/adb/adh/device-rpc/usb-access.json` contains only schema, deviceId, public key SHA-256 fingerprint and random USB token, no private key. Host reads it via the explicitly selected authorized root ADB transport; the token is only used in this in-memory handshake and is not written into Host device cache, tasks or output.
- `bootId` comes from kernel boot_id; each Device Daemon start generates another `daemonInstanceId`. Host requires each write to carry both observed generations; restart does not rebind old commands to the new instance.
- hello's RSA/SHA-256 signature covers client nonce, request ID, protocol, device/generations, info and capabilities. Host verifies the signature and bootstrap fingerprint, then compares the saved deviceId→fingerprint, never silently overwriting identity.
- Multiple USB/ADB connections can merge into one device; when multiple live connections exist, connectionId must be given, with no automatic path selection or failover. The same identity declaring different live boot/daemon generations simultaneously is rejected. On disconnect the cleanup handle is retained, for explicit disconnect and forward verification.

This is installation identity, not hardware attestation. Two systems that offline-copy the entire identity directory cannot be distinguished by public key alone; an online generation conflict can be detected. Deleting installation identity becomes a new device; Host does not auto-merge by serial. Identity or log corruption requires manual backup reconciliation, and cannot auto-delete and continue execution.

## Transport and Protocol

The device side only listens on `localabstract:adh_device_rpc_v1`, checks peer UID is root/shell, and verifies the USB token. The phone does not open a TCP/LAN listener. Android [LocalSocket](https://developer.android.com/reference/android/net/LocalSocket) provides peer credentials and read timeout APIs; the local machine only completed compilation and JVM protocol tests, and did not treat Android socket/SELinux behavior as a passed real-device conclusion.

Host explicitly runs `adb devices -l` and preserves device/offline/unauthorized states. Connection rechecks the discovery result and fixes the device with `-t transport_id`; only when old adb does not return transport_id does it use the discovered exact `-s serial`. Creation is `forward --no-rebind tcp:0 localabstract:adh_device_rpc_v1`, consistent with [AOSP adb command conventions](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/client/commandline.cpp). It does not call reverse, remove-all, kill-server, install or restart.

Cleanup rechecks the original transport, and a mapping where serial/local port/remote socket all match exactly; it only removes mappings it created itself. If the original transport disappears or the mapping was replaced, it leaves the unowned mapping and reports cleanup unconfirmed. Host normal cache recovery will not discover devices, connect devices, or auto-clean any mapping; an abnormal Host exit may leave its own forward, requiring explicit later reconciliation.

The frame is `[4-byte big-endian length][UTF-8 JSON]`, max 1 MiB. It differs from the original target agent protocol. Request example:

```json
{
  "protocol": "adh.device/1",
  "id": "unique-request-id",
  "method": "scope.patch",
  "target": {
    "deviceId": "observed-installation-uuid",
    "bootId": "observed-kernel-uuid",
    "daemonInstanceId": "observed-daemon-uuid"
  },
  "params": {"scopeRevision": "observed-sha256", "add": ["com.example.fixture"]},
  "meta": {"operationId": "host-operation-uuid", "expectedRevision": 7, "actor": "ai", "budgetMs": 10000}
}
```

Actual UUID/hash must come from observation; example strings cannot be executed directly. The response returns `{protocol,id,ok,result}` or `{protocol,id,ok:false,error:{code,message,uncertain}}` with the same id. Method effects are jointly determined by the static table and signed capabilities; a caller's `status` or `read` field cannot disguise a write as a read. A new transport only needs to provide an authenticated stream and reuses codec, dispatcher, identity and business methods; P4 must still implement pairing, TLS, revocation and connection permissions, and cannot directly treat the USB token as a public-network authentication scheme.

## Capabilities, State, and Side Effects

| Method | Effect | Precondition/Return |
|---|---|---|
| `device.info` / `device.capabilities` / `device.state` | read | identity, generations, device info, method table, stateRevision; queryable even without a target process |
| `module.status` | read | module presence/loaded marker/version |
| `scope.get` | read | complete document, original text SHA-256 scopeRevision, stateRevision |
| `applications.list` / `processes.list` | read | pagination and nextOffset; process returns PID/UID/starttimeTicks, incomplete state |
| `certificates.list` / `host.get` | read | current certificates and pendingReboot, Host endpoint |
| `operations.get` | read | device-side lookup of persistent actual result by Host operationId; does not resend execution |
| `scope.patch` | write | scopeRevision CAS, only changes packages, preserves full policy/unknown fields, does not restart the target |
| `scope.replace` | write | scopeRevision CAS; normalizes known policy keys, preserves and merges extension fields; no auto inject/restart |
| `process.control` | write | explicit third-party package, open/stop/restart, expectedProcesses PID/UID/starttimeTicks set; rechecks before call, does not claim kernel atomic CAS |
| `certificates.put` / `certificates.delete` | write | bounded CA bytes/restricted filename; marks restart required, does not remotely restart |
| `host.set` | write | valid endpoint, atomic save; existing targets do not auto-reconnect because of it |
| `operations.resolve` | write | authenticated human, explicit unknown operation ID and acknowledge; preserves original unknown history |

Every RPC write simultaneously requires: Host `_operation.expectedRevision/controlEpoch/hostEpoch`, `device:<UUID>` resource, observed boot/daemon generations, and `expectedDeviceRevision`. Scope additionally requires scopeRevision. Structurally invalid requests are rejected before device business dispatch; if disk reservation is not persisted, it is not dispatched. After dispatch, a result persistence failure returns unknown and closes subsequent writes; restart recovers unknown from the reservation record and never replays.

The Device Daemon global single write lock coordinates Binder/RPC. Old Manager does not force a UI upgrade; each old write also advances device revision, so old AI commands are invalidated; new AIDL CAS is for later Manager editor adoption. External old Host/direct ADB file writes bypass this lock; scopeRevision can discover changes before the check, and cannot promise an atomic transaction with arbitrary external file writes.

Device log is limited to 1024 entries/2 MiB and does not automatically delete history; a single result over 32 KiB is saved as an omitted digest, size and hash. At the limit new writes are rejected; there is no online archive API this round. Manual maintenance requires first arranging isolation/stopping of the corresponding new instance and verifying backups; logs cannot be deleted on the current analysis scene. Read-only queries remain usable.

Host uses `device:<UUID>` as an independent control scope; two verified devices can run in parallel. The original agent session still has no verifiable device attribution, so old target and new device writes are conservatively mutually exclusive; when one side is held by a human or has unknown side effects, AI cannot bypass from the other side. It does not infer attribution from "currently only one ADB device". The workbench can select "View this scope's control" from task details of operations on that device, and continue viewing side effects, taking over or handing back to AI.

## Public Entry Points and AI Workflow

1. `devices action=list` reads Host cache, explicitly lastKnown/online; it does no ADB operations. Only `discover` explicitly discovers transport.
2. `operations action=snapshot tool=devices arguments={action:connect,serial,transportId}` gets the Host version, then submits connect. The existing public CLI can use `adh run devices --arguments '<JSON>'` to automatically follow the same snapshot/submit; connect is not injection or restart.
3. Query `info`, `capabilities`, `device.state` and `scope.get` with the returned deviceId. When a read fails or a capability is missing, diagnose first; do not secretly fall back to ADB or switch another connection.
4. Fill arguments for `adh run devices --arguments '<JSON>'` with action=call, deviceId, method, params, bootId, daemonInstanceId, expectedDeviceRevision. Host `run` only handles the Host state version and does not refresh device version or rewrite intent for the caller.
5. Read the result with the task/operation ID; after timeout or disconnect use device `operations.get` to query actual execution, do not resend the original command. Device budget is at most 60 seconds, and the budget is checked even after the device waits for the lock; an in-progress Android call cannot be guaranteed cancelled.

REST GET/POST `/api/devices` accepts the same action/params; writes carry `X-Adh-Operation`; MCP/CLI params use `_operation`. operator identity comes only from Host credentials; RPC meta is generated from the execution context; call params cannot forge actor. The same idempotency intent key across REST/MCP retrieves the same Host operation and does not execute again.

Unknown handling: first observe device `operations.get`, scope/process facts and Host side effects, then a human explicitly reconciles Host unknown; if the device log also has unresolved unknown, a human continues to call `operations.resolve` while holding the device resource. Both layers' history is preserved; reconciliation does not mean declaring the original call succeeded. After a dispatched request times out there is no failover, no automatic retry, and no claim the target was cancelled.

## Verification and Unverified Items

```powershell
cd device
.\gradlew.bat --offline :core:testDebugUnitTest :daemon:testDebugUnitTest :manager:testDebugUnitTest :daemon:assembleDebug :manager:compileDebugKotlin :daemon:writeDeviceRpcFixtureClasspath -PadhManagerCertSha256=<64-hex-test-pin>
cd ../daemon
$env:ADH_CLI_SOURCE='<adh-cli repo>/src'
npm run typecheck
npm test
cd ..
node tools/generate_mcp_docs.mjs --check
```

This round uses an all-zero test pin and only generates isolated build artifacts, which cannot be released/installed. The JVM classpath manifest is an ignored build artifact; tests explicitly skip when it cannot be detected and never switch to a real device. Build the manifest before full acceptance; the cross-language cases did actually execute this round, not skipped.

- Host full regression **538 passed / 0 failed / 0 skipped**, including production Kotlin/Node codec, signature handshake, dual-device isolation, USB alias dedup, old boot rejection, Host generation invalidation, credential error cleanup, device result query after timeout, MCP/REST/public Python CLI same resource and CAS, human takeover.
- Android JVM **61 passed / 0 failed / 0 skipped**: core 22, daemon 11 (including device domain 10), Manager 28; Device Daemon debug APK build and Manager Kotlin compile passed. Includes shared Binder/RPC service revision/dedup, disk failure, crash unknown, scope policy and frame limits.
- The ADB adapter is simulated by a local loopback proxy; device domain/codec/persistence run the production Kotlin implementation; did not test Android UDS real-device SELinux reachability, real certificate mounting, real third-party app start/stop, or old Manager Binder real-device calls.
- LAN/TLS/pairing revocation, bulk, agent local routing and old ADB-only diagnostics/helper/fs migration are all explicitly not implemented. The original audit appendix P3 agent local UDS/fd/SELinux prototype still awaits dedicated device verification; this round's builds and JVM signals cannot be taken as that prototype passing.

The current online service and original workdir remain unchanged; what is delivered is verified and committed source, not an upgrade of the current analysis instance.
