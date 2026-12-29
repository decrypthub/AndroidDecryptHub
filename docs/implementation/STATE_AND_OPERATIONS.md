# State, control, and operation results: cross-layer implementation navigation

> Current implementation; checked against source 2026-12-29. Entry: [Documentation index](../INDEX.md). Wire protocol: [protocol status](../../proto/PROTOCOL.md); the business contract is governed by the current three-party source and capability catalogue; the old M1 CONTRACT is a historical freeze.

## 1. Observation and writes take separate paths

```text
MCP / CLI / explicit API callers
  ├─ capture_controls observe → CaptureControls.status(observationOnly)
  │    → CaptureObserver → agent.capture.snapshot → Device full identity/permission checks
  │    → Agent capture_snapshot → confirmed state / resourceVersion / changing / sample age
  └─ modification intent → executeManaged / Operations → Runtime gateway
       → DeviceOperations / Agent controller → fence again at the place that really changes resources
       → durable authoritative receipt, or unknown
```

- [CaptureControls.status](../../daemon/src/capture_controls.ts) separates observation snapshots from writes with `runtime()`.
  Read-only can see confirmed live state without a controller; it does not open up generic `controlledRead` wholesale.
- [CaptureObserver](../../daemon/src/capture_observation.ts) uses narrow RPC; it does not discover, create workers, or claim / renew.
  Cache is marked historical only under allowed failure scenarios; permission/identity rejection does not fall back to old cache.
- [AgentCaptureSnapshot](../../device/core/src/main/java/com/adh/core/AgentCaptureSnapshot.kt) and the
  [shared DTO](../../shared/capture_snapshot.ts) define the bounded snapshot; it does not provide the runtimeToken needed for writes.
- Observed state, control ownership, and the last operation result are three separate dimensions. `fresh` is live state with a sampling age, not proof that a particular write succeeded.

## 2. What each layer owns

| Layer / entry | Ownership | Must not |
|---|---|---|
| [operation_host](../../daemon/src/operation_host.ts): `executeManaged` / `targetResource`; [operation_registry](../../daemon/src/operation_registry.ts): `TOOL_POLICIES` | Host intent, single source of truth for all 100 MCP tool policies, device/APP ownership, coordination and result projection | Block the current APP with another APP's control lock, or maintain tool classification across multiple tables |
| [operation_scope](../../daemon/src/operation_scope.ts) | Explicit device and package-name conflict relationships | Widen the conflict domain by arbitrary string prefixes |
| [runtime_gateway](../../daemon/src/runtime_gateway.ts): `maintainRuntimeController` / `inspectSessionControlHealth` | Current lease / generation, bounded renewal, command orchestration, and read-only control-lock health diagnosis (exposed by `quick_triage` with recovery suggestions) | Turn renewal into a claim, auto-takeover after expiry, or auto-resend of unknown |
| [DeviceOperations](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt) | Device revision, operation dedup / receipts, pre-dispatch capacity checks | Treat an executed write whose receipt was lost as not executed |
| [AgentControl](../../device/core/src/main/java/com/adh/core/AgentControl.kt) + Agent Runtime | Full target generation, control epoch, fenching at resource-mutation sites | Check only the entry point, not the place that takes effect after queueing |
| shared / client projections | Display data and pure projections | Send control requests to "confirm" read-only state on their own |

Lock scope: multiple processes of the same device and same APP still conflict; whole-device writes intersect with that machine's APP writes; other devices / APPs do not lock by mistake.
Host explicit global pause and operator write authorization remain, and must not be confused with target control locks.

## 3. Failure and reconnect semantics

- Connection recovery only restores already-authorized observation/query; it does not implicitly create control rights or replay writes.
- Only a valid original lease can take the narrow renewal on the original identity, same target generation/epoch, and matching version (lease duration negotiated from Device capability limits, up to 120s; transient busy/offline does not abandon renewal early); after it expires, explicit recovery via `capture_controls(action="recover", disposition="retain"|"cleanup")` or `adh control recover --session <sid>` is required to preserve on-site evidence without killing the target process.
- `checkedResponse` unwraps nested business errors layer by layer (including `operation.response.error` under `operation.state="partial"` / `"failed-before-dispatch"`) and preserves the real inner error code (`CLASS_NOT_FOUND` / `METHOD_NOT_FOUND` / `AMBIGUOUS_METHOD` / `CONTROLLER_BUSY` etc.), avoiding `DEVICE_OPERATION_FAILED` nesting or `without detail (runtimeState=partial)` swallowing errors.
- Disconnect / timeout after dispatch preserves `unknown`; `found=false` does not mean unsent. Only the corresponding authoritative receipt can confirm that operation. Since 2026-12-25, after the operator explicitly runs `operations(action="resolve", ..., acknowledge=true)`, the Host synchronously clears the in-memory `unknown` quarantine in `controllers` for that session via `clearResolvedRuntimeController` (never automatic replay, renewal, or claim), so an explicit `capture_controls(action="recover")` can continue without force-killing the target; when running control-plane `snapshot`/`resolve` against an offline/crashed session, `--session <sid>` may locate its existing `target:<sid>:<pid>:<uid>:<ticks>` resource.
- Even if an APP restarts and reuses the PID, `uid/starttimeTicks/agentInstanceId/boot` must be distinguished; old snapshots do not impersonate a new process.
- Device ledger current budget **8 MiB / 1024 entries / 32 KiB per result**; reserve receipt space before dispatch and reject first when capacity is insufficient.
  Do not automatically delete historical records to make room. Capacity boundary, serialization, and actual effects are in `DeviceLedgerCapacityTest.kt`.

The 32 KiB limit applies only to persisted ledger results; a newly executed synchronous receipt keeps the full `result`, including `target` / `response`,
but the full UTF-8 RPC envelope still must not exceed 1 MiB. The persisted summary keeps bounded Runtime `target`, CAS fields,
`ok`, original UTF-8 byte count, and SHA-256. Re-query / duplicate intent returns the original persisted summary without replaying effects.
Oversize-frame results return `RESULT_TOO_LARGE` / uncertain after persistent settlement; callers must query the original operation and must not resend.
Host `checkedResponse` preserves the original Agent string or `{code,message}` business error message;
human-facing messages use `AGENT_REJECTED`, the message is not treated as an error code, and the target/unknown fence is not overridden.
Local regression see `DeviceLiveReceiptTest`, `runtime_receipts.test.ts`; this is not phone AOSP/ART acceptance.

Cross-layer fixture clarification (2026-12-11): independent Device receipt readers no longer wait
behind a delayed effect, so reconciliation may correctly observe `running`. LAN tests poll only
the original recorded receipt until it settles; the Host operation stays `unknown`, execution count
stays one, and no write is retried. The public-entrypoint fixture drops its response **after the
effect-entry marker** instead of assuming a 50ms budget survives reservation fsync. A durable
pre-dispatch deadline failure is definitely unsent, not the lost-response scenario.

Local early-plan bootstrap may use epoch zero before the first controller claim/recovery.
An active bootstrap resource blocks ordinary acquire (`CONTROLLER_BUSY`); explicit recovery is
required. Recovery closes bootstrap permanently, does not adopt retained wrappers, and revoke
does not reopen epoch zero. The authorization fixture tests this boundary with unchanged production
controller code; it does not grant remote callers an epoch-zero bypass.

Background bulk/event timers do not inherit the completed operation context that created them; only this read-only lifecycle uses `detached`. Fixed target/connection and authorization checks continue to execute; foreground `poll()` and the Runtime write fence are not opened. Tests in `runtime_event_store.test.ts`.

## 4. Targeted checks

From `daemon/`:

```bash
node test/run.mjs test/capture_observation.test.ts test/capture_status_semantics.test.ts test/operation_scope.test.ts test/runtime_lease_gateway.test.ts
```

Android: `:daemon:testReleaseUnitTest` (focus on `DeviceLedgerCapacityTest`, `AgentControllersTest`).
Fixtures should include a controllable clock, execution barriers, late old writes after handoff, lost ACKs, generation changes, and revocation negative cases.
Physical-device acceptance requires two independent authorized callers and our own sandbox; do not use fixtures as deployment proof.

Historical design and scope at the time: [observation and control domain topic](../CAPTURE_OBSERVATION_AND_SCOPED_CONTROL.md), [P1](../P1_OPERATIONS.md), [LAN operation reconciliation](../P4_LAN_AUTH.md).
Their release status is governed by the [latest progress](../PROGRESS.md); do not judge the current version from old "candidate / unreleased" wording.
