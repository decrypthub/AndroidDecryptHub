# M2 control and execution contract (2026-11-28)

This document is the common implementation contract for C / Kotlin / TypeScript in this round. M1's five ordinary safe reads, full RuntimeTarget, and adh.runtime/1 remain compatible; this document must not be treated as a completed acceptance report. For scope, responsibilities, and final gates see CLOSEOUT.md.

## Permissions and identity

- RuntimeTarget remains `{deviceId,bootId,package,process,pid,uid,starttimeTicks,agentInstanceId}`. Device verifies device, boot, scope, PM UID, proc generation, Agent kernel peer, and hello on every call; when passed into the process only deviceId/bootId are removed, and the target cannot be relaxed from the client.
- DevicePrincipal can only be constructed by an authenticated RPC session or a verified Binder UID/signature. USB/root bootstrap is a trusted management credential and does not prove the identity of a person or AI on the desktop; different server-side sessions have different owners. LAN permission takes the current durable grant and is rechecked on every dispatch. JSON actor can only be an audit hint and cannot choose operator/manage, owner, or permissions.
- The Agent's actual control proof is a random 256-bit token, monotonic epoch, full process generation, and SO_PEERCRED broker PID/UID plus pidfd (or verifiable starttime). principalId is a Device-derived audit attribution and does not replace token/kernel proof. A malicious root can replace the process or read root credentials and is outside the isolation promise; do not use first-root-wins to masquerade as installation service authentication.
- Device externally only gives a random opaque handle bound to principal, session, and full target; the raw Agent token stays only in Device memory, never on disk, never returned to the page/CLI, and never written to logs. Device restart cannot quietly continue old control via a persisted raw token.

## Methods and wire protocol

Device READ: `agent.controller.status`, `agent.operations.get`, `agent.request.controlledRead`. The first two must restrict ownership of sensitive results; manage inspect is an explicit permission. controlledRead must provide an existing handle and cannot auto-claim.

Device WRITE: `agent.controller.claim`, `agent.controller.renew`, `agent.controller.release`, `agent.controller.recover`, `agent.request.write`. WRITE continues to go through shared DeviceOperations authentication, target, expectedRevision, and durable operation; if lease-only updates are implemented with independent CAS/deduplication, they must explicitly retain write permission and not masquerade as READ. Recovery requires manage, observed version, and acknowledge; a normal AI write cannot self-report operator recovery.

```text
ControllerHandle = opaque 64 lowercase hex
Claim   = {target,leaseMs,expectedControllerVersion}
Renew   = {target,handle,leaseMs,expectedRenewalVersion}
Release = {target,handle,expectedControllerVersion,cleanup:"owned-only"}
Recover = {target,observedControllerVersion,observedResourceVersion,acknowledge:true,disposition:"retain"|"cleanup",leaseMs}
Request = {target,handle,op,args}
WriteMeta = {operationId,expectedRevision,budgetMs}
```

The Agent top-level ordinary cmd framing is unchanged; controller_acquire/status/renew/revoke/recover/operation_get/dispatch are added. The C adapter layer may use strict DTOs for these fields, but the following semantics and names must be consistent across sides: `principalId,controllerId,epoch,leaseToken,leaseMs,expectedControllerVersion,operationId,operationSeq,intentFingerprint,command`; command is `{op,args}` and cannot override top-level reserved fields id/op/target/controller. The final exact fields for claim/recover etc. must be synchronized into this document's conformance table in the same commit; three parties advertising inconsistent interfaces is not allowed.

Default lease 60,000 ms, allowed 1,000..120,000 ms; epoch, controllerVersion, operationSeq are canonical uint64 decimal strings, not via floating point. token is 64 lowercase hex. lease proof must bind the same broker kernel generation, not merely a reusable PID or a one-time short-connection fd.

Agent hello advertises the controller protocol, the controlled raw op set, and limits. An Agent without this extension is only explicit legacy-compat and cannot fall back after failure. The M1 safe-read set keeps five operations; other commands can go through controller_dispatch only if in the Runtime authoritative pure-operation table (no operation metadata, authoritative pure table only), requiring an existing controller but not occupying the effect ledger. Actions such as status/read/list must be classified by actual side effects; java_call, compat_probe, release/POP, and install worker are not ordinary reads. Host/Device cannot downgrade writes through self-reported mode.

## No replay and durable accounting

1. The Device durable fingerprint covers the complete target, real principal, controller epoch, and business op/args; Agent intentFingerprint is the SHA256 of compact exact command JSON, while target/principal/controller/epoch are separately strongly bound by proof and ledger key; bound to external operationId. Durable reserve happens before side effects; if saving fails, do not dispatch.
2. Agent re-verifies proof and enters the same real dispatcher with strictly increasing (greater than highWater, not required contiguous) operationSeq + operationId + fingerprint. Explicit rejection of a valid effect envelope also keeps a failed-before-dispatch tombstone; misdelivered pure read, unknown op, or old POP do not consume business side effects, but their sequence numbers cannot be reused. Holes formed by structural errors after broker reservation permanently forbid replay; do not go backward or guess/reuse a sequence number that may have been dispatched. Duplicate same intent returns the original result; same ID with different intent is rejected. Below highWater with evicted result returns RESULT_EXPIRED/DO_NOT_REPLAY and never executes again; unknown/running cannot be automatically evicted.
3. Disconnect after writing, timeout, and unverifiable ACK are all unknown. Querying the original operation is read-only and does not resend business work; "not found" cannot be treated as not executed, and retry must not switch TCP/ADB/device. Ordinary failed and uncertain must be distinguished.
4. The ledger must not fill up due to per-second status polling. If completed results are compacted/externalized, at least keep the non-replayable tombstone and original fingerprint; cleaning up results must not allow an old operationId to execute again. Persistence failure, authorization failure, and capacity limits are explicitly rejected, and unknown is never silently forgotten.

## Shared resources, legacy, and recovery

- The initial version is an exclusive controller per process. Shared state such as families, capture, Java/Native Hook, and trace cannot pretend to be isolated per slot. All non-safe reads on old TCP must also enter the same arbitration; legacy connection generation is the implicit owner and is not allowed to bypass the new control.
- report/disconnect only cleans that owner's sender; short UDS capture_start only starts the producer, does not bind a sender, and does not reset another consumer's cursor. Old POP is only for explicit legacy-owner compatibility and cannot enter the new bulk data plane.
- Asynchronous install workers also carry the epoch and fence again before publishing resources. capture/Java manual mechanism roles are not controller owners. Revocation executes by the real owner's resource ID/install generation; unhook(0)/global stop masquerading as precise revocation is forbidden.
- Only automatically restore resources provably still patched by this owner; GOT CAS, inline current-patch comparison, and asynchronous publish must all have counterevidence. When it cannot be proven, soft-stop and report residual/ownership-lost without claiming original bytes were restored. Irreversible effects such as write/native_call/trigger/load_so/object_invoke retain audit and are not automatically reverse-called.
- lease expiry, disconnect, and Device restart do not whitewash unknown or residual resources. The bootstrap early plan registers an explicit bootstrap owner; takeover is allowed only with no inflight, matching observed versions, and explicit retain/adopt confirmation, and must not silently create unowned effects.
- recover requires observed controllerVersion and resourceVersion to both match, no inflight, and manage+acknowledge; retain and cleanup likewise do resource-version CAS. The resource version comes from status.controller.resourceVersion (canonical uint64 string), and Device observedResourceVersion maps to Agent expectedResourceVersion. An old Agent missing fields or with wrong type explicitly gets UNSUPPORTED_AGENT_OPERATION; do not guess 0. cleanup revokes precisely per resource; any unprovable item returns RESIDUAL_REMAINS and does not grant a new owner; old epoch/token are permanently invalid, and original unknown evidence is retained. Clearing a mutex alone cannot be called recovery. RootWatch.assertNoActive remains a Device recovery precondition.

## Acceptance

Real production dispatcher verification: dual-caller conflict, fake actor/handle/token, expired/old epoch, PID reuse, old TCP bypass, bootstrap/adopt, same-ID dedup/conflict, high-watermark expiry, lost ACK/process-restart unknown, asynchronous worker publish fence, precise resource revocation and residual. Three-side tests must not only run fake models copied from each other.




## Device implementation conformance (M2, 2026-11-28)

- Device `Renew` is exactly `{target,handle,leaseMs,expectedRenewalVersion}`; expectedRenewalVersion is a canonical uint64 string. The public controller initial value for claim/recover is `renewalVersion:"0"`. Each success increments independently via CAS; immediate duplicate same-intent returns the old result without extending the deadline, old version is rejected with STALE_RENEWAL; it does not occupy an ordinary persistent business operation row; handle becomes invalid on restart/disconnect and never renews an old token.
- Runtime acquire: `{principalId,leaseMs,expectedControllerVersion,operationId}`; recover: `{principalId,expectedControllerVersion,expectedResourceVersion,acknowledge:true,disposition:"retain"|"cleanup",leaseMs,operationId}`; renew: proof + leaseMs + operationId + operationSeq; revoke: proof + expectedControllerVersion + cleanup:"owned-only" + operationId.
- proof is the in-service memory `{principalId,controllerId,epoch,leaseToken}`. principalId=SHA256(real DevicePrincipal.id + NUL + server sessionId), not the client actor. Agent broker peer PID/UID and pidfd lifecycle (or verifiable starttime) are additionally verified by the kernel.
- The dispatcher outer layer is `controller_dispatch` with `command={op,args}`. Pure reads omit operationId/operationSeq/intentFingerprint; effects must carry the full set. The fingerprint is SHA256 of the sent compact exact command JSON UTF-8; the Device durable fingerprint also binds complete target, Device subject/session, handle/epoch intent, and expected version.
- Runtime response `cmdResult.op` is always the outer controller op. dispatch effect is in `operation={operationId,operationSeq,epoch,intentFingerprint,state,mayHaveExecuted,response:business cmdResult}`; pure read is in `response:business cmdResult`. A business failure/partial already obtained is not "not dispatched"; unknown ACK is not replayed.
- The Runtime token for claim/recover is exactly at `controller.leaseToken`; Device removes it and replaces it with opaque `controller.handle` and renewalVersion. token never enters operations.json / CLI / UI. All Device WRITEs are wrapped along the original ledger record: `{operationId,state,stateRevision,result:{target,response:RuntimeResult}}`; renew attaches leaseMetadataOnly:true.
- Device READ result is `{target,response:RuntimeResult,stateRevision}`; `agent.operations.get={target,operationId}` only accepts the original Device operationId, takes old epoch/operationSeq/principalId from persistent runtime evidence to call the exact Runtime op `operation_get`, returns `{target,operationId,originalState,response,replayed:false,deviceStateUnchanged:true}`, and does not alter original unknown history.
- Each Device Session selects only one data plane, control or bulk (info/capabilities/state do not select a plane); Agent bulk events/read, rootWatch.read, files.list/read, and catalog/icon/metadata use DATA, while authorizations/status/real effects use CONTROL; mixing returns BULK_CONNECTION_REQUIRED. bulk must establish a separate RPC connection with the same authentication and does not inherit the controller handle.
- The second connection for file/trace does not relax handle session ownership: base gives a bounded 30-second/16MiB dataTicket via agent.bulk.authorize, bound to subject, base session, complete source, and epoch; first use binds one data session only, and base disconnect/revocation/lease expiry invalidates it immediately. Independent RootWatch runs delegate the same way via rootWatch.authorize. See DATA.md's Device conformance and SDK RuntimeBulkGrant.
