# ADH Architecture Review: What Is Over-Engineering

> 2026-11-30, reviewed against the current main-repo source; not all protections are lumped together as "authentication". This round's implementation scope is deleting computer pairing and completing direct IP+port connection; the other risks in the table below are review conclusions, not additional refactors already implemented. Actual wireless and rollback results are in PROGRESS.md.

## 1. Current Shortest Architecture Diagram

```text
Phone Manager ── local signed Binder ──────────┐
  only handles switches/scope/target start-stop │
                                               ▼
Panel / CLI / MCP → Host operations & analysis → Device Daemon → in-APP Agent
                       │               │               │
                  storage/analysis on PC  forwarding/execution ledger  Hook/read-write/capture
                       │               │               │
                  Host intent/pause    Device CAS      target generation/resource epoch
```

Connection boundary: USB is optional; after the phone explicitly enables LAN, the PC connects directly by IP+port. There is no computer approval service, client public-key identity, authorization ledger, or pairing window. TLS only handles transport encryption and installation identity consistency; the first-contact endpoint is not independently trusted authentication.

## 2. Item-by-Item Judgment (by Priority)

| Item | Judgment and actual cost | This round's handling / later boundary | Verifiable source |
|---|---|---|---|
| First connection requires a computer public key, per-computer grants, plus a one-time code window, HMAC proof, and dropped-receipt lookup | **Clearly over-engineered.** Unnecessary for the product requirement "phone allows trusted LAN debugging"; connection becomes a persistent authorization transaction, and troubleshooting spans phone windows / computer keys / authorization records / operation ledger | **Deleted 6 dedicated production modules (356 lines in total before modification), together with the corresponding Binder/API/UI/dedicated tests; no compatibility switch.** Historical data files are not deleted but no longer participate in authorization | [Devices](../daemon/src/devices.ts), [LAN transport](../daemon/src/transport/lan_device.ts), [phone listener](../device/daemon/src/main/java/com/adh/daemon/device/DeviceNetwork.kt), [connection page](../device/manager/src/main/java/com/adh/manager/ui/connection/ConnectionScreen.kt) |
| Binding connection identity, control, and operation results into one thing | **Product interaction is too heavy; should not be kept.** Viewing state cannot require first taking control, and a successful connection does not mean an old write succeeded | Capture snapshots are already independently read-only; re-verifying the main entry also found connections misclassified as business writes and blocked by old pause slots, now changed to the connectionOnly lifecycle (analysis), forbidden from becoming a Device write; does not claim, does not resume old writes; same-target write conflicts are still kept | [CaptureControls.status](../daemon/src/capture_controls.ts), [observation](../daemon/src/capture_observation.ts), [resource scope](../daemon/src/operation_scope.ts) |
| Host / Device / Agent each have their own set of operations or versions | **Not three sets of computer authorization, but high complexity.** Host handles user intent/pause/orchestration; Device records device execution and ACK; Agent rejects late old writes at the point of actual effect. Directly deleting any layer loses different guarantees; generic capabilities calls do expose too many version parameters | Kept this round. Later, common flows should first be folded into existing Host domain methods, without adding an authentication platform or a fourth coordinator layer; "simplification" cannot rely on clients ignoring versions | [Host Operations](../daemon/src/operations.ts), [DeviceOperations.write](../device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt), [Runtime controller](../agent/src/bootstrap/runtime_control.cpp) |
| Device revision and unresolved-unknown checks are device-wide | **Confirmed coupling point; cannot loosely call it fully decoupled.** One Device revision serves different APPs; unrelated operations may also produce STALE_DEVICE_STATE. A Device's unresolved effects isolate that Device's subsequent non-recovery writes, which is not equal to the Host's per-APP control lock | This round does not change unknown isolation through deleting authentication. If resource scoping is done later, cross-APP race / late-write verification must be added first; this is only source confirmation, with no concurrency throughput measurement | [DeviceOperations](../device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt): expectedRevision, unresolved, securityOnly; [Host scope](../daemon/src/operation_scope.ts) |
| Phone LAN has only 4 workers, connections occupy workers for a long time; control and bulk each use their own connection | **Connection capacity limit, not an authorization issue.** The control/data streams of two complete Hosts can fill the workers; extra handshakes may queue and time out, and users may mistakenly think authorization failed | Bounded execution is kept this round; connection capacity / idle reclamation should be measured separately before making minimal adjustments, not fixed by adjusting authorization again | [DeviceNetwork](../device/daemon/src/main/java/com/adh/daemon/device/DeviceNetwork.kt): ThreadPoolExecutor, ArrayBlockingQueue; [independent DATA](../daemon/src/devices.ts): openFreshDataConnection |
| Multi-language protocol/capability tables each written separately | **Duplicate maintenance; the actual layering is not completely duplication-free.** TS/Kotlin/C must align; lacking a single declaration source leads to missed synchronization | Interop tests are kept for now, avoiding building a complex registration framework for a few constants. When modifying the protocol in the future, first find all mirror points from the existing index | [TS protocol](../daemon/src/device_protocol.ts), [Kotlin protocol](../device/core/src/main/java/com/adh/core/DeviceRpc.kt), [Agent dispatch](../agent/src/bootstrap/agent_cmds.c), [interop fixture](../daemon/test/device_fixture.ts) |
| The same fact scattered across requirements, historical design, MAPs, and progress | **A process problem causing repeated archaeology.** The old "USB first-pairing / read-only phase" cannot continue to be treated as the present state | Current INDEX → topic → file/symbol/test; this round updates the original topics, index, and rules. Historical evidence is kept and explicitly marked obsolete; no parallel plan library is rebuilt | [Document index](INDEX.md), [machine index](implementation/index.json), [maintenance rules](implementation/DEVELOPMENT.md) |

Deleted modules: Host `lan_pairing.ts`, `device_client_identity.ts`; Device `LanPairing.kt`, `DevicePairings.kt`; Manager `LanPairingCard.kt`, `LanPairingCommand.kt`. Direct-connection command generation is a pure function `LanConnectionCommand` with no authorization state; it is not pairing kept under a new name.

## 3. Minimal Protections Explicitly Kept

- Phone LAN is off by default; enabling warns "any client that can reach this port can debug", and disabling ends the listener and existing connections; no promise is made that "the LAN is always safe".
- Agent allows only the local root broker and Manager Binder to verify the calling process: prevents other local APPs from impersonating the service; this is not computer pairing.
- boot/PID/starttime/agentInstanceId and selected connection checks: prevent writing to the wrong target after process restart / PID reuse.
- Same-device/APP write conflicts, versions, lease epoch: prevent late commands from overwriting a takeover holder; reading live capture status does not require this control.
- Pre-execution reservation receipt, original operationId reconciliation, unknown is not automatically replayed: a timeout does not mean it was not executed. Keep history rather than deleting failed records to manufacture "all green".

## 4. Troubleshooting No Longer Circles Around Authorization

1. Connection refused: check whether the phone enabled it, whether it is listening, and whether the IP/port and route are reachable. There is no "re-authorize computer" step.
2. Connected but not capturing: check the actual target generation, capture toggles, Hook, and independent DATA receiver; do not repeatedly pair.
3. Write refused: explicitly show the original reason such as STALE_DEVICE_STATE / CONTROL_HELD / CONTROLLER_HANDLE_INVALID / UNKNOWN_EXECUTION; re-observing does not mean automatic re-send.
4. Result unknown: only check the original receipt; explicit recovery follows the existing confirmation and does not infer the original operation's result from the current switch state.

**Conclusion: computer first-connection authorization was indeed overdone and is deleted directly this round; the layering and write-consistency mechanisms cannot be deleted wholesale. What most deserves optimization next is device-wide state coupling, connection capacity, and the external complexity of common write flows—not adding more security gates.**
