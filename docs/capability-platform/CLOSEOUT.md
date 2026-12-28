# M2-M4: complete decoupling and migration delivery plan

The user added authorization on 2026-11-28: continue all subsequent decoupling, migration, independent acceptance, and unified closeout; the M1 prototype must not be treated as final delivery. Base 1f450bf; M1 acceptance history is retained, and this document is the current execution entry point.

## Delivery contract for this round

1. M2: Agent-level process control, real write fence, old TCP writes that cannot bypass, operation deduplication and no replay of unknown, precise resource revocation; the same Device capability service opens to local SDK and Host.
2. M3: separate control plane and bulk data plane; independent consumers do not steal POP; desktop-side persistent disk writes, cursor reconnect and explicit gaps, backpressure, crash recovery; fix existing whole-file recovery of large logs and synchronous hot-path issues. No claim of lossless behavior under unlimited disconnection.
3. M4: move existing Host/CLI/panel features into the same invocation gateway; phone Manager only handles connection/authorization/APP scope and other current product entry points; do not duplicate business orchestration, and do not build phone AI or new analysis UI. Every unmigrated old path must have an explicit destination item by item; do not pretend migration with implicit ADB fallback.
4. Engineering closeout: preserve existing data and uncommitted bytes; reconcile old logic/old gates/worktrees, merge useful changes, and keep recoverable sources; align versions with build/runtime state; put all source, migration tables, responsibilities, commands, and known boundaries on disk.
5. Final acceptance: create a new subagent that does not inherit implementation context, and have it execute independently along product usage paths and counterexamples; after fixing its findings, re-verify, then deliver after unified build, actual run, updating the original four roles, and rollback verification. This time cannot stop at M2 or only provide a plan.

## Invariants

- The phone Runtime provides capabilities; the Device service only does lightweight authorization/routing/transport; MCP and current log orchestration/analysis/persistence live on the desktop.
- Actor cannot come from untrusted JSON self-report; a write must simultaneously satisfy the real target generation, authenticated caller, controller epoch/lease, and Host and Device operation fences.
- Use an exclusive controller per process first, because families, capture sender, Java/Native Hook, and trace share state; slot pointer ownership or mutex must not be treated as caller ownership.
- Disconnect/timeout does not mean not executed. Unknown operations are not automatically replayed, nor silently routed to another device, old channel, or shell; lease expiry cannot whitewash unknown side effects.
- Event reads are separated from control; the retention window/overwritten range/persisted cursor have clear meanings. Large data does not use unbounded MCP JSON.
- Do not interrupt other APPs by default; physical-device operations first check the online roster, service source, and target ownership. Deployment negotiates by Host -> Device -> Agent capability, preserving original data and checking running versions.

## Responsibilities and order

| Responsibility | Workspace | First action | Follow-up implementation |
|---|---|---|---|
| root | AndroidDecryptHub main directory | Freeze contract, retain baseline and four roles | Integration, migration matrix, risk adjudication, build/deploy, independent acceptance, and unified closeout |
| Runtime lead | <isolated-worktree>/adh-runtime-closeout-20261128 | Review all dispatcher side effects and resource lifecycles; provide minimal executable design for owner/data channel | Agent controller/old-channel fence, idempotent execution, capture and sender separation, bulk/consumers |
| Device lead | <isolated-worktree>/adh-device-closeout-20261128 | Review authenticated principal, DeviceOperations/Binder/RPC, Manager boundary | Local/USB/LAN same authorization control and bulk, SDK, Manager migration, and Android acceptance |
| Host lead | <isolated-worktree>/adh-host-closeout-20261128 | Map all calls of session/agentCmd/storage/panel and CLI | Single gateway, persistent receive/recovery, product feature migration, removing fallbacks, and panel experience |
| New independent acceptor | Final candidate, read-only acceptance space | Give only product entry points and acceptance tasks, not inherited development conversation | Cold experience, counterexamples, issue grading, post-fix re-verification |

Each development worktree is created from 1f450bf with status empty at start; status must be recorded before and after commits, and source scopes must not overlap. Three-party protocol must be frozen by root before implementation. The existing three clean trees and two old dirty trees from Phase 1 are not deleted for now; unified closeout reconciles them one by one.

## M2 contract draft (enter real design, not a safety clearance)

The controller binds full Runtime target, service-authenticated principal, monotonic epoch, random LEASE, and deadline. All commands other than M1 safe reads are conservatively treated as controller-only at first; clients cannot downgrade by declaring read. The implicit owner of old TCP must also be subject to the fence; report/disconnect cleanup must not stop another owner's sender.

Execution results must bind operationId + intent fingerprint; same ID with same intent can query historical result and must not be dispatched twice; different intent conflicts. Unconfirmed effects enter unknown; control expiry/disconnect cannot let a new owner pretend there are no old effects. Recovery/takeover requires observed version and explicit authorization, and old tokens are permanently invalidated. The exact Hook/trace resource list together with existing pointer ownership determines what can be safely revoked.

Concrete DTO/method names are frozen into CONTROL.md after review by the three leads; before that, write capabilities are not advertised and no runtime version is released.

## Completion gates

- Contention between local and remote controllers, old TCP bypass, lease expiry/restart/disconnect, lost ACK, deduplication/conflict, unknown recovery, and resource ownership loss all have counterevidence on real production code.
- Closed loop on the same generation of data source/consumer/Host persistent cursor; multiple consumers, out-of-order/duplicate/overload, network loss/Host crash/clear, and 100k-scale history recovery have empirical evidence.
- Complete item by item per the feature migration table: device/APP, crypto/system/network/file, Hook settings, unpacking/dump, CLI/MCP, Manager; verify actual UI and real input, not only HTTP 200.
- Running the new version does not lose existing data, with correct scope/APP/process; when an unconnected device is needed, explicitly skip and retain protocol counterexamples; do not treat synthetic endpoints as physical devices.
- Independent acceptance has no unclosed new P1/P2; source patch rebuilds exactly, independent copy rollback and re-application of targets both pass. Finally deliver current code, runnable artifacts/entry points, acceptance results, migration table, and responsibility records.
