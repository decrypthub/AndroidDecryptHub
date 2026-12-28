# ADH Code Audit and AI-First Rework Plan

Verification date: 2026-11-16. Audit baseline: ADH `ca4f92ec99e8ec13fc13fbc7f0a24a5919248d6a`; adh-cli `3cf83996cd8a0221b3248048025870f785cd5852`.

> Later implementation note: on the same day P0 fixed F01/F02/F04 in Host source, see [P0 Implementation and Migration](P0_HOST_STATE.md); not yet deployed to the current running service. This document and JSON retain the original audit baseline and source file hashes, not repackaged as a live inventory of new code. Other findings such as device identity still await their corresponding phases.

This document is the audit appendix to `DEVELOPMENT_PLAN.md` and input for follow-up implementation. Current behavior, static findings, and proposed design are described separately; new modules and new commands are all unimplemented and do not mean the runtime site has been upgraded. The user's explicit product direction this round: **AI autonomously decides the analysis workflow; the human panel can view, modify, and take over; USB and LAN share device capabilities.**

## 1. Conclusions and audit boundaries

Keep the agent, Zygisk, Device Daemon, and Host layering; first unify operation entry points, tasks, and state within the existing Host, then complete device management communication. AI planning stays in the external Agent/Harness; ADH no longer embeds another mandatory analysis workflow. The desktop panel is a human client of the same execution surface; the phone Manager retains pairing, status, authorization revocation, and emergency disable.

This round only read source, statically parsed registries, and wrote documents. Did not call ADH/ADB, did not request running services, did not start/stop processes, did not modify reverse, did not install APK/module, did not read target dump/capture contents. Did not use runtime import to obtain the tool list. Did not re-verify on-device capabilities, network reachability, or ROM compatibility.

See [AI_FIRST_CAPABILITY_INVENTORY.json](AI_FIRST_CAPABILITY_INVENTORY.json) for the static inventory: records registrations, source line numbers, handler direct calls, parameter names, groups, and source file SHA-256. TypeScript parsed with AST; Python/Kotlin/C/HTML with bounded text scanning; no business modules executed.

| Static entry | Count | Explanation |
| --- | ---: | --- |
| MCP tools | 91 | Real registration objects in `MCP_TOOLS`; does not mean the currently running daemon or target agent supports all capabilities |
| HTTP route table entries | 106 | Three `routes_*.ts` arrays, including resources, home, prefix routes; not 106 independent analysis capabilities |
| Agent declared operations | 38 | `ADH_AGENT_OPS`; the running target must query its own caps |
| Device AIDL methods | 15 | Local Manager→privileged service; currently not a LAN device API |
| Python CLI subcommands | 7 | connect/disconnect/devices/status/tools/mcp/call |

`/<package>/mcp` and the package-pinned home page are router extra branches, not counted in the 106 items. HTTP entries without a declared method are marked `*`, and do not mean read-only. HTML literal fetch/path counting misses dynamic expressions and cannot serve as button coverage. Direct call names are not a full cross-function execution graph.

## 2. Source findings requiring priority

| ID | Behavior confirmed in source | Impact and priority |
| --- | --- | --- |
| F01 | Host `scope_list.ts:302`'s `writeScopePackages()` only serializes version/mode/packages, then overwrites the file with adb cp; Device `ScopeJson.kt:8` saves policy | **P0**: Host changing the package list loses the non-default Hook policy already saved on the phone, returning to default crypto ON semantics. This is a static proof of field loss; no on-device reproduction was written this round |
| F02 | MCP `settings` handler only merges/saves; REST `/api/config` and settings/import also call retain and `applyCaptureEnabled()` | **P0**: Same config submitted from AI vs panel has different runtime effects; REST changes may also affect all online targets. Must share config apply function and result model |
| F03 | `AgentSession` has no deviceId; `process_list` returns agent sessions; `pickSid()` defaults to selecting the main process from all online sessions; multiple root/ADB modules depend on global serial | **P0**: Device, connection, and target process are mixed; cannot reliably support multi-device or cross USB/LAN dedup on this basis. Package-pinned paths also cannot replace authorization or device identity |
| F04 | `state.ts` import does mkdir, loads config/artifacts, backfills metadata, prunes captures by age; `index.ts` startup and scheduled artifact reclamation, resets reverse every 15 seconds | **P0**: Merely wanting to read the registry or start a sidecar service may trigger data or connection changes. Setting ADH_DATA_DIR alone cannot isolate the CAPTURES path in normal mode |
| F05 | After hello `applyStartupHooks()`→`startCaptureLoop()`; default capture.enabled/autoDumpDex are true; when scope read fails, auto-arm has a fail-open path | **P1**: Discovery connection and execution policy are coupled; reconnect is not a pure state operation. Needs migration to an explicit, queryable startup plan while retaining required behavior of authorized tasks |
| F06 | `pending`/`inflight` are in-memory tables; sendCmd timeout only removes the wait and reports a terminal state; MCP notifications/cancelled directly returns 202 | **P1**: Neither timeout nor cancel notification proves the target stopped. Lacks persistable task control, cross-entry control, and uncertain execution state |
| F07 | Docs claim Web is read-only, but `public/index.html` already calls config, settings/import, data/clear, unpack/run and other write entries | **P1**: Rules and implementation drift. The human operation panel already has partial groundwork; it should join the unified execution layer; no need to build another business backend |
| F08 | Agent uses loopback→saved Host IPv4 callback; scope, process control, diagnostics, root_watch etc. still execute ADB directly | **P1**: Capture TCP going over LAN does not equal full independent LAN control. The rework must cover all ADB consumers, not just make process_list pass |
| F09 | `/api/trace/qbdi`, `/api/unpack/trigger`, hook/selftest are not restricted to POST; handlers execute target operations | **P1**: HTTP method cannot serve as side-effect classification. Need per-action effect description, then unify into the write-operation execution entry |
| F10 | Python `adh` and daemon/src/cli.ts are two command entries; the former's devices stores Host addresses, the latter provides doctor/target/unpack | **P2**: User concepts and target resolution are scattered. Retain published stdio entry, gradually converge common commands into adh-cli, make dev CLI a thin compatibility layer |

Key review points: [scope write](../daemon/src/scope_list.ts), [MCP](../daemon/src/mcp.ts), [REST config](../daemon/src/http/routes_system.ts), [state and loading](../daemon/src/state.ts), [startup](../daemon/src/index.ts), `daemon/src/service.ts` (removed since; historical path). F05 defaults do not represent the current site config; this round did not read site settings.

The two current family configs also cannot be conflated: Device `CaptureFamilies` decides which Hooks are **not installed at all**; Host `settings.capture.families` filters records on the receiving side and cannot prove the corresponding Hook is unloaded. The new panel must show plan, actual installation, and output filtering separately, to avoid users thinking they stopped target observation after turning off display.

## 3. Capability comparison

The following 20 groups fully cover the 91 MCP registrations, each in exactly one group; item names, parameters, and call sites are in the JSON. Python `adh call`/`adh mcp` can forward all registered tools, which does not mean there is a corresponding dedicated subcommand. The REST column describes direct routes, not counting indirect reachability via `/mcp` as REST parity again. The panel column only confirms existing entry points in source, not claiming browser acceptance passed this round.

| Capability group (MCP count) | AI / CLI current entry | Desktop panel / REST current status | Phone side and side effects |
| --- | --- | --- | --- |
| Analysis guide (1) | analysis_guide, includes assess | No dedicated guide panel; available via MCP | Host metadata; assess can do bounded query of Hook state, does not execute suggestions |
| Targets and capabilities (3) | process_list/backends/capabilities | agents/backends/capabilities | Lists agent sessions, not physical devices or all Android processes |
| Diagnostics and self-test (5) | runtime_diagnostics, compat_probe, ping, engine/protocol_selftest | Has ping/probe/selftest etc.; root diagnostics lack direct REST parity | Diagnostics go through ADB/root; self-test may temporarily install Hooks/allocate resources, effect should be marked separately |
| Scope and startup (3) | scope_list/scope_set/analyze_app | scope, analyze-app REST | Manager can locally edit scope/start-stop; analyze_app cold-starts when no online agent, and can add scope |
| Capture and network (8) | capture_start/stop, live_captures, capture_detail, http_exchanges, flow_correlate, file_probe, crypto_identify | Capture/HTTP/config/file probe etc.; panel can change global capture config | Installs/uninstalls GOT Hook, drain consumes ring; network reassembly in Host |
| Detection observation (3) | detect_summary/modules/java | Has summary, some installation capabilities MCP-only | Detection Hooks change the target execution environment; observation results are not equated with anti-detection conclusions |
| Java (6) | javahook_probe, java_hook/enum/call/call_result/trace | probe/hook/enum/call/trace REST | agent ART/JNI mechanisms; call/trace actively execute, compatibility depends on running build and ROM |
| JNI (4) | jni_onload/hook/env_hook/field_digest | corresponding JNI REST | Registration, table-slot Hook/event read; wide matching may exhaust the event budget |
| Native runtime (8) | native_hook/hook_all/look/call/backtrace/symbols, got_enum, stealth | hook/call/backtrace/stealth etc.; not every group has independent REST parity | GOT/inline Hook, parameter rewrite, active call and return control; symbol resolution in Host |
| Memory (9) | maps/maps_query, read/search/scan/disasm, write/restore, mem_backend | Most have direct REST; advanced maps_query has no same-name route | Writes up to 4096 bytes; force can temporarily change protection; undo is a Host memory record, not a persistent transaction |
| Observation and tracing (8) | root_watch, hw_watch, trace_session, qbdi_trace, syscall_trace/watch/digest, trace_digest | Some trace/syscall REST; no direct equivalent route for root_watch/trace_session | root_watch external helper goes through ADB; QBDI active call and Hook replay must be distinguished |
| Modules (2) | module_watch/load_library | module/watch, agent/load_so | watch state and dlopen have side effects; not merely reading the module list |
| Live objects (3) | object_inspect/set/invoke | corresponding REST | set changes value; invoke executes method; inspect also relies on live runtime access |
| DEX (11) | art_dexfiles and dex_search/index/index_search/reflections/xref/crypto_scan/method_code/repair/coverage/recover | DEX/ART REST; also REST-only operations strip/rebuild/parse etc. | ART enumeration in agent; parse/index/repair in Host, may write index and new artifacts |
| Native offline analysis (6) | native_xref/disasm/analyze/crypto_const, crypto_variant_scan, native_syscall_scan | Most have corresponding analysis routes; native_xref has no same-name entry | Host parsing/disassembly; temporary files and caches also need task attribution |
| Artifacts (4) | dumps_list/memory_dump/dump_all_dex/unpack_package | dump/download, module dump, unpack/inventory/run etc. | dump writes to disk and may trigger retention policy; unpack can start/stop target, pause capture, protect auto-arm |
| Evidence and oracle (2) | crypto_evidence/oracle | Lacks direct equivalent REST/dedicated panel | Host saves raw pairing evidence; oracle record/replay actively calls Java facade; drop deletes files |
| Host control (2) | settings/recipe | config/import/export, recipes/run | Settings globally shared; recipe can multi-step write/call, should return real effect per step |
| Files (2) | fs_list/fs_read | Panel and REST also support package sandbox paths without session | agent's own-permission read, or Host read via ADB/root; the two paths have different permissions |
| Active trigger (1) | trigger | unpack/trigger | Calls target function; current REST allows query parameters to drive execution, GET cannot be treated as read-only |

Product capabilities not fully covered by the 91 MCP items:

- **Device list, device properties, installed apps/icons**: Device AIDL has a local app catalog; Host has no unified physical device service; process_list cannot replace it.
- **Certificate lifecycle**: four AIDL methods listCaCerts/putCaCert/deleteCaCert/rebootDevice; Manager has a page, public CLI/MCP has no equivalent managed entry; system CA and app certificate verification Hook are separate.
- **Persistent tasks, control, cancellation, breakpoints, result correlation**: currently has command progress and event logs, but insufficient to form recoverable, takeover-capable tasks.
- **Data lifecycle**: panel/REST has cleanup and export, MCP settings can change some policies, but no unified maintenance task model.
- **Custom analysis code**: external Agent can use its own terminal, Python/Capstone/emulator; ADH is not a general JS script engine. New execution mechanisms should be evaluated independently; Frida/Gadget must not be brought in by default on the grounds of dual-transport rework.

## 4. State, writers, and side-effect inventory

| State/resource | Current owner and storage | Current writer/trigger | Consistency or side-effect problem; migration target |
| --- | --- | --- | --- |
| Device identity and connection | No unified entity; ADB serial/env, Host endpoint, session scattered | Host connection and tools each select targets | Add three entities Device/Connection/Target; dedup USB/LAN for same device, forbid ambiguous default selection |
| Injection scope and family policy | `/data/adb/adh/scope.json`; defined by Kotlin core, manually mirrored in C++ | Binder replaces wholesale; Host ADB writes only packages | F01; change to device-side single writer, versioned patch, retain unknown fields and per-package policy, reject conflicts |
| Phone Hook edit draft | Manager ScopeDraft and ScopeRepository | Human page modifies and saves | No cross-PC/phone revision; need stale-draft conflict detection before save |
| Host callback address | `/data/adb/adh/host.endpoint` | Manager→Binder; Zygisk reads and passes to agent | IPv4 single address; not the phone device address. After new broker is built, retained as legacy callback config, distinguish direction |
| CA and effective mount | cacerts directory, tmpfs/bind mount in startup script | Manager→privileged service, startup script, reboot | Installing to disk does not equal all processes trusting; report pending-reboot/effective mount; private keys do not enter ordinary events |
| Module/QBDI optional payload | module.prop, boot marker, qbdi.enabled, Zygisk fd | build/deploy scripts, startup script, companion | Deployment differs from enablement; version/capabilities reported by actual target, do not hot-swap an executing .so |
| session/caps/socket | Host state.ts in-memory Map | hello/caps/disconnect/prune | PID/UID/starttimeTicks already exist, should be kept; add deviceId/bootId/connectionId; reconnect SID change does not lose task binding |
| pending/inflight | Host Map, cmd.start/progress/done | sendCmd, timeout, disconnect | Request lifecycle only, no actor/task/fencing; timeout cannot confirm the target did not execute; join operation ledger |
| Global settings | state.ts memory and DATA_DIR/settings.json | MCP merge/save, REST config/import | F02; modifies memory before saving, save non-atomic; need unified submit, version, persistence and actual application reported separately |
| Startup Hooks and capture timers | startupHooks, captureTimers, delayed widening | hello, applyStartupHooks, startCaptureLoop | Connection has implicit execution; migrate to owned, explicitly enabled startup plan; status browsing does not trigger installation |
| Capture stop/unpack protection | service.ts in-memory sets pending/protect/suppression etc. | setCapture, unpack, hello | Multiple places keyed by package, must add device in future; protection cannot be lost or reconnect may re-arm |
| Actual Hook/breakpoint/replay | agent .so runtime tables, ring, QBDI pages | all Hook/trace operations and auto-arm | Separate plan desired from agent observed; read actual Hook ID, module build-id, installation result; forbid showing only config saved |
| Memory write undo | service.ts writeUndo, by session+addr, 64 entries per session | memory_write/restore | Lost on Host restart; cannot auto-overwrite later human/target changes. Verify process generation and current bytes before restore, support conditional restore |
| Capture records and counts | captures memory, per-package captures.jsonl, capStats | drain consumes agent ring, push/trim/age-prune | retain/age loses records; per-package key needs device/task isolation; retain loss counts and window baseline |
| dump and provenance metadata | CAPTURES bytes/.meta.json, dumps Map | dump/persist/load/backfill/prune | Normal CAPTURES is a fixed repo directory, separate from DATA_DIR; explicit migration after unified StorageContext, loading does not delete |
| Events and settings replay | DATA_DIR/events.jsonl, in-memory events | recordEvent, startup load, REST clear | Not a complete operation transaction; task operation log independently stores actor/request/result refs, execution records cannot be erased by clearing display events |
| DEX/ELF index and cache | Host analysis modules, cache/artifact associations | index/analyze, artifact reclamation | Derived data rebuildable, raw evidence protected by task pin; invalidation must not clear the only evidence |
| trace/evidence/oracle | module files and local caches under DATA_DIR | record/replay/query/drop | Capabilities exist; unify task association, permissions, retention and paging, do not write another evidence engine |
| root_watch execution | Host runs Map, ADB subprocess, device helper, Host JSONL | prepare/start/stop | prepare uploads+chmod+hardware self-check; start verifies generation and occupies breakpoint; stop terminates collector. Full LAN needs these ADB steps replaced |
| CLI stored Hosts | adh/config.py connections.json | connect/disconnect | devices is actually a Host list; retain compatibility period for old schema/semantics, do not silently interpret Host address as phone address |

Key source: `daemon/src/service.ts` (removed since; historical path), [capture persistence](../daemon/src/capture_persist.ts), [root_watch](../daemon/src/root_watch.ts), [device Binder](../device/daemon/src/main/java/com/adh/daemon/RootScopeBinder.kt), [certificate mount](../injector/zygisk/module/post-fs-data.sh).

Side effects need to be described by **action + parameters**: native_hook.status and install differ; trace_session.query and record differ; crypto_evidence.verify/save/drop differ; "read capture" may also drain ring. Suggested effect set is `host-read / host-write / device-read / device-config / target-observe / target-mutate / target-invoke / process-control / maintenance`, declaring resource usage, cancellability, and recoverability conditions; not a single readOnly boolean.

## 5. Target architecture and AI/human coordination

```mermaid
flowchart TD
    AI["External AI / DecryptHub Harness"] --> MCP["adh mcp / adh call"]
    Human["Human desktop panel"] --> HTTP["Host API / event subscription"]
    MCP --> Host["Unified operation layer inside the existing Host\nTasks, permissions, control, execution ledger"]
    HTTP --> Host
    Host --> Analyze["Desktop analysis and evidence modules"]
    Host --> USB["USB adapter: ADB forward"]
    Host --> LAN["LAN adapter: paired TLS/TCP"]
    USB --> Device["Existing Device Daemon\nAuthentication, device capabilities, session routing"]
    LAN --> Device
    Manager["Lightweight Manager: status/pairing/disable"] --> Device
    Device --> Agent["Local channel → in-process agent"]
    Zygisk["Zygisk scope-based injection"] --> Agent
```

### 5.1 One execution surface, AI plans autonomously

- Add a coordination module inside the existing Host process; do not create a new queue service/database server; MCP/REST/CLI/panel call unified business functions. Business primitives continue to reuse existing service/analysis modules.
- Register capability and effect per action for the 91 tools. Keep stable tool names first, handlers gradually thin out. Panel common capabilities use forms, advanced capabilities can use a parameter editor with the same schema; AI is not limited by button count.
- Authorization is granted per task's devices, apps, directories, and allowed effects; within authorization, autonomously combine, batch, and run experiments, avoiding per-tool confirmation. Current confirm:true is an invocation intent flag, cannot serve as identity authentication.
- actor is obtained from the authenticated entry and server-side task authorization; cannot trust AI/page self-claiming human in JSON. Host local and remote interfaces must be included in permission checks; existing public HTTP and wide CORS cannot directly carry high-privilege task authorization.
- Custom Python/disassembly/emulation tasks run in the external Harness or Host worker, can register task/operation/resources and artifacts. Out-of-band adb/shell cannot magically obtain full traceability; managed execution provides a wrapper, and after detecting external changes refreshes observed and invalidates old plans.

### 5.2 Shared state and human takeover

- `Task` stores target, task authorization, current plan reference, phase/experiment summary, operation and evidence references. AI can update the analysis route at any time; no requirement to fix a complete DAG first.
- `TargetRef` binds at least deviceId, bootId, PID, UID, starttimeTicks; module operations additionally bind module build-id. `Connection` is a replaceable transport, not device identity. When an old agent lacks fields, explicitly mark legacy/identityUnverified.
- desired config and observed runtime results store revisions separately. Partial installation failure, saved-only-not-applied, pending-reboot, offline-unknown all have explicit states.
- Events retain source time, receive time, ordering domain of the cursor, completeness, and snapshot source. root_watch paging seq is not cross-slot execution order, and asynchronously read target memory is not a hit-instant snapshot; a unified event model cannot erase these distinctions.
- First version serializes conflicting write operations per target process; device config locks the device separately. Independent read-only/offline analysis can run in parallel, later refined to Hook/memory ranges; do not block all devices with one global lock.
- Human modifications submit a new revision, advance the control epoch, pause conflicting follow-up writes of affected tasks and emit events. Old AI requests return conflict at the execution layer, re-read and re-plan; cannot automatically turn a manually closed Hook back on.
- The Host stage can only stop old requests not yet dispatched, cannot withdraw commands already executing in the agent. Only after the new protocol checks epoch at the execution end can it claim rejecting old commands across reconnect. UI must distinguish these two guarantees.
- pause stops new dispatch; cancel_requested means cancellation has been requested; recorded as cancelled only after execution side confirms stop. Non-cancellable in-flight calls continue to report running/unknown; cannot fake "stopped".

Proposed request metadata: `taskId / operationId / idempotencyKey / TargetRef / expectedRevision / controlEpoch / deadline / arguments`. Proposed states: `queued → running → succeeded | failed | cancelled | unknown`, with task paused separately. A side-effecting operation that timed out but was dispatched is recorded unknown, resolved by state verification; auto-replaying native_call/Java calls is forbidden. Cannot promise exactly-once for arbitrary side effects across crashes.

### 5.3 Hook plans and certificates

The desktop holds versioned Hook plans and presets; the agent retains Native/JNI/ART execution mechanisms and capability ceilings. New targets, filters, sampling rules should change only the plan where possible; new low-level execution mechanisms still require an agent release; cannot promise "any Hook never requires upgrading the phone".

Early Hooks use a device-cached plan issued by the desktop, explicitly enabled, bound to package/version/capability. Cache needs atomic commit, hash verification, revocability, records applied/failed; disconnect retention policy is written into the plan. The existing Host hello arming cannot cover .init_array; earlier execution cannot be declared supported by cache files alone and must be separately verified in a dedicated agent/Zygisk path.

First retain and fully migrate existing policy; after plan coverage, compatibility, and startup path verification complete, then remove the phone's fixed family editor. Agent reconnect by default only reconciles; whether to install is decided by explicit task/startup plan, cannot secretly restore old global defaults.

CA install/delete, mount status, pending-reboot and reboot operations are executed by the device-domain service, shared by CLI/MCP/panel. Device transport pairing certificates and system CA for target traffic capture must be separate; do not treat config write success as target trusted.

### 5.4 Real unified scope of USB and LAN

- USB uses ADB forward of Host→Device RPC; LAN uses paired TLS/TCP of the same Device RPC. Upper layer selects deviceId; the two adapters only handle connect/disconnect/stream transfer, not a separate business logic each.
- Prefer extending the existing Device Daemon's logical modules, not starting another root daemon with the same duties. Device catalog, app catalog, scope, certificates, process control first provided through the same domain service; Binder continues to serve the local Manager.
- Current Binder only allows Manager verified by signature/UID; cannot open directly to TCP, forge Manager identity, or delete the verifier. Extract domain operations from RootScopeBinder; Binder and network entry authenticate separately then call.
- Agent switches to device-local channel; Device only routes/executes, does no MCP, indexing, or re-analysis. Unix socket SELinux, UID verification, fd lifecycle before/after Zygisk specialization, service-not-ready behavior must first be accepted in a dedicated fixture; this round does not claim all ROMs support it.
- Control and bulk data separated or bounded reuse; dump/trace chunking, backpressure, loss counts and verification; device does not accumulate large data in the Java heap long-term. Bounded buffer on disconnect, honestly report gaps.
- root_watch helper deploy/run/stop, procfs diagnostics, sandbox file reads, app start/stop, scope, module/QBDI status all need Device adapter; omitting any one means cannot claim "full-feature LAN". Do not restore retired phone UI automation module X.
- legacy agent→Host TCP/reverse retained as an explicitly selected compatibility backend; old targets stay connected until task end. New channel first accepted with independent fixture/isolated ports, not hot-switched on existing sessions.

## 6. Concrete module rework table

All new paths below are suggestions, not code landed this round.

| Location | Rework responsibility | Reuse/compatibility requirements |
| --- | --- | --- |
| `daemon/src/operations.ts` (new) | OperationSpec, per-action effect/resources, unified execute/query, unified errors | MCP/HTTP only protocol conversion; keep primitives, do not rewrite 91 handlers at once |
| `daemon/src/tasks.ts`, `task_store.ts` (new) | Task/Operation persistent state, event cursors, idempotency records, task/evidence association | First version can use Host atomic files/append logs; crash recovery reconciles first, does not auto-replay side effects |
| `daemon/src/control.ts`, `access_context.ts` (new) | revision, target-level scheduling, control epoch, human takeover, task authorization | Identity passed in from auth boundary; Host and device execution side gradually add fencing |
| `daemon/src/host_lifecycle.ts`, `storage.ts` (new) | explicit init/start/stop, StorageContext, non-destructive recovery, independent retention job | state import does no I/O; CAPTURES/DATA_DIR configurable under same root; old data first read-only import/backup, no move/delete |
| `daemon/src/state.ts` | split typed/repository state and startup I/O; key by device/target/task | keep old event/artifact reads; capture complete/drop/provenance semantics not downgraded |
| `daemon/src/service.ts` | sendCmd connects to operation context, state and cancel capability; capture/startup/undo connect to unified operation layer | add facade first, then split domain by domain; timeout unknown, conditional undo, actual application result queryable |
| `daemon/src/settings_service.ts` (new) | shared read/patch/persist/runtime apply | fix F02 first; return persisted/applied/failed/affectedTargets, do not treat automatic spread of global settings as success |
| `daemon/src/devices.ts`, `transport/*.ts` (new) | device registration, discovery, selection and USB/LAN/legacy adapter | sink serial from process env into per-call TargetContext; reconnect dedup and generation verification |
| `scope_list.ts`, `app_launch.ts`, `sandbox_fs.ts`, `runtime_diagnostics.ts`, `root_watch.ts` | device control, file reads, diagnostics, helper lifecycle via DeviceClient | list and migrate all ADB consumers; legacy ADB adapter still explicitly available, business modules do not choose devices themselves |
| `mcp.ts`, `http/routes_*.ts`, `error_codes.ts` | unified OperationSpec, effect descriptions, paging/limits, error and task interfaces; cancel mapping | stable tool names first; side-effecting GET gradually moved to POST, compatibility layer also goes through same execution check |
| `daemon/public/index.html` → `public/app/*` (split as needed) | devices/tasks/actual Hooks/evidence, plan editing, pause/takeover, conflict hints | first connect one group of real operations; reuse existing display, no full-site visual rewrite first |
| `device/core/...` | Device/Connection/Target and protocol capabilities, versioned config patch contract | Kotlin/C++ paths and schema in sync; keep old policy, unknown-field policy and version rejection mechanism |
| `device/daemon/.../DeviceOperations.kt` (new) and `RootScopeBinder.kt` | device-domain single writer shared by Binder/network; scope CAS, certificate/app/process operations | keep ManagerCallerVerifier; atomic write does not equal concurrent version check, need both |
| `device/daemon/.../rpc/*` (new) | pairing/revocation/authentication, USB/LAN same protocol, session routing/limits, helper runner | no analysis/MCP; root helper registered by authorization/payload hash, cannot expose anonymous arbitrary root shell |
| `device/manager/.../data` and `ui/*` | same device state source; plan/authorization status, pairing, disable, gradually retire fixed family editor | phone local operations also produce revision/events; still can revoke/stop when desktop disconnected |
| `agent/src/bootstrap/io.c`, `agent_main.c`, caps/dispatch | local transport and protocol handshake, generation/epoch, reportable cancel/install status | 38 old ops' semantics preserved; new capabilities negotiated honestly, do not stuff analysis into .so to change communication |
| `injector/zygisk/jni/main.cpp`, startup script | device-local connection bootstrap, authorized startup plan delivery/revocation, fd/SELinux lifecycle | no hot-modifying old processes; agent/module version and exports contract verified together |
| `adh-cli/src/adh/{cli,status,endpoint,http_mcp,stdio}.py` | unified public CLI; hosts/device/tasks/hook/cert; JSON, task/event queries | keep zero third-party runtime dependencies; new transport TLS in Host, CLI still stdio→Host; old connection config explicitly migrated |
| `daemon/src/cli.ts` | dev command thin compatibility/gradual retirement | doctor/target/unpack moved into public CLI; do not add a second mcp subcommand |

The desktop consumption boundary has been read-only verified: `<desktop-host>/components/inventory.ts` only parses schemaVersion=1, `index.ts` calls status --json, and treats old devices config as Host endpoints. New device/task fields need synchronized parser/types/tests; cannot directly output v2 causing desktop cards to fail, nor assume undeclared fields are preserved. First provide explicit v2 negotiation, keep v1 by default, switch default after consumers migrate. Public devices semantics likewise need a compatibility period: first add hosts and device list, cannot silently change old JSON meaning. This round did not modify cross-repo contracts.

## 7. Implementation order and acceptance conditions

| Phase | Implementation scope and delivery | Pass conditions | Dependencies/site arrangement |
| --- | --- | --- | --- |
| P0: protect data and fix consistency | explicit lifecycle/StorageContext; scope retains policy; unified settings apply; effect inventory | import/list does not delete evidence, does not alter tunnel, does not install Hook; non-default policy preserved round-trip; same patch gets same state and failure result via MCP/HTTP | do first; pure Host tests/synthetic config; do not upgrade running instance |
| P1: shared operation and task core | OperationSpec, task ledger, revision/Host control; existing REST/MCP gradually integrated | same idempotency key does not redispatch; conflicting operations serialized; human changes block old queued requests; timeout/cancel real; old entries have no write bypass | after P0; fake agent/isolated ports; AI autonomous planning, recipe optional |
| P2: minimal human takeover loop | task/Hook plan/runtime status/evidence UI, AI task events; basic device/target entities | AI install → panel sees actual Hook → human disables → old AI operation conflict → AI re-reads and continues; pause no longer issues new writes; unknown execution state visible | after P1; test fake agent first, then independent native fixture; at this point legacy device backend can also verify collaboration |
| P3: unified device control and USB | extract DeviceOperations, scope/certificate/app/process services, device identity; USB forward device RPC; agent local channel prototype | device offline/no target still lists info; two devices do not cross; Binder/RPC results consistent; UDS/fd/SELinux prototype passes; no analysis into device | after P1, can develop independently of P2; dedicated fixture/new test process, retain all current sessions |
| P4: LAN and full capability parity | TLS/pairing/revocation over the same RPC; migrate remaining diagnostic/fs/helper ADB calls; streaming bulk, disconnect reconciliation | after removing test device ADB reachability, device list, scope, certificates, target operations, diagnostics/root_watch/dump all work; USB/LAN dedup for same deviceId; no duplicate calls; authorization revocation effective | after P3; isolated test device/connection only. Unmigrated capabilities explicitly unsupported; cannot quietly go via ADB then claim LAN passes |
| P5: Hook plans and public entry convergence | desktop plan library, verified early cache, phone editor retired; public CLI, desktop schema migration; old defaults and docs closed out | new/old config migration reversible; missing capability/old protocol explicitly rejected; unauthorized plans not auto-installed; disconnect policy executed by plan; CLI/panel/AI same effect; early capabilities have real-path evidence | after P2/P4; schedule product upgrade after running tasks end; do not delete legacy within compatibility window |

Each phase is a set of independently reviewable commits; complete one small group of operations before expanding coverage. P2's loop first chooses a queryable, unloadable native Hook, not restarting existing targets to prove takeover. Two verification layers are separate: Host synthetic protocol tests coordination logic; later dedicated real third-party targets test injection/ROM/transport; do not use sandbox pass in place of real-target evidence.

P4 core parity matrix: device info/app list, scope patch/conflict, Hook install/status/remove, memory read-write/conditional restore, active call no retry, dump chunk hash, event loss count, root helper lifecycle, certificate pending-reboot, reconnect generation, authorization revocation. Record USB/LAN pass/fail/unsupported separately for each cell; side-effecting items execute only within test targets and authorization scope.

## 8. Rule sync, migration, and unverified items

- The user direction explicitly changes the old product positioning "desktop panel read-only". When entering the corresponding implementation phase, sync `REQUIREMENTS.md`, `DEVELOPMENT_PLAN.md`, `AGENTS.md`/`CLAUDE.md`, device/MAP and tool docs, retaining effective boundaries such as lightweight agent, analysis in Host, module X/Gadget retired. The current audit did not silently change these rules to implemented status.
- Do not change existing scope path, default ports, stdio onboarding or desktop status schema; this round only records required migrations. Protocol, config, and consumer changes are committed and verified together in the corresponding phase.
- Old running sessions keep the old backend until natural end; new Host first accepted with independent ports/fully independent data root/fake transport. Cannot run automatic reverse in a sidecar service, nor share the real captures root.
- Still require future experiments: phone-local socket SELinux/UID/fd feasibility on target ROM, Device Daemon large-data forwarding overhead, execution-side cancel and epoch coverage, achievable timing of early startup Hooks, full disconnect reconciliation, TLS pairing lifecycle, multi-device physical isolation. This round only provides design and static evidence.
- Lifecycle initialization and task log migration must preview/backup first; read-only recovery does not perform age deletion. Retention policy runs as a visible maintenance task, raw evidence referenced by tasks is pinned, all deletions carry a manifest and reason.

## 9. This round's check record

This round's results: static inventory and doc consistency **9 passed / 0 failed**; `npm run typecheck` exit 0; `npm test` **464 passed / 0 failed / 0 skipped**; `git diff --check` passed.

Static checks cover: tool uniqueness, 20 groups no omission/duplication, route/agent/AIDL/CLI counts consistent, all source SHA-256 in inventory unchanged, MCP line number locations, doc links exist, F01–F10/P0–P5 complete, and source structure evidence for F01/F02. They do not pose as on-device integration tests.

Before Host unit test startup, the child process sets `ADH_SKIP_ARTIFACT_LOAD=1` and removes inherited `ADH_DATA_DIR`, reusing the existing launcher's per-test-process temporary data root to avoid loading/pruning the operator's capture directory. Did not run device acceptance, registry dynamic import scripts, or full device gate; did not start services. New inventory and report change no runtime functionality.
