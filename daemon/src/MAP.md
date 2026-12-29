# Host ADH Daemon — current source navigation

> Route to this page from the [documentation index](../../docs/INDEX.md) first; when responsibilities or entry points change, maintain this MAP and the machine index in the same commit.

The Host is a modular long-running process, not microservices split by file. CLI, MCP, and explicit HTTP API share the operation layer; target execution goes only through the authenticated Device/Runtime.

## Entry points and coordination

| Location | Responsibility |
|---|---|
| index.ts, http/router.ts, http/routes_*.ts | Startup and HTTP/WS adapters, not a second business layer |
| mcp.ts, cli.ts | MCP catalogue and CLI client |
| operation_host.ts, operation_registry.ts, execution_context.ts | Operation identity, versions, control ownership, unknown results, and execution evidence (after an operator `resolve(acknowledge=true)` succeeds, `clearResolvedRuntimeController` clears the in-memory unknown quarantine; `snapshot`/`resolve` support resource lookup for offline sessions; `getOperation`/`getTask` give hints when an ID is passed to the wrong lookup) |
| devices.ts, device_host.ts, device_bridge.ts, transport/ (lan_device.ts direct connect) | Device identity, connections, and USB/LAN adapters (keepalive heartbeats record `lastStateRevision`) |
| device_protocol.ts, device_data.ts, device_actions.ts | Device RPC protocol core, data projection, device actions |
| runtime_gateway.ts, runtime_event_receiver.ts, runtime_event_store.ts | Runtime routing, independent bulk, bounded receive and atomic event/gap/cursor persistence |
| runtime_commands.ts, runtime_discovery.ts, runtime_diagnostics.ts, runtime_lease_store.ts | Command channel/progress, read-only discovery, typed Device diagnostics snapshots (including Mode-0 out-of-process maps/memory reads and cgroup thaw), controller lease persistence |

`checkedResponse` in `runtime_gateway.ts` preserves the original string or structured message of nested/direct Agent business errors;
the target and unknown fences remain unchanged. `runtime_receipts.test.ts` is a local decoding counterexample; the real channel is separately verified by
`runtime_gateway.test.ts`; do not treat fixtures as phone acceptance.

## Domain operations: import the owning module directly

| Module | Single responsibility |
|---|---|
| runtime_commands.ts | sendCmd, agentCmd, target selection and command progress; no TCP/ADB fallback |
| runtime_discovery.ts | Read-only discovery and receiver attachment; never installs hooks implicitly |
| memory_service.ts | Bounded memory read, confirmed writes, session revocation |
| capture_service.ts | Capture control, receiver lifecycle, synchronous `flushRuntimeCaptures` (for immediate `live_captures(flush=true)` pulls), committed-record projection |
| capture_controls.ts, capture_observation.ts, capture_persist.ts, capture_history.ts | Capture switch projection, read-only observation snapshots, JSONL archive, SQLite history |
| hook_plans.ts, hook_plan_host.ts | Host-side Hook plan orchestration and delivery |
| artifact_service.ts | Buffer/streaming artifact persistence and explicit maintenance |
| dump_service.ts | DEX/SO inventory, full read, rebuild, export |
| unpack_service.ts | Unpacking orchestration, bundles, historical run summaries |
| root_watch_model.ts / root_watch_device.ts / root_watch.ts | Pure normalized projection / Device adapter / workflow, with no circular dependencies (supports `mode=profile` zero-instrumentation CPU sampling, `allThreads:true` automatic attachment to the whole process including new threads, two-stage `dynamicWatch` hardware observation points, and eBPF uprobe V2 filtering/output frames) |
| trace_store.ts / tracedb_exporter.ts / vmp_trace_analyzer.ts / trace_slicer.ts | Host-side QBDI trace persistence (supports `full`/`compact`/`edge`, high-speed paged `format:"bin"`, and `recordMem`/`recordRegs`/`onlyAtPcs`/`pcRanges`/`skipInsns`), streaming `xdec`-compatible `TraceDB` export (with IDA/Ghidra XREF scripts), VMP streaming dispatcher/LUT/state-region analysis, and acyclic leaf-level memory-aware backward taint slicing `str->ldr` / `diff` |

service.ts has been deleted; do not restore a catch-all entry through re-export or a generic proxy. The old hello auto pre-arm, startup configuration, and sandbox-specific auto hooks are deleted; automation uses explicit current Hook plans.

Native LAN: `Devices.connectLan` accepts a first direct connection by IP + port, with no computer key / pairing code / approval; `LanDeviceTransport.connect` learns the installation identity on first contact, and known targets plus independent data streams continue to verify identity. The phone switch is an open entry point; TLS only encrypts and does not advertise first-contact authentication. `ADH_LAN_ONLY=1` disables the watcher/dialing at the adb_wire and ADB adapter entry points. The background RuntimeEventReceiver's read-only timer is independent of its creator's operation deadline; the foreground fence is unchanged.

## State ownership

| Module | Owns |
|---|---|
| host_environment.ts / host_types.ts | Paths, logs / Host record types |
| session_store.ts | Sessions, command IDs, session ownership |
| host_settings.ts | Settings and per-package capture selection |
| artifact_store.ts | Artifact metadata, source recovery, explicit retention planning |
| event_store.ts | Host events and sequences |
| capture_model.ts | Classification and display projection, independent of mutable capture storage |
| capture_store.ts | Records, history, retention, health counters |
| live_events.ts / http_body.ts | Bounded WS publication / single bounded HTTP request-body read |
| update_check.ts | Non-blocking read-only version update check (`/health` and startup log hint; skipped automatically in tests/CI and with `ADH_NO_UPDATE_CHECK=1`) |
| quick_triage.ts | Zero-side-effect read-only first-contact entry for AI Agents: aggregates Host, device, sessions, captures, artifacts, and executable next-step templates |
| state.ts | Only recovery, Session maintenance, and state summary composition; leaf modules must not depend back on it |

`capture_boards.ts`, `capture_snapshot.ts`, and `crypto_view.ts` in root `shared/` are pure DTOs / projections shared by Host and callers, kept as a single pure implementation; these files must not import `daemon/src`. Analysis engines such as DEX, ELF, ZIP, and disassembly stay in the Host and do not enter the phone.

## Verification

From `daemon/` run `npm run typecheck` and `npm test`. `architecture_boundaries.test.ts` checks source boundaries and static cycles; execution tests separately cover protocol, authorization, data, and persistence; static gates do not replace execution.
Real CLI interop defaults to this repo's `cli/src` (overridable with `ADH_CLI_SOURCE`); the Kotlin fixture is built with the device's `:daemon:writeDeviceRpcFixtureClasspath`. Available local verification prerequisites should be filled in, and SKIP must not be treated as PASS.

Cross-layer native fixtures: `capture_methods.test.ts` uses unique-slot/prepared-CAS relocation
adapters; `runtime_capture_authorization_native.test.ts` checks bootstrap-to-controller fencing
and delayed publication; `runtime_capture_wire_native.test.ts` / `runtime_java_publication_native.test.ts`
share the unavailable-JNI/install-mutex adapter. LAN reconciliation tests await the original durable
Device receipt without replaying an effect or resolving Host `unknown`. Fixture details and limits:
[development](../../docs/implementation/DEVELOPMENT.md), [capture](../../docs/implementation/CAPTURE_AND_UI.md),
[state](../../docs/implementation/STATE_AND_OPERATIONS.md). No production source ownership changed.
