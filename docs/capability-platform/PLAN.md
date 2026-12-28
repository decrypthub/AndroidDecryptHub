# ADH caller-agnostic capability platform: development plan

Status (2026-11-28): M0/M1/M1E are accepted history; M2-M4 local candidate is implemented and integrated, and the limited scope and untested boundaries of physical-device and independent cold experience are in FINAL_ACCEPTANCE.md (cold experience PASS_SCOPED, which is not equal to whole-product all-scenario pass). Delivery traceability is in CLOSEOUT.md, cross-side control/data contracts are governed by CONTROL.md and DATA.md; the "Phase 1" description later on this page is retained as historical boundary. M2_M3_CONTRACT.json is an earlier candidate draft and no longer selects runtime paths or overrides the current contract.

## Goals and boundaries

Treat the existing Runtime Agent as a reusable reverse-engineering capability platform, invoked by the desktop panel/Host/CLI (MCP) and future phone UI/AI through a unified capability contract. The desktop still handles current product orchestration/analysis/logging; "orchestration currently on the desktop" does not forbid future phone client orchestration. Agent does not know UI/workflow, and the Device service does not install an analysis database, MCP, or heavy analysis engine.

```text
Desktop: panel / CLI(MCP) → Host shared execution layer → USB/LAN adapter ┐
Phone: future UI / AI → trusted local SDK → local auth adapter            ├→ Device capability service → Runtime Agent
                                                                          ┘       same identity/authorization/protocol
```

This round does not develop phone AI or a new phone analysis UI, does not add obscure Hooks, does not restore removed Native EVP/HMAC/ECDSA presets, does not replace the existing communication framework, and does not copy TS orchestration into Python. The existing CLI continues to provide desktop-side stdio MCP; the Host resident core is retained. By default, negotiated local control/independent data plane is used; old Agent TCP is only explicit compatibility mode and does not fall back on failure.

## Engineering judgment and phased delivery

Code inspection found: existing Hook slot pointer ownership does not equal control by different callers; capture_start/stop changes the shared sender, and capture_drain has POP semantics. Therefore "add a command lock + root call" cannot be treated as free concurrent writes. The team consistently adopts slices from safe read-only first to real owner/consumer leases later, and must not advertise dangerous interfaces as available to rush progress.

| Phase | Delivery | Lead | Completion condition | Current |
|---|---|---|---|---|
| M0 | Goals, contract, responsibilities, isolated worktrees, acceptance matrix | root | Four documents on disk, three leads confirm contract | Completed |
| M1 | Explicitly enabled Agent local read-only entry; local/remote calls to the same Device service; Host/CLI reachable | runtime/device/host | Production-code fixtures, protocol consistency, Android/SO build, real local request without PC Host + real desktop-side request, all rejection branches explicit | Completed, see ACCEPTANCE.md |
| M1E | Independent bounded event observation mirror + stateless dual-consumer cursor | runtime/device/host | Two production sources, real hostless local events and the same events via CLI, coverage/gap/old POP isolation | Completed, see ACCEPTANCE.md |
| M2 | Real Agent-level controller lease and Hook/trace write capability | runtime/device/root | Local/remote owner arbitration; old Host cannot bypass; disconnect/timeout unknown not replayed; precise revocation without touching other owners | Integrated, final acceptance see CLOSEOUT.md |
| M3 | Event data channel and consumer ownership | runtime/device/host | No stealing shared POP; sequence/backlog/loss interval/bounded cache; large data not stuffed into MCP; independent callers can read their own events | Integrated, awaiting final acceptance closure |
| M4 | Item-by-item migration of existing features and convergence of old logic | root/host | Capability negotiation decides path; no silent permission fallback; old devices keep compatibility; Manager keeps only connection/authorization entry points required by the current product | Integrated, awaiting final acceptance closure |

The historical "Phase 1" completion condition is M0 + M1 + M1E; M2-M4 are the follow-up roadmap. M1E is only an independent bounded observation mirror, not full event transport/storage migration; Hook/trace writes, bulk, and persistent recovery are still unmigrated. The overall goal cannot be closed because M1 read calls are green; there must be evidence of the same real event read locally without Host and re-read on the desktop side.

## Core invariants

- Complete binding of device/boot/process PID/UID/starttime/Agent instance; same package name/same PID does not equal same target.
- Trusted local SDK and remote requests go through the same DeviceOperations authorization/verification, with no business bypass for root clients.
- Permissions declare per capability; M1 rejects all write/POP/release actions, and does not conflate a "read tool" with arbitrary JSON payloads.
- If the new protocol is unsupported, explicitly say unsupported/not enabled; do not silently fall back to old Agent TCP or ADB.
- Unplugging B does not change A; transport ID is connection generation, not identity; unknown writes are not replayed automatically.
- By default do not touch 8088, existing reverse, scope, modules, or other APPs. Real acceptance uses only own isolated fixtures and data directories; if running components need updating, verify ownership and authorization first.

## Traceability

Each task corresponds to TEAM.md responsibility, branch, scoped files, commits, related tests, and remaining risk. Protocol changes must be adjudicated by root and synchronized across C/Kotlin/TS; subagents must not add or remove fields on their own. Before root integration, check initial dirty state of the main directory (only existing generated pages) and before/after status of worktrees. Existing dirty worktrees are not merged/deleted.


## Follow-up execution (continued authorization 2026-11-28)

M2 first completes Agent-level single controller, server-side authenticated owner, old TCP write fence, and precise handle ownership; M3 completes independent data channel, non-consuming cursor/trace chunk, and caller-side durable checkpoint; M4 moves the existing Host shared executor/Manager necessary control to the same capability channel, and reconciles/cleans up item by item. The three leads work each in a new dedicated worktree; root adjudicates cross-layer fields, integration/actual device verification, and finally dispatches an independent Agent with no implementation context for acceptance and a different Agent for review, uniformly extending the original four roles and delivering. Unfinished operations cannot use unsupported green lights to pretend migration; missing sensitive prerequisites are clearly recorded.

This round does not modify IDH or others' generated HTML, does not restart 8088 or real targets, does not add phone AI/new specialized phone UI, does not restore retired Native crypto, and does not formally release. The new platform build switch enters the new candidate default build path only after key gates pass; old devices take an explicitly negotiated old path, without automatic fallback.
