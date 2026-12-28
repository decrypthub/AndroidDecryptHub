# P2: Human Task Workbench (2026-11-16)

Current tabs and settings scope follow [ADH Workbench: Features and Data Boundaries](archive/PANEL_PRODUCT.md). Below is the process record of the old workbench implementation.

2026-11-22: browser execution records were temporarily removed, and the old workbench link returns to the main panel. P1 persistent records, CLI/MCP and HTTP interfaces remain unchanged. This page keeps the historical workbench interaction description.

This source is in a separate worktree; the original workdir stays at the P1 commit. Reason: the running Host reads public static files on demand: merely keeping the Node process un-restarted is not enough to protect the existing panel being refreshed. P2 was not deployed to the current instance and made no real-device or USB/LAN protocol changes.

## Human Workflow

- The top bar left shows desktop service and device connection respectively, with the read-only Host verified device list. The single APP dropdown on the right can switch apps and view the current APP session; old sessions have no verified device attribution, and the UI does not splice by model or serial number. The demo entry is clearly marked as non-physical-device. The work bar only operates on the current record list.
- On the record page, the desktop left column is the list, and the right column defaults to "Data Details" and can switch to "Event Info"; stack trace tabs are shown only when recorded, and unrecorded fields are not guessed. On narrow screens the list shows first, and after clicking a detail you can return; switching APP clears the previous app's details.
- The live page opens the panel via "Settings". Algorithm capture shows the current app, and six algorithm categories are saved separately by package name. First standalone settings use the existing Host defaults. All off is also saved, and app reconnect reads its own settings. Programmatic Hook plans are managed by MCP and the companion `adh` CLI.
- "Algorithms and Hooks" displays by category on the right and checks observed algorithms. The group header "Selected / Total" is calculated across the whole category, and search does not change the denominator. Expand to view classes and methods in the records; Native shows function names, and inferred UI labels are not treated as actual class names. You can also switch to "By Hook" to filter further. Both display dimensions apply simultaneously, saved instantly in the browser by package name, and the bottom bar can restore the display. Does not modify capture policy or persistent records; merged network list items are kept as long as any source is still visible.
- "Display" controls capture list count, time format and row spacing. Preferences are saved under the panel address in the current browser, and can restore the service default. "Connection and Data" reads desktop service version, current app online sessions, page loaded record count, retention rules and registered file usage.
- Each checkbox commits only the package name and the one changed item. Only that app's online session receives the command; sessions using a Hook plan keep the plan policy. Algorithm switches and one-click unpacking use normal panel identity and go through the shared operation layer's version and control checks. Other configuration writes use operator credentials.
- The original execution record page can filter by state, search and paginate, and open result details and raw JSON. These interfaces are not displayed in this phase.
- Operator identity, control epoch, idempotency key and side-effect steps can be retrieved via `adh tasks get`.

## P2 Initial Configuration Editing and Conflict Handling

The following records the configuration editing interaction of the P2 initial version. Draft diff and validation in `workbench-model.js` still have independent regression tests.

The configuration form covers the current Settings views, capture/type/modules, retention policy and startup policy, and continues to call the shared settings service. Import only merges into the draft; before submit it validates known fields, types, ranges, package names and symbols, rejecting unknown or silently filtered values. Export is the last-read Host configuration; uncommitted drafts are not mixed into the export.

Each draft independently saves the Host version at edit time, unaffected by background task refresh. Submit sends only actually modified fields; it does not overwrite the entire old configuration back. Example: at edit time displayCap=300, the human changes it to 411; meanwhile AI changes that value to 377 and sets fileModule. The old-version submit is rejected, the draft is kept, and the UI displays side-by-side "At edit / Current value / Draft intent". After the human chooses "Keep edits, recheck against latest version", only the originally modified displayCap is kept, and the unmodified fileModule adopts AI's new value. Recheck does not execute writes, and must submit explicitly again.

Submit returning queued/running only means accepted. The UI independently tracks this operation and continues reading its actual terminal state even if generic auto-refresh is closed. During the wait, modifying/importing this draft is forbidden, avoiding completion read-back overwriting the user's later edits. On success it reads the actual configuration and indicates Host is still held by the human; on failure, partial apply, or unknown it keeps the draft and the recheck entry. Configuration save does not auto-delete historical captures.

If an HTTP submit response is unconfirmed, the UI keeps the idempotency key, provides a read-only query, and does not directly resend the write. A query not finding a record also does not prove an in-flight request will never execute; one must keep checking. A full page reload loses the local draft/credentials; accepted tasks and results are still saved in Host.

## Module and Protocol Additions

| Module | Addition |
|---|---|
| `public/workbench.js` / `.css` / `.html` | Standalone and embedded task list, showing state, time and saved results |
| `public/workbench-model.js` | Draft diff, validation, side-by-side compare and explicit rebase; no DOM/I/O, directly regressable |
| `public/operation-client.js` | Page memory credentials, unified HTTP transport, explicit unconfirmed response, version submission; live page old actions also go through the same guard |
| `public/operations.js` | Live page thin adapter; mounts the same workbench and shared client, stops local polling on close |
| `operations.ts` / `task_store.ts` | task revision, detail aggregation, search pagination, intent query, bounded side-effect log, start/end records |
| `execution_context.ts` / `service.ts` / settings/maintenance | Dispatch and confirmation associated with a concrete step; agent command name, Host save/maintenance action, no parameter payload recorded |

Still **92 MCP tools**; `operations` adds optional fields:

- `list`: q/state/owner, full filter then paginate; nextTaskOffset and nextOperationOffset respectively for the two lists, keeping old nextOffset.
- `get(taskId, limit, offset)`: task includes revision, operationCounts, resources, unresolved; operations are independently paginated.
- task pause/resume/cancel/complete: CLI/MCP can use `_operation.expectedTaskRevision` for CAS, conflict returns STALE_TASK. Omitting keeps P1 compatibility; role protection still applies to human pause and unfinished operator sub-operations.
- `get(idempotencyKey)`: read-only lookup of the original operation in the current caller role's namespace, supporting checking after a missing submit response; does not re-execute.

TaskStore schemaVersion stays 1, and added fields are optional. Old tasks are read as revision=0 and are not rewritten for display; old operations without a log or start/end time are explicitly marked "unrecorded". New operations initialize empty effects, distinguishing "no tracked steps" from "old record has no step log". Task state changes update revision; execution completion that changes state/summary may also invalidate old panel observations.

startedAt/finishedAt are Host processing start and terminal recording times. CLI / MCP can further check settled, inFlight and unknown.

The side-effect log has at most **64 entries** per item, and overflow records effectsDropped; dispatch has an independent ID so async parallel responses do not mismatch steps. States dispatched/acknowledged/failed/unknown describe Host dispatch/response facts; acknowledged does not prove business success, and operation/result still provides the actual business conclusion. Uncertainty after a deadline or recovery keeps uncertainAt; a late confirmation does not delete the prior unknown fact. No parameters, memory bytes, keys or shell command text. Generic external logging and uninstrumented internal steps do not constitute a complete side-effect audit; the log is not target state proof and provides no rollback.

No new deployment, autostart, real-device commands, privilege escalation or background auto-takeover; stable device identity, pairing/TLS, USB/LAN unified RPC and target-side revocation still belong to later phases.

## Verification and Reproduction

The standalone worktree reuses existing dependencies (no install or dependency changes this round), copies and validates the same sandbox ELF, and does not share runtime data. The test launcher removes inherited data root/capture root/operator key, and each process uses temporary data. It explicitly provides `ADH_CLI_SOURCE` pointing to the sibling adh-cli source and continues real-testing the public CLI; when external CLI source is missing, that item prints the reason and skips.

```text
cd daemon
npm run typecheck
npm test
node test/fixtures/p2_workbench.ts
```

Using `node test/fixtures/p2_workbench.ts --app-capture` lets you switch two synthetic apps in the browser, check each then refresh, cancel the last item of one app, and verify the other app's checks and command record.
Adding `--sample-algorithms` loads different algorithm labels for the two synthetic apps, and re-verifies the observation list, name search, category filter and app switching.

The UI fixture forbids real device subprocesses before loading business modules, and uses a random loopback port, OS temp directory, synthetic session/socket and a fixed synthetic operator key. Dual-app mode WebSocket snapshots come from synthetic sessions. Test-only `__fixture` routes can simulate concurrent modification or verify command ownership.

New regression 14 items cover task CAS, old records, filter pagination, parallel logs, log cap, intent query, configuration diff/rebase, validation, unconfirmed transport, credentials and HTTP integration. Full Host **525 passed / 0 failed / 0 skipped**, typecheck passed. The browser used ego-browser to test tasks/results/download, human pause/resume and STALE_TASK, unknown/lateResult/explicit reconcile, takeover/release, configuration STALE_CONTROL/keep draft/rebase/confirm result, import/export, text-safe rendering, standalone and live entry, and 390px narrow screen. After viewing screenshots, a main global style conflict in the embedded page was fixed. Specific delivery status see PROGRESS.md.
