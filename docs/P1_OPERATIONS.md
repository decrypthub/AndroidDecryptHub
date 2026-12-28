# P1: Unified Operations, Persistent Tasks, and Control (2026-11-16)

Later P2 has completed the human workbench and added task revision, result/side-effect viewing, and configuration conflict checks, see [P2_WORKBENCH.md](P2_WORKBENCH.md). The following retains P1 implementation boundaries; P2's new optional fields are compatible with old ledgers and the CLI, and do not automatically rewrite history.

This delivery is Host source and CLI source, not deployed to the current analysis scene. No changes to agent, device APK, TCP wire protocol, or USB/LAN transport. AI still plans autonomously; recipe is an optional tool; the human panel can view tasks, submit modifications, take over, and release.

Companion `adh-cli` local commit: `f086459` (not pushed, not released).

## One Execution Layer

MCP `/mcp`, package-fixed MCP, REST `/api/*`, browser panel, public Python `adh` CLI, and repo dev CLI all enter `Operations`. Normal queries stay lightweight; queries explicitly carrying taskId, offline analysis, and all write operations have persistent operations. Original business handlers are internal primitives; directly importing handlers, ADB, or OS admin scripts does not belong to this coordination boundary.

| Module | Responsibility |
|---|---|
| `operation_registry.ts` | Effect classification, aliases, Host or target scope for tools/REST; unclassified MCP tools and POST default to write-protected |
| `operations.ts` | Submission, deduplication, queue, control, version checks, deadline, cancel, recovery |
| `task_store.ts` | Authoritative SQLite transaction ledger, explicit initialization, errors on corruption, no auto-rebuild |
| `execution_context.ts` | Execution context across await; checkpoint before actual command/file write, distinguishing sent vs acknowledged |
| `operation_host.ts` | Current Host singleton, target generation resolution, response wrapping, epoch constraints for automatic policy |
| `access_context.ts` | Human operator credentials; request JSON self-claiming human/operator has no effect |
| `http/routes_operations.ts` / `mcp.ts` | Two front doors for the same task and control API |
| `public/operations.js` | Panel version cache, conflict feedback, task/control dialog |

Host global modifications and all target writes are serialized; same-target writes are serial, and different targets can run in parallel. Version is checked both at submission and before actual execution; after takeover or cancel, an already-running multi-step task stops at the next side-effect boundary. Startup delayed policy is also bound to the original controlEpoch/hostEpoch; takeover then release will not resurrect old scheduled instructions.

## Versioning and Human Modification

Protected writes must attach `_operation`: `expectedRevision`, `controlEpoch`, `hostEpoch`. Observe via `operations(action=snapshot, tool, arguments)` then submit as-is; version conflict `STALE_CONTROL` requires re-observation and planning, no automatic retry replacing the old version.

- revision increments on takeover, release, explicit reconcile, and write start; even if the write fails, the original version is not reused.
- Target resource includes session, PID, UID, and process starttime; old agents lacking starttime are explicitly marked legacy. This is Host session generation, not P3's stable device identity.
- First modification by an authenticated human automatically takes over; human takeover invalidates queued old AI operations in that scope and pauses their task. Subsequent side effects of running old operations are rejected. Human write waits for existing command confirmation, ensuring old commands will not be re-sent by Host after panel modification.
- When operator holds the target, AI writes to that target and Host global are blocked; Host takeover blocks all AI writes. Queries can continue. Release must be explicit; releasing Host does not release independently taken-over targets.
- Control switch does not modify existing Hook configuration or restart the target. API does not accept JSON owner/state/resource overriding persistent operation identity.

`idempotencyKey` denotes one intent; same role, same key, same canonical business parameters and target return the original operation, no duplicate execution across REST/MCP; same key with different params reports `IDEMPOTENCY_CONFLICT`. Generate a new key for a new intent. Must not automatically swap key or version to bypass failure.

## Real Meaning of Tasks, Timeouts, and Cancellation

Task is a persistent analysis goal; operation is one call. Task can be active/paused/cancel_requested/cancelled/completed/unknown, operation can be queued/running/cancel_requested/succeeded/failed/cancelled/unknown. `submit` success only means accepted; one must query the operation's terminal state and result.

| Situation | Persistent feedback |
|---|---|
| Cancel while queued | cancelled, not dispatched, `mayHaveExecuted=false` |
| Cancel requested while running | cancel_requested; rejects subsequent steps, cannot claim the target has stopped |
| Command already completed when cancel requested | succeeded + `cancelRequested=true`, faithfully preserve the result |
| Stop after some steps completed | cancelled/failed + `partialEffects=true`, no automatic rollback |
| Not dispatched before deadline | failed + DEADLINE_EXCEEDED |
| Deadline or disconnect after dispatch | unknown, whether the target executed is unconfirmed, write scope isolated, automatic retry forbidden |
| Success or failure received after timeout | preserve lateResult; original unknown not rewritten to succeeded |
| Recovery after Host exit | queued unsent items cancelled; running items unknown, no automatic replay |

Command progress `cmd.done` state/targetStopped explicitly expresses unknown and `targetStopped=false`. HTTP 504, MCP isError, and persistent task feedback are consistent. Cancelling a single operation does not cancel the entire named task; cancel the entire task via taskId. AI also cannot use whole-task pause/cancel to interfere with unfinished or unreconciled operator operations in it. After a human pauses a named task, heldByOperator is kept; only explicit human resume restores it, and old AI cannot resume or cancel on its own. unknown cannot be disguised as confirmed cancelled via task cancellation.

unknown writes must be checked by the operator against the actual target and then `resolve(acknowledge=true)`. Clearing isolation is forbidden while the Host handler is still waiting; legacy state of a stopped Host allows manual reconciliation. resolve only records the reconciliation and new epoch, preserving the original unknown record, late results, and resolvedAt; it does not prove the old target command stopped or rolled back. If an old process/command may still be running, the operator must handle the target side first; Host cannot retract old agent commands already routed on the wire.

## API and Command Line

The new **92nd** MCP tool `operations`, actions: snapshot, create, list, get, submit, pause, resume, cancel, complete, takeover, release, resolve, hold. All old tool schemas expose optional `_operation`, enforced at execution for writes. `notifications/cancelled` locates the corresponding operation by X-Adh-Client-Id and requestId.

`POST /api/operations` uses the same actions; `POST /api/operations/prepare` accepts path/method/arguments and returns only classification and version, without executing. REST can pass version in body `_operation` or `X-Adh-Operation` JSON header; response `X-Adh-Control`. Old versionless writes return CONTROL_REQUIRED, normal queries are compatible. Panel reuses the previously read revision and does not silently refresh old edits on submit; 409 requires refresh and recheck.

Public `adh-cli` must use the same P1 source; not published to PyPI, and does not replace the installed CLI:

```text
adh tasks create --title "Analyze target request" --endpoint 127.0.0.1:18088 --json
adh run TOOL --arguments JSON --task-id TASK_ID --idempotency-key INTENT_ID --endpoint 127.0.0.1:18088 --json
adh tasks get OPERATION_ID --include-result --endpoint 127.0.0.1:18088 --json
adh tasks cancel OPERATION_ID --endpoint 127.0.0.1:18088
adh tasks cancel --task-id TASK_ID --endpoint 127.0.0.1:18088
adh control snapshot --session SESSION --endpoint 127.0.0.1:18088
```

`adh run` observes once and submits asynchronously, suitable for operations exceeding the MCP HTTP request lifetime; `adh call --operation JSON` preserves the version AI observed beforehand. Task list supports limit/offset; completed/cancelled tasks are not reopened, create a new task. The original dev CLI is an HTTP client of the same service, observes the version once for its own new command, and does not automatically retry.

## Credentials and Persistence Boundaries

Explicit `initializeOperations()` before listening creates SQLite and private `operator-access.json` under `ADH_DATA_DIR/operations/`, or `ADH_OPERATOR_TOKEN` can be specified in the Host environment. Panel "Tasks and Control" connects via a password box; the key stays only in page memory. CLI only reads the credential from the current process's ADH_OPERATOR_TOKEN with explicit `--operator`; the stdio AI proxy ignores the inherited operator key. Credentials are never embedded in public HTML, API responses, commits, or examples.

operator proves request intent; it does not constitute local OS admin permission isolation, nor full LAN pairing/TLS authentication. Stable device identity, USB/LAN unified RPC, and target-side revocation protocol still await later phases. Existing listeners and data files were not upgraded this round.

Ledger schemaVersion=1, metadata max 32 MiB / 10000 operations; rejects new entries when full, does not automatically delete history. Results and lateResult are atomically saved to results/; responses over 64 MiB are saved as omitted/bytes/sha256 digest (adjusted from 8 MiB on 2026-11-17, includes HTTP envelope). Omitted results explicitly return RESULT_OMITTED/HTTP422; unknown remains 504, does not change executed/unknown state, and is not automatically replayed. Historical omitted output cannot be recovered. Measurements see [LARGE_ARTIFACT_ACCEPTANCE_2026-11-17.md](LARGE_ARTIFACT_ACCEPTANCE_2026-11-17.md). Results may contain private analysis material; the directory must not be committed or made public; backups should include the entire operations/. When authoritative SQLite is corrupt, stop writes and report; cannot delete/rebuild the DB using DEX cache logic. Currently there is no auto archiving, cross-machine HA, or persistent resumption of arbitrary analysis code.

Background Hook/collector start operation success means configuration/start confirmation, not that background capture has ended; stop still uses the original tool stop. Cancelling a start operation does not automatically stop an already started collector.

## Isolated Verification

`npm run typecheck` and `npm test` passed; regression covers role forgery, cross-entry dedup, old version rejection, named task cancellation, partial side effects, timeout late success/failure, disconnect, persistent recovery, shared SQLite control and corruption protection. Tests first forbid device subprocesses, then create a loopback temp Host + synthetic agent; public Python CLI and dev CLI actually call this Host. Panel completed operation verification with `test/fixtures/p1_panel.ts` random port, temp storage and synthetic data. Did not start formal index, run dev_up/real-device gates, modify adb reverse, stop the target, or restart the service. Specific counts are recorded in PROGRESS.md.
