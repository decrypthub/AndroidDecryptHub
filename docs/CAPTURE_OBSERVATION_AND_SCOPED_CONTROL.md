# Capture Observation and Precise Control Domains

## Scope

This is a main development candidate, not a new formal Release; public v2.0.1 update manifest is not modified.
Only separates the capture observation path and narrows the Host control conflict domain. Original Runtime write, renew, and recovery protocols are kept;
full generation, permission, version, and unknown-no-replay remain execution prerequisites.

## Observation, not taking control

- Device method `agent.capture.snapshot` only accepts a complete `target`; cannot carry handle, op, action, args.
- Agent's dedicated `capture_snapshot` returns schemaVersion, monotonic-clock sample time, resourceVersion,
  changing, Native/Java switches and effective capture families, plus credential-free limited control state.
- Native uses bounded state/installation evidence; Java only copies the registry's confirmed receipts and current authorization gating;
  does not execute JNI queries, catalog discovery, Hook installation, or new workers. When busy, does not fabricate a definite off state.
- Device checks authorization and PID/UID/starttime/Agent instance/boot/device/package/process at connect, dispatch, and return stages.
  The new method did not expand the access set of ordinary request.read, controlledRead, events, or bulk.
- Host `capture_controls action:observe` and `/api/capture/controls?action=observe` share the DTO.
  The original `runtime()` continues to serve full validation before and after explicit writes; the observation snapshot has no runtimeToken and cannot be used to write.
- Freshness is estimated from Device sample age and the Host's current round-trip time; 5 seconds is a display policy, not a latency SLA.
  Cached data must be marked historical; authorization, identity, or format rejection does not return cache; process generation change does not borrow an old snapshot.
- `on` does not mean all Hooks are still effective, nor that patches have been removed. Effective families include current authorization gating;
  Java installation evidence is limited to the most recently confirmed registry state and does not substitute for per-method catalog or Provider coverage acceptance.

UI displays capture live status, control, and last operation result separately. Matching current state or not finding a ledger record
does not prove an old write succeeded or did not execute; only the authoritative receipt of the original operationId allows reconciliation.

## Control domains

| Resource | Conflict scope |
|---|---|
| `host` | Explicit Host-global modifications; original global pause and operator rules retained |
| `device:DEVICE_ID` | Whole-device writes for this device, conflicts with APP/process modifications on this device, does not affect other devices |
| `app:DEVICE_ID:PACKAGE` | Device operations and capture config drafts for the explicit APP |
| `target:...` + immutable attribution | Bound to deviceId/package by authenticated Runtime routing; multiple processes of the same APP share the conflict domain |

Attribution cannot be specified by an arbitrary scope hint in call parameters, nor can an already-bound target be rebound.
Device operations are classified by fixed capability semantics: for example, process.control's package name is the APP target;
an arbitrary package hint for scope.replace cannot shrink a whole-device write into an APP write.
The execution adapter still checks whether the current operation covers the actually dispatched device, APP, and process generation.

Parent takeover/hand-back and connection generation invalidation make old epochs of related child resources invalid; queued conflicting writes do not cross a handover,
and in-flight follow-up steps and original renew metadata cannot cross either. Mutual exclusion, pause, and unknown checks use the same attribution function.
Historical unattributed records retain original keys and original results, not used as routing proof for new targets or a cross-device global lock;
explicitly attributed device-level unknown still isolates that device, APP-level unknown still isolates the corresponding APP, never auto-cleaned or replayed.

## Verification

- Host 999/999, panel 296/296, CLI 16/16, Host packaging check 3/3;
  of JVM 163 items 162 passed, 1 existing RootWatch environment skipped; skip is not counted as pass.
- Production native controllable clock, pre-dispatch/post-actual-effect barriers prove late old writes are rejected, unattributed original operations block handover;
  lost receipts and missing records still do not infer success or replay.
- Independent authorized TLS two callers on PGP110 re-verified expiry, B takeover, A reconnect observation; the reconnect observation segment had no claim/renew/old-write replay.
  120 successful snapshot reads: P95 about 65.15ms, P99 about 66.00ms; one snapshot RPC each time; Device-side snapshot age P95/P99 3/4ms.
  This is one baseline for this device and environment, no promise of fixed latency for other ROMs, networks, or clients.
- Independent 64KiB bulk slow consumer did not block snapshots; after revocation reads/reconnects rejected; old process generation rejected.
- Two own APPs `com.adh.sandbox` / `com.adh.sandbox.scopeb` through real Zygisk/Device chain:
  after A is taken over it can still be viewed read-only, A writes rejected before Device dispatch; B actually restarted, opened, draft saved successfully.
  CLI call/run, task result persistence, stdio MCP, HTTP, and real browser all verified, not just static page testing.
- Cross-device isolation re-verified in deterministic fixture; only one physical device available, not claiming a two-physical-device experiment was done.
- Same four-role ledger adds this round's named rollback: original → modified → rollback → re-apply.
  The baseline's wrong limitation is the expected regression control, not an un-passed feature still in the current version.

The four roles include source/deployment copy, rebuildable patch, per-command evidence, and self-contained rollback script accepting only marker-verified copies.
Tests do not lift the original user pause, do not clear original data, do not rewrite original unknown with current snapshots.
