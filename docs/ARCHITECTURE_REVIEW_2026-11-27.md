# ADH Architecture and Wrap-Up Review (2026-11-27)

## Conclusion

**There is no need to tear down the Host/Device/Agent layering, but the connection lifecycle and data reliability have not yet reached the product completeness of "plug-and-play, long-term capture".** This round traced the main usage paths backward from the user's two-device plug/unplug failure, reproducing and fixing 4 classes of connection defects; it also lists wrap-up items for data, state, old code, and documentation. It is not a full functional/security audit of every Hook, ROM, device model, or LAN path.

Source baseline: `7b4894ac6dcdf061678a79f93560c18f2fa5da08`. This round does not change the phone payload, restart phones, or clear history. Currently only one phone is physically online; the two-device disconnect/re-enumeration race was verified with production routing plus a simulated ADB protocol fixture, and **is not presented as a physical two-device plug/unplug measurement**.

## 1. Current Architecture and Identity Model

```text
Browser / CLI / MCP
        │ explicit device + APP; write operations carry revision / epoch / operationId
        ▼
Host ADH Daemon: routing, task coordination, scope, analysis, file channel, persistence
  ├─ Device RPC (USB / paired LAN) → Device Daemon → scope / process control / capabilities
  ├─ explicit ADB compatibility channel (fixed this round to select by serial) → files / inventory / partial root capabilities
  └─ per-device Agent routing lease → libadh_agent.so in target APP
                               │ bounded in-memory ring buffer / raw capture
                               ▼
                    Host drain / ownership validation / normalization
                               │
                   RAM + SQLite archive + old JSONL
                               │ WebSocket / cursor HTTP
                               ▼
                   browser IndexedDB + virtual list
```

| Identifier | Responsibility | Must not be mixed up |
|---|---|---|
| `deviceId` + device identity fingerprint | Persistent device-domain identity and USB/LAN authentication | Must not be impersonated by a temporary ADB ID |
| `serial` | Explicitly selects the ADB device | Not a target process identity, nor device public-key authentication |
| `transportId` | Current ADB connection generation | Must not be used as a long-lived cache; 4→9 this time is the counterexample |
| `leaseId` / `bootId` | Host-owned listener, routing, and phone boot generation | A change invalidates old sessions; do not reuse old proofs |
| `sessionId` + PID / UID / starttime | One specific process of an APP | Same package, same PID, different phones must not be mixed either |

The Agent should continue to only collect/execute, the Device should only handle the device domain, and the Host should do analysis and storage; what should be unified is the **connection lifecycle and state source**, not merging the three layers into a giant service.

## 2. Reproduced and Fixed Connection Defects

| No. | Severity | Cause / real impact | Result this round |
|---|---|---|---|
| C1 | P1 | `deviceAdbPrefix` took an old `transportId` from the Agent lease, and files, app list, icons, etc. reused it; even with the physical phone online it reported transport 4 not found | Changed to explicit stable serial; reject when there is no device or it contradicts the current request. Agent commands still keep lease / boot / process proofs and are not relaxed to arbitrary devices |
| C2 | P1 | `track-devices` only broadcast a UI refresh; old listeners / leases were not reclaimed and did not recover when the selected device re-enumerated | `reconcileKnown` serially merges the new roster and rebuilds only devices explicitly selected before; unplugging B does not disturb A still on its old generation; unknown C is not automatically attached, and APP/Hook writes are not replayed |
| C3 | P1 | When A's ownership validation probed B, B was unplugged between "enumeration→probe", and B's exception directly made A fail | Bounded re-read of the roster. If B is still online but unreadable, continue to reject; if after B changes generation it maps to A's listener, still reject; swallowing exceptions must not break ownership safety |
| C4 | P1 | The RPC pool's old-connection close callback deleted entries directly by serial, which could wrongly delete a new connection being established; concurrent connect created duplicate channels | Share the same connection task; old callbacks can only delete cache entries they hold themselves; actual production-code fixtures reproduce late close of old connections / concurrent connections |

Corresponding source: [device selection and RPC pool](../daemon/src/device_bridge.ts), `daemon/src/usb_agent_routes.ts` (removed since; historical path), [plug event entry](../daemon/src/index.ts), [file error description](../daemon/src/sandbox_fs.ts).

### Current On-Site Results

- Original interface: same device / APP / directory, HTTP **502**, original text `host:transport-id:4: no device with transport id '4'`.
- Fixed running version: same request HTTP **200**, `ok:true`, returns 4 directory entries; the device's current connection ID is 9.
- The Demo's Agent reconnected to the Host; only the Host was restarted preserving data—no phone restart, no APK reinstall, no other APP launched.
- Across the related 5 test files, **80 passed / 0 failed**; Host type check passed. The separate 14 new lifecycle cases have original / modified / rollback comparisons, see the existing verification ledger; no full device test was run.

## 3. Parts Not Yet Wrapped Up (Cannot Be Called Fixed)

| No. | Type / priority | Evidence and impact | Suggested next step |
|---|---|---|---|
| D1 | **Confirmed defect / P1** | [restoreHostState](../daemon/src/state.ts) reads the whole `events.jsonl` file and then takes the last 5000 lines. The current file is about 981MB; this round's startup log actually hit the Node string limit, and old event replay started from empty | First do bounded tail reading / streaming recovery, then add rotation; keep old files and do not solve it by clearing data. Event replay and SQLite capture archive must be described separately |
| D2 | **Observed data-integrity gap / P1** | In this round, the first health log after the Agent reconnected showed cumulative `dropped=329585, seq=536027, complete:false`. This is that Agent's cumulative count; these cannot all be called newly dropped this round. Memory is bounded, but there is no complete persistence guarantee across disconnects | Clarify capture continuity / loss intervals; separate scheduling of control and bulk data; quantify the disconnect buffer budget. If long offline periods must not lose data, independently design bounded on-phone persistence and a confirmation cursor; do not just keep adding memory |
| D3 | **Code-level performance risk / P2, no new stress test** | [CaptureHistory.page](../daemon/src/capture_history.ts) synchronously does a SQLite COUNT per page, LIKE substring search, and reads and parses the full body JSON; [old JSONL](../daemon/src/capture_persist.ts) coexists with events/RAM/SQLite as multiple copies of data. Current SQLite is about 1.46GB | Quantify P50/P95, event-loop blocking, and backlog with the same data sample; prefer splitting metadata/body reads, incremental counting, batched persistence, and indexes, with a Worker if necessary. Do not reach for microservices or a message queue first |
| D4 | **State and lifecycle not fully converged / P2** | [device_bridge](../daemon/src/device_bridge.ts) and [Devices](../daemon/src/devices.ts) maintain the connection pool / registry separately; `deviceRpcLive` counts connecting as live too, and ADB online vs. Agent online are two different things | One lifecycle coordination entry, with states explicit as discovered / connecting / device-domain ready / APP not running / capturing / offline; keep the trust-level difference between USB process proof and device key authentication |
| D5 | **Capability boundaries uneven / P2** | [device capability declaration](../device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt) explicitly notes fs, Agent routing, bulk, etc. are not migrated; [scope RPC compatibility logic](../daemon/src/scope_list.ts) still goes through ADB when RPC is unavailable. The Agent/root selection in [file routing](../daemon/src/http/routes_runtime.ts) is yet another policy | Build an actual capability matrix declaring sources and reasons for unavailability; cannot promise USB/LAN have all capabilities equivalent, and even less can all failures be silently escalated / auto-retried |
| D6 | **Product behavior to converge / P2** | `refreshDevices` (`panel/src/store.ts`, removed since; historical path) may automatically select another device when the current device disappears from the list; the current async list and file components have target/request generation isolation, which is correct, but whether automatically switching targets matches user expectations still needs a product decision | Prefer keeping the "disconnected" selected context and explicitly prompting to reconnect, rather than quietly switching the analysis target; this was not changed this round and must not be conflated with auto-selection on first start |
| D7 | **Legacy code / docs / gates / P2–P3** | There are still two dirty worktrees. The entry index keeps unused imports of handlers that have moved away; FEATURE_STATUS's old version / date / count disagree with the current native-capture/3; the old network copy-naming assertion also failed before the change | Reconcile file by file / hunk by hunk then converge; do not merge whole repos, reset, or clear directories. Sync the "current capability truth table" with actual UI assertions, and do not lower semantic test standards |
| D8 | **Explicitly incomplete capability / P3, may not be added** | [FLOW_CAVEAT](../daemon/src/flow.ts) only has thread + time-window co-occurrence, not a content-hash proof; [MCP description](../daemon/src/mcp.ts) still mentions the old EVP capture path | Update descriptions and keep the limitation visible; following the user's "simple, better none than marginal" direction, first make capture / retrieval / export solid, and do not keep adding obscure Hooks just for a complete list |

### Old Code: What to Keep, What to Converge

- **Keep**: decoding and display of historical EVP / Native records. They are not Hooks still running; deleting them would make existing logs unreadable.
- **Keep**: device / APP / process scope, CAS/epoch, unknown is not retried, routing ownership and pointer ownership validation. Real security boundaries cannot be deleted for "simplification".
- **Should converge**: duplicate connection lifecycles, multiple sources for the same state, leftover imports in entries after migration, old descriptions, and assertions out of step with the current UI.
- **Do not auto-delete**: dirty worktrees, user archives, old event files, forwards with unconfirmed ownership; first produce diffs and a basis for recovery.

## 4. Worktree Check

The on-site snapshot this round is only for this review and must be rechecked later:

- `.tmp/daemon-main`: HEAD is a main ancestor = True, 6 uncommitted items.
  - `daemon/public/index.html`: working file differs from current main; cannot be considered merged.
  - `daemon/src/http/routes_runtime.ts`: working file differs from current main; cannot be considered merged.
  - `daemon/src/service.ts`: working file differs from current main; cannot be considered merged.
  - `panel/src/components/CapturePanel.vue`: working file differs from current main; cannot be considered merged.
  - `daemon/src/maps_view.ts`: working file is identical to current main (still need to check index / purpose; cannot delete directly).
  - `daemon/test/maps_view.test.ts`: working file is identical to current main (still need to check index / purpose; cannot delete directly).

- `.tmp/fix-copy-buttons`: HEAD is a main ancestor = True, 3 uncommitted items.
  - `panel/src/components/CapDetail.vue`: working file differs from current main; cannot be considered merged.
  - `panel/src/components/ExchangeDetail.vue`: working file differs from current main; cannot be considered merged.
  - `panel/src/style.css`: working file differs from current main; cannot be considered merged.

Nothing in these two worktrees was deleted, moved, or committed this round; the main directory being committable was not taken to mean the whole project is wrapped up.

## 5. Suggested Wrap-Up Order and Verification

1. **Connection fundamentals (done this round)**: single device / two devices, unplug non-current device, unplug current device, change transportId, reconnect same serial, full reset of ADB connection generation, overlapping roster updates, late close of old connections, unknown devices not auto-attached, conflicting scope rejected, probe failure on an online device / routing alias continues to reject.
2. **Data reliability (next priority)**: fix bounded recovery of old events; capture disconnect 30s/5min, peak / slow disk / insufficient space, recovery after Host exit. Verification looks at record ID continuity, loss intervals, and real on-disk data, not "the page has numbers". Tests write only to isolated directories and do not run cleanup on user data.
3. **Latency and state unification**: with the same sample at 10k / 100k / larger scale, measure first-entry visibility latency, scroll backfill paging P95, control command latency, memory / disk; decide the approach from measurements first. Device states are verified separately; do not show "Agent not started" as "phone offline".
4. **Finally converge old logic**: merge only clearly duplicated implementations, handle the two dirty worktrees and old assertions/descriptions one by one. Keep the current official-site theme and toolbar, and do not casually expand the UI scope.

**Verification boundary**: the 80 items are this round's related automation, not the whole product passing. Actual verification on the current phone covers only restoring the connection and reading its own sandbox; no physical plug/unplug was done on a second phone, no capture or lifecycle operations were done on other APPs, and it is not claimed that LAN-only, all algorithms, or all device models have been fully tested.
