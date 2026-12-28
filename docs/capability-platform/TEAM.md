# Team responsibilities and task traceability

## 2026-11-28 final handover closeout

- root: took over the original checkpoint, first protecting six uncommitted documents in the main directory; merged the two source/test files of `21aa084` missed in the review worktree, completing real baseline, modification, independent copy rollback, and re-application. Subsequent three UI state-consistency fixes each did a copy counterexample first, then entered mainline.
- Independent cold acceptance `cold_acceptance_resume`: did not inherit implementation conversation, performed actual browser initial verification and post-fix re-verification; F1 file failure attribution, real disconnect/reconnect selection, and F2 unknown state without authoritative snapshot were all re-verified, conclusion **PASS_SCOPED**. Untested boundaries and tool errors are retained separately; root-side physical-device reads were not passed off as its own execution.
- root: final Host 1070 and panel 228 items passed; the same four roles were cumulatively updated. The remaining four worktrees were compared item by item on source/committed origins, then retired after preserving ZIP, Git bundle/ref, 3 dirty bytes, and actual restore verification; cumulatively 14 worktrees of completed tasks have been retired, and currently only the main worktree remains. Restore snapshots are not parallel products and do not replay old implementations.
- The final Host was reloaded from current code; the original device/boot/original Demo process are unchanged; final HTML has the same SHA as independent cold acceptance, and the actually mapped ELF matches the unified Android bundle. This round is a local delivery, with no silent push or public release.

The M1 team division below is a historical record; final scope is governed by FINAL_ACCEPTANCE.md.

The current M2-M4 team and closeout authorization are in CLOSEOUT.md; the original M1 division and "do not clean worktrees yet" on this page are Phase 1 records, not stopping conditions for this round. Final retirement can only happen after source has been carried over and dirty bytes/Git history and evidence have been completely backed up and verified; direct clearing is not allowed.

On 2026-11-28 the user explicitly authorized the subagent team, isolated development, and putting documents on disk. Leads are traceable Agent roles; human developers are not fabricated.

| Lead | Task/scoped area | Isolated branch | Status |
|---|---|---|---|
| root | Architecture adjudication, contract/plan, mainline integration, security review, isolated deployment and real acceptance, progress and rollback evidence | main | In progress |
| /root/capability_runtime | agent/, CMake, new runtime_local_native production fixtures; unified dispatcher, local entry | feat/adh-runtime-core-20261128 | M1 + M1E completed |
| /root/capability_device | device/core, device/daemon and tests; shared local/remote capability service, SDK and verification | feat/adh-device-capabilities-20261128 | M1 + M1E completed |
| /root/capability_host | daemon/src, related daemon/test (excluding runtime_local_native); MCP/CLI protocol access | feat/adh-host-capabilities-20261128 | M1 + M1E completed |
| Two rounds of independent cold-review Agent | Given only contract/consumer entry points, no inherited implementation context; tries calls and reports issues | Read-only review of integration candidate | Executed and closed |

## Work rules

- The three worktrees were all created from 1e133d0, with empty git status --porcelain at start; dependency node_modules is only shared from the same repo installation, source is not shared for writing. Original generated-page changes in the root main directory are preserved.
- Worktrees are in the aggregate workspace `<isolated-worktree>/adh-{runtime-core,device-capabilities,host-capabilities}-20261128`; the two existing dirty `.tmp` worktrees are not products of this team and must not be cleaned.
- Each lead reports git status before and after commits; only changes their own file scope. Cross-layer contracts are first messaged to root, and implemented only after all three parties synchronously freeze them.
- Do not deploy to the phone, do not touch 8088, and do not run ADB/full device scripts; only root performs real deployment, after checking ownership and authorization first.
- Delivery must include commit SHA, files, actual commands, literal stdout/stderr/exit status, verified and unfinished items. Tests missing prerequisites must explicitly skip/block; do not fabricate a pass.
- root integration must review code/negative controls/compatibility; a subagent's "completed" cannot directly replace acceptance; cold review is independent of the implementer.

## Decision records

- D01: MCP is only on the desktop side; CLI is the unified entry, Host is the shared resident core, and TS orchestration is not migrated/copied to Python.
- D02: Future phone UI/AI can also use the same platform, but these products are not developed currently.
- D03: Source inspection found capture_start/stop changes the sender and drain POPs, and existing Hook slot ownership does not distinguish callers; M1 is read-only, M2 must have an Agent-level owner.
- D04: compat_probe actively dlopens, so all three parties synchronously remove it from the read-only set without changing old PC semantics.
- D05: Even with a different port, the standard index may scan devices/modify reverse; "changing port" cannot be treated as real isolation. Acceptance needs an isolated entry that does not start these side effects.

Commit and acceptance records: the table below and ACCEPTANCE.md; all code enters the main repo in independent commits.

- D06: Independent cold review actually reproduced FIFO lock holding and long-path JSON truncation; fixed file channel type/local FS/bounded reads and JSON capacity, and removed four complex reads from the new channel (five ops). Old PC engines are not deleted, and socket timeout is not claimed as hard cancellation.
- D07: Local hello binds process from real cmdline; explicit package/nice_name are only delivery parameters to be verified and do not override process facts.

- D08: Only the Device wrapper of agent.events.read honestly surfaces ok/code of Native business failure while retaining the full response; Host only passes through explicit code and does not speculate on execution results. Return values of the old five ops are not mixed/changed.
- D09: Current compatibility direction is new Host → old Device; old Host strict method-table validation cannot connect to new Device, so upgrade order is Host first / Device later. CLI unchanged, old Agent TCP retained independently; do not claim arbitrary-version bidirectional compatibility.
- D10: Phase 1 event capability uses EVENTS.md's independent 16-slot producer mirror, 8-item bounded page, and stateless cursor, opens no writes, and does not steal shared POP. M2 control and M3 full bulk/persistent channel are not closed because of this.


## Delivered traceability (original branch → main repo integration)

| Lead | Original commits | Main-repo commits | Actual responsibility |
|---|---|---|---|
| capability_runtime | be082dd / 2fdd2e2 / b924ef2 / 8a8a612 / 8571a44 | 82a808c / b4fd770 / efe7618 / adf49d4 / 5f0f424 | dispatcher, UDS, file safety, real process, mirror, Unicode and handshake handoff |
| capability_device | 6772524 / 1f1a632 / 4de516f / 18a3b52 / 98e582a | d7ef26d / f9ed9dd / 226398d / 115a69f / 17d3ee8 | SDK/authentication, scope/proc/peer, protocol/paging, fixture, strict UTF-8 |
| capability_host | 6a26121 / 2f1d188 | 7862d0a / 488d3db | devices unified entry, target/cursor validation, original CLI, error pass-through, compatibility direction |
| root | first plan 67e46c9, then integration and closeout commits | main | contract adjudication, before/after baseline, review, real single-device SDK/CLI, data protection, rollback and documentation |
| platform_cold_acceptance | No implementation commits | Independent read-only report | FIFO/long path/process identity and executable documentation re-verification |
| platform_events_cold | No implementation commits | Independent read-only report | Self-built consumer, 54 pages/145 bad pages, Unicode8 scenarios, cross-layer and physical ledger review |

- D11: Invalid UTF-8 must not be treated as success after Decoder replacement; source side preserves by code point, JNI MUTF8 transcodes correctly and reports truncation/invalid fields; Device adds a strict frame defense again.
- D12: Single local execution connection retained; consecutive-call handshake only briefly waits for real old serve teardown (250ms), not adding fixed sleep, expanding concurrent execution, or replay.
