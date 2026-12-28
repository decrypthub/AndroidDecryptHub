# 2.0.0 local candidate: acceptance scope and delivery record

Date: 2026-11-28. The local candidate has completed verification within the scope defined in this document; the independent cold experience conclusion is **PASS_SCOPED**. This document distinguishes production-code fixtures, physical Android devices, independent browser experience, and untested boundaries; a pass on one path is not expanded into a whole-product guarantee. For the migration entry see [MIGRATION.md](MIGRATION.md); for the control and data contracts see [CONTROL.md](CONTROL.md) and [DATA.md](DATA.md) respectively.

## Observed results

| Layer | Actual evidence | Scope |
|---|---|---|
| Host | Final full runner **1070 pass / 0 fail / 0 skip**, TypeScript typecheck exit 0 | Includes Runtime native production fixtures, authentication/generation, control, unknown operations, independent data plane, real SQLite disk quota failure, and default reconnect not carrying old reverse/disconnect dialing |
| Panel | Final production source **228 pass / 0 fail / 0 skip**, Vite production build exit 0 | Device/connection identity, old history, settings, capture status, file failure recovery, and in-flight response isolation; tests do not replace actual browser experience |
| Android JVM | Existing candidate record 147 tests, 0 failures / 0 errors / 1 skipped | One `DeviceRootWatchScratchTest` skipped; not all 147 executed and passed, nor have all Android/SELinux branches been tested on hardware |
| Physical-device unified candidate | One PGP110, API 35, arm64; local SDK and desktop MCP/Python CLI read/write/renew/hand-back closed loop on the same Agent ELF | Phone-local SDK without desktop Host has actually been called; full phone AI/analysis UI is out of scope this time |
| Real capture | Existing unified deployment record simultaneously produced new crypto/system/file/net records; Java/TLS/system/file sources are all non-synthetic records | Only covers own `com.adh.sandbox`; not equal to support for all targets, protocols, algorithms, or ROMs |
| Lifecycle | Real capture on original connection → root side disconnect → independent page shows connection disconnected; reconnect on same device does not automatically switch selection or resume capture | Other online connections were not deleted; no other APP was started/stopped. Without an authoritative Runtime snapshot, status should show unconfirmed, not not-capturing |
| Data preservation | Among original SQLite **657127** rows, missing/changed **0**, `quick_check=ok`; SHA of 51 original backups totaling **6498926547 bytes** all match | Original JSONL prefix preserved; historical sources are not rewritten to the current connection. Total snapshot rows increase, with no fixed-value convention |

## Closeout fixes and counterexamples in this round

1. `store.appSessions`, `BoardCaptureControl.connectionLost`: a connection confirmed closed no longer borrows the old online Agent snapshot; old records are retained, and it does not silently switch to another connection on the same device. Device rows explicitly label connection/disconnected connection and short ID.
2. `FilesPanel.failDirectory/load/readSeq`: directory read failure falls back to the last successful path, explicitly indicating the failed request and the source of retained content; retry still requests the original failed path; an in-flight preview of the old directory cannot land in the directory after a successful switch.
3. `BoardCaptureControl.unconfirmed`: without an authoritative Runtime snapshot, show status unconfirmed and disable the toggle; connection online, saved configuration, and retained old receipt all do not mean capturing/stopped capturing.
4. `legacyCompatibility` branch of `reconnectDevice`: only a trusted explicit legacy option executes old reverse/Agent disconnect-dial; the default new protocol only reports Device channel success/failure. This patch was previously left in the review worktree and has now been carried into mainline.

Counterevidence with the same input: panel new 9 items original **2 pass / 7 fail, exit 1**, after fix **9/9, exit 0**, independent copy running original `ROLLBACK.sh --panel-recovery` restores **2/7, exit 1**, re-applying target **9/9**. Reconnect 12 items original **10/2, exit 1**, after fix **12/0**, same rollback entry's `--device-actions-recovery` mode restores **10/2**, after re-applying **12/0**. Both restore-file SHAs equal their respective original bytes.

Cumulative main rollback still verifies: when the authenticated Device channel is missing, the old version would issue ADB/`pidof`, while the new version explicitly returns `DEVICE_CAPABILITY_REQUIRED` with ADB call count 0; independent copy rollback reproduces old behavior, and after re-applying the target it again rejects bypass. Rollback never executes against the real Git worktree or directories without an ownership marker.

## Identity and recovery boundaries

- Host, panel, and Android payload are verified separately: Android bundle/actual ELF come from the unified build `8350548`; subsequent Host default-reconnect fix and panel status fix did not change that ELF, and the phone was not reflashed for these two items.
- This round's permission counterexample first observed `CONTROLLER_BUSY` and `OPERATOR_REQUIRED`, not treated as success. For the own Demo's expired, 0 in-flight, non-unknown control, recovery used only existing local operator authentication and explicit cleanup of both controller/resource versions, then handed Runtime/Host maintenance back; the success receipt is reused, and the executed recovery is not replayed.
- The original failed disconnect operation remains unknown; the new disconnect's succeeded does not overwrite, whitewash, or automatically replay the old operation. Authoritative read-only observation after reconnect is expired, in-flight 0, and the independent journal headSeq stays at 8339 for 2500ms; this only proves no new publication in that observation window and does not claim all historical increments were real-time captures.
- Final HTML must be byte-identical to current `daemon/public/index.html`; the Host process must also explicitly load current code after source updates, and disk file updates cannot masquerade as running version updates.

## Independent cold experience and untested boundaries

The independent acceptor did not inherit implementation context and used an actual browser to view real crypto/system/network details, Demo file previews, history search, settings, and the 390px page; the root side exclusively performed control/disconnect, and the acceptor only observed. File P2, disconnect selection, and the unknown-status label without an authoritative snapshot were all re-verified, F1/F2 are closed, and the final conclusion is PASS_SCOPED. Two tool timeouts for extra detail screenshots were truthfully retained; the corresponding details used successful semantic snapshot/byte assertions, and no screenshot was fabricated.

The root side then only refreshed the Host process so the missed default-reconnect fence was actually loaded: the phone/APP were not started/stopped, and the same device/boot/daemon were re-authenticated; the original Demo process, the same mapped ELF, and historical unknown were confirmed unchanged, and the server HTML exactly matches the cold-verified `60fa61d429a73acae8aca17cc396e42c71037dae1f7f1ebdc12cf8acef286515` (1467929 bytes). This section is root-side evidence and does not claim the independent acceptor re-executed it.

This round does not promise dual physical devices, arbitrary ROMs, all combinations of multi-process contention, long-term sustained stress, lossless infinite offline, or that all analysis/DEX/SO/trace operations were fully verified on a physical device. The independent cold experience did not itself perform control writes, real unpacking/dumping, install/flashing, deletion/clearing, or public release; physical-device/fixture results for underlying write capabilities are archived separately and are not repurposed as its browser test results.

This round is a local candidate delivery; mainline was not automatically pushed, no GitHub Release was published, and nothing was uploaded to PyPI.

## Evidence and reproduction

### Follow-up user feedback: sandbox one-click unpacking (2026-11-28)

Additional verification after the above closeout, not backfilled as executed by the original independent cold acceptor. Root reproduced in an actual browser the issue where `CONTROLLER_BUSY` was masked by the generic "no DEX" message; this time only panel calls and feedback were changed, without modifying the Runtime control fence or silently recovering/preempting old control.

The new version retains real errors and operation receipts, in-progress state, partial failure, and unknown; the explicit "restart this APP and unpack" requires confirmation and freezes device/connection/package, cancel does not dispatch, and unknown is not allowed to replay automatically. After restarting only the own sandbox, 4 DEX files were actually exported, then the normal button reused the online process and exported successfully; the phone or other APPs were not restarted. Browser download, ZIP CRC/manifest and per-DEX SHA, header signature/checksum were all verified. This is still export of loaded DEX; it does not claim automatic recovery of unloaded, extracted, or virtualized method bodies.

This time 10 targeted regressions, 238 full panel tests, and the build passed; independent copy rollback reproduced the original 9 failures, then re-application passed. The original 1070 Host records were not passed off as a rerun this time, and no separate new round of independent Agent cold review was added. See `<local-artifacts>/decoupling-closeout-20261128/unpack-feedback/REPORT.md` for additional evidence; the four roles still use the original paths below.

Cumulative local evidence: `<local-artifacts>/decoupling-closeout-20261128/`. The final same four roles are at `<local-artifacts>/overnight-20261127/analysis-view-transaction/`: `MODIFIED_FILE.tar`, `DIFF_FILE.patch`, `VERIFICATION.txt`, executable `ROLLBACK.sh`; the baseline tar is a supplementary dependency in the same directory, and the script cannot be moved alone. Final reopen/hash/patch-rebuild/rollback results are recorded in that evidence directory's `RESULT.json`; drifting process IDs or online connection IDs are not hardcoded in this document.

```powershell
# Run from the ADH main repo; prerequisites for native fixtures are configured per repo documentation.
Set-Location ./daemon
npm run typecheck
node test/run.mjs 'test/*.test.ts'
Set-Location ./panel
node --test 'test/*.test.mjs'
node node_modules/vite/bin/vite.js build
```
