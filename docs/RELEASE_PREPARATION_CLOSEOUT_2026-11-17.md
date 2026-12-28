# Release Preparation Closeout (2026-11-17)

Follow-up update: the all-module scan timeout has been localized and fixed, see [CAPTURE_SCAN_ACCEPTANCE_2026-11-17.md](CAPTURE_SCAN_ACCEPTANCE_2026-11-17.md). The text below retains status at the d0e2e47 phase closeout point and does not mean later candidates still fail.

Per user request, close out first and stop at a reviewable source commit. **Not ADH 1.0.0 formal release, nor all goals complete**.
P0–P5 integrated, CLI 0.2.0 released; formal Zygisk 15/15 is a measurement of the build specified in its doc.
The Agent was modified again this round, so that result cannot be inherited as the new candidate's full-chain acceptance.

## Implemented

- APK install no longer implicitly calls `refresh_agent_so`. Explicit deployment rejects daily phone, missing serial/build,
  unreadable module version, and module/Agent version mismatch; cross-version uses the companion bundle.
- v01/v02 actually package the specified-port Agent into the sandbox APK; custom ports do not overwrite the default 8761 build.
  Optional QBDI is also packaged when present; this does not mean its runtime gate passed.
- Runner's host mode does not discover devices or start services; full mode first checks device and service ownership.
  Stopping processes requires `ADH_VERIFY_OWNED_ROOT` evidence; each acceptance keeps an independent log.
- Historical stdin acceptance client reads the state version first through a test-only fetch adapter, then sends one intent.
  Does not retry conflict/timeout, does not refresh an explicit old version, does not add operator permissions; ordinary product processes are not intercepted.
- Missing fixture stays SKIP; explicit FAIL is still a failure even if exit 0 and later outputs SKIP.
  v102's scope-fixed Hook policy has been replaced by P5 Host plans, explicitly retired SKIP, cannot be recorded as PASS.
- GOT value matching only scans linker-loaded ELF GLOB_DAT/JUMP_SLOT relocation slots; verification failure no longer
  falls back to arbitrary data scanning. Candidate values are read page-safely and written with an atomic ownership check.
  This is protection against DEX/APK/file-tail-page SIGBUS; the all-module scan timeout is still unresolved.
- Preparing unified 1.0.0 source version and consistency check; not released, not default-upgraded.

## Measured and unverified

| Verification | Result and boundary |
| --- | --- |
| Host typecheck | Passed |
| Host full-suite recheck | 566/566, 0 skip; later added runner decision tests, targeted total 6/6 passed |
| Native GOT fixture | 9/9, cleanup passed; directly links production got.c/mem_read.c, added non-ELF file tail page anti-SIGBUS case, original eight ownership/RELRO items also passed |
| New Agent compile and sandbox load | v01 passed, 40/40 maps match; JNI self-load, not Zygisk path |
| New candidate all-module capture_start | FAIL: COMMAND_TIMEOUT, unknown retained; sandbox alive, not auto-replayed, not claimed cancelled |
| Android JVM | 73/73 during version preparation, 0 skip; does not replace a second physical device/ROM |
| Formal Zygisk extension | Historical specified build 15/15, see [P5_ZYGISK_EXTENDED_ACCEPTANCE.md](P5_ZYGISK_EXTENDED_ACCEPTANCE.md); not rerun after new GOT change |
| New candidate GOT hook/selftest RPC | Unverified; combined "restart sandbox and selftest" command rejected by automatic approval as `blocked by policy`, not executed; afterwards only resource cleanup |
| Source version, Shell syntax, diff whitespace checks | Passed; does not mean release gate passed |

First-round Host had one `device_lan_entrypoints` failure (missing operation result); targeted and full-suite rechecks both passed.
Cause not yet localized; original `host-tests.txt` retained, not interpreted as a definite CLI path issue.

Private evidence: aggregate workspace `.tmp/adh-got-closeout-20261117-02/`. Earlier full attempts retained in
`.tmp/adh-default-upgrade-backup-20261117/verification/full-gates*`: first three rounds aborted, fourth round runner was modified during execution,
ended in EOF, **no valid full summary**; do not fabricate full PASS counts.

## Still blocking release

| Item | Facts and next step |
| --- | --- |
| capture_start all-module scan | Original SIGBUS stack in GOT arbitrary file scanning; new candidate survives but still times out. Localize time cost and verify real hit in a new process, retain unknown history |
| Large DEX request | Sandbox classes.dex 9,604,000 B, base64 exceeds existing 8 MiB JSON limit; needs bounded per-route large-artifact handling covering both prepare requests and MCP |
| Regression scripts/fixtures | QBDI and native fixture missing; v117–119 some negative cases/combined constraints, v99 hardcoded captures directory, v19 settings and v35 panel assertions etc. still fail; distinguish old assertions from product defects, then fix and re-verify |
| Unknown tasks | v72 timeout, CLI unpack rejected due to UNKNOWN_EXECUTION etc. retain history; do not auto-confirm, clear, or replay unknown side effects |
| Default upgrade and release | Rebuild artifacts, complete default namespace upgrade/state retention/rollback, USB/LAN and formal cache full-chain acceptance, then release; currently not upgraded, not released |
| Other original tasks | Unload RPC after GOT ownership loss, actual overwriting writer, second real environment, Dewu dhw independent algorithm all incomplete, see [AI_FIRST_REMAINING.md](AI_FIRST_REMAINING.md) |

## Site and retained items

The old `install_apk_root` once incidentally wrote the candidate Agent into the formal module. After discovery it was restored from a verified backup;
comparing scope, host.endpoint, Agent, Zygisk, daemon.apk, module.prop six SHAs again, all equal the expanded-02 original baseline.
Cannot be written as "never modified the formal module". Default module/Manager still 0.8.0; did not start/stop Dewu or daily phone, did not restart phone.

Closeout stopped own 18088/18761 Host, 8762 TLS fixture, and com.adh.sandbox, removed own three reverse,
retained original 8088/8761 reverse; five related Host ports have no listeners, matching the default Host not running at the start of this round.
Test sandbox APK retained as isolated-port build; private Host operation logs/unknown records and rollback backups retained.

Candidate ZIPs older than the latest GOT modification have been moved into private backup `verification/unverified-artifacts/`,
with `.unverified` suffix; source dist keeps no old candidate package that could be mistakenly released.
Backups, captures, binaries do not enter Git or upload to Release.
