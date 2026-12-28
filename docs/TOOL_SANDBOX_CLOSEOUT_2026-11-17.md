# Tool Sandbox Closeout (2026-11-17)

Per the user's latest scope, only improve ADH; do not analyze third-party Apps, do not continue dhw. Code is verified in the independent
`release/adh-ai-first-1.0.0` worktree; the phone uses only the authorized `aa165071`
and own `com.adh.sandbox` / short-lived native fixture. Host uses independent data, capture directories, and
18088/18761; did not run acceptance scripts defaulting to third-party Apps.

## Fixes and measurement

| Path | Change and actual result |
| --- | --- |
| `agent/src/trace/qbdi_trace.c` | Original in-Hook replay directly used the hit SP; guest local stack writes corrupted the real Hook return frame, sandbox measured SIGBUS; now always uses a 256 KiB private stack, copies at most 128 KiB−64 bytes above the known SP, relocates FP by range, unaligned SP/FP crossing the snapshot rejected before execution. Output explicitly includes `stack.mode/copied/truncated`, `execution:replay` and `contextComplete:false` |
| Same, write watch | Stack watch range mapped to private stack, event address translated to logical source address, `addressSpace:replay-stack` explicitly belongs to replay; heap watch remains `target`. Cross-snapshot boundary rejected, replay writes not described as real stack writes |
| Native production tracer fixture | 4/4: real source stack guard word unchanged, private stack write watch address/value correct, unaligned SP rejected, FP out of bounds rejected; temp binary/QBDI directory cleanup confirmed. `verify_v133_qbdi_stack.sh` rerunnable, daily phone rejects before setup |
| v117/v118/v119 | Real Agent RPC all PASS: sites and inline trampoline tracing, no trace after disable, call still 30; negative offset and absolute window exact bytes; heap write watch exact address/instruction/value, absolute watch, no old watch after removal. Fixed negative-case helper wrongly discarding expected rejection, and explicit drain, not relying on P5's canceled hello auto-arm |
| v51 | QBDI argument on-device PASS: illegal integer rejected, `adh_add_target(20,22)` returns 84, actual instructions present; no-arg fixture returns 30 |
| v22 | Explicit `capture_start`, 19/19 installed; 20,000 AES stress test PASS. Final sample `seq=20007, emitted=899, backlog=0, dropped=19108`, all three strictly equal; `agentResidual/agentLost/daemonLost=0`. Java separately reports `jdropped=19333`, honestly `complete:false`, not claiming no loss. End stop/drain confirmed |
| `operation_registry.ts` | Old `/api/data/clear` and maintenance both belong to global Host settings maintenance; continues through version and control gates, no longer misrouted as target session; has corresponding resource assertion |
| v19/v99 | Isolated Host config modify/persist/import/reject/restore by own field passed; after restart old artifacts without provenance and with sidecar provenance both pass, provenance mismatch/loss/dangling path all 0. Rejects Host without attribution, does not clear old unknown history |
| Human panel / v35 | Current-app summary adds back offline session toggle, hidden count and PID/session list. v35 PASS; ego-browser injects page-locally synthesized online/offline sessions, measured default hidden, checked shown, unchecked hidden, and viewed screenshot to confirm layout; did not write synthetic sessions to Host |
| Test isolation | Full-suite failure once exposed PID reuse causing old test device ledger to be loaded again; launcher adds per-round UUID, keeps per-process independent directory, path resolution remains a pure function. LAN cases select authorization by explicit deviceId, forbidden to depend on first list item |

Latest sandbox Agent SHA256:
`5fec733594fded8f3583f3180be52fc43a7f0bcbc573feef5346a276231a6b55`.
Latest `npm run typecheck` passed; after specifying companion CLI source, `npm test` **574/574, 0 fail, 0 skip**.
Earlier failure logs retained; green was not obtained by deleting old ledgers or clearing unknown.

## Rerun entry points and boundaries

The native independent path needs no Host, APK, scope, or reverse: first `bash tools/build_qbdi_stack_fixture.sh`,
then explicitly set the test serial and run `bash tools/verify_v133_qbdi_stack.sh`. Node validator requires a new output directory,
cleans only own UUID-named two files and empty directory.

Old stdin acceptance on isolated Host requires the version observation adapter in `tools/lib/verify_fetch.mjs`; it reads version only for new intents,
does not relax product authentication, does not retry conflict or unknown. Host unit tests run through `daemon/test/run.mjs`,
companion CLI uses `ADH_CLI_SOURCE` pointing to 0.2.0 source.

Private raw evidence is in workspace `.tmp/adh-gate-focused-20261117-01/`; includes first-round tombstone,
post-fix gate logs, Host full-suite failure/success logs and synthetic session screenshots; binaries/captures/runtime ledgers not committed.

The private stack is not a complete process snapshot: other registers/in-stack pointers may still point to the real heap or caller memory, FPR/flags context
is still incomplete; in-Hook tracing still replays once then executes the real call, so side-effecting functions cannot therefore be considered safe double execution.
This round did not verify arbitrary functions, all stack-pointer aliasing/deep recursion, other ROMs/Roots,
nor rerun the latest Agent's formal companion/post-specialize full chain. Historical Zygisk 15/15 belongs only to its original build.

This round's targeted closeout passing does not equal release gate all green. Full old gates, v72's originally undetermined-cause issue,
latest build formal Zygisk recheck, 1.0.0 formal packaging/release/default upgrade are still tracked separately; source version cannot be treated as released version.

At wrap-up only stopped the isolated Host/TLS fixture and Sandbox belonging to this worktree, removed this round's 18088/18761/8762
reverse; original 8088/8761 reverse retained. After actual cleanup, default and isolated ports have no listeners, Sandbox stopped,
original scope/endpoint/Agent/Zygisk/daemon.apk/module.prop six-file SHA identical to original baseline.
Test APK and private evidence retained; did not clear historical captures or unknown.
