# Phase 1 acceptance: M0 + M1 + M1E

Date: 2026-11-28. Code candidate 5f0f424 (including Device strict UTF-8 patch 17d3ee8); read-only protocol and narrow event mirror, not the end of the full refactor.

## Completed

- Goals, interface contracts, milestones, responsibilities, SDK/CLI calls, and acceptance commands are on disk.
- Agent opt-in root-only local UDS; ordinary reads are ping/maps/read/list_dir/read_file, and the same DeviceOperations is used by the trusted local SDK and desktop Host/CLI.
- Dedicated agent.events.read provides a 16-slot independent producer mirror of at most 8 entries per page; the two actual production sources are native capture_keyed and Java-rich respectively. Reads do not POP or release, and do not modify the old queue/sender. Sequence numbers are uint64 strings; coverage and busy drops are truthfully reported in gaps.
- Full device/boot/package/PID/UID/starttime/Agent instance and socket peer proof; permissions, operation version, and the unknown-write fence are retained. No new Hook/trace writes are opened, and there is no phone MCP.

## Actual pass signals

| Scope | Observed result | Boundary |
|---|---|---|
| 7 targeted Node/Native files in main repo | 62 pass, 0 fail, 0 skip; typecheck exit 0 | Not a full-repo/full-device regression |
| Main repo Kotlin JVM | core 35 + daemon 51 = 86 items, 0 failures/errors/skips | Synthetic events in JVM Agent endpoints are not treated as physical device |
| Android and NDK | Explicit fixture and default Android build exit 0; Agent ON/OFF full NDK build exit 0 | Default APK has no two test launchers; OFF has no mirror storage and public exports unchanged |
| Independent cold verification | FIFO, long-path JSON, subprocess identity, Unicode/MUTF8/invalid frames, and handshake handoff without sleep all re-verified pass | Original failures and counterevidence retained; not replaced by implementer self-assessment |
| Single physical Android device | Phone-local SDK ran 3 consecutive independent sessions with no desktop Host dependency, then two MCP consumers and the original Python CLI read the same target/seq/payload; 26 actual checks passed | Only the one currently online phone; physical-device event source is an own GOT fixture, and Java-rich is verified by a real production C link fixture |

The real event source is not a test export: the existing EarlyPlanWire.encode binds the own P5 package UID, final packaged SO SHA, and a short TTL; the only step installs a getpid GOT watchpoint in libp5target.so. In the fresh process earlyApply=1 and probe returns the actual PID; the NATIVE_HOOK record's hookId=1 corresponds to that single step. The original payload only has hookId/registers etc.; it does not fabricate that a symbol name literally appears in it.

The same event is first visible in the phone-only SDK, then read by the desktop CLI. The actual mapped ELF SHA256 is 5c7e8fc79020e4021af53910c7b39bc08b6011e251aa0efa46d7c08c2a52f89d, matching the ELF inside the APK, not the raw CMake SO before Gradle strip.

Actual requests also covered file bytes, directories, and the target memory ELF header; wrong PID/UID/starttime/instance and dangerous pseudo-reads on the new channel were all explicitly rejected; a future cursor made the original CLI exit 1 and return FUTURE_CURSOR. Capability calls after connection added no ADB commands or relay, and there was no replay.

## Cold verification findings and fixes

1. FIFO could hold the old dispatcher lock: local files are checked by fixed inode/type/local filesystem, limited to 256KiB/256 entries, and use a cooperative budget; file handlers without shared state do not hold the old global command lock. The boundary that syscalls cannot be hard preempted is explicitly retained.
2. Long-path JSON capacity insufficient: allocate and check by actual escaped length; after the fix the original input and quoted/Chinese paths parse as real JSON successfully.
3. g_package cannot impersonate process: bind to real cmdline, accept a legal nice_name, and reject wrong suffix/truncation.
4. Java truncating Unicode at byte boundaries, and Decoder replacement falsely reporting success: production text is preserved by code point, MUTF8 emoji/NUL are transcoded correctly; truncation and invalid encoding have explicit fields. Device strict REPORT rejects bad UTF-8, without repair/replay.
5. Handoff race on immediate reconnect after local close: the single execution connection uses a monotonic condition variable to wait up to 250ms for real teardown, and still rejects an unfinished old connection in a bounded way; there is no fixed Device sleep or command replay.

## Site and cleanup

8088 was not restarted; the original Demo PID/boot/scope/reverse were the same before and after, original generated panel bytes were unchanged, and original data was not cleaned. The test only updated com.adh.p5sandbox, confirmed not to exist previously in this round; it was uninstalled after acceptance, and the isolated UDS was confirmed gone. Candidate production DeviceDaemon/module was not installed, the phone was not restarted, and no other apps were touched.

The private execution ledger is at ADH/_live/decoupling-20261128/, containing PHYSICAL.json, PHYSICAL-HOST.json, CLEANUP.json, BUILD-BOUNDARIES.json, two rounds of independent cold verification reports, and literal stdout/stderr/exit status for the commands. Source transactions follow the original four roles, appended with this phase's baseline, patch, live-run rollback, and rebuild verification; APK, SO, captures, credentials, or local ledger are not committed.

## Not yet migrated

- M2: real controller lease, old Host write fence, Hook/trace operation ownership, and unknown-state handling.
- M3: full bulk/persistent event channel, reconnection recovery, backpressure, and existing large-log replay issues. The 16-slot mirror is not a lossless history store and does not claim hard real-time.
- M4: item-by-item migration of existing features, convergence of old logic and dirty worktrees, simplification of the Manager's current product connection/authorization entry points; future ordinary phone UI/AI still needs an authenticated broker and is not developed in this round.
- The existing capture_origin_native.test.ts still extracts source from a symmetric key/IV join comment that no longer exists: the same command exits 1 at baseline 1e133d0 and at this candidate. That old gate needs separate reconciliation; acceptance criteria were not changed unilaterally; this report does not claim repo-wide CI is green.
- Version compatibility is new Host -> old Device; old Host rejects the new Device method table, so upgrades must be Host first / Device after. CLI has no source changes this round; the old Agent TCP channel is retained.

This phase is OFF by default and enabled explicitly under control; it is not a full production release, nor is "all Hooks decoupled."
