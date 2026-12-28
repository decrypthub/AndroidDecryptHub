# Development, verification, and documentation maintenance

> Mandatory workflow, explicitly requested by the user on 2026-11-30. Entry: [Documentation index](../INDEX.md). Portable rules are in [AGENTS](../../AGENTS.md).

## 1. Read the index first each time; do not re-excavate

1. Repo rules / local memory index → `docs/INDEX.md` → the matching topic and layer MAP.
2. Use the files / literal symbols in `implementation/index.json` to inspect only implementation, tests, and latest progress relevant to the task.
3. If docs are insufficient: search in a targeted way and add an entry; do not first traverse the whole repo, dependencies, artifacts, or the entire `PROGRESS.md`.
4. Before acting, verify current Git and runtime state; historical snapshots of paths / versions / ports are not facts.
5. After the change, write back to the **original topic and the same index**; deliver implementation, tests, and documentation in the same commit. When there is no semantic change, say so; do not mechanically create meaningless doc diffs.

Reading code is not forbidden: docs narrow down where to look; code and actual execution evidence decide what is true. Fix contradictions in the same round instead of keeping a second long-lived "new plan" side by side.

## 2. What to update for which change

| Change | Must write back |
|---|---|
| Layer responsibility / module move / public symbol rename | `architecture.md`, the matching MAP, machine-index sources / symbols |
| Cross-layer call, state, permission, failure / recovery semantics | Connections / state / capture topics and matching test entries |
| New feature / unimplemented requirement | `REQUIREMENTS.md`; index status marks gap / current; do not mark acceptance as passed in advance |
| New command / test / packaging or release entry | This page, `tools/MAP.md`, matching delivery notes |
| Verification / release boundary change | Latest entry in `PROGRESS.md`, current summary in `FEATURE_STATUS.md`, matching Release notes |
| Session lessons | Local `MEMORY.md` / module memory; append only reusable, evidence-backed conclusions; do not copy credentials |

One fact has one maintained home; link to it elsewhere. Historical reports do not rewrite what they found at the time; mark them historical at the entry point and link to the replacement.
For the first-contact pure-LAN requirement see the [connections topic](CONNECTIONS.md): the main repo implements it, while formal release is marked separately; do not replace that acceptance goal with "paired wireless worked".

## 3. Shortest checks (run from the repository root)

```bash
node tools/check_docs_index.mjs
node --test tools/test_docs_index.mjs
node tools/verify_pick.mjs
```

The first two only read local files / temp fixtures; they do not access the network, ADB, Host, or user data; CI runs them before installing dependencies.
They validate JSON schema, entry IDs, existence of documents / code / tests, literal symbols, current entry-point links, and in-site links / heading anchors.
Negative cases cover missing paths, duplicate IDs, escapes / symlinks, wrong symbols / anchors, and historical masquerading as current; **they do not prove that code semantics match what the documentation promises**.
`verify_pick` only recommends by default and does not execute; it does not run everything just because there is no targeted rule.

### Choose verification by impact; do not run everything by default

| Change this time | Matching verification | Do not run along with it |
|---|---|---|
| Pure docs / rules / memory | Docs index check and the 19 existing negative cases; check that rules do not conflict with each other | Panel build, full Host, device install / restart |
| Executable navigation / test tooling | Docs index, that tool and its negative cases; add a type check when TS is involved | Unrelated business suites, full physical-device run |
| Local call surface / copy | Affected module build / related tests, actual CLI / API / MCP return; keep recovery evidence for this diff | Unrelated communication / authorization refactors, full flash / release |
| Host / Device / Agent behavior | Matching unit / interop and old-state negative cases; confirm the actual user entry; keep original data read-only or do controlled verification on an authorized target | Feature expansion unrelated to this change |
| Release / broad protocol or core execution changes | Full suite per the relevant release contract, deployment, and necessary physical-device acceptance | Expanding the release scope without a request |

Define "what counts as done this time" first, then choose the minimal sufficient verification. Reuse existing reliable results; on failure first distinguish product, assertion, and environment, and do not blindly rerun. Rollback preserves the same baseline and original evidence; do not build a brand-new full-project delivery project for one line of copy.
For targeted TS tests run `node test/run.mjs test/NAME.test.ts` from `daemon/`; the launcher isolates the data root — **do not import modules directly and reuse the operator's data directory**.
External prerequisites such as a missing device / tool must be an explicit SKIP; product assertion failures remain FAIL; do not fake green lights.

### Cross-layer fixture convergence (2026-12-11)

- Before Host interoperability tests, regenerate the **current** Device JVM classpath with
  `cd device && ./gradlew :daemon:writeDeviceRpcFixtureClasspath` (Windows: `gradlew.bat`).
  Stale fixture classes are not evidence about the current Device source.
- Native fixtures compile shipping translation units. Their relocation adapters must model
  `adh_got_unique_slot` and `adh_capture_got_replace_prepared` with ambiguity rejection and
  expected-value CAS; Java stop uses a real fixture install mutex, not a no-op lock.
- The unavailable-JNI adapter exhausts the unchanged worker retry count without loader-backoff
  sleeps. Real lease-expiry delays and publication barriers remain in the C fixture. These tests
  do not validate ART/LSPlant installation or retry timing on Android.
- `verify_runner.test.ts` checks failure-over-skip precedence using the unmodified runner and
  one available synthetic script. This avoids unrelated shell-process fan-out without dropping
  the nonzero exit, exact failure count, or no-ADB/no-bootstrap assertions.

## 4. Physical-device and release boundaries

- Docs, index, and pure Host unit tests do not flash modules, restart the phone, or restart the shared 8088; do not replace selected tests with full `verify_all.sh`.
- Real capability changes go through fixtures first, then our own `com.adh.sandbox`; when a global module must be updated, verify the actual payload, and record simulated-injection and Zygisk results separately.
- Protect existing pairing identities, scope, original data, manual pauses, and unknown results; do not implicitly recover / claim / replay.
- For upgrades / releases see the [v3.6.0 notes](../RELEASE_3.6.0.md), [version check](../../tools/check_release_versions.mjs), and [Host packaging](../../tools/build_host_release.mjs). The current LAN connection boundaries are in the [connections topic](CONNECTIONS.md). `build_host_release.mjs --candidate` marks a local candidate in the README and manifest and does not publish a remote `update.json` / latest release. KernelSU / Magisk update the phone module while the Host is delivered separately; having a manifest is not the same as completing an online install and reboot on a real device.
- For an isolated Host use a separate port and data root, and verify process ownership; do not reuse production data as a test fixture.
- Windows shell scripts explicitly use Git Bash: `C:\Program Files\Git\bin\bash.exe`; do not accidentally use the WSL bash on PATH.

## 5. Single state and stopping condition

- The latest relevant `PROGRESS.md` entry is the handoff entry point; do not create a parallel status store. Describe verified / unverified / not-applicable across the four dimensions **code / local run / test device / formal Release**, with actual evidence; verify versions / paths before use.
- When starting, lock down one-sentence goal, modification boundary, and acceptance event. During the work handle only issues that block this result; put other suggestions into the existing review, do not implement them automatically.
- Stop once the actual entry-point acceptance is met and the relevant docs and commit are complete. Do not claim the whole project is complete because one item is complete, and do not delay the current delivery for unrequested optimizations.
- Memory stores only stable decisions, entry points, and lessons; when historical TODOs are completed, explicitly mark them "superseded / done". Do not turn old deployment snapshots, old permission models, or retired implementations back into new tasks.

## 6. Delivery self-check

- Can the index let the next Agent find this change's files, symbols, and tests without searching the whole repo?
- Does the documentation separate "implemented / to-do / fixture-only verification / physical-device passed"?
- Are the modified, original, and independent rollback copies verified with the same input, and are restored bytes checked? Was original data left untouched?
- Are rules, index, implementation, and tests in the same commit? Were local extra rules / memory entry points updated too?
- Are failed or unexecuted items explicitly left visible, rather than covered up with "wrap-up complete"?
