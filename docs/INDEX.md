# ADH Documentation Library: Start Here

> Current navigation, checked 2026-12-29. **Read this page first, then read only the relevant topic and code for the task; update that same topic when done.**
> This page describes main and may be ahead of a formal Release; release scope is marked separately in each topic. This page is the documentation entry point, not another roadmap. Requirements, implementation, and acceptance are labeled separately; plans or old pass counts are not current capability.

## 1. Pick the task first; do not search the whole repository

| What you want to do | Read first | Then locate code / checks |
|---|---|---|
| Understand the architecture, decide which layer to change | [As-built architecture](architecture.md) | [Agent MAP](../agent/src/MAP.md) · [Host MAP](../daemon/src/MAP.md) · [Device MAP](../device/MAP.md) |
| USB / LAN, direct connection, phone Connections page, CLI addresses | [Connections and pure-LAN direct connect](implementation/CONNECTIONS.md) | `Devices.connectLan`, `DeviceNetwork`, `ConnectionScreen`; `device_lan*.test.ts` |
| Capture state, control locks, renewal, unknown, ledger | [State and operation chain](implementation/STATE_AND_OPERATIONS.md) | `CaptureObserver`, `CaptureControls.status`, `executeManaged`, `TOOL_POLICIES`, `inspectSessionControlHealth` |
| SHA / HMAC / AES input chain, hook installation, capture details | [Capture and Host/API projection](implementation/CAPTURE_AND_UI.md) | `CryptoInputCapture` → `AdhJavaHookBridge` → Host → shared → MCP/CLI/API |
| Unpacking / SO / maps, querying results | [Capture and Host/API projection](implementation/CAPTURE_AND_UI.md) | `runUnpackBundle`, `reconstructSo`, `queryMaps`, MCP/CLI/API |
| Other capabilities: Java / native hooks, trace, DEX, files | [As-built architecture](architecture.md) + the matching MAP | [Agent](../agent/src/MAP.md) · [Host](../daemon/src/MAP.md); do not re-excavate the whole repo |
| Change Manager, Binder, injection and module delivery | [Device MAP](../device/MAP.md) · [Injector MAP](../injector/MAP.md) | [Capability contract](capability-platform/CONTRACT.md); verify Manager and Daemon as a pair |
| Change the `adh` CLI / stdio MCP gateway and desktop component packaging | [CLI README](../cli/README.md) · [CLI AGENTS](../cli/AGENTS.md) | `cli/src/adh/`, `cli/scripts/build_component.py`; `pytest` in `cli/` |
| Choose tests, package a release, hand off, update docs | [Development and documentation maintenance](implementation/DEVELOPMENT.md) | [Tools MAP](../tools/MAP.md) · [v3.7.0 release notes](RELEASE_3.7.0.md) |

The exact **topic → file → literal symbol → test** mapping is in the [machine-checkable index](implementation/index.json).
It only locates entry points; it does not scan dependencies, data, build directories. If you cannot find an entry point for a task, add a small entry first, then look at the code directly.

Architecture review and over-design judgment: [2026-11-30 review](ARCHITECTURE_REVIEW_2026-11-30.md).

## 2. Which document answers which question

| Document | Authoritative scope | How to use it |
|---|---|---|
| [REQUIREMENTS](REQUIREMENTS.md) | What we intend to build, including unimplemented requirements | A specification is not proof of implementation; see the top of the file for the first-contact pure-LAN requirement |
| [architecture](architecture.md) + the five layer MAPs | How the code is currently layered and where the entry points are | Check against current source; do not bring back the old Agent TCP / reverse business channel |
| [implementation/](implementation/DEVELOPMENT.md) | Real cross-layer call chains, boundaries, targeted verification | Added this round; keep it in sync whenever these chains are involved |
| [Wire protocol](../proto/PROTOCOL.md) / [migration table](capability-platform/MIGRATION.md) | Current transport and capability ownership | Verify actual capabilities against `DeviceRpc` / `device_protocol.ts`, `DeviceOperations.capabilities()` and the Agent dispatch table; the M1 `CONTRACT.md` is a historical freeze, not a current read-only restriction |
| [PROGRESS](PROGRESS.md) | Dated done/not-done entries and evidence | **Read only the latest relevant entries**, do not load this historical ledger in full |
| [FEATURE_STATUS](FEATURE_STATUS.md) | Release scope and historical acceptance classification | The top is a summary; pass counts from old dates do not represent the current running instance |
| [DEVELOPMENT_PLAN](DEVELOPMENT_PLAN.md) | Roadmap and historical planning | Do not treat planned steps as existing implementation or automatically revived TODOs |
| [HANDOVER](HANDOVER.md), P0–P5, `docs/archive/` | Historical design, failure lessons, past acceptance | Not default entry points; re-check phone/port/version/gaps before use; do not operate from old snapshots |

## 3. Known gaps: do not hide them with documentation

- **Current version is v3.7.0 (Agent-First)**: provides 100 Host MCP tools + 9 PC-side VMP tools from the standalone shared package `decrypthub-vmp-core`; adds million-scale QBDI binary paged tracing (`compact`/`edge` + `format:"bin"` 4096 records/page + 60s long-trace budget forwarding), Register-VM / Stack-VM symbolic devirtualization and TraceDB export/merge, thread-pool `observationControlsVersion=2` filtering + shared `libQBDI.so` / 8-VM pool ceiling, Android 15 `jni_hook` function-table atomic replacement + ARM64 PAC `XPACLRI` + 16B VMP patch guard, declarative `TOOL_POLICIES` single source of truth, and four-layer pre-release audit hardening; paired with in-repo `cli/` (`android-decrypt-hub 0.10.0`); see the [v3.7.0 notes](RELEASE_3.7.0.md) for release and upgrade instructions.
- Phone pure-LAN direct connect is off by default; once enabled it accepts IP + port only, with no pairing code, computer approval, USB, or ADB; see the [connections topic](implementation/CONNECTIONS.md) for the full path and risk boundary.
- Passing our own sandbox does not mean every App, ROM, or JCA Provider passes; simulated injection is not the same as real Zygisk injection.
- Historical cache, current state, and a particular write result are separate; unknown operations are not replayed, and matching state is not used to reclassify them as success.

## 4. Shortest work loop

1. `AGENTS.md` → this page → the matching topic / MAP; read only the necessary memory and latest relevant progress.
2. Use the files and symbols in the index to locate the code, check current Git, running version, and existing work; then modify.
3. Run the targeted checks that match; record PASS / FAIL / SKIP and the preconditions; do not run a full scan, flash the phone, or restart the Host for a small change.
4. Update the topic, index relations, and the relevant MAP / progress in **the same commit**; state what was implemented, what was not, and the verification scope.
5. Run before committing: `node tools/check_docs_index.mjs` and `node --test tools/test_docs_index.mjs`.

Link and symbol checks prevent dangling references; **they cannot prove that document semantics stay correct, and they cannot replace functional acceptance**.
