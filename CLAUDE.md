# CLAUDE.md

Guidance for Claude working in this repo. Keep this file short. Only rules that are **not inferable from the code**.

## What this is

**ADH (Android DecryptHub)** — a general-purpose **Android runtime reverse-analysis** tool. **IDH** is the iOS counterpart ([IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub)); do not use IDH as this project's product name. Injects a native agent into a target app, observes/dumps/hooks/traces at runtime, controlled through MCP, the `adh` CLI, and explicit HTTP APIs. Targets are frequently **evasive** (anti-debug, root/signature detection, code obfuscation, encrypted traffic) — the design assumes hostile runtimes.

## Source of truth (read before changing scope)

- **`docs/INDEX.md` — the single entry point for handoff, finding implementations, and changing code.** Pick the topic first, then use `docs/implementation/index.json` to locate files, literal symbols, and targeted tests; do not scan the whole repo first or load historical progress in full.
- `docs/architecture.md` + each layer's `MAP.md` — current layering and source ownership; `docs/implementation/` — cross-layer call chains for connections, state/operations, and capture/UI.
- `docs/REQUIREMENTS.md` — what we build; requirements / unimplemented items are not proof of implementation. First-contact pure LAN must not require USB/ADB; see the connections topic for implementation, release, and acceptance boundaries, and do not present candidate implementations as already released.
- `docs/implementation/DEVELOPMENT.md` — the **mandatory docs-first / close-the-loop workflow**. When implementation, interfaces, state, symbols, or test entry points change, update the original topic / MAP / index in the same commit; if there is no semantic change, state why.
- `docs/PROGRESS.md` — read only the latest relevant entries for results and remaining steps; do not automatically turn old TODOs back into tasks.
- `docs/FEATURE_STATUS.md` + the matching Release notes — release scope and verification boundaries; check before releasing or making external commitments.
- `docs/DEVELOPMENT_PLAN.md` — roadmap / historical planning; `docs/HANDOVER.md`, P0–P5, `docs/archive/` — historical design and lessons, not default entry points; verify field parameters before use.
- `docs/CASE_STUDIES.md` — sanitized field experience; `docs/REFERENCE_IOS.md` — reference material, not the current Android implementation.

Docs narrow down where to look; current source and execution evidence decide what is true. Fix conflicts in the same change; keep a single maintained source of truth rather than building parallel plans.
Before committing run `node tools/check_docs_index.mjs` and `node --test tools/test_docs_index.mjs`; passing the index does not replace functional acceptance of the affected path.

## Naming

| Name | Meaning |
|------|---------|
| **ADH** | This product (Android DecryptHub) |
| **Host ADH Daemon** / `adhd` | Local daemon (`daemon/`, HTTP/WS/MCP/analysis); use this name consistently externally |
| **Device Daemon** | Phone-side scope service (`device/:daemon`, AIDL); **not** the Host analysis process |
| **ADH Manager** | Phone-side Compose UI (`device/:manager`); injection scope and target app start/stop |
| **ADH Sandbox** / `com.adh.sandbox` | Simulated-injection and deterministic acceptance host; not a product target package |
| **IDH** | iOS reference project (IOSDecryptHub), for comparison only |
| `libadh_agent.so` | This product's agent `.so` (the only shipped name; packaged with the Zygisk module and the sandbox) |
- New code and copy use `ADH` / `Host ADH Daemon` / `adhd` / `adh_*`. Do not keep an IDH name compatibility layer: no longer produce or accept `libidh_agent.so`, do not export `idh_agent_start`, do not read `IDH_*` environment variables, and do not support `idhd-data/` or `libidhdetect.so`; IDH refers only to the iOS reference project. `com.idh.probe` / `IDH_PROBE_OK` is a hash-bound fixed probe-dex exception.

## Versioning (SemVer)

Bump the version when building a bundle / flashing / cutting a Release (module `version`, Manager `versionName`, `update.json` must match):

- **Small patch** → `+0.0.1`
- **Feature** → `+0.1.0`
- **Major update or refactor** → `+1.0.0`
- `versionCode` increases by **+1** on every formal release (monotonically increasing).

## Architecture red line (do not cross)

Never merge these layers.

- `libadh_agent.so` (in target process) — **collect / execute only**: hook, trace, dump, maps scan, light RPC. Keep it minimal, low-memory, non-blocking.
- **Host ADH Daemon** (`daemon/`, npm `adhd`) — HTTP / WebSocket / MCP / DB / index / disasm cache / analysis.
- **Device** (`device/`: `:core` + `:daemon` + `:manager`) — injection scope + module status + target process stop/restart + lightweight authenticated Agent capability proxy (per the 2026-11-28 capability-platform decision). No heavy analysis, log DB, or MCP.
- Calling clients (MCP / `adh` CLI / explicit HTTP API) — observe / search / visualize results and, per the 2026-11-16 user direction, edit / take control through the shared Host operation layer. The browser workbench was removed on 2026-12-08; there is no panel-only write path. P1 versions and operator credentials fence old AI writes; see docs/P1_OPERATIONS.md. The former read-only freeze is superseded for this scope.

**Never** put HTTP, MCP, a database, the dex indexer, or Capstone/QBDI heavy analysis inside the agent `.so` or the Device Daemon/Manager. That causes target OOM/ANR and is easy to detect.

## How to work here (long-running, cross-session)

Loop: **Explore → Plan → Implement → Verify**, then iterate on the result.

1. Read `docs/INDEX.md`, then the relevant topic / MAP and its linked code/tests. State the concrete change before writing code.
2. Implement one roadmap slice at a time (see the version roadmap in DEVELOPMENT_PLAN).
3. **Verify against a pass/fail signal** — never call something done on "looks right".
4. Update the affected implementation topic / MAP / machine index and `docs/PROGRESS.md` in the same implementation commit.
5. ADH uses the main working directory and direct main commits (2026-11-27 user decision); do not create a worktree / PR for routine work. Preserve other uncommitted changes.

## 2026-11-30 minimal-scope and delivery discipline (fixed after user correction)

- **Lock the scope**: first make the user's result for this change, the boundaries of what not to change, and the observable acceptance explicit; a small change gets one sentence, not another long plan. Do not add pairing, authorization platforms, compatibility layers, or extra architecture without an explicit request.
- The index carries only hit entries; continue from the latest relevant progress, reuse completed results and scripts, and do not re-read all history in full or repeatedly re-plan.
- First confirm the user's actual entry point, deployed version, and original state; prefer read-only reproduction. After isolated testing, verify through the same path — do not test only empty data or discover an old pause state at the end. Preserve original data, pause states, and unknown results.
- Match verification strength to the impact, choosing per the table in the development topic; run full verification only for a release, broad protocol/core-execution changes, or an explicit request. Rollback evidence focuses on this diff and reuses existing baselines; do not mechanically redo unrelated historical archives.
- Fix only issues that block this result; record other architecture suggestions in the existing review/progress, do not smuggle them in. Commit and stop when acceptance is met; do not let wrap-up grow into a new project.
- For completion status distinguish code, local run, test device, and formal Release; report only observed results and actual blockers, and do not claim "the whole project is completely wrapped up". Before trying the normal foreground entry point, do not ask the user to run things just because a background start failed; explicit policy limits still must not be bypassed.

## Scope priority (current)

Build **`libadh_agent.so` functionality** and self-test via simulated injection (sandbox `dlopen`). **Module W**: Zygisk (`injector/zygisk`) + device multi-module (`device/` Compose Manager + root Device Daemon). Module X (Android UI automation) is retired and removed: do not restore the Manager AccessibilityService, notification reader, phone_* MCP tools, or device input/power/volume/clipboard bridge. When an AI agent needs to interact with the attached phone, use `adb` directly. Keep the Device surface limited to injection scope, module status, target app process control, and the approved lightweight Agent capability proxy (no UI automation, heavy analysis, log DB, or MCP). **Frida Gadget is retired from the product surface** (2026-10-20): do not restore the Web/MCP Gadget panel or treat `load_frida_gadget.sh` as an official inject path. Do not block feature verification on real injection — CI stays on simulated injection.

## Verification (give yourself a real signal)

- Primary loop uses **`sandbox-test-app` with simulated injection** (the app `dlopen`s the agent itself) — no root needed, deterministic, CI-friendly. Iterate here first.
- Real-target integration uses the attached device (see below) via Zygisk / gadget injection.
- Every module must have a deterministic **input → expected-output** check (sandbox activity + acceptance script). Prefer running the check and reading its output over eyeballing.

### Test selection: don't run everything (saves time and other people's tokens)

`tools/verify_all.sh` has **139 scripts (43 host + 96 device)** (registry measured 2026-11-29); 9 of them reinstall an APK / restart an app, and each device entry cold-starts the sandbox once. A full run is a **pre-release / pre-flash** action.

- **Run what you changed**: `node tools/verify_pick.mjs` (maps `git status` changes to candidate scripts; prints only by default and lists only host by default). Only `--device` lists device scripts; only `--run` executes them.
- Pure docs / rules / memory: run only the docs index check and its negative tests; do not run the full Host suite or touch devices. If executable tools or business code changed, add targeted type/unit tests per actual impact; see the verification-scope table in `docs/implementation/DEVELOPMENT.md`.
- For devices run only the matching entries; **run full `verify_all.sh` only before a release, before flashing, or when the user explicitly asks**.
- **Known flakes** (`v72` / `v22_capture` / `v08_xref` / `v01`; the picker marks them ⚠): rerun the same entry at most once; if it is still red, record "cause undetermined" instead of spending more time on it.
- **Acceptance scripts are code too**; assertions may encode a previous AI's judgment. On failure, first read what the assertion tests, then decide whether the product or the assertion is stale — both need fixing, but do not default to "the product is broken" and rerun everything.

## Protocol analysis

When reversing a target protocol, a formula that matches captures must be checked before it is written down. Pair the digest plaintext or ciphertext/plaintext of the same request with that request's headers and body, and state how many matched and how many did not. Gaps not present in the captures (for example login) are listed separately as not observed. Listing only header fields does not count as an algorithm. When the capture ring reports `complete:false` or `dropped>0`, conclusions cover only the requests still in the window. Keys, tokens, and plaintext never go into the repository.

## Commands

Bash — on this Windows workspace explicitly use Git Bash (`C:\Program Files\Git\bin\bash.exe`), not PATH WSL bash. The `tools/*.sh` scripts assume it. `node 24` runs `.ts` directly (no build/transpile step). Agent build needs `ANDROID_SDK_ROOT` + NDK `28.2.13676358` + SDK `cmake/3.22.1` (scripts default `ANDROID_SDK_ROOT=$HOME/AppData/Local/Android/Sdk`).

```bash
# --- agent .so (C/NDK, arm64-v8a) — fails loud on compile error, stages into sandbox jniLibs
bash tools/build_agent.sh [--deploy]  # -> agent/build/libadh_agent.so (works on Win + Linux; --deploy pushes it to the device)
bash tools/build_detect.sh         # sandbox mock native lib libadhdetect.so
# bash tools/build_java_hook_bridge.sh  # regenerate embedded Java hook bridge dex/header after editing its Java source
bash tools/fetch_qbdi.sh           # one-time: QBDI headers/.so (instruction trace); gitignored
bash tools/fetch_dobby.sh          # one-time: Dobby (verified native inline-hook backend)
# bash tools/fetch_lsplant.sh       # optional: LSPlant v6.4 + patched ART fallback (Java method hook; statically linked when present)

# --- ADH Daemon (daemon/, npm adhd) — from daemon/
node src/index.ts                  # start (HTTP/WS 8088; authenticated Device Runtime); or: npm start
node --watch src/index.ts          # dev; or: npm run dev
node test/smoke.ts                 # smoke; or: npm run smoke
node src/cli.ts --help             # internal Host helper (npm run adh): doctor | target | unpack — local daemon/ helper
                                   # and the one implementation of "resolve the target agent" (see docs/PROGRESS.md)
# Published user/MCP CLI is `adh` (PyPI `android-decrypt-hub`, in-repo `cli/`):
# `adh connect <host:8088>` then `adh mcp` (stdio). Clients never get the HTTP /mcp directly.

# --- sandbox app (Kotlin, AGP 8.7.3 / Gradle 8.9 / compileSdk 36) — from sandbox-app/
./gradlew :app:assembleDebug       # build APK; install with install_apk_root (su + pm, not adb install)

# --- Zygisk + Device surface (module W)
bash tools/build_zygisk.sh         # -> injector/zygisk/dist/adh-zygisk.zip
bash tools/build_bundle.sh         # -> injector/zygisk/dist/adh-bundle-vX.Y.Z.zip
bash tools/flash_device.sh --reboot # push and flash onto the current phone (KernelSU/Magisk); repeat after code updates
cd device && ./gradlew :core:test :daemon:assembleDebug :manager:assembleDebug

# --- run + verify (this is the real pass/fail signal)
ANDROID_SERIAL=SERIAL bash tools/verify_runtime_reads.sh # read-only current maps/memory; authenticated Device must already be prepared
bash tools/verify_all.sh           # full regression; device checks auto-SKIP (not FAIL) if offline
bash tools/verify_v04_crypto.sh    # a single acceptance check (exit 0 = PASS). one per capability slice

```

Ports: Host ADH Daemon HTTP/WS `8088`, overridden with `ADH_HTTP_PORT`. Agent control and bulk use Device-authenticated local Runtime UDS; there is no Host Agent TCP listener or reverse-dial fallback. ADB is an explicit USB bootstrap/install/forward adapter, never a business fallback.

There is no separate lint step. `AGENTS.md` (for Codex) is kept in sync with this file apart from the header line — mirror any change into both.

## Module layout (navigation)

Each layer has a `MAP.md` — read it before editing that layer:

- `tools/MAP.md` — `tools/lib/verify_common.sh` + `tools/lib/env.sh`. **Add a verify script = source the lib + one node heredoc**.
- daemon/src/MAP.md — current domain operations, explicit stores and composition; no service facade.
- `device/MAP.md` — device multi-module: `:core` (scope contract) + `:daemon` (AIDL) + `:manager` (Compose).
- `injector/` — Zygisk Magisk zip (`injector/zygisk/`).
- `agent/src/MAP.md` — Agent source ownership and Phase 3 extraction rules; read it before moving capabilities out of bootstrap.



## Test device (which phone you have decides everything)

- **The handover machine gets a rooted, flashable phone from the user.** With it the normal path is open:
  `tools/flash_device.sh` (KernelSU/Magisk), `install_apk_root` (`su` + `pm install`), and the full
  `tools/verify_all.sh` (139 = 43 host + 96 device). **Record the device facts** (model / API level / ABI /
  root method / serial) in `docs/HANDOVER.md` §1.3 — the ART structure resolver is validated on **SDK 35
  (primary) / 36 (secondary)**, so a different API level means "extend the resolver" is your first task,
  not "the tool is broken".
- Verify local device facts against workspace rules and live probing; do not follow the old HANDOVER "no root" snapshot. The dedicated test device is `aa165071`; do not flash, install, or start/stop apps on the daily driver `a22fecdd`. Without an explicit serial or clear target ownership, do not run device operations.
- Read `docs/INDEX.md` first; consult `docs/HANDOVER.md` only when needed for historical pitfalls. Host-only / docs tasks do not restart the shared Host, phone, or target, and do not run full acceptance by default.
- Unchanged and still true: primary agent ABI is `arm64-v8a` **only** (ratified product boundary, 2026-10-01); keep **per-API-level ART resolvers**; this
  ColorOS ROM ships a **heavily stripped `libart.so`**; the verified native inline-hook backend is Dobby
  (`tools/fetch_dobby.sh`), with LSPlant v6.4 an optional Java-hook backend linked in only when
  `tools/fetch_lsplant.sh` has prepared its pinned sources.

## Boundaries

- Never commit captured target data (keys, plaintext, dumps). `.gitignore` excludes `captures/`, `dumps/`, `adhd-data/`.

## P3 device-domain boundary (2026-11-16 user direction)

The existing Device Daemon now shares device control between authenticated Binder and adh.device/1 USB RPC. Installation identity, module/app/process discovery, scope, certificates and the Host endpoint remain device coordination, never analysis. The phone exposes only an authenticated abstract UDS in this slice, no HTTP/MCP/database/TCP listener. Host device:UUID controls fence writes; legacy target sessions have no inferred device association. See docs/P3_DEVICE_DOMAIN.md for capability limits and explicit unverified Android/SELinux paths. Opt-in direct LAN TLS (without pairing codes or enrollment) and local Runtime UDS routing are governed by the 2026-11-30 LAN boundary below and docs/implementation/CONNECTIONS.md. Keep current sessions and their transport mappings untouched during host-only validation.

## Opt-in direct LAN boundary (2026-11-30 user decision)

Phone LAN debugging is off by default. Once explicitly enabled, computers connect by numeric IP and port, without pairing codes, computer approvals, client-key enrollment or USB/ADB. Delete superseded enrollment implementations and fixtures; no old protocol compatibility or fallback. TLS encrypts traffic but first contact is not independently authenticated: any network-reachable client can debug the phone; show this risk on enable. Disabling closes the listener and all existing LAN streams. Keep target/boot/daemon identity checks, scoped write coordination, Device CAS/receipt reservation, Agent controller fencing and unknown-no-replay. USB/Manager/Agent local process authentication stays intact. Source: docs/implementation/CONNECTIONS.md.

## 2026-11-28 user authorization: caller-agnostic capability foundation

Current work follows docs/capability-platform/PLAN.md and CONTRACT.md. Future phone UI/AI and desktop Host/CLI can call the same capabilities; those new products are not being developed now. MCP stays desktop-side and does not enter Agent/Device services; Device may add a lightweight Agent capability proxy and does not take on heavy analysis or a log database. The old "Device surface is only scope/module/process" was the previous phase's scope and does not negate this user-approved extension of Agent capability services.

M1's read-only/experimental switch was a historical phase, not current compatibility policy. Current Runtime, controller, and independent event consumer/bulk use the current contract; do not keep the old Agent/panel protocol, TCP/POP, or version downgrade. Three-way C/Kotlin/TS contract changes are still coordinated by the main Agent, with production-code negative controls and no-PC-Host call evidence preserved.

## Current-only architecture (2026-11-28 user decision)

- Do not preserve old clients/transports through compatibility switches, retries or fallback implementations. Delete the retired implementation and its exclusive fixtures; migrate shared coverage to the current Device/Runtime path.
- `ADH_LEGACY_DEVICE_COMPAT`, Agent TCP/POP and the retired standalone workbench are removed, not merely disabled. App control, files, scope, catalogue/icons, diagnostics and root-watch use authenticated Device capabilities only.
- USB bootstrap/install/forward adapters remain current transport responsibilities. Missing or rejected capabilities fail closed; unknown effects are not replayed. Historical evidence and rollback baselines are data, not permission to retain an executable compatibility path.
- Do not describe the whole repository as fully cleaned until remaining Device/Manager API history and helper scripts have been individually audited. This removal slice does not authorize deleting captures, databases or user configuration.

## 2026-11-29 source and runtime convergence entry

- Normal source startup uses `daemon/`'s `npm start`; tests use `npm test`; only `npm ci` in `daemon/` is needed the first time. The browser workbench is removed and there is no panel build prerequisite.
- The local data root is selected via private `daemon/.env.local` `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`, shared by normal startup and Host watch; explicit external environment variables take precedence. Do not add operator credentials to that example file or to Git. Switching source runtime does not migrate, clear, or rewrite historical ownership.

## Dedicated single-repo Agent maintenance boundary (established by user 2026-12-29)

- **Single-repo autonomy**: Agents responsible for this repo develop and verify only within `ADH/AndroidDecryptHub`. The shared 18-module PC-side VMP core has moved to its own repository/package `decrypthub-vmp-core` (`decrypthub_vmp_core`, imported as a dependency by this repo's `cli/pyproject.toml`); do not copy `vmp_core/` back into this repo, and **never** read or write across directories into `IDH/`.
- **Host port and device isolation**: Host `127.0.0.1:8088` belongs to this repo's `Host ADH Daemon` (`adhd`). Before acting, check `/health` for an existing online session, and never blindly kill or restart an active daemon. Every `adb` command must specify `-s <serial>` explicitly (the daily device `a22fecdd` must not be flashed, have packages installed, or have apps force-stopped); never touch iOS devices connected to the same machine.
- **Memory isolation**: only read/write `memory/repos/android/MEMORY.md`, `memory/module-memory/adh.md`, and the `ADH` section of `memory/FACTS.md`; do not modify other products' ledgers.

## Repo memory (read before starting)

When developing in this workspace (the aggregate workspace root), first read the workspace-root `MEMORY.md` (a local pointer to the workspace memory repository `memory/repos/android/MEMORY.md`); reusable conclusions for this repo are written back to that ledger, not into this file. See workspace `.cursor/rules/agent-learning.mdc` for memory read/write rules.
