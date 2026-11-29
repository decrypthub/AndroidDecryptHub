# AGENTS.md

Guidance for Codex working in this repo. Keep this file short. Only rules that are **not inferable from the code**.

## What this is

**ADH (Android DecryptHub)** — a general-purpose **Android runtime reverse-analysis** tool. **IDH** is the iOS counterpart ([ios-decrypt-helper](https://github.com/taisuii/ios-decrypt-helper)); do not use IDH as this project's product name. Injects a native agent into a target app, observes/dumps/hooks/traces at runtime, controlled from a browser + MCP. Targets are frequently **evasive** (anti-debug, root/signature detection, code obfuscation, encrypted traffic) — the design assumes hostile runtimes.

## Source of truth (read before changing scope)

- `docs/HANDOVER.md` — **接手本项目的 Agent 从这里开始**：环境真相（连着的手机**没有 root 且是用户日常机，不要碰**）、
  其它文档里没有的坑、以及在"无设备 / 无 root"前提下能交付什么。它不定义 scope，只定义**怎么在这里干活**。
- `docs/REQUIREMENTS.md` — the single authoritative spec of **what** we build (modules A–W; module X is retired).
- `docs/DEVELOPMENT_PLAN.md` — **how / architecture / roadmap**.
- `docs/PROGRESS.md` — **where we are right now**; update it every session. This is how work survives across sessions.
- `docs/FEATURE_STATUS.md` — **发布范围与功能状态**（测过 / 没测 / 没通过 / 半成品四类）；发版或对外承诺前先看这里。
- `docs/CASE_STUDIES.md` — **真实目标实战记录**：拿到了什么 + ADH 作为工具暴露了什么（脱敏，不含目标数据）。
- `docs/archive/` — non-authoritative historical snapshots; never restore stale TODOs from them.
- `docs/REFERENCE_IOS.md` + `.ref/ios-decrypt-helper/` — the iOS project we inherit ideas from.

There is one plan. If something contradicts these docs, fix the docs in the same change — do not leave a divergent second plan.

## Naming

| 名称 | 含义 |
|------|------|
| **ADH** | 本产品（Android DecryptHub） |
| **Host ADH Daemon** / `adhd` | 本机守护进程（`daemon/`，HTTP/WS/MCP/分析）；对外统一此称 |
| **Device Daemon** | 手机侧作用域服务（`device/:daemon`，AIDL）；**不是** Host 分析进程 |
| **ADH Manager** | 手机侧 Compose UI（`device/:manager`）；注入作用域与目标进程启停 |
| **ADH Sandbox** / `com.adh.sandbox` | 模拟注入与确定性验收宿主；不是产品目标包 |
| **IDH** | iOS 参考项目（IOSDecryptHub / ios-decrypt-helper），仅作对照 |
| `libadh_agent.so` | 本产品 agent `.so`（唯一交付名，随 Zygisk 模块与沙盒打包） |
- 新代码/新文案使用 `ADH` / `Host ADH Daemon` / `adhd` / `adh_*`。不保留 IDH 名称兼容层：不再产出或接受 `libidh_agent.so`，不导出 `idh_agent_start`，不读取 `IDH_*` 环境变量，不兼容 `idhd-data/` 或 `libidhdetect.so`；IDH 仅指 iOS 参考项目。`com.idh.probe` / `IDH_PROBE_OK` 是 hash 绑定的固定 probe dex 例外。

## Versioning (SemVer)

打 bundle / 刷机 / 发 Release 时升版本（模块 `version`、Manager `versionName`、`update.json` 一致）：

- **小补丁** → `+0.0.1`
- **特性** → `+0.1.0`
- **大更新或重构** → `+1.0.0`
- `versionCode` 每次正式发版 **+1**（单调递增）。

## Architecture red line (do not cross)

Never merge these layers.

- `libadh_agent.so` (in target process) — **collect / execute only**: hook, trace, dump, maps scan, light RPC. Keep it minimal, low-memory, non-blocking.
- **Host ADH Daemon** (`daemon/`, npm `adhd`) — HTTP / WebSocket / MCP / DB / index / disasm cache / analysis.
- **Device** (`device/`: `:core` + `:daemon` + `:manager`) — injection scope + module status + target process stop/restart. No analysis.
- Web UI (browser) — observe / search / visualize and, per the 2026-11-16 user direction, edit / take control through the shared Host operation layer. P1 versions and operator credentials fence old AI writes; see docs/P1_OPERATIONS.md. The former read-only freeze is superseded for this scope.

**Never** put HTTP, MCP, a database, the dex indexer, or Capstone/QBDI heavy analysis inside the agent `.so` or the Device Daemon/Manager. That causes target OOM/ANR and is easy to detect.

## How to work here (long-running, cross-session)

Loop: **Explore → Plan → Implement → Verify**, then iterate on the result.

1. Explore the relevant code/docs first; state a short plan before writing code.
2. Implement one roadmap slice at a time (see the version roadmap in DEVELOPMENT_PLAN).
3. **Verify against a pass/fail signal** — never call something done on "looks right".
4. Update `docs/PROGRESS.md` and `git commit` at each meaningful milestone.
5. For independent parallel work use worktrees / subagents; keep the agent `.so` changes isolated from ADH Daemon / web when possible.

## Scope priority (current)

Build **`libadh_agent.so` functionality** and self-test via 模拟注入 (sandbox `dlopen`). **Module W**: Zygisk (`injector/zygisk`) + device multi-module (`device/` Compose Manager + root Device Daemon). Module X (Android UI automation) is retired and removed: do not restore the Manager AccessibilityService, notification reader, phone_* MCP tools, or device input/power/volume/clipboard bridge. When an AI agent needs to interact with the attached phone, use `adb` directly. Keep the Device surface limited to injection scope, module status, and target app process control. **Frida Gadget is retired from the product surface** (2026-10-20): do not restore the Web/MCP Gadget panel or treat `load_frida_gadget.sh` as an official inject path. Do not block feature verification on real injection — CI stays on 模拟注入.

## Verification (give yourself a real signal)

- Primary loop uses **`sandbox-test-app` with 模拟注入** (the app `dlopen`s the agent itself) — no root needed, deterministic, CI-friendly. Iterate here first.
- Real-target integration uses the attached device (see below) via Zygisk / gadget injection.
- Every module must have a deterministic **input → expected-output** check (sandbox activity + acceptance script). Prefer running the check and reading its output over eyeballing.

### 测试选择：别全跑（省时间，也是省别人的 token）

`tools/verify_all.sh` 有 **139 个脚本（43 host + 96 device）**（2026-11-29 实测注册表），其中 9 个会重装 APK / 重启 App，device 每条都要冷启一次沙盒。全量是**发版/刷机前**的动作。

- **改什么跑什么**：`node tools/verify_pick.mjs`（按 `git status` 的改动反查候选，默认只打印、默认只列 host）。`--device` 才列真机脚本，`--run` 才执行。
- 纯文档/注释改动：`cd daemon && npm run typecheck && npm test` 就够，不碰验收脚本。
- device 只跑命中的那几条；**全量 `verify_all.sh` 只在发版、刷机、或用户明确要求时跑一次**。
- **已知抖动**（`v72` / `v22_capture` / `v08_xref` / `v01`，picker 会标 ⚠）：同一条最多复跑一次，仍红就记"未定因"，不要耗在它身上。
- **验收脚本本身也是代码**，断言可能是上一轮 AI 的判断。失败时先读断言在测什么，再判断是产品坏了还是断言过时——两者都要修，但别默认"产品坏了"然后全量重跑。

## 协议分析

拆目标协议时，能用捕获对上的公式必须对过再写出来。把同一次请求的摘要明文或密文明文和这条请求的头、body 配在一起，写出对上几条、没对上几条。捕获里没有的跳（例如登录）单独写明没看到。只列头字段不算算法。采集环 `complete:false` 或 `dropped>0` 时，结论只覆盖还留在窗口里的请求。密钥、token、明文不进仓库。

## Commands

Bash (Git Bash / WSL) — the `tools/*.sh` scripts assume it. `node 24` runs `.ts` directly (no build/transpile step). Agent build needs `ANDROID_SDK_ROOT` + NDK `28.2.13676358` + SDK `cmake/3.22.1` (scripts default `ANDROID_SDK_ROOT=$HOME/AppData/Local/Android/Sdk`).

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
node src/cli.ts --help             # `adh` CLI (npm run adh): doctor | target | unpack — the client of adhd,
                                   # and the one implementation of "resolve the target agent" (see docs/PROGRESS.md)
# MCP client onboarding is the PUBLISHED `adh` CLI (PyPI android-decrypt-hub, repo decrypthub/adh-cli):
# `adh connect <host:8088>` then `adh mcp` (stdio). Clients never get the HTTP /mcp directly.

# --- sandbox app (Kotlin, AGP 8.7.3 / Gradle 8.9 / compileSdk 36) — from sandbox-app/
./gradlew :app:assembleDebug       # build APK; install with install_apk_root (su + pm, not adb install)

# --- Zygisk + Device surface (module W)
bash tools/build_zygisk.sh         # -> injector/zygisk/dist/adh-zygisk.zip
bash tools/build_bundle.sh         # -> injector/zygisk/dist/adh-bundle-vX.Y.Z.zip
bash tools/flash_device.sh --reboot # 推到当前手机并刷入（KernelSU/Magisk）；后续代码更新重复这一条
cd device && ./gradlew :core:test :daemon:assembleDebug :manager:assembleDebug

# --- run + verify (this is the real pass/fail signal)
ANDROID_SERIAL=SERIAL bash tools/verify_runtime_reads.sh # read-only current maps/memory; authenticated Device must already be prepared
bash tools/verify_all.sh           # full regression; device checks auto-SKIP (not FAIL) if offline
bash tools/verify_v04_crypto.sh    # a single acceptance check (exit 0 = PASS). one per capability slice

```

Ports: Host ADH Daemon HTTP/WS `8088`, overridden with `ADH_HTTP_PORT`. Agent control and bulk use Device-authenticated local Runtime UDS; there is no Host Agent TCP listener or reverse-dial fallback. ADB is an explicit USB bootstrap/install/forward adapter, never a business fallback.

There is no separate lint step. `CLAUDE.md` (for Claude) is kept in sync with this file apart from the header line — mirror any change into both.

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
- **On the original Windows workstation there is NO rooted device.** The unit there (`a22fecdd`, PGP110 /
  Android 15 / SDK 35 / arm64-v8a) is the user's **daily driver and deliberately unrooted** (verified
  2026-09-29: `id` → `uid=2000(shell)`, no `su`, `/data/adb` permission denied). Do not flash it, install
  anything on it, or start/stop apps on it; the retired automatic bootstrap used to run reverse against whatever was
  attached, so skip it for host-only work. The sandbox app is not installed there, so all 96 device scripts
  fail or hang waiting for an agent — **do not run the full `verify_all.sh` on that machine**; the host-subset
  recipe (36/36 on 2026-09-29) is in `docs/HANDOVER.md` §2.2.
- **`docs/HANDOVER.md` is the onboarding doc** — environment truth by machine profile, the pitfalls not
  written anywhere else, and the todo list with acceptance signals. Read it before planning work.
- Unchanged and still true: primary agent ABI is `arm64-v8a` **only** (ratified product boundary, 2026-10-01); keep **per-API-level ART resolvers**; this
  ColorOS ROM ships a **heavily stripped `libart.so`**; the verified native inline-hook backend is Dobby
  (`tools/fetch_dobby.sh`), with LSPlant v6.4 an optional Java-hook backend linked in only when
  `tools/fetch_lsplant.sh` has prepared its pinned sources.

## Boundaries

- Never commit captured target data (keys, plaintext, dumps). `.gitignore` excludes `captures/`, `dumps/`, `adhd-data/`.

## P3 device-domain boundary (2026-11-16 user direction)

The existing Device Daemon now shares device control between authenticated Binder and adh.device/1 USB RPC. Installation identity, module/app/process discovery, scope, certificates and the Host endpoint remain device coordination, never analysis. The phone exposes only an authenticated abstract UDS in this slice, no HTTP/MCP/database/TCP listener. Host device:UUID controls fence writes; legacy target sessions have no inferred device association. See docs/P3_DEVICE_DOMAIN.md for capability limits and explicit unverified Android/SELinux paths. P4 pairing/TLS and agent local routing are not delivered by the P3 JVM tests. Keep current sessions and their transport mappings untouched during host-only validation.

## P4 opt-in LAN boundary (2026-11-16 user direction)

The P4 user request extends the P3 UDS-only transport boundary with an explicitly enabled TLS listener in the existing Device Daemon. Trusted USB enrolls Host public keys; every LAN capability dispatch checks its durable grant. Never accept the USB token over LAN, weaken the installation-key pin, reconnect/replay writes automatically, or silently route an unmigrated device/LAN request through legacy ADB. Device analysis/HTTP/MCP/database red lines remain unchanged. Connection recovery and authorization reductions are narrowly classified exceptions to unknown quarantine; they cannot dispatch ordinary device modifications. Preserve original unknown history and require observed versions for human resolution. See docs/P4_LAN_AUTH.md for the tested matrix and unverified Android hardware boundary.

## 2026-11-28 用户授权：调用方无关能力底座

当前工作按 docs/capability-platform/PLAN.md 与 CONTRACT.md 执行。未来手机UI/AI与电脑Host/CLI可调用同一能力，当前不开发这些新产品。MCP仅电脑侧，不进入Agent/Device服务；Device可增加轻量Agent能力代理，不承担重分析/日志数据库。旧“Device surface仅scope/module/process”是此前阶段范围，不能据此否定本次用户明确批准的Agent能力服务扩展。

M1 的只读/实验开关是历史阶段，不是当前兼容策略。当前 Runtime、controller 与独立事件 consumer/bulk 使用当前契约；不保留旧 Agent/面板协议、TCP/POP 或版本降级。三方 C/Kotlin/TS 契约变更仍由主 Agent 协调，并保留生产代码负对照和无 PC Host 调用证据。

## Current-only architecture (2026-11-28 user decision)

- Do not preserve old clients/transports through compatibility switches, retries or fallback implementations. Delete the retired implementation and its exclusive fixtures; migrate shared coverage to the current Device/Runtime path.
- `ADH_LEGACY_DEVICE_COMPAT`, Agent TCP/POP and the retired standalone workbench are removed, not merely disabled. App control, files, scope, catalogue/icons, diagnostics and root-watch use authenticated Device capabilities only.
- USB bootstrap/install/forward adapters remain current transport responsibilities. Missing or rejected capabilities fail closed; unknown effects are not replayed. Historical evidence and rollback baselines are data, not permission to retain an executable compatibility path.
- Do not describe the whole repository as fully cleaned until remaining Device/Manager API history and helper scripts have been individually audited. This removal slice does not authorize deleting captures, databases or user configuration.

## 2026-11-29 源码与运行态收敛入口

- 正常源码启动使用 `daemon/` 的 `npm start`，测试使用 `npm test`；两者先构建同仓 panel。先分别在 `panel/` 与 `daemon/` 执行 `npm ci`。直接 `node src/index.ts` 仅适用于已构建面板或明确的无界面调试，不是 fresh checkout 的完整启动步骤。
- `daemon/public/` 为忽略的生成目录，不能提交一份旧 HTML 作为启动前提。`panel/build.mjs` 为每次真实构建分配并清理独立的项目内临时目录，避免 Windows 共享 TEMP 的 esbuild 文件锁；发布面板使用临时文件原子替换，失败不覆盖旧成品。
- 本机原数据根通过私有 `daemon/.env.local` 的 `ADH_DATA_DIR` / `ADH_CAPTURES_DIR` 选择，正常启动与 Host watch 共用；外部显式环境变量优先。不在该文件示例或 Git 中加入 operator 凭据。切换运行源码不迁移、清空或改写历史归属。
