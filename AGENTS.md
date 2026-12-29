# AGENTS.md

Guidance for Codex working in this repo. Keep this file short. Only rules that are **not inferable from the code**.

## What this is

**ADH (Android DecryptHub)** — a general-purpose **Android runtime reverse-analysis** tool. **IDH** is the iOS counterpart ([IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub)); do not use IDH as this project's product name. Injects a native agent into a target app, observes/dumps/hooks/traces at runtime, controlled through MCP, the `adh` CLI, and explicit HTTP APIs. Targets are frequently **evasive** (anti-debug, root/signature detection, code obfuscation, encrypted traffic) — the design assumes hostile runtimes.

## Source of truth (read before changing scope)

- **`docs/INDEX.md` — 唯一接手 / 查实现 / 改代码入口**。先选专题，再按 `docs/implementation/index.json` 定位文件、字面符号和定向测试；不要先全仓扫描或全文加载历史进度。
- `docs/architecture.md` + 各层 `MAP.md` — 当前分层和源码职责；`docs/implementation/` — 连接、状态/操作、采集/UI 的跨层调用链。
- `docs/REQUIREMENTS.md` — what we build；需求 / 未实现项不是实现证明。纯 LAN 首次接入不得要求 USB/ADB；实现、发布与验收边界见连接专题，不把候选实现冒充已发版。
- `docs/implementation/DEVELOPMENT.md` — **文档先行 / 修改后闭环的强制流程**。实现、接口、状态、符号或测试入口变化，在同一提交更新原专题 / MAP / 索引；无语义变化说明原因。
- `docs/PROGRESS.md` — 仅阅读最新相关条目的结果和未完步骤，不把旧 TODO 自动恢复成任务。
- `docs/FEATURE_STATUS.md` + 对应 Release 说明 — 发布范围与验证边界，发版 / 对外承诺前先核对。
- `docs/DEVELOPMENT_PLAN.md` — 路线 / 历史规划；`docs/HANDOVER.md`、P0–P5、`docs/archive/` — 历史设计与经验，不是默认入口，现场参数用前核对。
- `docs/CASE_STUDIES.md` — 脱敏实战经验；`docs/REFERENCE_IOS.md` — 参考来源，不是当前 Android 实现。

文档用于缩小定位范围，当前源码与执行证据负责核真。冲突在同一改动修正，只有一份维护中的事实，不另建平行计划。
提交前运行 `node tools/check_docs_index.mjs`、`node --test tools/test_docs_index.mjs`；索引通过不替代命中路径的功能验收。

## Naming

| 名称 | 含义 |
|------|------|
| **ADH** | 本产品（Android DecryptHub） |
| **Host ADH Daemon** / `adhd` | 本机守护进程（`daemon/`，HTTP/WS/MCP/分析）；对外统一此称 |
| **Device Daemon** | 手机侧作用域服务（`device/:daemon`，AIDL）；**不是** Host 分析进程 |
| **ADH Manager** | 手机侧 Compose UI（`device/:manager`）；注入作用域与目标进程启停 |
| **ADH Sandbox** / `com.adh.sandbox` | 模拟注入与确定性验收宿主；不是产品目标包 |
| **IDH** | iOS 参考项目（IOSDecryptHub），仅作对照 |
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

## 2026-11-30 最小范围与交付纪律（用户纠正后固定）

- **锁定范围**：先明确本次用户结果、不改的边界和可观察验收；小修改用一句话，不另开长计划。未经明确要求不增加配对、授权平台、兼容层或额外架构。
- 索引只读命中条目；从最新相关进度接续，复用已完成的结果与脚本，不全文重读历史、不反复重新规划。
- 先确认用户实际入口、部署版本与原状态；优先只读复现。隔离测试后回到同一路径验收，不能只测空数据或到最后才发现旧暂停位阻挡。保留原数据/暂停/unknown。
- 验证强度随影响范围，按开发专题的同一张表选择；只为发版、广泛协议/核心执行改动或明确要求跑全量。回滚证据围绕本次差异，复用已有基线，不机械重做无关历史归档。
- 只修阻断本次结果的问题；其他架构建议记录到现有审查/进度，不夹带实施。验收达成就提交并结束，不把收尾不断扩成新工程。
- 完成状态分清代码、本机运行、测试机、正式 Release；只报告本次已观察结果与实际阻塞，不说“整个项目彻底收尾”。正常前台入口未尝试前，不因后台启动失败直接要求用户代跑；明确的策略限制仍不得绕过。

## Scope priority (current)

Build **`libadh_agent.so` functionality** and self-test via 模拟注入 (sandbox `dlopen`). **Module W**: Zygisk (`injector/zygisk`) + device multi-module (`device/` Compose Manager + root Device Daemon). Module X (Android UI automation) is retired and removed: do not restore the Manager AccessibilityService, notification reader, phone_* MCP tools, or device input/power/volume/clipboard bridge. When an AI agent needs to interact with the attached phone, use `adb` directly. Keep the Device surface limited to injection scope, module status, target app process control, and the approved lightweight Agent capability proxy (no UI automation, heavy analysis, log DB, or MCP). **Frida Gadget is retired from the product surface** (2026-10-20): do not restore the Web/MCP Gadget panel or treat `load_frida_gadget.sh` as an official inject path. Do not block feature verification on real injection — CI stays on 模拟注入.

## Verification (give yourself a real signal)

- Primary loop uses **`sandbox-test-app` with 模拟注入** (the app `dlopen`s the agent itself) — no root needed, deterministic, CI-friendly. Iterate here first.
- Real-target integration uses the attached device (see below) via Zygisk / gadget injection.
- Every module must have a deterministic **input → expected-output** check (sandbox activity + acceptance script). Prefer running the check and reading its output over eyeballing.

### 测试选择：别全跑（省时间，也是省别人的 token）

`tools/verify_all.sh` 有 **139 个脚本（43 host + 96 device）**（2026-11-29 实测注册表），其中 9 个会重装 APK / 重启 App，device 每条都要冷启一次沙盒。全量是**发版/刷机前**的动作。

- **改什么跑什么**：`node tools/verify_pick.mjs`（按 `git status` 的改动反查候选，默认只打印、默认只列 host）。`--device` 才列真机脚本，`--run` 才执行。
- 纯文档 / 规则 / 记忆：只运行文档索引检查及其负例；不跑 Host 全量、不碰设备。若改动可执行工具或业务代码，再按实际影响追加定向类型/单测；详见 `docs/implementation/DEVELOPMENT.md` 验证范围表。
- device 只跑命中的那几条；**全量 `verify_all.sh` 只在发版、刷机、或用户明确要求时跑一次**。
- **已知抖动**（`v72` / `v22_capture` / `v08_xref` / `v01`，picker 会标 ⚠）：同一条最多复跑一次，仍红就记"未定因"，不要耗在它身上。
- **验收脚本本身也是代码**，断言可能是上一轮 AI 的判断。失败时先读断言在测什么，再判断是产品坏了还是断言过时——两者都要修，但别默认"产品坏了"然后全量重跑。

## 协议分析

拆目标协议时，能用捕获对上的公式必须对过再写出来。把同一次请求的摘要明文或密文明文和这条请求的头、body 配在一起，写出对上几条、没对上几条。捕获里没有的跳（例如登录）单独写明没看到。只列头字段不算算法。采集环 `complete:false` 或 `dropped>0` 时，结论只覆盖还留在窗口里的请求。密钥、token、明文不进仓库。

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
- 本机设备事实按工作区规则和现场探测核对，不再按旧 HANDOVER 的“无 root”快照操作。专用测试机为 `aa165071`，日常机 `a22fecdd` 禁止刷机、安装或启停应用。未明确串号 / 目标归属时不跑设备操作。
- 先读 `docs/INDEX.md`；`docs/HANDOVER.md` 仅按需查历史坑。Host-only / 文档任务不重启共享 Host、手机或目标，不默认全量验收。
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

## 2026-11-28 用户授权：调用方无关能力底座

当前工作按 docs/capability-platform/PLAN.md 与 CONTRACT.md 执行。未来手机UI/AI与电脑Host/CLI可调用同一能力，当前不开发这些新产品。MCP仅电脑侧，不进入Agent/Device服务；Device可增加轻量Agent能力代理，不承担重分析/日志数据库。旧“Device surface仅scope/module/process”是此前阶段范围，不能据此否定本次用户明确批准的Agent能力服务扩展。

M1 的只读/实验开关是历史阶段，不是当前兼容策略。当前 Runtime、controller 与独立事件 consumer/bulk 使用当前契约；不保留旧 Agent/面板协议、TCP/POP 或版本降级。三方 C/Kotlin/TS 契约变更仍由主 Agent 协调，并保留生产代码负对照和无 PC Host 调用证据。

## Current-only architecture (2026-11-28 user decision)

- Do not preserve old clients/transports through compatibility switches, retries or fallback implementations. Delete the retired implementation and its exclusive fixtures; migrate shared coverage to the current Device/Runtime path.
- `ADH_LEGACY_DEVICE_COMPAT`, Agent TCP/POP and the retired standalone workbench are removed, not merely disabled. App control, files, scope, catalogue/icons, diagnostics and root-watch use authenticated Device capabilities only.
- USB bootstrap/install/forward adapters remain current transport responsibilities. Missing or rejected capabilities fail closed; unknown effects are not replayed. Historical evidence and rollback baselines are data, not permission to retain an executable compatibility path.
- Do not describe the whole repository as fully cleaned until remaining Device/Manager API history and helper scripts have been individually audited. This removal slice does not authorize deleting captures, databases or user configuration.

## 2026-11-29 源码与运行态收敛入口

- 正常源码启动使用 `daemon/` 的 `npm start`，测试使用 `npm test`；首次只需在 `daemon/` 执行 `npm ci`。浏览器工作台已移除，不再有 panel 构建前提。
- 本机原数据根通过私有 `daemon/.env.local` 的 `ADH_DATA_DIR` / `ADH_CAPTURES_DIR` 选择，正常启动与 Host watch 共用；外部显式环境变量优先。不在该文件示例或 Git 中加入 operator 凭据。切换运行源码不迁移、清空或改写历史归属。

## 独立 Agent 专职维护边界（2026-12-29 用户确立）

- **单仓自治**：负责本仓的 Agent 仅在 `ADH/AndroidDecryptHub` 范围内开发与验证。共享 18 模块 PC 侧 VMP 核心已拆为独立仓/包 `decrypthub-vmp-core`（`decrypthub_vmp_core`，本仓 `cli/pyproject.toml` 按依赖引入），不得在本仓重新拷贝 `vmp_core/` 副本，且**严禁**跨目录读写 `IDH/`。
- **同机端口与设备隔离**：宿主机 `127.0.0.1:8088` 归本仓 `Host ADH Daemon`（`adhd`）使用，操作前先查 `/health` 是否已有在线会话，严禁盲杀或重启活跃守护进程；所有 `adb` 命令必须显式指定 `-s <serial>`（日常机 `a22fecdd` 禁刷机/禁装包/禁强退应用），严禁触碰同机连接的 iOS 设备。
- **记忆隔离**：仅读写 `memory/repos/android/MEMORY.md`、`memory/module-memory/adh.md` 及 `memory/FACTS.md` 的 `ADH` 小节，不修改其他产品账本。

## 本仓记忆（开工先读）

在本工作区（聚合工作区根目录）开发时，开工前先读仓根 `MEMORY.md`（本机指针，指向工作区记忆仓库 `memory/repos/android/MEMORY.md`）；本仓可复用结论写回该账本，不写进本文件。记忆读写规则见工作区 `.cursor/rules/agent-learning.mdc`。
