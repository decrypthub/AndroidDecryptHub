# ADH (Android DecryptHub) — As-Built Architecture

> 本文档描述**当前代码实际实现**的架构（2026-11-29 按源码重写）。
> 规格：`REQUIREMENTS.md`；进度：`PROGRESS.md`；设备运行时契约：`capability-platform/CONTRACT.md`。
> 2026-11-28 起为 current-only 架构：Agent TCP/POP、`ADH_LEGACY_DEVICE_COMPAT`、旧独立工作台已删除，
> 不存在 Host 侧 Agent TCP 监听，也没有 adb reverse 业务通道（ADB 仅作 USB bootstrap/install/forward 适配器）。

> 2026-11-30 用户裁定：手机局域网开关开启后 IP＋端口直连；无配对码/电脑审批/ADB。Binder24 成对更新，TLS 保留加密而非首次信任证明，写入保护与 unknown 不重放保留。
> 导航：[文档库](INDEX.md) · [连接与纯 LAN 直连](implementation/CONNECTIONS.md) · [状态/控制链](implementation/STATE_AND_OPERATIONS.md)。改动架构后同步本页、对应 MAP 和实现索引。

## Layers (red line honored)

```
Target app process            libadh_agent.so     collect / execute only
  (device, arm64)             │  listens on abstract UDS (no TCP, no outbound connect)
                              │  adh.runtime.<pid>.<ticks>  — control channel
                              │  adh.bulk.<pid>.<ticks>     — bulk/event channel
Device Daemon (phone, root)   device/:daemon      authenticates peer, owns Agent routing/bulk proxy,
                              │                   files, runtime diagnostics, rootWatch, hook-plan cache
                              ▼
Host ADH Daemon (PC)          daemon/ (adhd)      analysis · storage · HTTP · WS · MCP · orchestration
                              │  Device RPC over USB / explicit open LAN (TLS, phone opt-in)
Browser / AI client           panel/ + adh CLI    observe · search · drive
```

- **Agent** (`agent/`, C/C++ NDK): loaded via `System.loadLibrary` (模拟注入) or Zygisk injector.
  Dual entry `JNI_OnLoad` / `adh_agent_start`. The first loaded copy owns bootstrap; later copies stay inert.
  **Listens** on two abstract Unix-domain sockets (kernel-authenticated root broker peers only);
  it never dials out. Device Daemon connects in; Host orchestration reaches it through the
  authenticated Device channel. Executes bounded commands, streams results. No HTTP/DB/TCP.
- **Device Daemon** (`device/:daemon`, root `app_process` APK on phone): scope/module-state/process-control
  Binder for Manager + Device RPC surface for Host: agent routing (`agent.routes/request/events`),
  AgentControl, AgentBulk (`agent.bulk.events/read`), scoped files (`files.list/read/writeText`),
  runtime diagnostics (read-only `/proc`), fixed SHA-pinned rootWatch collector, early/hook-plan cache.
  Not an analysis service.
- **Host ADH Daemon** (`daemon/`, npm `adhd`, Node 24 + TypeScript, no build step):
  runtime gateway/discovery/commands/event pipeline, device bridge (USB + opt-in direct LAN TLS),
  agent registry, capture store (RAM + SQLite + JSONL), dex parser/indexer, ELF analysis,
  dump storage, REST+WS on `8088` (**binds `0.0.0.0`**; operator writes gated by `x-adh-operator-key`),
  MCP server (POST-only JSON-RPC). Console: `http://<host>:8088/<package>`.
- **Panel** (`panel/`, Vue3 SPA): the real console source. Built by `panel/vite.config.ts` into a single
  HTML atomically copied to `daemon/public/index.html` (generated, gitignored); daemon serves it statically.
  `daemon` `prestart`/`pretest` build the panel first.
- **Injector** (`injector/zygisk/`): Magisk/KernelSU module zip; starts Device Daemon at boot,
  packages its APK + the SHA-pinned rootWatch collector; companion runs in pre/post-specialize,
  memfd-stealth loads the agent (`memfd:jit-cache`), enforces hard excludes and allowlist scope.
- **Shared** (`shared/`): pure view contracts (`capture_boards.ts`, `capture_snapshot.ts`,
  `crypto_view.ts`, package `@adh/shared`) consumed by both Host and panel.
- **CLI**: `adh`（`daemon/src/cli.ts`，`npm run adh`）是 adhd 的客户端与目标 agent 解析的唯一实现。
  AI/MCP 接入用**已发布的** `adh` CLI（PyPI `android-decrypt-hub`，repo `decrypthub/adh-cli`）：
  `adh connect <host:8088>` 然后 `adh mcp`（stdio）。AI 客户端不直接配置 HTTP `/mcp`。

Do **not** confuse **Host ADH Daemon** (`daemon/` on PC) with **Device Daemon** (`device/:daemon` on phone).

## Wire protocol (current)

帧格式沿用 legacy：`u32 len BE` + `u8 type` + payload；`FRAME_JSON (0x01)` 携带一个 JSON 对象。
传输层的其它部分已全部改变：

- **Control channel**（`adh.runtime/1`）：Device 侧主动连接 agent 的 UDS。首帧 agent→peer
  `{"t":"runtimeHello","protocol":"adh.runtime/1",...,"legacyTcp":false,"controller":...,"bulk":{...}}`。
  命令 `cmd {id, op, ...}` / 结果 `cmdResult` 走请求-响应。有界：入站最大 64 KiB，出站最大 768 KiB。
- **Bulk channel**（`adh.bulk/1`）：独立 UDS，首帧 `bulkHello`，sources `events/memory/file/trace`，
  最大请求 64 KiB / 响应 96 KiB / 分片 64 KiB，分页（capacity 128，maxPage 8）。
- **身份**：进程代际身份（`pid`、`uid`、`starttimeTicks`、`agentInstanceId`）——
  没有 Host 分配的 sessionId；过期代际被拒绝。
- **本地通道收窄（D06）**：本地 UDS 上重型检查 op（`got_enum`/`search`/`scan_magic`/`art_dexfiles`）
  直接拒绝为 `UNSUPPORTED_OPERATION`；复杂 ELF/JNI/全内存检查是经认证 Device 路径的 Host 侧功能。
- 没有 `ack`/`pong`/推送式 `maps` 消息帧；`ping`/`maps` 以有界读 op 形式存在。

## Agent commands (collect/execute)

权威清单是 `agent/src/bootstrap/agent_cmds.c` 的分发表（`ADH_AGENT_OPS`，42 个 op）：

`maps · read · write · search · scan_magic · mem_backend · list_dir · read_file · art_dexfiles ·
ping · frame_echo · compat_probe · file_probe · load_so · trigger · capture_start · capture_stop ·
capture_policy · capture_methods · java_capture · java_hook · java_enum · java_call · java_call_result ·
javahook_probe · jni_hook · jni_onload · jni_env_hook · native_hook · native_call · got_enum ·
gothook_selftest · stealth · module_watch · hw_watch · object_inspect · object_set · object_invoke ·
qbdi_trace · qbdi_read · bulk_prepare · bulk_release`

采集现实：**crypto 采集仅 Java**（JCA 注册表：Cipher/Mac/MessageDigest/Signature，含流式证据链）；
native crypto 采集（含 EVP 全家族）已退役——native `EVP_AEAD_*` 移除于 2026-11-27 经用户裁定。
TLS 明文采集（`SSL_write`/`SSL_read`，有界复制，过滤 HTTP/2 控制帧）与文件读写采集
（`open/openat/read/write` + syscall/chk 变体，经 `/proc/self/fd` 还原真实路径）仍是内建。
其余一切皆显式 hook：`native_hook`（got/inline/sites/vtable）、`java_hook`/`java_capture`
（可选 LSPlant 后端）、`jni_env_hook`。

核心原语：`got_replace()`（GOT/PLT 引擎）、Dobby inline 后端（可选编译）、`resolve_sym()`、
`load_app_class()`、capture/trace 有界缓冲、tagged-pointer untagging、QBDI 命中点 trace
（每线程 VM，300ms/65536 条有界）+ 软件写观察点、`hw_watch`（perf_event_open）、
stealth memfd 可执行内存池（`memfd:jit-cache`）。

## adhd analysis (heavy work)

- **Dump engine**：maps、memory read/search/scan_magic、region dump + sha256 去重、
  SO 重建、ART dex 捕获；compact dex 原样落盘（不展开）。
- **Dex**：完整解析（string/type/method/class/code_item）、SQLite 索引（string/class/method/field
  + invoke/string/field xref + 反射索引）、crypto 静态扫描。**无伪 Java 输出**；
  smali 依赖外部 SDK `dexdump -d`。
- **Native**：Capstone 5 WASM 反汇编（**仅 ARM64**）、llvm-readelf/objdump imports/exports/strings、
  crypto 常量扫描、direct-svc 扫描与归因、ELF xref（adrp+add/ldr 三形态）。
- **关联**：crypto ↔ net 按线程+时间窗 join（`flow.ts`；共现关系，非内容哈希证明）。
- **事件**：4 个采集类别（`crypto`/`net`/`file`/`system`）；detection 是派生分析而非事件类型。
  存储：RAM ring + SQLite（`capture-history.sqlite`）+ 逐包 JSONL 滚动归档。

## Verified capability map (module → verify script)

`tools/verify_all.sh` 注册表是当前权威（139 条 = 43 host + 96 device，2026-11-29 实测）。
逐能力对照见 `docs/FEATURE_STATUS.md` §1。`verify_v30_fridagadget`/`verify_v34_ecapture`
是有意 archive-only 不注册；`verify_v131_root_watch_mem.sh` 当前未注册（待裁决补登或标注）。

## Build & verify

```
tools/build_agent.sh [--deploy]   # NDK cmake -> libadh_agent.so (fails loudly)
tools/build_detect.sh             # sandbox native mock lib
tools/verify_all.sh               # full regression; device checks auto-skip if offline
node tools/verify_pick.mjs        # pick affected checks from git status (prefer this)
```

Device: rooted flashable test phone（PGP110 / API 35 arm64 主力；ART resolver 以 SDK 35 为主、36 为辅校验）。
