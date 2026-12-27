# AndroidDecryptHub (ADH)

**中文** | [English](README.en.md)

![Version](https://img.shields.io/badge/version-v3.5.0-1f6feb)
![Platform](https://img.shields.io/badge/platform-Android%20arm64--v8a-3ddc84)
![CLI](https://img.shields.io/badge/CLI-android--decrypt--hub%200.8.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

**AndroidDecryptHub（ADH）** 是面向 AI Agent 的 Android 运行时取证与逆向分析平台。

它将一个极轻量的原生 Agent（`libadh_agent.so`）通过 Zygisk 注入勾选的目标应用，在进程内仅执行 Hook、采集、Trace、内存/DEX 转储与有界脚本求值；数据库、DEX/ELF 索引、Capstone 反汇编、证据核验、任务编排与 MCP 服务全部放在电脑端的 **Host ADH Daemon（`adhd`）** 中。所有能力通过 **标准 MCP、仓内 `adh` CLI 和 HTTP/WS API** 直接交给 AI Agent 与自动化客户端。

- **当前版本**：**v3.5.0**（`versionCode 53`，Binder24，`adh.device/1` `lan-open`，**100 项 MCP 工具**），配套 CLI **`android-decrypt-hub 0.8.0`**。
- **Agent-First 定位**：浏览器工作台已于 v3.0.0 移除；手机端 ADH Manager 专注注入范围、系统 CA、局域网开关与模块状态，所有分析与 Hook 策略由 AI Agent 或 CLI 通过共享操作层驱动。

同家族项目：[DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub) · [Telegram 交流群](https://t.me/decrypthubteam) · [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub)（[iOS 官网](https://ios.decrypthub.com/) / [巨魔版 · 已归档](https://github.com/decrypthub/IOSDecryptHubTrollStore)）· [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

---

## 目录

- [核心能力与工作方式](#核心能力与工作方式)
- [架构与分层红线](#架构与分层红线)
- [快速开始](#快速开始)
- [连接 AI Agent 与典型工作流](#连接-ai-agent-与典型工作流)
- [从源码构建与验证](#从源码构建与验证)
- [项目结构](#项目结构)
- [版本与升级](#版本与升级)
- [安全边界与覆盖限制](#安全边界与覆盖限制)
- [常见问题排查](#常见问题排查)
- [文档导航](#文档导航)
- [许可证](#许可证)

---

## 核心能力与工作方式

### 1. 只影响勾选的应用与显式采集

在手机 **ADH Manager** 中勾选目标包名并保存，重启目标应用即可注入；主进程与 `:core` 等子进程都会按包名范围覆盖，未勾选的应用完全不注入。注入和连接本身**不会**自动安装 SSL 绕过或算法 Hook——所有采集与拦截都由 Host / AI Agent 显式触发，便于按场景控制噪声与隐蔽性。

### 2. 能力矩阵

| 能力域 | 具体能力与代表工具 | 说明 |
|---|---|---|
| **Java 加密与网络捕获** | `java_hook(action="crypto" \| "bypass")`、native `SSL_read` / `SSL_write`、`http_exchanges`、`live_captures`、`crypto_evidence` | 观察 `Cipher` / `Mac` / `MessageDigest` / `Signature` 生命周期与 TLS 明文，重组完整 HTTP 请求/响应，支持 Host 侧密码学证据核验（摘要/HMAC 比对与字节变换校验） |
| **Java / JNI / Native Hook** | `java_hook`（含 `hookAll` 与批量安装）、`jni_onload`、`jni_hook`、`jni_env_hook`、`native_hook`、`native_hook_all`、`native_look` | Java 侧支持可选 LSPlant 后端与动态 ClassLoader 解析；JNI 侧覆盖 `RegisterNatives`、`JNI_OnLoad`（含加载时拦截）及 228/229 个 `JNIEnv` 槽位；Native 侧支持 `got` / `inline`（Dobby）/ `sites`（改调用点保留序言）/ `vtable`，并支持命中前后内存窗口（`mem` / `memAfter`）、调用栈与限流过滤 |
| **内存、脱壳与静态分析** | `memory_read` / `memory_read_chain` / `memory_search` / `memory_write` / `memory_restore`、`unpack_package`、`dex_index_search`、`dex_xref`、`native_symbols`、`native_xref`、`memory_disasm`、`crypto_variant_scan` | 支持 ASLR `module+offset` 多跳指针链解码（自动剥离 ARM64 TBI/MTE 标签）、写入前自动留存快照以便恢复、ART DEX 枚举与方法体/map_list 修复、SQLite DEX 索引与 xref、SO 重建、Capstone 反汇编以及按结构识别魔改加密算法 |
| **硬件观察点与指令 Trace** | `root_watch`、`hw_watch`、`trace_session`、`trace_digest`、`java_trace`、`syscall_trace`、`runtime_diagnostics` | `root_watch` 由独立 root `perf` 进程监控单线程数据读写或执行，不走 `ptrace`、不改目标代码即可拿到寄存器与内核调用链；可选 QBDI 支持原生函数指令 Trace 与摘要（循环、调用目标、常量、热指令），并具备指令数/墙钟/可执行区三重护栏 |
| **进程内脚本与批处理** | `script_eval`、`batch_ops`、`quick_triage`、`analysis_guide` | `script_eval` 内置受控 `quickjs-ng`（单次调用即建即毁、无 libc/os/fs、默认禁写，提供 `adh.mem/mod/ptr/java`）；`batch_ops` 单往返顺序执行 1..16 步工具；`quick_triage` 零副作用一键盘点在线设备、进程、捕获与产物 |
| **反检测与隐蔽能力** | `stealth`、`compat_probe`、`module_watch`、Zygisk `memfd` 加载 | Zygisk 通过 `memfd` 加载 Agent，避免目标 `maps` 出现模块文件路径；开启 `stealth` 可将 inline hook 跳板分配重定向至类 ART JIT 缓存的 `memfd` 映射；`module_watch` 在 `dlopen` 时机捕获动态解密加载的 `.so` |

### 3. Java 加密采集范围（显式启用 `java_hook action=crypto`）

| Java 接口 | 观察方法 | 记录内容 |
|---|---|---|
| `javax.crypto.Cipher` | `init`、`update`、`updateAAD`、`doFinal` | 算法/模式、操作方向、密钥、IV、分段串联输入、输出与独立 AAD（AES-CBC/GCM、走 `Cipher` 的 RSA 等） |
| `javax.crypto.Mac` | `init`、`update`、`doFinal`、`reset` | 算法名（如 `HmacSHA256`）、密钥、串联输入与摘要输出 |
| `java.security.MessageDigest` | `update`、`digest`、`reset`、`clone` | 算法名（如 `MD5`、`SHA-256`）、串联输入与输出 |
| `java.security.Signature` | `initSign`、`initVerify`、`sign`、`verify` | 算法名（如 `SHA256withRSA`）、签名与验签结果 |

完整 100 项 MCP 工具清单与参数定义见 [docs/mcp-tools.md](docs/mcp-tools.md)，各模块验收状态与边界见 [docs/FEATURE_STATUS.md](docs/FEATURE_STATUS.md)。

---

## 架构与分层红线

```text
AI Agent / MCP 客户端 / adh CLI
        │  HTTP / WebSocket / POST /mcp (JSON-RPC 2.0)
        ▼
电脑 Host ADH Daemon (adhd, 默认 127.0.0.1:8088)
  · SQLite 持久存储与任务/回执账本 · DEX/ELF 索引 · Capstone 反汇编 · 证据核验 · 100 项 MCP 工具
        │  局域网 IP + 端口直连 TLS (:8762，手机显式开启) 或 可选 USB 适配器
        ▼
手机 Root Device Daemon (device/:daemon, Binder24) ◄── 本机 AIDL ──► ADH Manager (Compose UI)
  · 同机进程认证 · 注入范围 scope.json · 目标进程启停 · CA/LAN 开关 · 轻量 Agent 路由/大块数据代理
        │  受认证的本机抽象 UDS（无 TCP 监听，无逆向回拨）
        ▼
目标应用进程内的 libadh_agent.so (Zygisk memfd 注入, arm64-v8a)
  · 仅执行 Hook / 采集 / Trace / Dump / 有界脚本求值；无 HTTP/MCP、无数据库、无重分析
```

### 各层职责与设计红线

- **Agent（`agent/`，C/C++ NDK）**：运行在目标应用进程内，严格保持极小体积、低内存和非阻塞。只通过受认证的抽象 UDS 与本机 Device Daemon 通信，**禁止**内置 HTTP、MCP、数据库、DEX 索引或重分析逻辑（避免触发目标 OOM/ANR 与特征暴露）。
- **Device（`device/`，Kotlin 多模块）**：由 `:core`（范围契约）、`:daemon`（root AIDL 与设备 RPC 服务）、`:manager`（Jetpack Compose 管理界面）组成。负责注入范围、系统 CA 管理、局域网调试开关、模块状态、目标进程控制以及轻量 Agent 路由/大块数据代理，**不承担**重分析与日志库。
- **Host ADH Daemon（`daemon/`，Node.js 24 + TypeScript）**：分析与状态中枢。管理持久化任务、操作版本与控制权租约（P1）、事件归档、DEX/ELF 索引、反汇编、证据核验与全部 100 项 MCP 工具。
- **CLI（`cli/`，Python 3.10+ 纯标准库）**：`adh` 负责托管本地 Host（`adh host`）、管理连接地址、同步/异步调用工具（`adh call` / `adh run`）、任务与控制权操作（`adh tasks` / `adh control`）以及把 Host `POST /mcp` 桥接为并发 stdio MCP（`adh mcp`）。

详细分层与跨层调用链见 [docs/architecture.md](docs/architecture.md) 与 [docs/INDEX.md](docs/INDEX.md)。

---

## 快速开始

### 环境要求

- **手机端**：已 root 且开启 Zygisk 的 `arm64-v8a` Android 手机（支持 KernelSU、SukiSU、KernelSU Next 或 Magisk）；ART 结构解析在 Android SDK 35（主）与 36（次）验证。
- **电脑端**：Windows x64 / macOS arm64 / Linux x64。使用官方预编译 Host 包时内置 Node 24 与 `adh 0.8.0`；单独安装 CLI 需要 Python 3.10+。
- **网络/连接**：推荐手机与电脑位于同一可信局域网（无需 USB/ADB）；也支持可选 USB 线连。

### 第 1 步：安装手机模块并勾选目标应用

1. 从 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 下载 `adh-bundle-v3.5.0.zip`。
2. 在 KernelSU / SukiSU / Magisk 中刷入该 ZIP 并**重启手机**；安装脚本会自动覆盖安装随包 `manager.apk`。
3. 打开手机上的 **ADH Manager**：
   - 在应用列表中勾选需要分析的目标应用并保存；
   - 重启该目标应用使其加载 `libadh_agent.so`；
   - 切换到 **连接** 页，开启 **局域网调试**，记下页面显示的手机实际 IPv4 与端口（默认 `8762`，例如 `192.168.1.217:8762`）。

> 升级老版本前，请先备份电脑 Host 数据目录（默认 `adhd-data/`）与手机 `/data/adb/adh/`（含 `scope.json` 等配置）。Host、手机模块、Device Daemon 与 Manager 必须保持同版本配套（v3.5.0 / Binder24）。

### 第 2 步：在电脑启动 Host 并建立连接

**方式 A：使用官方预编译 Host 包（推荐）**

从 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 下载对应平台的 `adh-host-v3.5.0-{windows-x64,darwin-arm64,linux-x64}.zip` 并解压（内置 Node 24 与 `adh 0.8.0`），运行目录内的 `start.cmd`（Windows）或 `./start.sh`（macOS/Linux）启动 Host，或直接安装 PyPI CLI 后使用 `adh host start` 托管启动。

**方式 B：通过 PyPI 安装 CLI（配合源码或已启动的 Host）**

```bash
pip install -U android-decrypt-hub
# 如需直接托管启动本地 Host：
adh host start
```

**保存本地 Host 地址并连接手机**：

```bash
# 1. 让 CLI 连接本机 Host（注意：127.0.0.1:8088 是电脑 Host 地址，不是手机 IP）
adh connect 127.0.0.1:8088

# 2. 体检本地环境并输出可直接复制的 MCP 配置
adh doctor --mcp-config --focused

# 3. 方式一（推荐）：局域网 IP + 端口直连手机（填入 Manager 连接页显示的 IP）
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
# run 为异步提交，用返回的 OPERATION_ID 轮询直到 state=succeeded 并拿到 deviceId / connectionId：
adh tasks get OPERATION_ID --include-result --json

# 3. 方式二（可选）：通过 USB 发现并连接
adh call devices --arguments '{"action":"discover"}' --json
adh run devices --arguments '{"action":"connect","serial":"SERIAL","transportId":"TRANSPORT_ID","usbMode":"stdio"}' --json
```

### 第 3 步：确认首条状态与目标进程

```bash
# 查看已保存的 Host、设备与当前在线的目标进程
adh status --json

# 零副作用一键侦察（汇总 Host 版本、设备、在线进程、捕获计数与推荐下一步）
adh call quick_triage --json
```

> **重要区分**：`adh call` 同步调用单个工具（适合只读查询）；`adh run` 会观测当前状态版本并异步提交持久操作，返回 `OPERATION_ID` 后用 `adh tasks get <OPERATION_ID> --include-result --json` 查看结果。完整命令说明见 [cli/README.md](cli/README.md)。

---

## 连接 AI Agent 与典型工作流

### 1. 配置 MCP 客户端（推荐聚焦模式）

ADH 共有 **100 项 MCP 工具**。为避免一次性向大模型注入过多工具 schema 消耗上下文，**推荐启用聚焦视图 `adh mcp --focused`**：默认只暴露 28 项高频核心工具 + 1 个本地 `adh_find_tools` 按需检索工具，AI 检索后仍可直接调用全部 100 项 Host 工具；同时默认开启单 Agent 安全自动控制版本（写操作无需人工手抄 `_operation` 版本号）。

```json
{
  "mcpServers": {
    "adh": {
      "command": "adh",
      "args": ["mcp", "--focused"]
    }
  }
}
```

- 一键生成上述配置：`adh doctor --mcp-config --focused`（加 `--auto-start` 可在客户端拉起 MCP 时自动启动本地 Host）。
- 如需暴露全量 100 个工具，将 `args` 改为 `["mcp"]`。
- 若保存了多个 Host 地址，在 `args` 中追加 `"--endpoint", "http://127.0.0.1:8088"`。
- **切勿**将 `http://127.0.0.1:8088/mcp` 直接配给不支持桥接的客户端，始终通过 `adh mcp` 走 stdio。

### 2. 典型 AI Agent 逆向工作流示例

接入 Claude Code / Codex / Cursor 后，可直接用自然语言驱动分析：

- **场景 A：定位接口签名与加密算法**
  > “先调用 `quick_triage` 确认目标应用在线，然后开启 Java 加密捕获（`java_hook action=crypto`）和 TLS 明文捕获。我操作登录接口后，帮我用 `http_exchanges` 和 `live_captures` 关联 `X-Sign` 字段，并用 `crypto_evidence` 核验明文/密钥是否与标准摘要或 HMAC 一致。”
- **场景 B：追踪原生 SO 中隐藏的缓冲写入者**
  > “我在 `libtarget.so` 里已经定位到输出缓冲区地址，先用 `runtime_diagnostics` 查看当前活跃线程，再按 `analysis_guide(topic="writer")` 的步骤使用 `root_watch` 挂载硬件写观察点，拿到写入指令地址与内核调用链并符号化。”
- **场景 C：快速探查内存结构与动态脚本验证**
  > “用 `memory_read_chain` 从 `libtarget.so+0x12340` 按偏移 `[0x18, 0x0, 0x40]` 解引用读取上下文结构；如果需要解析自定义链表，用只读的 `script_eval`（QuickJS-ng）在进程内遍历并输出摘要。”

### 3. 常用控制权与持久任务命令

```bash
adh tasks list --limit 20                             # 查看近期异步任务
adh control snapshot --session <SESSION_ID>           # 查看当前会话控制权与版本
adh control recover --session <SESSION_ID> --disposition retain  # 恢复过期或残留租约（无需杀目标 App）
```

写操作版本围栏、操作员接管（`ADH_OPERATOR_TOKEN`）与 `unknown-no-replay` 语义详见 [docs/P1_OPERATIONS.md](docs/P1_OPERATIONS.md) 与 [docs/implementation/STATE_AND_OPERATIONS.md](docs/implementation/STATE_AND_OPERATIONS.md)。

---

## 从源码构建与验证

### 构建前置依赖

- Android SDK（`compileSdk 36`）与 build-tools，设置 `ANDROID_SDK_ROOT`
- Android NDK `28.2.13676358`，设置 `ANDROID_NDK_HOME`
- CMake、Ninja、JDK 17、Node.js 24、npm、Python 3.10+
- **Windows 注意**：所有 `tools/*.sh` 脚本必须在 **Git Bash**（`C:\Program Files\Git\bin\bash.exe`）中执行，不要用 PATH 上指向 WSL 的 `bash.exe`

### 编译原生 Agent、手机模块与启动 Host

```bash
# 1. 首次拉取第三方原生依赖（不纳入 Git）
bash tools/fetch_dobby.sh
bash tools/fetch_lsplant.sh   # 可选：启用 LSPlant Java 方法 Hook 后端
bash tools/fetch_quickjs.sh   # 可选：启用 script_eval 内置 QuickJS-ng 引擎
bash tools/fetch_qbdi.sh      # 可选：启用 QBDI 指令级 Trace 后端

# 2. 编译 Agent（arm64-v8a）并打包手机刷机包
bash tools/build_agent.sh
bash tools/build_bundle.sh    # 输出 injector/zygisk/dist/adh-bundle-v3.5.0.zip
# 正式发布签名构建：bash tools/build_bundle.sh --release（需要 keystore 与 libQBDI.so）

# 3. 另一终端启动 Host ADH Daemon
cd daemon
npm ci
npm start
```

### 运行测试

```bash
# Host 单元测试（不碰手机与目标进程）
cd daemon
node --test test/*.test.ts

# CLI 单元测试
cd ../cli
python -m pytest

# 按当前改动自动挑选最小定向验收脚本（避免无故全量刷机/冷启）
cd ..
node tools/verify_pick.mjs
```

完整构建、签名与多平台 Host 打包说明见 [docs/BUILDING.md](docs/BUILDING.md) 与 [AGENTS.md](AGENTS.md)。

---

## 项目结构

```text
agent/          libadh_agent.so 原生 Agent（C/C++ NDK，arm64-v8a，仅采集与执行）
daemon/         Host ADH Daemon（Node.js 24 / TypeScript，npm 包 adhd，索引/分析/MCP）
device/         Kotlin 多模块：:core 范围契约、:daemon AIDL 设备服务、:manager Compose UI
injector/       Zygisk 注入模块（memfd 加载）与完整刷机包构建
cli/            adh CLI 与并发 stdio MCP 网关（PyPI android-decrypt-hub 0.8.0）
shared/         跨语言共享协议契约与类型定义
proto/          线协议与 adh.device/1 设备协议规范
sandbox-app/    隔离模拟注入与确定性验收宿主（com.adh.sandbox）
sandbox-native/ 原生沙盒夹具与编译测试目标
tools/          依赖抓取、Agent/Bundle/Host 构建与定向验收脚本
docs/           架构、连接、状态操作、采集、MCP 工具、安全与发布文档
```

---

## 版本与升级

- **手机模块 OTA**：模块内置 `updateJson` 指向 `injector/zygisk/update.json`。KernelSU / SukiSU / KernelSU Next / Magisk 检测到更高 `versionCode` 后可直接在线更新，安装脚本会自动升级随包 `manager.apk` 并保留 `/data/adb/adh/scope.json`；若自动安装 APK 失败，点击模块 Action 按钮即可按版本重装。更新后重启手机。
- **电脑 Host 与 CLI 同步升级**：手机 OTA **不会**更新电脑端。请同步从 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 更新同版本 Host 包（继续通过 `ADH_DATA_DIR` 或 `daemon/.env.local` 指向原数据目录，不要切到空库），并执行 `pip install -U android-decrypt-hub`。
- **同版本配套要求**：当前版本（v3.5.0 / Binder24 / `adh.device/1` `lan-open`）要求 Host、手机模块、Device Daemon、Manager 与 CLI 成对升级，不保留已退役配对协议或旧 Agent TCP 通道的降级兼容。

---

## 安全边界与覆盖限制

- **仅限授权目标**：仅在自有或已获明确授权的应用与设备上使用，切勿将分析服务暴露到公网。Host 侧写操作受本地 operator 凭据、状态版本围栏与回执账本保护。
- **局域网调试信任模型**：手机局域网调试默认关闭；开启后采用开放调试模型（IP + 端口直连，无配对码/电脑审批）。TLS 仅保护传输加密，不构成首次接触的端点身份认证——开启后同一网段内任何可达该端口的客户端均可调试手机，请仅在可信局域网开启，用完即关（关闭后立即终止监听并断开所有现有 LAN 流）。
- **加密采集边界与盲区**：
  - `MessageDigest` / `Mac` / `Cipher` 的分片输入、输出与独立 AAD 各最多保留 **1024 字节**；晚附加、截断、覆盖缺口和事件丢失都会显式标记，绝不冒充完整。
  - `Signature` 分片链、自定义 JCA Provider、Android Keystore 中不可导出的密钥（`getEncoded()` 返回空）、`Cipher.wrap/unwrap`、密钥协商、PBKDF2/HKDF 以及应用自研算法或直接调用 `libcrypto` 的路径**不在**自动 Java 加密覆盖范围内（需使用显式 Native Hook 或 `script_eval` 进一步定位）。
- **验证层级区分**：单元测试、隔离沙盒模拟注入与真机 Zygisk 注入属于不同验证层级；沙盒通过不代表所有厂商 ROM、自定义 Provider 或强加固应用均自动通过。
- **平台边界**：正式支持 ABI 仅限 `arm64-v8a`；Host 的 `ADH_DATA_DIR` 请放在本地文件系统（勿放共享网络盘，避免 SQLite 并发写损坏）。完整安全模型见 [docs/SECURITY.md](docs/SECURITY.md) 与 [docs/threat-model.md](docs/threat-model.md)。

---

## 常见问题排查

| 现象 | 原因与处理方式 |
|---|---|
| `adh connect` 连手机 IP 报失败 | `adh connect` 连接的是**电脑 Host（`127.0.0.1:8088`）**，不是手机！先连本机 Host，再用 `adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}'` 连手机 |
| 勾选应用后 `process_list` 看不到目标 | 确认在 ADH Manager 已点击保存并**冷重启**了目标应用；若刚升级模块，先重启手机再打开目标应用 |
| 写工具报错 `CONTROL_REQUIRED` / 租约残留 | 启用 `adh mcp --focused`（默认开启单 Agent 自动版本填充）；若此前客户端异常断开遗留过期租约，执行 `adh control recover --session <SESSION_ID> --disposition retain` |
| Windows 运行 `tools/*.sh` 报 `Unknown file extension ".ts"` | PATH 上的 `bash` 指向了 WSL（自带旧版 Node）。请显式使用 Git Bash：`& 'C:\Program Files\Git\bin\bash.exe' -lc "..."` |
| 断连后不知道写操作是否生效（`unknown`） | **不要盲目重发写入**。用原 `OPERATION_ID` 执行 `adh tasks get <OPERATION_ID> --include-result --json` 核对真实回执 |

---

## 文档导航

| 文档 | 说明 |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | 开发者与 Agent 文档总索引（定位源码、符号与定向测试） |
| [docs/architecture.md](docs/architecture.md) | 分层架构、数据流与调用链 |
| [docs/implementation/CONNECTIONS.md](docs/implementation/CONNECTIONS.md) | 纯 LAN 直连、可选 USB、三种地址区分与信任边界 |
| [docs/implementation/STATE_AND_OPERATIONS.md](docs/implementation/STATE_AND_OPERATIONS.md) | 采集状态、控制器租约、写锁与 `unknown` 账本 |
| [docs/implementation/CAPTURE_AND_UI.md](docs/implementation/CAPTURE_AND_UI.md) | 加密/脱壳/SO/maps 采集与投影链路 |
| [docs/mcp-tools.md](docs/mcp-tools.md) | 全部 100 项 MCP 工具名称、用途与参数说明 |
| [docs/P1_OPERATIONS.md](docs/P1_OPERATIONS.md) | P1 持久任务、版本围栏与操作员接管协议 |
| [docs/P0_HOST_STATE.md](docs/P0_HOST_STATE.md) | Host 数据目录、初始化、保留策略与备份说明 |
| [docs/RELEASE_3.5.0.md](docs/RELEASE_3.5.0.md) | v3.5.0 完整更新内容与升级说明 |
| [docs/BUILDING.md](docs/BUILDING.md) | 从源码编译 Agent、模块包、Host 与验证指南 |
| [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md) | 脱敏实战逆向案例 |
| [cli/README.md](cli/README.md) | `adh` CLI 命令大全、MCP 代理与排障指南 |

---

## DecryptHub 生态

- [DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub) · [Telegram 交流群](https://t.me/decrypthubteam)
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub)（iOS 越狱版）· [iOS 官网与 APT 源](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore)（iOS 巨魔版，已归档停止维护）
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)（浏览器取证与逆向分析 MCP/CLI）

## 许可证

本仓库自有源码采用 [MIT](LICENSE) 许可证。构建时拉取的第三方依赖保留其各自许可证（其中 LSPlant 为 LGPL-3.0），完整声明见 [NOTICE](NOTICE)。
