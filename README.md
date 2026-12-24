# AndroidDecryptHub (ADH)

**中文** | [English](README.en.md)

![Version](https://img.shields.io/badge/version-v3.3.0-1f6feb)
![Platform](https://img.shields.io/badge/platform-Android%20arm64--v8a-3ddc84)
![License](https://img.shields.io/badge/license-MIT-blue)

AndroidDecryptHub（ADH）是面向 AI Agent 的 Android 运行时取证与逆向分析平台。它把轻量原生 Agent（`libadh_agent.so`）注入目标应用，在进程内执行 Hook、采集、Trace、内存/DEX 转储；电脑端的 Host ADH Daemon（`adhd`）负责索引、反汇编、证据核验、持久任务编排与 MCP 服务。所有能力通过 **MCP、仓内 `adh` CLI 和 HTTP/WS API** 提供给 AI Agent 与自动化客户端。

当前版本 **v3.3.0**（`versionCode 50`，Binder24，`adh.device/1` `lan-open`，**100 项 MCP 工具**），配套 CLI **`android-decrypt-hub 0.6.0`**。浏览器工作台已于 v3.0.0 移除，项目定位为 **Agent-First**。

同家族项目：[DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub) · [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub)（[iOS 官网](https://ios.decrypthub.com/) / [巨魔版](https://github.com/decrypthub/IOSDecryptHubTrollStore)）· [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## 核心能力

| 域 | 能力 |
|---|---|
| **Hook** | Java 方法 Hook（LSPlant 可选）、JNI/JNIEnv 拦截、native GOT / Dobby inline / 调用点 / 函数指针槽 Hook；支持显式槽位退役与控制权围栏 |
| **运行时采集** | Java 加密生命周期（`MessageDigest` / `Mac` / `Cipher` / `Signature`）、native TLS 明文（`SSL_read` / `SSL_write`）、HTTP 交换重组、文件与系统行为采集；对截断、缺口、丢失和未覆盖路径显式标记 |
| **分析与转储** | 内存搜索/读取/多跳指针链/写入与恢复、ART DEX 枚举、SO 重建、DEX 修复与方法体恢复、SQLite DEX 索引/搜索/引用、Capstone 反汇编、ELF native xref 与算法特征识别 |
| **Trace 与观测** | 内核辅助 `root_watch` 硬件观察点、可选 QBDI 指令 Trace、syscall trace/digest、Java/native 调用 Trace、flow 关联与会话切片 |
| **Agent 控制面** | 100 项 MCP 工具（聚焦视图 `adh mcp --focused` 暴露 28 项核心工具 + `adh_find_tools`）、受控进程内 QuickJS-ng `script_eval`、`memory_read_chain`、`batch_ops`、持久操作/CAS/控制器租约与 unknown-no-replay 语义 |
| **连接与部署** | Host ADH Daemon 默认端口 `8088`；USB 作为可选适配器；手机显式开启局域网后可按 IP + 端口直连 TLS（`8762`）；ADH Manager 管理注入范围、系统 CA、局域网开关与模块状态 |

工具完整清单见 [docs/mcp-tools.md](docs/mcp-tools.md)，能力边界与验证状态见 [docs/FEATURE_STATUS.md](docs/FEATURE_STATUS.md)。

## 架构

```text
Target app      libadh_agent.so       Hook / Capture / Trace / Dump
                                      abstract UDS only, no TCP / DB / heavy analysis
Device (root)   Zygisk + Device Daemon
                                      peer auth, Agent routing/bulk proxy,
                                      scope, files, ledger, runtime diagnostics
Device (UI)     ADH Manager           injection scope, system CA, LAN switch, module status
Host (PC)       adhd                  HTTP / WS / MCP / SQLite / DEX & ELF analysis / orchestration
AI / Operator   adh CLI / MCP client  observe, analyze, and drive capabilities
```

- **Agent**（`agent/`，C/C++ NDK）：运行在目标进程内，只做采集、Hook、Trace、Dump 和有界执行；监听抽象 UDS，不监听 TCP、不写数据库、不做重分析。
- **Host ADH Daemon**（`daemon/`，Node.js/TypeScript）：保存事件、构建 DEX/ELF 索引、反汇编与证据核验，提供 HTTP/WS、MCP 和持久操作编排。
- **Device**（`device/`，Kotlin 多模块）：`:core` 范围契约、`:daemon` AIDL 设备服务、`:manager` Compose 管理界面；只负责注入范围、模块状态、目标进程控制、证书/LAN 开关和轻量 Agent 能力代理。
- **CLI**（`cli/`，Python）：`adh` 连接 Host、执行工具/任务、把 `POST /mcp` 桥接为 stdio MCP。

分层边界与调用链见 [docs/architecture.md](docs/architecture.md) 与 [docs/INDEX.md](docs/INDEX.md)。

## 快速开始

### 环境要求

- 已 root、开启 Zygisk 的 `arm64-v8a` Android 手机（KernelSU、SukiSU 或 Magisk）。
- 运行 Host ADH Daemon 的电脑；设备连接支持可选 USB 或手机主动开启的局域网直连。
- 从源码构建另需 Android SDK（compileSdk 36）、NDK `28.2.13676358`、CMake、JDK 17、Node.js 24（脚本在 Git Bash 或 Linux 下运行）。

### 1. 安装正式包

从 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 下载配套文件：

- 手机模块：`adh-bundle-v3.3.0.zip`（KernelSU / SukiSU / Magisk 刷入后重启；安装脚本会自动升级随包 `manager.apk`）
- 电脑 Host：`adh-host-v3.3.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 Node 24 与 `adh 0.6.0`）

在 ADH Manager 中勾选需要注入的应用并保存，重启目标应用。手机在 Manager 的“连接”页开启局域网调试后，在电脑执行：

```bash
# 电脑：启动 Host 并保存连接地址
adh host start
adh connect 127.0.0.1:8088
adh doctor --mcp-config --focused

# 连接手机（使用 Manager 连接页显示的 IP 和端口）
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
adh tasks get OPERATION_ID --include-result --json
```

升级前请备份 Host 数据目录（默认 `adhd-data/`）与手机 `/data/adb/adh/`；Host、手机模块、Device Daemon 与 Manager 必须保持同版本配套（Binder24、`adh.device/1` `lan-open`）。

### 2. 接入 MCP 客户端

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

`adh doctor --mcp-config --focused` 可直接输出对应客户端配置。也可先用 `adh mcp`（默认 100 工具视图）或 `adh mcp --auto-start`。多个已保存 Host 地址时在参数中加 `--endpoint http://127.0.0.1:8088`。

### 3. 调用单个工具

```bash
pip install -U android-decrypt-hub
adh connect 127.0.0.1:8088
adh call <tool_name> --arguments '{"limit":3}' --json
adh run <tool_name> --arguments '{"action":"..."}' --json
```

`adh` 的安装、连接、任务、控制权与 MCP 参数说明见 [cli/README.md](cli/README.md)。

### 从源码构建

```bash
# 首次准备原生依赖
bash tools/fetch_dobby.sh
bash tools/fetch_lsplant.sh   # 可选：Java 方法 Hook 后端
bash tools/fetch_quickjs.sh   # 可选：script_eval 内置 QuickJS-ng
bash tools/build_agent.sh
bash tools/build_bundle.sh    # 输出 injector/zygisk/dist/adh-bundle-v3.3.0.zip

# 启动 Host（另一个终端）
cd daemon
npm ci
npm start
```

构建与真机验收细节见 [docs/BUILDING.md](docs/BUILDING.md) 和 [AGENTS.md](AGENTS.md)。

## 项目结构

```text
agent/          libadh_agent.so 原生 Agent（C/C++，arm64-v8a）
daemon/         Host ADH Daemon（Node.js/TypeScript，npm 包 adhd）
device/         Kotlin 多模块：:core 范围契约、:daemon AIDL 服务、:manager Compose UI
injector/       Zygisk 模块与刷机包构建
cli/            adh CLI 与 stdio MCP 网关（PyPI android-decrypt-hub）
shared/         跨语言共享契约与类型
proto/          线协议与设备协议文档
sandbox-app/    隔离模拟注入与确定性验收宿主
sandbox-native/ 原生沙盒夹具
tools/          构建、抓取依赖、验证脚本
docs/           架构、连接、采集、MCP、安全与发布文档
```

## 版本与升级

- **手机模块**：模块 `updateJson` 指向 `injector/zygisk/update.json`，KernelSU / SukiSU / Magisk 可检测并刷入新包；已保存的注入范围 `/data/adb/adh/scope.json` 保留。
- **电脑 Host 与 CLI**：手机 OTA 不会更新电脑端。请从 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 下载配套 Host 包（继续指向原 `ADH_DATA_DIR`），并执行 `pip install -U android-decrypt-hub`。
- 当前版本要求 Host、手机模块、Device Daemon、Manager 与 CLI 成对更新；不保留旧配对协议或旧 Agent 传输的兼容降级。

## 安全边界与限制

- 仅在拥有或已获授权的应用上使用；不要将分析服务暴露到公网。Host 修改操作受本机 operator 授权、版本围栏和回执账本保护。
- 手机局域网调试默认关闭；开启后仅 IP + 端口直连，无配对码/电脑审批。TLS 仅保护传输，不构成首次端点信任证明，仅在可信网络使用；关闭开关会结束监听和已有连接。
- 采集结果受有界缓冲区限制：Java 加密输入/输出/AAD 各最多保留 1024 字节；`Signature` 分片链、自定义 Provider、Keystore 内不可导出密钥、`Cipher.wrap/unwrap`、PBKDF2/HKDF 及直接调用 `libcrypto` 的路径不在自动覆盖范围内。
- 隔离沙盒、单元测试与真实 Zygisk 注入是不同验收层；模拟注入通过不代表所有 ROM、Provider 或目标应用均通过。
- 正式支持 ABI 为 `arm64-v8a`；ART 结构解析器在 Android SDK 35（主）与 36（次）验证。详见 [docs/SECURITY.md](docs/SECURITY.md) 与 [docs/threat-model.md](docs/threat-model.md)。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | 文档总索引与源码定位入口 |
| [docs/architecture.md](docs/architecture.md) | 分层架构与调用链 |
| [docs/implementation/CONNECTIONS.md](docs/implementation/CONNECTIONS.md) | USB / 纯 LAN 连接、地址与写入保护 |
| [docs/implementation/STATE_AND_OPERATIONS.md](docs/implementation/STATE_AND_OPERATIONS.md) | 采集状态、控制权、租约与 unknown 账本 |
| [docs/mcp-tools.md](docs/mcp-tools.md) | 100 项 MCP 工具清单与参数 |
| [docs/RELEASE_3.3.0.md](docs/RELEASE_3.3.0.md) | 当前版本发布说明 |
| [docs/BUILDING.md](docs/BUILDING.md) | 源码构建与依赖 |
| [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md) | 脱敏实战案例 |
| [cli/README.md](cli/README.md) | `adh` CLI 与 MCP 接入 |

## DecryptHub 生态

- [DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub)
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub)（越狱版）· [iOS 官网](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore)（巨魔版）
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)（浏览器取证与逆向分析）

## 许可证

本仓库自有代码使用 [MIT](LICENSE)。构建时拉取的第三方组件保留各自许可证，其中 LSPlant 为 LGPL-3.0，详见 [NOTICE](NOTICE)。
