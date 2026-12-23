# Android DecryptHub

**中文** | [English](README.en.md)

Android DecryptHub（ADH）是一套**专为 AI Agent 设计的 Android 运行时取证与逆向分析工具**。它把一个轻量原生 Agent（`libadh_agent.so`）注入到勾选的应用中执行 Hook、采集、追踪与内存/DEX 转储，由电脑上的 Host ADH Daemon（`adhd`）完成索引、反汇编、证据核验与编排，并通过 **MCP / 仓内 [`adh` CLI](cli/README.md) / 机器 API** 将全部逆向与分析能力直接交给 AI Agent。同家族生态：[DecryptHub 官网](https://decrypthub.com/) · [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub)（[iOS 官网](https://ios.decrypthub.com/) / [巨魔版](https://github.com/decrypthub/IOSDecryptHubTrollStore)）· [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)。

**v3.3.0 Agent-First 架构**：浏览器工作台已全面移除。Agent 专注采集与执行（内置按需隔离 QuickJS-ng 脚本逃生舱 `script_eval`），Device 服务负责本机认证、路由与有界账本，电脑 Host 负责编排、存储、分析与 **100 项 MCP 工具**（含 `quick_triage`、`memory_read_chain`、`batch_ops`、`script_eval` 与聚焦视图 `adh mcp --focused`）；手机 ADH Manager 仅负责注入范围、系统 CA 证书、局域网调试开关与模块维护。入口见[文档库索引](docs/INDEX.md)、[v3.3.0 发布说明](docs/RELEASE_3.3.0.md)、[当前迁移表](docs/capability-platform/MIGRATION.md)和[调用示例](docs/capability-platform/QUICKSTART.md)。

Hook 与分析策略由 AI Agent 通过 MCP 工具或 `adh` CLI（`adh call` / `adh run`）驱动，全部写操作共用共享操作层、代际校验与回执账本。旧 [P5 验收](docs/P5_ZYGISK_EXTENDED_ACCEPTANCE.md) 为历史切片，不代替当前 3.3.x 验收。

## 开发与实现文档

开发者 / Agent 先读[文档库索引](docs/INDEX.md)，再按专题定位架构、实际调用链、文件/符号和定向测试。修改实现后同一提交回写索引与专题，规则见 [AGENTS.md](AGENTS.md)。当前版本已内置[无需 USB/ADB 的局域网 IP+端口直连](docs/implementation/CONNECTIONS.md)，Host 与手机端（Binder24、Agent、Device Daemon、Manager）须保持同版本配套。

## 能做什么

**只影响勾选的应用。** 在手机上的 ADH Manager 里勾选注入范围并保存，然后重新打开该应用。主进程和 `:core` 这类子进程都会注入。没勾选的应用不会注入。

**用代理看 HTTPS。** 手机负责系统 CA 管理；Java trust-manager bypass 由 Host 显式执行 `java_hook action=bypass`。native 的 `SSL_read` / `SSL_write` 明文由显式捕获方案控制。注入与连接本身不会自动安装这些 Hook。

**记录 Java 加密。** Host 可显式执行 `java_hook action=crypto`，或用方案中的 Java 方法步骤观察这些接口；原来的方法照常执行：

| 接口 | 记下什么 |
| --- | --- |
| `javax.crypto.Cipher` | `init`、`update`、`updateAAD`、`doFinal`。包括 AES（CBC、GCM 等）和走 `Cipher` 的 RSA 加解密 |
| `javax.crypto.Mac` | `init`、`update`、`doFinal`、`reset`。例如 HmacSHA256 |
| `java.security.MessageDigest` | `update`、`digest`、`reset`、`clone`。例如 MD5、SHA-256 |
| `java.security.Signature` | `initSign`、`initVerify`、`sign`、`verify`。例如 SHA256withRSA |

每条记录按接口能力包含算法名、操作、密钥、IV、输入和输出。Manager 仅负责连接／授权、APP 注入范围与模块维护，不再编辑算法策略。方法是否支持、是否实际安装，以目录、安装回执和事件为准。

这些情况记不到，或只能记到一部分：

- MessageDigest、Mac、Cipher 已按对象与生命周期串联分片输入，输出缓冲区重载和 Cipher 流式输出也关联；输入、输出和独立 AAD 各最多保留 1024 字节。晚附加、覆盖缺口、异常和截断会明确标记，不能冒称完整。
- Signature 的分片输入链、自定义 Provider 和未观察到的初始化不在上述完整性承诺内。
- 密钥放在 Android Keystore 里时，`getEncoded()` 为空，密钥字段就是空的。
- `Cipher.wrap` / `unwrap`、密钥协商、PBKDF2 / HKDF 没有钩。
- 应用自己实现的算法，以及直接调用 `libcrypto` 的路径，不走上面四个 Java 接口。冷门 Native EVP 算法预设已移除；通用 Native 逆向能力仍可通过明确的 Hook 方案使用，不能把它当成自动算法覆盖。

**继续往下看实现。** 同一个注入进程里还可以：

- Hook Java 方法、JNI 和 native 函数（GOT、inline、调用点、函数指针槽）。
- 搜索和导出内存，枚举已加载的 DEX，修复并重建 DEX，反汇编 so。
- 在电脑上做 DEX 索引、搜索、引用关系和算法特征识别。
- 通过 MCP 让分析程序直接查询，或使用 `adh` CLI / HTTP API 读取结果。工具清单见 [docs/mcp-tools.md](docs/mcp-tools.md)。

## 环境

- 一台已 root、并开启 Zygisk 的手机（KernelSU 或 Magisk）。正式支持的 ABI 是 **arm64-v8a**。
- 一台运行 Host ADH Daemon 的电脑。设备管理支持可选 USB 和手机主动开启的 LAN。
- 从源码构建时还需要 Android SDK、NDK `28.2.13676358`、CMake、JDK 17 和 Node.js 24。脚本在 Git Bash 或 Linux 下运行。

## 正式安装包

在 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 下载配套手机模块 `adh-bundle-v3.3.0.zip` 和对应系统电脑包 `adh-host-v3.3.0-{windows-x64,darwin-arm64,linux-x64}.zip`，并核对随附 SHA-256。电脑包内置 Node 24 与配套 `adh` CLI（`0.6.0`）；解压后直接执行 `adh host start` → `adh connect 127.0.0.1:8088` → `adh doctor --mcp-config --focused`（一步体检并输出精简聚焦版 MCP 配置 JSON），无需手工装 Node 或 Python。手机连接信息统一在 ADH Manager“连接”页查看，首页不放电脑回环地址或 CLI 命令。

## 快速开始

### 1. 核对旧配置

升级前备份原 Host 数据目录（默认是旧工作目录里的 `adhd-data/`）和手机上的 `/data/adb/adh/`。手机备份包含应用范围 `scope.json`、Host 地址 `host.endpoint` 及已有的设备身份和配对资料，请私下保存。旧 Host 使用外置采集目录时，同时保留原 `ADH_CAPTURES_DIR`。

用同一版本的 Host、模块和 ADH Manager，就地更新并保留应用数据。Manager 的签名须与已安装版本一致。切换 Host 工作目录时，将 `ADH_DATA_DIR` 指向原目录。启动后在 ADH Manager 核对应用范围。细粒度 Hook 方案用 `adh run hook_plans` 提交。源码安装见[构建指南](docs/BUILDING.md)，保留目录的细节见 [P0 存储说明](docs/P0_HOST_STATE.md#初始化与存储)。

### 2. 手机开启局域网，电脑直连

先按[文档索引](docs/INDEX.md)查看[连接专题](docs/implementation/CONNECTIONS.md)。手机在“连接”页开启局域网调试后，电脑直接使用显示的 IP 和端口，无配对码、电脑审批或 USB/ADB 前置步骤。

```bash
# 电脑：先启动当前 Host（首次在 daemon 执行 npm ci）
cd daemon
npm start
# 另一个电脑终端
adh connect 127.0.0.1:8088
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
adh tasks get OPERATION_ID --include-result --json
```

当前正式版为 **v3.3.0**（Binder24、`adh.device/1` `lan-open`），Host 与手机模块/Manager/Device Daemon 须成对更新，不保留旧配对协议兼容。TLS 保留加密，首次 IP 端点不是独立可信认证；开启后可达该端口的客户端都可调试，仅在可信网络使用。关闭开关即结束所有局域网连接。

USB 是可选适配器，不是 LAN 首连前提；连接失败不降级、不重放写入。详细的 USB 显式连接、三种地址和写入保护见连接专题。

### 3. 读取首条诊断结果

用上一步返回的 `deviceId` 和 `connectionId` 读取诊断，核对设备型号和状态版本。设备断开后重新连接再读一次。隔离沙盒的回执带 `synthetic: true`。

```bash
adh call devices --arguments '{"action":"info","deviceId":"DEVICE_ID","connectionId":"CONNECTION_ID"}' --endpoint http://127.0.0.1:8088
```

### 在隔离沙盒复验

准备 Node.js 24、JDK 17、Android SDK 和 Git Bash（Windows）。在仓库执行以下命令。Windows 使用 Git Bash 的 `./gradlew` 或 PowerShell 的 `.\gradlew.bat`。

```bash
cd device
./gradlew :daemon:writeDeviceRpcFixtureClasspath
cd ../daemon
npm ci
node test/fixtures/upgrade_quick_start.ts
```

脚本在临时目录放入 0.6.0 格式的旧配置，执行安装包共用的范围初始化，再通过 Host 的实际 HTTP 路由及 JVM 设备沙盒验证旧值、身份连接和诊断回执。输入 `stop` 可关闭沙盒并清理临时文件。沙盒使用回环连接，默认安装包在 Android 上的部署和升级另行验收。

## MCP 客户端

用我们已开源的 `adh` CLI 接 AI 客户端（PyPI 包 `android-decrypt-hub`，源码在本仓 [`cli/`](cli/README.md)）：

```bash
pip install android-decrypt-hub
adh connect 127.0.0.1:8088      # 按包固定：adh connect 127.0.0.1:8088/<包名>
```

客户端的 MCP 配置（`adh mcp` 把 Host 的 `POST /mcp` 转成 stdio，客户端只认这个）：

```json
{
  "mcpServers": {
    "adh": {
      "command": "adh",
      "args": ["mcp"]
    }
  }
}
```

客户端可通过 `GET http://127.0.0.1:8088/api/mcp/config` 获取当前 Host 的标准接入配置，或在 `adh status` 查看服务与配套更新提示。

## 各部分怎么分工

| 位置 | 做什么 |
| --- | --- |
| 目标应用里的 `libadh_agent.so` | hook、采集、trace、dump。不做数据库和重分析 |
| 手机上的 Zygisk 模块和 ADH Manager | 决定注入哪些应用、管理 CA 证书与局域网开关、查看模块状态及更新 |
| 电脑上的 Host ADH Daemon（`adhd`） | 保存记录，做 DEX 索引、反汇编与证据核验，提供 MCP 与机器 API |
| 电脑上的 `adh` CLI | 连接 Host、执行工具/持久任务、把 HTTP MCP 桥接为 AI 客户端 stdio |

默认 Host HTTP/WS/MCP 端口为 `8088`，用 `ADH_HTTP_PORT` 修改。Agent 通过认证的 Device/Runtime 本地通道通信；没有旧 Agent TCP 监听或自动 `adb reverse` 回退。Host 修改操作需要本机 operator 授权，不要将分析服务暴露到公网。

## 在 KernelSU 或 Magisk 里更新

模块信息里有一条 `updateJson`。KernelSU、SukiSU、KernelSU Next 和 Magisk 会读取这个地址。远端的 `versionCode` 比手机上已安装的更高时，模块页面会出现更新。点更新会安装新的 zip，并在安装脚本里自动覆盖安装配套的 ADH Manager；若自动安装失败，点击模块 Action 按钮会按版本核对并重新安装随包 `manager.apk`。已经勾选的注入范围留在 `/data/adb/adh/scope.json`，不会被清空。更新后重启手机。**Root 管理器只更新手机模块、Device Daemon 与随包 Manager，不会更新电脑 Host 与 `adh` CLI。** 请同时在 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 更新配套 Host，并执行 `pip install -U android-decrypt-hub` 更新 CLI；已有 Host 必须继续指向原数据目录。

没有 `updateJson` 的旧模块使用管理器里的「从本地安装」。按[快速开始](#快速开始)备份并核对旧配置。

## DecryptHub 生态

- [DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub)
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub)（越狱版） · [iOS 官网](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore)（巨魔版）
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)（浏览器取证与逆向分析 MCP/CLI）

## 许可证

本仓库自己的代码使用 [MIT](LICENSE)。构建时拉取的第三方组件仍使用各自的许可证，其中 LSPlant 是 LGPL-3.0。见 [NOTICE](NOTICE)。
