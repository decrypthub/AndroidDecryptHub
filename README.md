# Android DecryptHub

Android DecryptHub（ADH）是一套 Android 运行时分析工具。它把一个轻量程序注入到你勾选的应用里，观察这个应用在运行时做了什么：网络、加密、Java 方法、native 函数、内存和 DEX。重的分析放在电脑上，不放进目标应用。

**2.0.0 分层**：Agent 提供 Hook／逆向能力，Device 服务负责认证、路由和有界传输；电脑 Host 负责编排、日志持久化和分析。面板与 CLI/MCP 共用 Host，可信手机 SDK 也能独立调用相同 Device 能力。手机不提供 MCP，也不运行日志分析数据库。入口见[当前迁移表](docs/capability-platform/MIGRATION.md)、[调用示例](docs/capability-platform/QUICKSTART.md)和[最终验收范围](docs/capability-platform/FINAL_ACCEPTANCE.md)。

常用 Hook 在电脑设置中按功能／方法两级控制；自定义方案由 MCP `hook_plans` 与 Python CLI `adh call/run hook_plans` 提交，共用执行层，分别报告保存与实际安装。旧 [P5 验收](docs/P5_ZYGISK_EXTENDED_ACCEPTANCE.md)是历史切片，不代替当前 2.0.0 验收。

## 开发与实现文档

开发者 / Agent 先读[文档库索引](docs/INDEX.md)，再按专题定位架构、实际调用链、文件/符号和定向测试。修改实现后同一提交回写索引与专题，规则见 [AGENTS.md](AGENTS.md)。纯 LAN 首次授权无需 USB/ADB 是明确要求；[当前首次配对缺口](docs/implementation/CONNECTIONS.md)尚未实现，不能把预先 ADB 配对后的无线连接当完成。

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
- 用浏览器查看采集结果，或通过 MCP 让分析程序直接查询。工具清单见 [docs/mcp-tools.md](docs/mcp-tools.md)。

## 环境

- 一台已 root、并开启 Zygisk 的手机（KernelSU 或 Magisk）。正式支持的 ABI 是 **arm64-v8a**。
- 一台运行 Host ADH Daemon 的电脑。设备管理支持 USB 和已配对的 LAN。
- 从源码构建时还需要 Android SDK、NDK `28.2.13676358`、CMake、JDK 17 和 Node.js 24。脚本在 Git Bash 或 Linux 下运行。

## 正式安装包

在 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 下载配套模块 `adh-bundle-v2.1.1.zip` 和 Windows x64 电脑包 `adh-host-v2.1.1-windows-x64.zip`，并核对随附 SHA-256。电脑包包含 Node 24、ADB、编译后的面板及独立版本的 `adh` CLI；解压运行 `start.cmd`，另开 `cli.cmd` 执行 `adh connect 127.0.0.1:8088`。其他系统使用同标签源码构建。手机首页显示的是在电脑终端执行的 CLI 命令，不再扫描或展示电脑局域网网页地址。

## 快速开始

### 1. 核对旧配置

升级前备份原 Host 数据目录（默认是旧工作目录里的 `adhd-data/`）和手机上的 `/data/adb/adh/`。手机备份包含应用范围 `scope.json`、Host 地址 `host.endpoint` 及已有的设备身份和配对资料，请私下保存。旧 Host 使用外置采集目录时，同时保留原 `ADH_CAPTURES_DIR`。

用同一版本的 Host、模块和 ADH Manager，就地更新并保留应用数据。Manager 的签名须与已安装版本一致。切换 Host 工作目录时，将 `ADH_DATA_DIR` 指向原目录。启动后在 ADH Manager 核对应用范围。细粒度 Hook 方案用 `adh run hook_plans` 提交。源码安装见[构建指南](docs/BUILDING.md)，保留目录的细节见 [P0 存储说明](docs/P0_HOST_STATE.md#初始化与存储)。

### 2. 确认设备连接

在电脑上运行以下命令启动配套 Host ADH Daemon。

新版默认使用认证 Device RPC；Agent 的本地控制和独立数据通道由 Device 服务路由，不默认监听旧 Agent TCP，也不自动配置 `adb reverse`。首次连接、重新连接和目标选择是明确操作；连接失败不会静默换手机、换旧通道或重放写入。

```bash
cd panel
npm ci
cd ../daemon
npm ci
npm start
```

`npm start` 会先构建当前面板，再启动同仓 Host；`npm test` 同样先构建，不依赖 Git 中的预编译 HTML。生成的 `daemon/public/` 不进版本控制。
已有数据位置可写入不进 Git 的 `daemon/.env.local`：`ADH_DATA_DIR` 指向原数据根，外置捕获目录继续设置 `ADH_CAPTURES_DIR`。正常启动和 Host watch 使用同一文件，外部显式环境变量优先；不要把 operator 凭据放进示例或提交。

用配套 `adh` CLI 发现 USB 设备，将返回的 `serial`、`transportId` 填入连接命令，然后用 `adh tasks get` 查看连接操作状态。示例用电脑上的默认 Host 地址。

```bash
adh call devices --arguments '{"action":"discover","transport":"adb"}' --endpoint http://127.0.0.1:8088
adh run devices --arguments '{"action":"connect","transport":"adb","serial":"SERIAL","transportId":"TRANSPORT_ID"}' --endpoint http://127.0.0.1:8088
adh tasks get OPERATION_ID --endpoint http://127.0.0.1:8088
```

连接操作显示 `succeeded` 后，列出已验证连接。已有配对的设备也可按 [LAN 说明](docs/P4_LAN_AUTH.md#公共调用顺序)连接。

```bash
adh call devices --arguments '{"action":"list"}' --endpoint http://127.0.0.1:8088
```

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

脚本在临时目录放入 0.6.0 格式的旧配置，执行安装包共用的范围初始化，再通过 Host 的实际 HTTP 路由及 JVM 设备沙盒验证旧值、身份连接和诊断回执。给最后一条命令加 `--serve`，打开终端输出的 `WORKBENCH_URL` 可以查看这次留下的任务。输入 `stop` 可关闭沙盒并清理临时文件。沙盒使用回环连接，默认安装包在 Android 上的部署和升级另行验收。

## MCP 客户端

用我们已开源的 `adh` CLI 接 AI 客户端（PyPI 包 `android-decrypt-hub`，源码 [decrypthub/adh-cli](https://github.com/decrypthub/adh-cli)）：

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

网页顶栏的 MCP 面板就是这三段，地址按当前页面生成。

## 各部分怎么分工

| 位置 | 做什么 |
| --- | --- |
| 目标应用里的 `libadh_agent.so` | hook、采集、trace、dump。不做网页、数据库和反汇编 |
| 手机上的 Zygisk 模块和 ADH Manager | 决定注入哪些应用，查看模块状态，停止或重启目标进程 |
| 电脑上的 Host ADH Daemon（`adhd`） | 保存记录，做 DEX 索引和反汇编，提供网页和 MCP |

默认 Host 网页/CLI 端口为 `8088`，用 `ADH_HTTP_PORT` 修改。Agent 通过认证的 Device/Runtime 本地通道通信；没有旧 Agent TCP 监听或自动 `adb reverse` 回退。Host 修改操作需要本机 operator 授权，不要将分析服务暴露到公网。

## 在 KernelSU 或 Magisk 里更新

模块信息里有一条 `updateJson`。KernelSU、KernelSU Next 和 Magisk 会读取这个地址。远端的 `versionCode` 比手机上已安装的更高时，模块页面会出现更新。点更新会安装新的 zip，并在安装脚本里重新安装附带的 ADH Manager。已经勾选的注入范围留在 `/data/adb/adh/scope.json`，不会被清空。更新后重启手机。**KernelSU 只更新手机模块、Device Daemon 与随包 Manager，不会更新电脑 Host。** 本版不保留旧协议兼容，请同时更新配套 Host；已有 Host 必须继续指向原数据目录。

没有 `updateJson` 的旧模块使用管理器里的「从本地安装」。按[快速开始](#快速开始)备份并核对旧配置。

## 许可证

本仓库自己的代码使用 [MIT](LICENSE)。构建时拉取的第三方组件仍使用各自的许可证，其中 LSPlant 是 LGPL-3.0。见 [NOTICE](NOTICE)。
