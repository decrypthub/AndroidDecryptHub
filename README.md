# AndroidDecryptHub (ADH)

**中文** | [English](README.en.md)

![Version](https://img.shields.io/badge/version-v3.8.0-1f6feb)
![Platform](https://img.shields.io/badge/Android-arm64--v8a-3ddc84)
![CLI](https://img.shields.io/badge/CLI-android--decrypt--hub%200.11.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

面向 **AI Agent** 的 Android 运行时分析平台。手机端通过 Zygisk 注入轻量 Agent，电脑端 Host Daemon 提供存储、反汇编、索引与 **100 项 MCP 工具**，通过 `adh` 接入 Claude Code、Codex 或 Cursor。

## 能做什么

- **加密与网络明文**：按需观察 `Cipher` / `Mac` / `MessageDigest` / `Signature` 与 TLS 明文，重组 HTTP 请求并核验摘要/HMAC。
- **Java / JNI / Native Hook**：支持 Java 方法（可选 LSPlant）、`RegisterNatives`、`JNI_OnLoad`、`JNIEnv` 以及 Native `got` / `inline` / `sites` / `vtable` Hook。
- **内存、脱壳与静态分析**：支持 ASLR 指针链读取、可逆内存写入、DEX 脱壳与索引、SO 重建、Capstone 反汇编和魔改算法扫描。
- **硬件观察点与指令 Trace**：`root_watch`（perf / eBPF uprobe V2，支持 32KB/64KB 抓窗、范围过滤与内核态 AES 筛选）免 ptrace 监控读写与执行，支持 Mode-0 进程外只读观测与可选 QBDI 指令追踪。
- **PC 侧 VMP 逆向与仿真闭环**：`adh mcp` 原生内置 9 项共享 `vmp_*` 工具（`x30`/白盒/重定位表静态分析与反汇编、Unicorn ARM64 混合仿真 + `hook_pcs` 精确断点、轨迹折叠与 Stage-4 随机向量 Oracle 自动验真）。
- **隐蔽注入与脚本**：通过 `memfd` 加载避免路径暴露，内置受控 `quickjs-ng`（`script_eval`）方便在进程内探查结构。

## 快速开始

### 1. 手机端安装模块（已 root、开启 Zygisk 的 arm64-v8a）

1. 从 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) 下载 `adh-bundle-v3.8.0.zip`，在 KernelSU / SukiSU / Magisk 中刷入并**重启手机**。
2. 打开 **ADH Manager**，勾选目标 App 并保存，然后**冷重启目标 App**。
3. 切换到 **连接** 页，开启 **局域网调试**，记下手机显示的 IP 与端口（默认 `8762`）。

### 2. 启动电脑端 Host 并连接手机

安装 CLI（Python 3.10+）并启动 Host（Node.js 24+）：

```bash
pip install -U android-decrypt-hub

# 在仓库目录启动 Host（默认监听 0.0.0.0:8088，供局域网调试；本机通过 127.0.0.1:8088 连接）
cd daemon
npm ci
npm start
```

另开终端保存 Host 地址并连接手机：

```bash
# 注意：这里填的是电脑 Host 地址，不是手机 IP
adh connect 127.0.0.1:8088
adh doctor --mcp-config --focused

# 局域网直连手机（把 PHONE_IP 换成 Manager 显示的 IP）
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
adh tasks get <OPERATION_ID> --include-result --json
```

也可走 USB：先 `adh call devices --arguments '{"action":"discover"}' --json`，再用返回的 `serial` 与 `transportId` 连接。

### 3. 接入 AI 客户端

推荐开启 **`--focused`**（暴露 28 个高频核心工具 + `adh_find_tools` 按需检索，避免一次性塞进 100 个 schema）：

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

需要全量 100 个工具时把 `args` 改为 `["mcp"]`。接好后直接提问即可，例如：

> “先调用 `quick_triage` 确认目标应用在线，开启 Java 加密和 TLS 明文捕获。我操作登录后，帮我定位 `X-Sign` 的生成位置并做证据核验。”

## 说明与边界

- **地址别混**：`adh connect` 连的是电脑 Host（默认监听 `0.0.0.0:8088`，本机连接填 `127.0.0.1:8088`），手机 IP 通过 `devices` 工具连接。
- **同版本配套**：当前 **v3.8.0**（`versionCode 56`）要求手机模块、Manager、Host 与 `adh 0.11.0` 配套升级；手机 OTA 不会更新电脑端。
- **仅限授权与可信网络**：Host（`0.0.0.0:8088`）与开启后的手机局域网调试均对同一网段可直连，请仅在可信局域网使用、用完即关，切勿暴露到公网；仅支持 `arm64-v8a`。

## 文档与开发

- [文档总索引](docs/INDEX.md) · [100 项 MCP 工具清单](docs/mcp-tools.md) · [CLI 说明](cli/README.md) · [v3.7.0 更新说明](docs/RELEASE_3.7.0.md) · [安全说明](docs/SECURITY.md)
- 从源码构建与测试：[docs/BUILDING.md](docs/BUILDING.md)（Host：`cd daemon && node --test test/*.test.ts`；CLI：`cd cli && python -m pytest`）。Windows 下运行 `tools/*.sh` 请使用 Git Bash。

## DecryptHub 生态

[DecryptHub 官网](https://decrypthub.com/) · [IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) · [WebDecryptHub](https://github.com/decrypthub/WebDecryptHub)

## 许可证

自有源码采用 [MIT](LICENSE) 许可证；第三方依赖声明见 [NOTICE](NOTICE)（含 LSPlant 的 LGPL-3.0）。
