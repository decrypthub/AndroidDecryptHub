# ADH v3.0.0 — Agent-First 运行时取证与逆向分析平台

> 发布日期：2026-12-16｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.0.0**（`versionCode 38`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.3.0**

## 核心定位升级

**ADH v3.0.0 全面确立 Agent-First 定位**：移除浏览器工作台（`panel/` 与面板隐式写捷径），将全部运行时取证、Hook、采集、内存/DEX/ELF 逆向分析与硬件追踪能力（95 项 MCP 工具 + 机器 API）直接交付给 AI Agent，通过 `adh` CLI（stdio MCP 网关）驱动。

## 本版主要变化

1. **移除浏览器工作台（Breaking）**：
   - 删除 `panel/` 前端、静态页及 `panel_intent` 隐式写捷径；`/`、`/index.html`、`/{package}` 返回 JSON 404。
   - 保留 `/mcp`、`/{package}/mcp`、`/api/*`、`/ws` 机器事件流以及全部采集、脱壳、索引、反汇编、证据核验后端。
2. **Waves 1–4 跨层安全与稳定性加固**：
   - **Agent**：强化本地控制围栏与显式恢复、内存安全读、GOT 唯一槽位预备与发布账本、Java 安装互斥锁与 JCA 生命周期采集链、独立安全回执与完整结果分离。
   - **Device Daemon / Manager**：分离 1 MiB 实时完整回执与 32 KiB 持久摘要（保留目标代际与 CAS 元数据）、有界命令输出与会话工作池、证书导入输入校验、精确状态反馈。
   - **Host Daemon**：保留直接/嵌套 Agent 业务错误原文而不放宽目标/unknown 围栏、改进事件流与历史管理。
3. **更新推送闭环修复与补齐**：
   - **手机模块 `action.sh` 升级兜底修复**：对比已装 `com.adh.manager` 的 `versionCode` 与模块 `module.prop`，当自动安装失败或非 bootmode 刷入时，点击模块 Action 会校验 `manager.apk.sha256` 并执行覆盖升级（不再因已装旧版而跳过）。
   - **手机 Manager 更新检查优化**：首页更新检查增加 5 分钟内存缓存（手动刷新绕过缓存）；点击“有更新”优先打开人类可读的 GitHub Release 页面。
   - **Host 与 CLI 非阻塞更新提示**：Host 启动后异步检查 `update.json`（`ADH_NO_UPDATE_CHECK=1` 可关闭，CI/测试自动禁用），有新版本时在启动日志和 `/health` 报告升级链接；配套 `adh` CLI `0.3.0` 在 `adh connect` 与 `adh mcp`（仅输出至 `stderr`，不污染 `stdout` JSON-RPC）提示可用更新。
4. **配套 `adh` CLI 0.3.0**：
   - 支持反向代理路径前缀探测（如 `/adh/mcp` 探测 `/adh/health`，失败不静默回退根 `/health`）。
   - stdio 网关支持最多 8 路普通请求并发与独立 2 路 `notifications/cancelled` 取消通道，避免长工具阻塞取消通知。

## 升级说明

- **手机端（Root 管理器 OTA 或本地刷入）**：在 KernelSU / SukiSU / Magisk 中安装 `adh-bundle-v3.0.0.zip` 并重启。`/data/adb/adh/scope.json` 会保留。Manager 沿用既有签名证书以支持就地升级。
- **电脑端（需同步更新）**：Root 管理器只更新手机端，**不会更新电脑 Host 与 CLI**。请从 [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v3.0.0) 下载配套 `adh-host-v3.0.0-windows-x64.zip`（升级时保持原 `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`），并执行 `pip install -U android-decrypt-hub` 升级 CLI 到 `0.3.0`。
- **安全边界**：开启手机局域网调试后，任何能访问该端口的客户端均可调试，仅在可信网络使用；关闭开关立即断开所有 LAN 流。
