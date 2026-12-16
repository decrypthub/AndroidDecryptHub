# ADH v3.1.0 — AI Agent 极速上手、跨平台交付与自动化发布闭环

> 发布日期：2026-12-16｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.1.0**（`versionCode 39`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.4.0**

## 本版核心增强

1. **AI Agent 实战盲操体验升级（96 项 MCP 工具）**：
   - 新增只读单次入口工具 **`quick_triage`**：一次调用返回 Host 状态、已连设备、实时 Runtime 会话、已保留捕获分类统计、最近 DEX/SO 产物，以及可直接执行的下一步工具调用模板（零副作用、不需要写锁）。
   - 升级 MCP `initialize.instructions` 首连指引，明确 `quick_triage` 入口、`devices` 的 `adb`/`lan` 传输名和 `_operation` 写操作版本规则。
   - 新增高频错误自愈提示（`errorHint`）：针对 `CONTROL_REQUIRED`、`STALE_CONTROL`、`UNSUPPORTED_TRANSPORT`、`NO_SESSION`、`DEVICE_OFFLINE`、`AGENT_TIMEOUT`、`CAPTURE_LOSS`、`UNKNOWN_EXECUTION` 自动附带一步可执行的恢复提示 `hint`。
2. **首次体验压缩为一键启动（配套 `adh-cli 0.4.0`）**：
   - 新增 **`adh host start|stop|status|logs`**：自动发现本机便携包或源码目录，一键后台拉起并托管 Host ADH Daemon，已有运行实例自动复用不破坏。
   - 新增 **`adh doctor`**：一键体检 CLI / 本地 Host / 更新状态 / 实时在线目标，支持 `--mcp-config` 直接输出可粘贴至 Cursor / Claude Desktop / Codex 的标准 MCP 配置 JSON。
   - 新增 **`adh mcp --auto-start`**（opt-in）：AI 客户端启动 MCP 时若本机 Host 未在线，自动后台拉起再桥接 stdio（日志仅走 `stderr`，不污染 `stdout` JSON-RPC）。
3. **跨平台 Host 打包、正式签名配置与 CI 发布流水线**：
   - `tools/build_host_release.mjs` 全面支持 **Windows x64、macOS（Apple Silicon / x64）与 Linux（x64 / arm64）** 便携包（POSIX 自动生成 `start.sh` / `cli.sh`）。
   - `device/manager` 与 `device/daemon` 支持通过环境变量/Gradle 属性（`ADH_KEYSTORE_FILE` / `ADH_KEYSTORE_PASSWORD` / `ADH_KEY_ALIAS` / `ADH_KEY_PASSWORD`）托管正式发布签名证书，未设置时兼容既有本机签名身份，保障老用户 OTA 就地升级不断链。
   - 新增 `.github/workflows/release.yml`：tag 触发自动跑门禁测试并构建上传三平台 Host 便携包。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线更新或刷入 `adh-bundle-v3.1.0.zip` 并重启，`/data/adb/adh/scope.json` 保留不变。
- **电脑端**：下载对应系统（Windows / macOS / Linux）的 `adh-host-v3.1.0-<platform>.zip`（升级时保留原 `ADH_DATA_DIR`），并执行 `pip install -U android-decrypt-hub` 升级 CLI 到 `0.4.0`。随后可直接用 `adh host start` + `adh doctor` 完成接入。
