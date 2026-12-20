# ADH v3.2.3 — 极速 `.dynsym` 解析、`memory_search` 上下文预览、只读探查不推版本、`tls:true` 与 `java_hook` 零命中诊断

> 发布日期：2026-12-20｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.3**（`versionCode 45`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.2**

## 本版新增与修复

1. **`java_hook` 0 命中诊断字段（Agent + Bridge DEX）**：
   - `AdhJavaHookBridge` 新增 `firstHitMs` 记录首次命中时间戳；`java_hook(action="status")` 每条钩子现输出 `classLoader`、`installedAtMs`、`firstHitMs` 与 `verdict`（`"fired"` | `"installed-never-fired"`），与 `native_hook` 的诊断口径完全对齐。
2. **极速 ELF64 动态符号读取 `readDynSymbolsLive`（50MB 级大 `.so` 90s+ → ~3s）**：
   - `native_symbols` 与 `capture_start(tls=true)` 预检现精准只读 ELF 头、Program Header、`PT_DYNAMIC`、Hash 表与 `.dynsym`/`.dynstr`，无需整库 dump 整个 `PT_LOAD` 镜像即可返回完整动态符号表。
   - `native_symbols` 新增 `strippedLikely: boolean` 与针对 stripped/hidden 模块的 `native_analyze` / `native_xref` / `memory_search` 建议提示。
3. **`capture_start(tls=true)` 与 SSL 导出预检**：
   - 支持 `tls: true` 仅通过 `capture_policy(families="d=0,h=0,s=0,a=0,t=1,e=0,y=0")` 启用 `SSL_write` / `SSL_read`；若目标 `cryptoModule` 未导出 SSL 符号，直接明说 `SSL_write/SSL_read not exported in <module> (likely statically linked or stripped)`。
   - `captureInstallVerdict` 对 `tls: true` 与 `nativeCryptoRetired` 不再将已退役的 15 个 `-1` 旧 native crypto 计数器算进 `attempted`。
4. **`memory_search` 上下文预览 & 只读探查不递增 `revision`**：
   - `memory_search` 新增可选 `contextBytes`（1..512），一次返回命中前后窗口的 `contextAddr`、`contextOffset`、`contextHex` 与可打印 `preview`。
   - `memory_search`、`memory_scan_magic`、`got_enum`、`java_enum`、`art_dexfiles`、`object_inspect`、`file_probe`、`detect_modules`、`trace_digest`、`jni_field_digest` 标记为 `readonlyProbe`，保留全部 P1 围栏但不递增 Host `revision`，可复用同一 `_operation` 连续探查而不触发 `STALE_CONTROL`。
5. **`process_list` 默认仅列活跃会话 & UTF-8 编码统一**：
   - `process_list` 默认只返回 `online: true` 会话，传 `includeHistory: true` 查看全部离线历史。
   - MCP HTTP 响应补齐 `charset=utf-8`，`capture_controls` 错误文案统一为清晰英文；配套 `adh-cli 0.5.2` 加固 Windows UTF-8 兜底，并新增 `adh host stop --force` 与 `adh host start --reconnect <serial>`。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.3.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.3-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.2`），或运行 `pip install -U android-decrypt-hub`。
