# ADH v3.2.0 — Manager 全新官网视觉重构 & Agent 实战稳定化六大升级

> 发布日期：2026-12-19｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.0**（`versionCode 42`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.0**

## 本版重点更新

### 1. ADH Manager 四页视觉重构（对齐 DecryptHub 官方设计语言）
- **官方品牌图标与克制排版**：使用官方渡鸦 SVG 矢量路径（`281×251`，8 条独立路径），去除外框与首页信息重复堆叠，将状态与核心指标收口为极简图形化卡片。
- **外观切换**：支持系统跟随 / 浅色 / 深色三态主题切换并持久化。
- **应用页重构**：新增 **已开启 / 个人 / 系统** 三标签过滤，开关收进右侧三点菜单，卡片直接以状态视觉呈现开启情况。
- **零抖动切页与兜底修复**：消除切页时的 `Scaffold` 嵌套与进度条布局跳动；修复 `ScopeScreen` 在 `ON_RESUME` 重入时 `runCatching` 吞掉 `CancellationException` 导致闪现错误提示的问题。

### 2. Agent 实战可用性六大修复
1. **控制租约加固与免杀进程恢复**：
   - Runtime 租约按 Agent 声明上限协商（最高 `120s`），扩大续租窗口并对瞬时繁忙/离线/版本冲突重试，不再轻易断续。
   - 新增显式恢复链路：`capture_controls(action="recover", disposition="retain"|"cleanup")` 与 `adh control recover --session <sid>`，支持在租约过期、存在残留资源或孤儿租约时保留现场证据直接恢复控制权，无需杀死目标进程。
2. **消除 `capture_start` / `recipe http_capture` 假成功**：
   - 0 Hook 安装时返回 `ok: false, on: false, code: "NO_HOOKS_INSTALLED"` 及可执行 `hint`；`http_capture` 显式暴露 `captureArmed` 与 `captureError`。
3. **`java_hook` 大 `byte[]` 完整产物捕获**：
   - 超过 `1024 B` 的 `byte[]` 参数/返回值自动快照（单 blob 上限 `256 KiB`，按 `12 KiB` 分块写入 `JAVA_HOOK_BLOB`），原文本保留短 hex 预览并附 `blob=jb_<hookId>_<seq>` 引用；Host 自动拼装并持久化去重到 artifact store。
   - `capture_detail` 自动附带 `blobs[]` 元数据并支持 `includeBlobs/blobOffset/blobLimit/blobFormat`；新增只读工具 `artifact_read`（MCP 工具总数 97）支持按 `blobId` 或 `sha` 分页读取完整字节。
4. **split-APK 内嵌 `.so` 按模块名寻址**：
   - Agent `mem.c` / `got.c` 结合 `dl_iterate_phdr` 识别 `split_config.*.apk!/lib/.../*.so` 映射区段并标注真实 `.so` 路径，`memory_maps` / `maps_query` / `native_symbols` / `native_hook` 可直接按模块名寻址。
5. **Agent 友好的分页与摘要输出**：
   - `memory_maps` / `maps_query` 默认 `limit: 100`，支持 `offset`/`nextOffset` 分页与 `summary: true` 按模块聚合（需全量原始数据时可传 `raw: true`）。
   - `http_exchanges` 默认 `summary` 摘要模式（`limit: 20`，仅输出请求行、状态、长度与 160 字预览），支持 `host`/`url`/`method`/`status`/`offset` 过滤，传 `seq:<N>` 或 `includeBodies: true` 按需下钻完整正文。
6. **错误解包去套娃**：
   - `checkedResponse()` 逐层解包内嵌业务错误并保留真实内层错误码（`CONTROLLER_BUSY` / `NO_HOOKS_INSTALLED` / `CONTROLLER_EXPIRED` 等），不再被外层 `DEVICE_OPERATION_FAILED` 掩盖根因。

## 验证摘要

- **离线门禁**：`check_release_versions`（`3.2.0 / code 42`）、`check_docs_index`、`test_docs_index`（19/19）、`test_module_scripts`、`test_host_release`、`generate_mcp_docs --check`、`daemon` TypeScript 与全量单测（1,032 passed）、Android Gradle `:core:test :daemon:testReleaseUnitTest :manager:testReleaseUnitTest`、`adh-cli` pytest（61 passed）全部通过。
- **真机实测（PGP110 / Android 15 / SukiSU Ultra）**：
  - 全新 Manager UI 在真机验证四页切换零抖动、三标签过滤与外观切换正常。
  - 在 `com.spotify.music` 上实测确认：`memory_maps(summary=true)` 将 3,706 个 region 压缩为 1,897 B；`native_symbols(module="liborbit-jni-spotify.so")` 从 `split_config.arm64_v8a.apk` 成功解析 2,242 个真实符号；`capture_start` 无效模块诚实返回 `NO_HOOKS_INSTALLED`；`capture_controls(action="recover", disposition="retain")` 在遇到 `CONTROLLER_BUSY` 时成功恢复 120s 租约且未重启目标进程。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.0`），或运行 `pip install -U android-decrypt-hub` 升级至 **0.5.0**。
