# ADH v3.3.0 — QuickJS-ng 受控脚本逃生舱、多跳指针链与批处理原语、聚焦 MCP 视图与自动控制版本

> 发布日期：2026-12-23｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.3.0**（`versionCode 50`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.6.0**

## 本版新增能力与修复

### 一、受控轻量进程内 QuickJS-ng 脚本逃生舱（`script_eval`）

1. **在保持 Zygisk `memfd` 隐蔽性与零常驻线程前提下补齐自由脚本表达力**：
   - Agent 新增可选内嵌 `quickjs-ng v0.10.1`（MIT，仅纯 C11 核心引擎，无 libc/os/filesystem 模块；`tools/fetch_quickjs.sh` 自动拉取，导出符号严格维持 7 个引导入口不变）。
   - 每次 `script_eval` 调用创建并立即销毁独立 `JSRuntime`/`JSContext`，强制四重上限：内存 `1..32 MiB`（默认 `8 MiB`）、栈 `512 KiB`、墙钟中断超时 `50..10000 ms`（默认 `2000 ms`）、输出 `<= 48 KiB`。
   - 暴露受控全局对象 `adh`：`adh.mem.{readHex, readUtf8, readU32, readU64, readPtr, region, writeHex}`、`adh.mod.{base, findExport}`、`adh.ptr.{add, sub, untag}`、`adh.java.{classExists, getStaticField}`、`adh.args` 与 `adh.emit`/`console.log`。内存写操作默认关闭，须 Host 显式同时传入 `allowWrite:true` 与 `confirm:true`。

### 二、高频探索组合原语与误差自愈

2. **`memory_read_chain`（只读）**：支持绝对地址或 ASLR 安全 `module+0xoffset` 自动解析基址 + 最多 8 跳 ARM64 指针链解引用（默认剥离 TBI/MTE 高位标签）+ 自动解码 `hex`、`asciiPreview`、`u32`/`u64` 与 `cString`，遇 NULL 或不可读内存清晰返回已走完的 `hops` 与 `stoppedAtHop`。
3. **`batch_ops`**：单次往返顺序执行 1..16 步 ADH 工具；纯读批处理自动免除写锁 CAS，含写/分析步骤严格走 P1 门禁，禁止递归嵌套。
4. **未知工具名自愈**：`handleMcp` 遇到未知工具名时在 `-32602` 错误消息与 `data.similarTools` 中返回最接近的真实工具名列表。

### 三、CLI / MCP 零摩擦化（`adh 0.6.0`）

5. **聚焦核心工具视图（`adh mcp --focused` / `ADH_MCP_PROFILE=focused`）**：将 100 个平铺工具收敛为 28 个精选核心工具（自动压缩超长描述）+ 本地 `adh_find_tools` 按需检索全量工具，且仍可直接调用全部 100 个 Host 工具；`adh doctor --mcp-config --focused` 支持一键生成对应客户端配置。
6. **单 Agent 安全自动控制版本（默认开启，可用 `--no-auto-control` 关闭）**：写工具未显式传 `_operation` 且返回 `CONTROL_REQUIRED` 时，代理自动观测一次 `operations(snapshot)`，仅在未被操作员接管/暂停/隔离时填入版本提交一次；显式传入过期 `_operation`（`STALE_CONTROL`）或操作员持锁（`CONTROL_HELD`）仍严格失败关闭。

### 四、边缘 Bug 修复

7. **Agent `mem.c`**：`build_maps_json_paged` 补齐 `adh_untag(target_addr)`（修复 ARM64 TBI 指针按地址查 maps 0 命中）与 `snprintf` 缓冲区溢出保护（`rec[1024]`）。
8. **Device Daemon `DeviceOperations.kt`**：修复账本在 `>= 512` 条未决 `unknown` + 其余已终态记录达到 1024 上限时因硬留 512 条终态导致 `operations.resolve` 触发 `LEDGER_FULL` 死锁的问题。
9. **门禁对齐**：更新 `tools/verify_v26_footprint.sh` 匹配 `exports.map` 现行 7 符号白名单。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.3.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.3.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.6.0`），或运行 `pip install -U android-decrypt-hub`。
