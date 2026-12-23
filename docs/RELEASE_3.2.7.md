# ADH v3.2.7 — 大进程 Maps 分页防爆帧、设备账本自动归档、硬件断点错误透传与操作链健壮性增强

> 发布日期：2026-12-23｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.7**（`versionCode 49`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.5**

## 本版修复与增强

### 一、大进程 `/proc/self/maps` 安全分页与端侧过滤

1. **彻底修复大型 App `maps` 超帧导致 `AGENT_UNAVAILABLE` 雪崩**：
   - Agent `cmd_maps` 新增 `build_maps_json_paged`，强制单页 400 KiB 安全字节预算（即使经过 AOSP `JSONObject` `/` 转义也严格低于 `AgentFrame.MAX_RESPONSE_BYTES` 768 KiB 与 `DeviceRpc.MAX_FRAME` 1 MiB），并支持端侧 `offset`、`limit`、`path`、`perm`、`addr` 过滤与分页元信息（`returned`、`nextOffset`、`hasMore`）。
   - Device Daemon `AgentRequests` 放行受控 `maps` 可选标量参数；`AgentCapabilities` 显式区分 `AgentFrameFault` 并返回 `AGENT_FRAME_TOO_LARGE`，不再吞成不透明的 `AGENT_UNAVAILABLE`。
   - Host `sendCmd('maps')` 透明完成多页拼接（最多 32 页），使 `maps_query`、`memory_maps`、`native_backtrace`、`native_symbols`、`memory_disasm`、`dump_so`、`analyze_app` 在数千至上万 VMA 的大型商业进程上均稳定可用；`maps_query` / `memory_maps` 将 `path`/`perm`/`addr` 下推至 Agent 端单帧返回，并对旧版设备端自动兼容回退。

### 二、设备端操作账本自动安全归档

2. **消除长时间重度逆向下的 `LEDGER_FULL` 写入中断**：
   - Device Daemon `DeviceOperations` 在记录数达到 1024 上限时，自动按时间顺序将最旧的一批已终态记录（`succeeded` / `failed` / 已解决 `unknown`）原子归档至 `device-rpc/archive/operations-auto-<ts>-r<rev>.json`，同时保留最近 512 条终态记录及全部活跃 `running` / 未决 `unknown` 记录，不修改 `revision`，不破坏既有 8 MiB 单体容量红线；仅当全为未决记录导致无法归档时仍严格拒绝 `LEDGER_FULL`。

### 三、硬件断点错误透传与 Host 诊断增强

3. **修复 `hw_watch` 错误被吞为 `DEVICE_OPERATION_FAILED (failed without detail)`**：
   - Agent `agent_cmds.c` 为 `hw_watch` 响应补齐顶层 `ok` 与 `error` 字段（保留原 `result` 兼容）；Host `runtime_gateway.ts` 同步兜底读取 `result.error`，即使对接旧版 Agent 也能准确上报底层失败原因。
4. **操作链与工具防错**：
   - `devices(action="reconcile")` 缺 `deviceId` 时优先从已记录操作中推断唯一 `deviceId`，无法确定则返回明确 `INVALID_ARGUMENT`，彻底修复 `Cannot read properties of undefined (reading 'toLowerCase')` 崩溃。
   - `operations(action="get")` 支持按已记录的精确设备子操作 ID（如 `<opId>-d1`）反查父操作并标出 `matchedByDeviceOperationId`（不做后缀猜测）。
   - `root_watch` 缺 `id` / 非法 `action` / 离线会话改抛明确 `INVALID_ARGUMENT` / `TARGET_OFFLINE`，不再返回泛化 `OPERATION_FAILED`。
   - `quick_triage` 新增 `sessions.versionMismatches` 与 `host.warnings`，当在线进程 `agentVer` 与 Host 版本不一致时主动告警并给出升级提示。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.7.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.7-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.5`），或运行 `pip install -U android-decrypt-hub`。
