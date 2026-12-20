# ADH v3.2.4 — Host 控制链/连接治理全面加固、Agent 低侵入洁净度优化与 `got_enum` 分页

> 发布日期：2026-12-20｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.4**（`versionCode 46`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.2**

## 本版新增与修复

### 一、Host 控制链、采集控制与连接治理

1. **遗留 `local:*` 通配控制锁可释放 + Host 阻塞方明示（#1 / #2）**：
   - 允许 operator 对账本中已存在的精确 `local:*` 键（含 `local:config:<deviceId>:*`）执行 `snapshot` / `release` / `resolve`（新建仍严格拒绝，且绝不自动释放）。
   - `operations(action="snapshot", resource="host")` 分开返回 `holders`（需 `release`）与 `uncertainResources`（需 `resolve`）；`CONTROL_HELD` 与 `UNKNOWN_EXECUTION` 报错直接列出阻塞资源键。
2. **`capture_controls` `runtimeToken` 跨重连稳定（#3）**：
   - `runtime.token` 剥离易变的传输层 `connectionId` 与冗余 `serial`，仅绑定目标进程代际（`agentInstanceId + pid + uid + starttimeTicks + deviceKey + package`）与实时 Hook/策略快照；`get` / `discover` / `apply` 在连接轮换后仍保持一致。
3. **只读 data 通道超时回收与 `capture_stop` 排空告警（#4）**：
   - 当只读 bulk/events data 流发生 `DEVICE_RPC_TIMEOUT`、`RPC_BACKPRESSURE` 或 `INVALID_FRAME` 时，Host 立即销毁该卡死 data 连接而不干扰控制通道，避免单会话永久卡死在 `CAPTURE_DRAIN_FAILED`。
   - `capture_stop` 同步暂停 `RuntimeEventReceiver` 并在 `drainedOk: false` 时于顶层返回 `warning` 与 `drainError`。
4. **`detect_summary` 同步与命名模块未导入符号降级（#5 / #6）**：
   - `capture_controls` 在 `capture_start`/`capture_stop` 后写入 `recordCaptureHooks`，`detect_summary` 准确反映 `armed: true/false`。
   - 命名 `sysModule`/`fileModule` 下未导入的 `not-found` 符号在同族有可用符号 active 且无冲突时降级为 `notApplicable`；真正部分失败返回明确错误码 `CAPTURE_PARTIAL_METHODS`（不再返回 `UNKNOWN`）；`capture_controls get` 新增 `pendingReason`。
5. **`earlyPlan` 回执透出与 Host 侧同构校验（#7 / #8 / #11）**：
   - `process_list`、`runtime_diagnostics` 透出 `earlyPlan` 回执；`early-status` 新增 `consumptionStatus`（区分 `never-consumed` / `consumed-none-installed` / `applied`）与 `earlyReceipt`。
   - `early-stage` 新增 Host 侧同构预检（`cryptoModule` 非空、模块串 ≤63 字符且 ≤8 个、步数 ≤16），并附带延迟加载私有 `.so` 与 fresh-process GOT 风险提示；`hook_plans put` 的 `STALE_PLAN_LIBRARY` 返回 `currentRevision`。
6. **ADB 连接幂等复用与死连接治理（#9 / #10）**：
   - `devices connect` 对同 `serial + transport + usbMode` 的在线连接做幂等复用（`reused: true`），不再重复叠加连接导致 `CONNECTION_AMBIGUOUS`。
   - 限制每设备保留的已关闭连接上限、标注 `active` 状态、记录连接开关生命周期日志，并对过期 `connectionId` 提示当前活跃 `connectionId`。

### 二、Agent 低侵入洁净度优化与 `got_enum` 分页

7. **降低空闲注入开销与进程副作用**：
   - 移除默认 10 秒高频 JNI 轮询线程 `reporter_watch_thread`（改为 `java_capture` 按需绑定，或 `debug.rt.reporter_watch=1` 显式开启）。
   - Agent 全量 `LOGI`/`LLOGI` 默认静默（仅保留 `ERROR`，`setprop debug.rt.verbose 1` 开启调试日志），并将 `adh_jni` tag 收敛为 `rt.jni`。
   - 合并 `control`、`bulk` 与 `wake_pipe` 至单一 `poll()` 监听线程，常驻监听线程从 2 个降为 1 个。
   - 5 MiB 全局事件环 `g_events` 改为按需匿名 `mmap` 懒分配，`libadh_agent.so` 静态 `.bss` 由 ~3.48 MiB 降至 **1.32 MiB**（空闲会话 `eventBufferKiB: 0`）。
8. **扩展 `compat_probe` 自观测与 `got_enum` 48 KiB 分页**：
   - `compat_probe` 新增 `threads`、`openFds`、`runtimeListeners`、`vmRssKiB`、`eventBufferKiB`、`verboseLogging` 及对应的 `baseline` / `delta`。
   - `got_enum` 支持 `offset`/`limit` 分页与 48 KiB 单页字节封顶（返回 `total`、`nextOffset`、`truncated`、`byteTruncated`），大 `.so` 无过滤枚举不再触发 `MAX_RESULT` 溢出。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.4.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.4-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.2`），或运行 `pip install -U android-decrypt-hub`。
