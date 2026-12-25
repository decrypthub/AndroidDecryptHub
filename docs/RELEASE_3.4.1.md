# ADH v3.4.1 — `root_watch` 2.1（全核 per-CPU 瞬时捕获 + SIGSTOP 原子挂点）、多槽 GOT/硬卸载重装与控制面闭环修复

> 发布日期：2026-12-25｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.4.1**（`versionCode 52`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.7.1**

## 本版新增能力与修复

### 一、`root_watch` 2.1 — 彻底解决短命工作线程竞态与主线程噪声

1. **系统级全核硬件断点（`perCpu: true`）**：自动读取 `/sys/devices/system/cpu/possible` 对全部 CPU 核心打开 `perf_event_open(pid=-1, cpu)`，并按 `sample_pid == target_pid` 精准过滤。每次请求临时创建、存活仅数毫秒的新工作线程在执行首条目标指令的瞬间即可被捕获，彻底消除 `/proc/<pid>/task` 周期扫描延迟。
2. **主线程噪声过滤（`excludeMainThread: true`）**：在 `stopOnHit`、两阶段 `dynamicWatch` 与配额扣减前直接跳过主线程命中（`sample_tid == pid`），并在汇总中如实汇报 `mainThreadFiltered` 与 `otherPidFiltered`。
3. **命中瞬时冻结与安全恢复（`stopOnHit: true`）**：Stage-1 命中时向目标进程发送 `SIGSTOP`、短时确认 `TASK_STOPPED`，在目标冻结状态下完成 `mem=` 快照（标注 `source: "process-memory-sigstop-paused"` 与 `snapshotConsistent: true`）以及 Stage-2 观察点挂接，随后在输出 I/O 前立即 `SIGCONT` 恢复；注册信号处理与 `atexit` 兜底确保异常退出也不会遗留冻结进程。
4. **两阶段动态观察点支持指针解引用（`dynamicWatch: { reg, offset?, deref?: true, postOffset?, width?, mode? }`）**：Stage-1 命中 VMP 入口后可直接从 VM 上下文结构体解引用 `*(reg + offset) + postOffset` 并为该命中线程挂上 Stage-2 数据写观察点。
5. **内置真机验证模式 `--self-test-percpu`**：已在 Android 15（API 35，8 核 ARM64 真机）上完成实机内核验证（8/8 CPU 全开、过滤主线程、零轮询捕获新线程、`SIGSTOP` 冻结读取与 Stage-2 捕获目标写入、`SIGCONT` 正常退出）。

### 二、`native_hook` 与 `capture_detail` 实战痛点修复

6. **`mode=got` 多槽位 + `R_AARCH64_ABS64` / APS2 全覆盖**：`adh_got_symbol_slots` 统一扫描 `DT_JMPREL`、`DT_RELA` 与 `DT_ANDROID_RELA`（APS2），覆盖 `JUMP_SLOT`、`GLOB_DAT` 及零加数 `ABS64` 全部导入槽位（最多 8 槽并同步卸载还原），解决混淆库同一导入存在多槽导致 GOT Hook 漏抓的问题。
7. **`mode=inline` `hard: true` 硬卸载后允许同目标安全重装**：硬卸载后目标字节还原且既有 Dobby 跳板保持完整；以相同 `memAfter` 形态重新安装同一目标地址时，先校验现网字节仍等于已还原的原始序言（所有权保护），随后直接回写已保存的补丁字节并复原槽位，不再消耗新槽或要求重启 App。
8. **`native_hook` 新增 `excludeMainThread: true`**：在命中记录前通过原始 `SYS_getpid` 过滤主线程命中，配合 `mode=inline` + `traceInsns` 零竞态捕获短命工作线程调用。
9. **`capture_detail` / `live_captures` 自动符号化与统一内存窗口投影**：`capture_detail` 对 `NATIVE_HOOK` 自动解析寄存器并在会话在线时将 `addr`、`x30`（`lr`）与 `bt[]` 映射为 `module+0xoffset`；对 `NATIVE_HOOK_MEM`（及 `live_captures(includeText=true)`）自动输出带可读 `text` 的统一 `windows[]` 结构。

### 三、控制面流转、观测与 CLI 体验修复

10. **Operator → AI 控制权释放同步清理租约缓存**：`operations(action="release")` 与 `resolve` 一并调用 `clearResolvedRuntimeController`，避免切换后下一次 AI 写入撞上旧 epoch 的 `STALE_CONTROL` 抖动。
11. **`stateRevision` 直接可见**：`devices(action="list")` 顶层直接输出每个设备的 `lastStateRevision`；Device 侧抛出 `STALE_DEVICE_STATE` 时在错误信息中直接附带 `current stateRevision=<N>`。
12. **`analyze_app` 与 `java_call` 清晰报错与建议**：`analyze_app` 支持 `launch: false` 严格复用并给出明确 `TARGET_OFFLINE` / `LAUNCH_FAILED` / `AGENT_CONNECT_TIMEOUT` 提示；同步 `java_call` 超时时明确建议切换 `detach: true` + `java_call_result` 及恢复步骤。
13. **CLI `0.7.1` 新增 `adh host restart-target --package <pkg> [--claim]`**：一条命令完成冷重启、等待注入上线与可选租约接管，取代手工拼接 `force-stop` / `monkey` / `recover` 脚本。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.4.1.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.4.1-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.7.1`），或运行 `pip install -U android-decrypt-hub`。
