# ADH v3.7.0 — 百万级二进制分页追踪、VMP 符号反虚拟化、`decrypthub-vmp-core` 独立解耦与四层发版加固

> 发布日期：2026-12-29｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.7.0**（`versionCode 55`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.10.0**（依赖独立共享包 `decrypthub-vmp-core >= 0.1.0`）

## 本版新增能力与修复

### 一、百万级 QBDI 二进制分页追踪与 60s 长追踪预算全链路贯通

1. **三模式百万级 Trace（C Agent → Kotlin Device → TypeScript Host）**：Agent QBDI 支持 `full`（≤262,144）、`compact`（≤2,000,000 零反汇编 8B/条）与 `edge`（≤1,000,000 非顺序跳转边 24B/条，覆盖 10M–50M 指令，`budget` ≤50,000,000、`timeMs` ≤60,000）；`adh_qbdi_read_ex` 与 `agent.bulk.read` 原生支持 Base64 二进制分页（`format:"bin"` 上限 4096 条/页，兼容旧端自动降级 128 条 JSON）。
2. **60s 预算透传与 JSON 页宽对齐**：Device Daemon 新增 `AgentRuntime.MAX_REQUEST_BUDGET_MS`（60s）并把 RPC 剩余预算透传至 Agent Socket，修复超过 10s 的 VMP 追踪被强杀触发 `UNKNOWN_EXECUTION`；`runtime_transfers.c` 按格式区分页预算（`bin ? 60000 : 30000`），确保 `full + recordRegs` 稳定落在 `validateTracePage` 33,280B 校验内；`did-not-run`（`seen==0`）及时释放 15–30 MiB 分页缓冲。
3. **TraceDB 导出/合并与双语黄金对拍**：Host 新增模块化 `trace_slicer.ts` / `vmp_trace_analyzer.ts` / `tracedb_exporter.ts`（支持跨 4KB 页白盒 LUT 合并、NZCV 标志切片、非 GPR store barrier、`outDir` 数据根防穿越、7 列加权与 `manifest.json` `rebased` 算址脚本），与共享包 `decrypthub-vmp-core` 由 `test_cross_lang_trace_parity.py` 守卫 1:1 语义一致。

### 二、`decrypthub-vmp-core` 独立共享包与 VMP 符号反虚拟化加固

4. **独立共享 VMP 核心（`decrypthub-vmp-core 0.1.0`）**：将 18 模块 PC 侧 VMP 引擎拆出为独立 PyPI 包，提供 Register-VM `VRF` + Stack-VM `VSP` 符号提升、SSA CSE 临时变量分解、Unicorn `edge`/`dispatcher` 录制与外部 `.so`/JNI 确定性边界回放，并同步修复 `free()`/`memset()` 瞬态 AES-128/256 密钥捕获、ARX/Feistel 表达式 DAG 防指数爆炸、`sdiv`/`asr`/`wN` 零扩展、路径穿越阻断与 `trace_dispatch` 首命中栈快照。

### 三、Android 15 兼容性、线程池防护与控制面去债

5. **Android 15 `jni_hook` `SIGILL` 根治与 RELRO 并发锁**：`jni_hooks.c` 改为 `JNINativeInterface` 函数表槽原子替换（彻底避开 Android 15 `libart.so` near-branch `SIGILL`），`got.c` 增加进程级 `g_ro_page_lock` 串行化 RELRO `mprotect` 替换与恢复，`jni_hook(action="list")` 增加 60 KiB 帧预算防截断。
6. **线程池稳定性与 ARM64 PAC / 16B VMP 补丁守卫**：进程内共享唯一 `libQBDI.so` 句柄并封顶 `ADH_QTRACE_MAX_THREAD_VMS = 8` 根治多线程池 OOM；`observationControlsVersion = 2` 支持 API 1 兼容 `prctl(PR_GET_NAME)` 15B 线程名过滤与 `live_captures(groupByThread:true)`；Agent 侧 `XPACLRI` + Host 侧多 VA 掩码净化 Android 15 PAC 栈帧；`vmp_patch_guard.ts` 补齐 `STP [sp,#-imm]!`、寄存器偏移 `LDR [x30,...]`、`ADD x30 + RET` 与 `x16` PLT 掩码校验。
7. **声明式 `TOOL_POLICIES` 单一真源与控制面审计修复**：收敛 100 项 Host 工具策略至单一 `TOOL_POLICIES` 表；修复设备锚定 `analyze_app(deviceId)` `checkpoint()` 误报 `TARGET_CHANGED`、`inspectSessionControlHealth()` 正确识别 `uncertain`/`paused`、`installSymbolHooks` `excludeMainThread` 布尔校验、`batch_ops` 多会话升 `global`、`describeHttp` `runtimeEffect` 端点与 `adh host stop` 托管端口识别。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.7.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.7.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.10.0`），或运行 `pip install -U android-decrypt-hub`。
