# ADH v3.6.0 — 面向复杂 VMP 的三层协同分析引擎、eBPF V2 / Mode-0 零注入与全链路稳定性加固

> 发布日期：2026-12-28｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.6.0**（`versionCode 54`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.9.0**

## 本版新增能力与修复

### 一、统一 PC 侧 VMP 静态 / 仿真 / 验证闭环（9 个共享 `vmp_*` MCP 工具）

1. **统一共享 `vmp_core/` 引擎（与 IDH 逐字节同步）**：在 `adh mcp`（含 `:8088` 不可达时的离线回退）原生暴露 9 个面向复杂商业 VMP 的 PC 侧 MCP 工具，不再让后期分析被迫脱离 ADH：
   - `vmp_analyze_binary`：ELF64 / Mach-O 64 ARM64 静态 VMP 体检与 SQLite 索引缓存（`BinaryIndexCache`），自动检出 `x30`-相对内联跳转表分发器 + BFS 反虚拟化、间接 `br`/`braa` 分发器、直接 `svc #0/#0x80`（含系统调用符号名）、ARMv8 加密页、8KB–512KB 白盒 LUT 高熵区、导出符号/节表与多程序共享解释器调用点聚类；
   - `vmp_disasm`：静态 ARM64 反汇编与二进制检视（`disasm`/`bytes`/`symbols`/`strings` 四模式），自动解析符号/PLT/`adrp+add/ldr`/syscall 注释与 Unicorn PIE `0x100000000+` 地址归一，并在 `.data.rel.ro` 上解析 `R_AARCH64_RELATIVE` 计算跳转表目标；
   - `vmp_snapshot_for_emu`：从在线设备捕获寄存器、栈与指针窗口为标准 `emu_bundle/` 快照目录；
   - `vmp_emu_run`：内置 Unicorn ARM64 混合仿真工作台（空闲链表堆/mmap、TLS 金丝雀、libc/AAPCS64 `va_list`/232 槽 `JNIEnv` 桩、Lazy Live-Fetch 按需拉页、零开销精确断点 **`hook_pcs`** + 指针解引用读内存、`memoryMap` 与 `heap`/`stack` 区域标注、运行时自动提取 FIPS-197 AES-128/256 密钥调度表）；
   - `vmp_emu_dispatch` / `vmp_emu_diff`：动态 VMP 分发器追踪与主动 opcode 0..255 探测（自动附带 `handlerDisasm`），以及双输入首条 PC/访存差分定位；
   - `vmp_analyze_trace`：纯 PC 侧轨迹折叠与分析（`vmp`/`slice`/`diff` 三模式，过滤 `br x16/x17` PLT 噪声，`max_preview` 控制响应体积，支持 `x30-ret-table`、512 KiB 白盒表合并与 `--track-simd`）；
   - `vmp_probe_crypto`：差分雪崩矩阵探测 + `ts`/`nonce`/`device_id`/`tracer_pid` 多参敏感性与静默防篡改检测（`silentAntiTamperDetected`）；
   - `vmp_verify_oracle`：Stage-4 自动化算法验真闭环，对候选 Python 实现跑 N 组随机向量并与本地 Unicorn / 真机逐字节比对 `parityRate`。

### 二、`root_watch` eBPF V2 与 Mode-0 零注入进程外观测

2. **`root_watch` 内核态 eBPF V2 升级**：单窗口读上限提至 **32KB**（总计 **64KB**，覆盖匿名堆解密字节码与大状态块），新增 `filter=REG=0xLO..0xHI` 范围过滤、`gate=0xADDR:TTL_MS` 跨探针时序门控、`post_filter=`（`aes128_sched`/`aes256_sched`/`zlib_magic`/`min_entropy`/`ascii_prefix`）、紧凑 `"ADHB"` 二进制输出帧（`bin_out=` + `.schema.json`）及 `fallback_perf=1` 匿名堆/JIT 降级，已在真实 Linux 5.10 内核自测与未注入进程实测零丢失通过。
3. **Mode-0 Agentless 观测与 Android 15 父 UID cgroup 解冻**：新增 `runtime.oopMaps`、`runtime.oopMemoryRead`、`runtime.thaw`；修复 Android 15 `CachedAppOptimizer` 冻结父节点 `/sys/fs/cgroup/uid_<uid>/cgroup.freeze=1` 导致叶节点解冻无效的问题（`DeviceRuntimeDiagnostics.freezerPaths()` 向上安全遍历子 cgroup 路径）。

### 三、全栈深度审计修复与编译型 VMP 基准闭环

4. **Native Agent / Host / Device / CLI 稳定性修复**：
   - 修复 `qbdi_trace.c` 缓冲区下溢/内存泄漏、`java_call.cpp` detached 竞态与 U+0800+ Unicode 转义、`java_lsplant.cpp`/`jni.c` JNI 本地引用泄漏、`got.c` 裸指针解引用、`native_hooks.cpp` TBI 标签与锁外状态读、`root_watch.c` 停采排空与 `tracked_tids` 回收、`post-fs-data.sh` 残留 supervisor 锁清理；
   - 修复 `devices.ts` 错误字段提升回归、`operations.ts`/`task_store.ts` 异常路径丢失恢复元数据、`mcp.ts` 同步工具绕过 `scopedCallback`、`java_hook_blobs.ts` 跨会话分片碰撞、`java_call_args.ts` 原始数组形状校验、`DeviceRootWatch.kt` `ready:false` 误判 `uncertain`；
   - 修复 `cli/host_manager.py` Windows 原生 Win32 PID/端口探测、`cli/stdio.py` UTF-8 延迟绑定。
5. **跨平台编译型 L1–L4 VMP 基准与 Claude Code / ACP 黑盒评测**：新增 `vmp-benchmark/`（L1–L4 真实 ARM64 基准、Android `vmpBench` 沙盒、Layer-5 300/300 Oracle 黑盒门禁与 `run_claude_dogfood.py` Claude Code / ACP 自动化闭环测试）。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.6.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.6.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.9.0`），或运行 `pip install -U android-decrypt-hub`。
