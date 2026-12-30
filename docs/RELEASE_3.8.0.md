# ADH v3.8.0 — OLLVM / VMP 全链路深度审计加固：真机活体混合仿真、`QFL1` 二进制全量追踪、QBDI 热触发与全栈分页防截断

> 发布日期：2026-12-30｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.8.0**（`versionCode 56`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.11.0**（依赖 `decrypthub-vmp-core >= 0.2.0`）

## 本版新增能力与修复（18 项深度审计闭环 `ADH-01`–`ADH-18`）

### 一、VMP 活体混合仿真与 `decrypthub-vmp-core 0.2.0` 升级

1. **修复 `vmp_snapshot_for_emu` 读内存空包并接通真机 `live_oracle`（`ADH-01`）**：修复 `cli/src/adh/stdio.py` `_read_mem` 仅解析 `hex` 而忽略 Agent 返回的 `b64` 载荷导致 `emu_bundle` 0 字节的问题；接入基于 `script_eval`（`adh.call`）的真机 `live_oracle`，支持 `vmp_verify_oracle(use_live_oracle=True)` 对齐真实 Android 设备运行结果。
2. **联动 `decrypthub-vmp-core 0.2.0`（15 项 OLLVM/VMP 引擎修复 `F01`–`F15`）**：升级依赖至 `decrypthub-vmp-core>=0.2.0`，涵盖 `PT_DYNAMIC` 无节头 ELF 符号/导入/重定位恢复、CFF 状态变量自动聚类、ARM64 内联 `x30` 跳转表完整扫描、MBA 代数化简、Unicorn 脏堆状态快照隔离、动态 `free_list` 回收、Mach-O PAC 与 `chained_fixups` 支持等。

### 二、QBDI 全量追踪、热触发与 VMP 静态/动态分析升级

3. **QBDI 热触发 `trigger="next_hit"`（`ADH-03`）**：`trace_session` 新增 `trigger="next_hit"` 一次性武装模式，通过原生 Hook 入口自动捕获真实请求上下文寄存器与线程状态，无需手工构造调用参数即可追踪混淆/VMP 签名热路径。
4. **QBDI 虚拟栈 GPR 重定位与跨 SO 追踪范围（`ADH-04` / `ADH-07` / `ADH-08`）**：`qbdi_trace.c` 重定位指向原栈帧的 `x0..x28` 指针至 QBDI 虚拟栈（防栈上结构体读取错乱），新增 `instrumentRanges` 支持跨主模块 + 辅助/匿名映射联合插桩，并在缓冲达到上限时于 LLVM 反汇编前立即返回 `QBDI_STOP` 消除尾延迟。
5. **`QFL1` 二进制全量追踪分页与 128-bit 内存/NZCV 切片对拍（`ADH-14`）**：`mode="full"` 全量轨迹支持紧凑 `QFL1` 二进制分页（每指令最多 4 条内存访问、完整 128-bit `val_hi` 与 `nzcv` 标志），`trace_slicer.ts` 新增 PC 分叉后内存写集合对齐（`divergentMemoryWrites`）。
6. **VMP 轨迹分析、ELF 交叉引用与 16B 补丁守卫增强（`ADH-05` / `ADH-06` / `ADH-09`）**：
   - `vmp_trace_analyzer.ts` 与 `tracedb_exporter.ts` 仅过滤单态 `br x16/x17` PLT 跳板、保留多态 VMP 分发器，并新增运行时动态解密读写查表（`dynamic-rw` LUT）识别；
   - `elf_xref.ts` 使用 `BigInt` 精确解码 `ADRP`、`BL`/`B`、`ADR`、`LDR literal` 并支持 `windowBytes=0` 精确命中，抑制被其他偏移消费的假阳性 `adrp-only`；
   - `vmp_patch_guard.ts` 追踪 `mov`/`orr`/`add #0` 复制出的 `x30(LR)` 别名寄存器，且对符号名模式先解析实时地址再执行 16B 风险预检。

### 三、全栈分页防截断、脱壳重建、JNI 捕获与进程内脚本增强

7. **全链路 `fetchAllMaps` 自动分页与 2 秒缓存（`ADH-02`）**：新增 `maps_query.ts` `fetchAllMaps()`（含 `exec`/`anon` 过滤）与失效清理，消除大型 App >512 段映射静默截断导致的模块漏找、SO 脱壳不全与回溯符号化失败；Agent 侧 `adh_mem_read_in_region` 优先走 `process_vm_readv` 快路径。
8. **DEX 脱壳 ClassLinker 遍历分页与非零 `minVaddr` SO 重建（`ADH-10`）**：`art.c` 通过 `adh_art_visit_class_loaders` 补充 ClassLoader 种子并按 48 KiB JSON 页支持 `offset`/`limit` 分页；`dump_service.ts` 修复首 `PT_LOAD` 非零 `p_vaddr` 的 `reconstructSo()` 文件偏移错位，并将 `readDynSymbolsLive` 升级为 64 项 LRU 缓存加速栈回溯（`ADH-12`）。
9. **高吞吐无锁预读事件环与 `root_watch` 极速排空（`ADH-13` / `ADH-15`）**：`ADH_BULK_EVENTS_CAPACITY` 扩容至 `256`、`events_native` 将内存预读移至 `g_events_lock` 锁外大幅降低并发丢帧、`RuntimeEventReceiver` 空闲轮询上限压至 `400ms`；`root_watch_device.ts` 缩短轮询周期至 `50ms` 且单次 tick 连续排空最多 32 页 `hasMore`（保持落盘 fsync 在游标前推进的持久化不变量）。
10. **JNI 注册与 `JNIEnv` 扩容 + Hook 后观测 + `script_eval` 升级（`ADH-11` / `ADH-16` / `ADH-17` / `ADH-18`）**：
    - `jni_hooks.c` 扩容至 `1024` 槽位（记录全部 `nMethods` 并带 `truncatedCount`），`jni_env_hooks.c` 扩容至 `2048` 事件 / `64B` Hex 预览并补齐 `[B` 字节数组与返回值格式化；
    - `native_hooks` `memAfter` 支持 `1..2` 个窗口及 `ret:N`/`@xN:N` 语法并透传 `retval` 给硬件观察点；
    - 协议控制请求帧上限提升至 `160 KiB`（`script_eval` 上限 `144 KiB`），`script_eval` 优先 `adh_resolve_sym`、新增 `adh.mem.scan`（`<=1 MiB`）与受控 `adh.call`（需 `allowCall:true` + `confirm:true`）；
    - `cli --focused` 扩展核心工具集（补入 `memory_maps`/`trace_session`/`jni_hook`/`jni_env_hook`/`dumps_list`/`artifact_read`）且 `>4096B` 响应自动紧凑 JSON，`native_disasm` 支持 `start`/`stop` 范围参数并修正 `darwin-x86_64` 主机三元组与 `native_hook_all` `exclude` 过滤。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.8.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.8.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.11.0`），或运行 `pip install -U android-decrypt-hub`。
