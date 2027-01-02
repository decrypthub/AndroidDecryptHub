# ADH v3.9.0 — 真机 AI 协同全栈收敛：Linux 5.10 Mode-0 `ebpf_uprobe`、QBDI `heatmap` 边频与 VMP 守卫、Oracle/Hook Plans/数据流自恢复及 `decrypthub-vmp-core 0.8.1`

> 发布日期：2027-01-02｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.9.0**（`versionCode 57`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.12.0**（依赖 `decrypthub-vmp-core >= 0.8.1`）

## 本版新增能力与修复（Wave 1–3 真机实战闭环）

### 一、Mode-0 零注入 `root_watch` 与 Linux 5.10 `ebpf_uprobe` 升级

1. **`ebpf_uprobe` 零反调试捕获与 `breakpoints[0]` 自动提升（`tools/native/root_watch.c`、`daemon/src/root_watch_{device,model}.ts`）**：支持在内核 uprobe 侧无补丁采集多线程命中、512B 栈快照与 2 组内核内存窗口；支持 `breakpoints[]` 内直接写 `module+offset` 且省略顶层 `addr`/`module` 时自动提升 `breakpoints[0]`；输出 `scopeNote` 与完整 33 位 `regOrder`（`x0..x30, sp, pc`）。
2. **数据流断连自恢复（`daemon/src/devices.ts`、`daemon/src/device_data.ts`）**：在 `DEVICE_DISCONNECTED`、`rpc.closedReason` 或流 `'end'` 时主动驱逐陈旧缓存的独立数据流，根治目标重启后陈旧流污染 `checkLiveVmpHazard`、`heatmap` 排空、`fs_read` 与 `root_watch.read` 的问题。

### 二、QBDI `heatmap`、VMP 补丁守卫与 `decrypthub-vmp-core 0.8.1` 联动

3. **QBDI `mode="heatmap"` 边频聚合与 `VMP_PATCH_HAZARD` 中段守卫（`device/daemon/.../AgentCapabilities.kt`、`daemon/src/trace_store.ts`、`daemon/src/vmp_patch_guard.ts`）**：
   - 修复 Device Daemon `validateTracePage` 放行 `mode == "heatmap" && recBytes == 40` 的紧凑边频二进制页；
   - `recordTrace` / `collectTrace` 直接输出前 12 条高频热边 `topEdges`，并在 `retvalValid=false` 时附带 `retvalNote` 避免误读未返回 `x0`；
   - 对未命名 `trace_session` 目标新增函数体中段 callee-saved 寄存器使用检测（`VMP_PATCH_HAZARD`），防止中途插桩引发目标崩溃。
4. **升级 `decrypthub-vmp-core >= 0.8.1`**：同步接入 `vmp_emu_run(bundle)` 实机栈/寄存器完整保留、`dh-vmp-native` 致命信号诚实上报 `signal_crash`、`cmp`-tree VMP 分发器反虚拟化、`vmp_analyze_binary` 默认紧凑视图（`detail=false`/`true`）、`memoryMap.bundleSegmentsApplied`、`consistencyNote` 与截断 Mach-O 边界保护。

### 三、Oracle、Hook Plans、脚本引擎、网络与 CLI 恢复体验全面加固

5. **Oracle 路径规范化与防空改（`daemon/src/oracle.ts`、`error_codes.ts`）**：统一支持 `args[0]`/`args.0`/`[0]`/`0` 路径写法，明确拒绝无效路径或无效果改写（`PATCH_INVALID_PATH` / `PATCH_NO_EFFECT`），并回显 `patched` 与 `argsSummary`。
6. **Hook Plans 自描述 Schema 与清晰错误（`daemon/src/hook_plans.ts`、`hook_plan_host.ts`）**：新增 `action: "schema"`（含最小可复制示例）、精确字段级错误（`unknownFields`/`missingFields`/`allowedFields`）、`PLAN_NOT_FOUND`（替代裸 `ENOENT`）、缺省 `expectedLibraryRevision` 清晰提示、`INVALID_ACTION` 列出全部允许动作，并修复 `import-legacy` scope 解包。
7. **`script_eval`、`native_hook`、`java_enum`、`batch_ops` 与 `fs_read` 细节修复**：
   - `script_eval.c` 的 `parse_js_u64` 自动解包 `{base}` 对象（`adh.ptr.add(adh.mod.base("foo.so"), off)` 开箱即用）；
   - `agent_cmds.c` `native_hook(action="unhook", hookId=N)` 准确回显真实卸载的 `hookId`；
   - `java_enum.cpp` 为每个 native 方法标注 `jniStubKind`（`"art-shared"` 或 `"lib"`）；
   - `operation_registry.ts` 允许纯本机/离线步骤的 `batch_ops` 无需设备 `session` 即可执行；
   - `capture_model.ts` / `http_exchange.ts` 统一纯 ASCII（`send`/`recv` 与结构化 `method`/`host`/`url`），彻底消除 Windows GBK 乱码；`capture_controls` 补充 `config` vs `patch` 引导；`fs_read` 对 `LOCAL_FS_UNSUPPORTED_TYPE` / `LOCAL_FS_UNSUPPORTED_FILESYSTEM` 提供可读说明与 `fs_list`/`maps_query` 提示。
8. **`adh control recover` 顺序与离线目标识别修复（`cli/src/adh/cli.py`、`http_mcp.py`）**：优先恢复 Host 未决资源再恢复 Device 操作，允许单传 `--resource` 无需 `--session`，将已死 PID 的 `TARGET_OFFLINE` 归类为 `alreadyOffline: true`，并在缺失 `ADH_OPERATOR_TOKEN` 时提示 `operator-access.json` 路径。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.9.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.9.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.12.0`），或运行 `pip install -U android-decrypt-hub`。
