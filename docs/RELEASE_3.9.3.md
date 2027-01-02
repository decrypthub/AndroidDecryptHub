# ADH v3.9.3 — Wave-6/7/8 商业 VMP 实战深度修复：QBDI 防中间指令卡死与强拆恢复、SQLite v3 7.45× 瘦身防 `dump_all_dex` 阻塞、Android TBI 与 `origBytesHex` LiveBridge、eBPF FP 调用链展开

> 发布日期：2027-01-02｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.9.3**（`versionCode 60`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.12.3**（依赖 `decrypthub-vmp-core >= 0.8.4`）

## 本版修复与改进（Wave-6 / Wave-7 / Wave-8 真机实战闭环）

### 一、美团 P0 QBDI 中间指令卡死根治与控制面强拆自愈

1. **QBDI 取消栅栏、卡顿观测与零 UAF 强拆（`agent/src/trace/{qbdi_trace,commands,paged_store}.{c,h}`、`daemon/src/trace_store.ts`）**：
   - 全部 QBDI 回调接入原子 `g_armed_live_gen` 取消栅栏；`poll_next_hit` 新增 `stalled: true` 与 `workerAlive`；
   - 新增 `disarm(force=true)` 与 30s 僵死自动恢复（游离缓冲延迟回收零 UAF）；
   - 新增 5 项装弹前中段指令静态守卫（检测 `x9..x15`/`x29`/`NZCV` 活跃、裸尾声、`[addr-4]` 顺落），并提供显式 `allowMidFunction` 覆盖开关。

### 二、`dex-index.sqlite` v3 7.45× 瘦身与 `dump_all_dex` 非阻塞建索引

2. **紧凑 SQLite Schema v3（`daemon/src/dex_index.ts`、`dump_service.ts`、`mcp.ts`）**：
   - 解决淘宝/快手/美团多 App 联合分析下 `dex-index.sqlite` 膨胀至 3.54 GB 并导致 `dump_all_dex(maxDexes=80)` 同步建索引阻塞 >210s 的 P1 缺陷；
   - 将 8 张子表全部切换为整数 `doc_id` + `WITHOUT ROWID`，移除 4 个死/冗余二级索引，移除冗余 `return_type`/`params_json`（按需从 `proto` 派生），启用 64 MiB 页缓存与显式事务清理（单 DEX 体积缩小 **7.45×**、冷建速度提升 **5.44×**，自动重建旧版膨胀缓存）；
   - `dump_all_dex` 新增 `indexMode: "auto" | "skip" | "full"`（默认 `"auto"` 限制同步建索引预算 45s，超预算后继续高速全量落盘并转入后台非阻塞队列），并新增 `startIndex`/`maxDexes`、ART 计数差提示与 `MAX_MULTI_DEX_FANOUT=128`。
3. **多 DEX 精确检索与去噪（`daemon/src/{dex,dex_multi}.ts`）**：
   - `dex_index_search` 严格区分 `defined: true`（`methods`）与 `methodRefs`（`defined: false`），默认省略冗余 `dexesSearched`；
   - `dex_method_code` 区分精确 `definedInOtherDex` 与 `relatedInnerClasses`，不再把内部类误混为目标类。

### 三、Android ARM64 TBI、`origBytesHex` LiveBridge、eBPF 调用链与 MCP/CLI 统一

4. **Android ARM64 TBI/MTE 顶字节剥离与 `origBytesHex` 自动恢复（`agent/src/bootstrap/mem.c`、`agent/src/hook/native_hooks.cpp`、`daemon/src/{http/routes_runtime,runtime_diagnostics}.ts`、`cli/src/adh/stdio.py`）**：
   - 在 `memory_read`、`readOopMemory`、Agent `mem.c` 与 `vmp_snapshot_for_emu` 全链路剥离 ARM64 TBI（`0xb4...`）顶字节；
   - `native_hook(status)` 透出被覆盖的 24B `origBytesHex`，LiveBridge 快照与懒加载自动还原原入口字节并自动缓存 14 个核心 `libc.so` `live_symbols`。
5. **eBPF `root_watch` 主机侧 ARM64 `x29`/`x30` FP 调用链自动展开（`daemon/src/{root_watch_model,root_watch_device,analysis_guide,mcp}.ts`）**：
   - 当内核 eBPF uprobe 捕获 `stackBytes` 且内核 `chain[]` 为空时，主机侧基于 `pc`/`x30`/`x29` 与栈快照安全展开 `chain[]` 并标注 `chainSource`/`chainStopReason`；`root_watch` `limit` 自动限幅至 32。
6. **MCP / CLI 人体工学与遥测统一（`cli/src/adh/{cli,http_mcp,stdio}.py`、`daemon/src/index.ts`）**：
   - 分工具动态 HTTP MCP 超时（`180s`/`300s`，Host `requestTimeout=360s`）+ 48 KiB 自动落盘防上下文撑爆 + `batch_ops` 本地 `vmp_*` 支持；
   - `adh` CLI 禁用 `allow_abbrev` 防 `--host` 静默误缩写，新增显式 `--host` 别名；统一 MCP 与 `adh tools`/`adh emu-run`/`adh doctor` 的 `vmp_*` schema（含 `stack_hex`/`stack_addr`/`hit_buffers`/`va_space`）与 `coreSourceDir`/`coreVersion`/`nativeHint` 遥测。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.9.3.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.9.3-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.12.3`），或运行 `pip install -U android-decrypt-hub`。
