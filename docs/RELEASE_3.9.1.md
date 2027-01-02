# ADH v3.9.1 — Wave-4 深度稳健性收敛：`java_call` `byte[]` 确定性序列化、`LiveBridge` JNI RPC 加固、补丁守卫/Heatmap/HTTP2/Oracle/RootWatch 修复与 `decrypthub-vmp-core 0.8.2`

> 发布日期：2027-01-02｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.9.1**（`versionCode 58`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.12.1**（依赖 `decrypthub-vmp-core >= 0.8.2`）

## 本版修复与改进（Wave-4 全栈深度审计与真机闭环）

### 一、`java_call` `byte[]` 序列化、Android `LiveBridge` JNI RPC 与 Mode-0 路由

1. **`java_call` 确定性 `byte[]` 序列化（`agent/src/runtime/java_call.cpp`）**：识别 `[B` 返回值并输出 `result: "$bytesHex:<hex>"`、`resultHex`、`resultBytes`（顶部 64 KiB / `Object[]` 槽位 4 KiB 有界截断与 `resultHexTruncated` 标记），彻底消除 `[B@<identityHash>` 导致 `oracle diff` 误判 `same: false` 及 `LiveBridge` JNI RPC 失真的问题。
2. **CLI `LiveBridge` JNI RPC 与 `_live_oracle` 加固（`cli/src/adh/stdio.py`、`daemon/src/mcp.ts`）**：
   - `_rpc_call_java` 补全 `boolean`/有符号 8/16/32/64 位整型/`char`/`null`/`byte[]` 双向编解码，对齐 `validateJavaCallArgs`；
   - `_live_oracle` 支持十六进制/整型偏移 VA 与完整 `arg_template` 展开；
   - `runtime_diagnostics(action="oop_read"|"oop_maps")` 改为经 `pickSid(a.session)` 解析会话，省略 `session` 时单在线会话开箱即用。

### 二、VMP 补丁守卫、QBDI Heatmap 权重、Capture Controls 与 HTTP/2 组包

3. **`vmp_patch_guard` 无符号偏移 `LDR`/`STR` 掩码修复（`daemon/src/vmp_patch_guard.ts`）**：修正规则 6 的 1-bit 掩码笔误（`0x3b` → `0x3a`），恢复对所有 `bit 24 == 1` 无符号偏移 `LDR`/`STR`（如 `ldr x0, [x19, #8]`）的中段 callee-saved 守卫检测。
4. **QBDI `heatmap` 权重、分页与符号自动插桩修复（`daemon/src/trace_store.ts`、`vmp_trace_analyzer.ts`、`trace_slicer.ts`、`mcp.ts`）**：
   - `recordDispatcherHit`、`topTargets`、`hotPcs` 与 `traceStats` 按真实 `r.hits` 累加权重（不再把高频边误记为 1）；
   - `queryTrace` 对 `heatmap` 模式改按单调 `edgeIndex` 分页，修复 `firstSeq` 无序导致的漏页/死循环；
   - `armTrace` 传入 `symLib + symbol` 时先解析符号地址再执行 `autoHook`；`traceStats` 不再让旧 `meta.count` 覆写实时统计值。
5. **`capture_controls(action="board", session=...)` 补齐 `withSessionTarget`（`daemon/src/capture_controls.ts`）**：修复仅传 `session` 时恒报 `TARGET_REQUIRED` 的缺陷。
6. **HTTP/1.1 `100 Continue`、HTTP/2 `captureIds` 与 `SSL*` 指针复用修复（`daemon/src/http_exchange.ts`、`http2.ts`）**：忽略 1xx 临时响应（除 `101`）防止后续请求/响应错位 +1；HTTP/2 仅关联命中该流帧偏移的 `captureIds` 消除 $O(N^2)$ 膨胀；在复用的 `SSL*` 出现新 H2 preface 或协议切换时按 epoch 切分连接。

### 三、Oracle、RootWatch、`fs_read`、`/api/module/dump` 与 `decrypthub-vmp-core 0.8.2`

7. **Oracle 快速失败、参数校验与离线管理（`daemon/src/oracle.ts`、`mcp.ts`）**：`java_call_result` 返回 `{ok:false}` 时立即失败（不再白等 20s 轮询）；`record`/`replay` 接入 `validateJavaCallArgs`；无在线会话时支持 `oracle(action="list"|"drop")`。
8. **`root_watch`、`fs_read` 与 `/api/module/dump` 加固（`daemon/src/root_watch_{model,device}.ts`、`artifact_service.ts`、`fs_browse.ts`、`http/routes_analysis.ts`）**：
   - `projectMemoryWindow` 支持负偏移 `@-0x28`、`projectRootSample` 判空 `stack`、`breakpoints[0]` 提升默认 `mode='x'`、停止后全量排空至 8192 事件；
   - `fs_read(mode="artifact")` 透传真实 `prepared.error`、尊重显式 `previewBytes: 0` 并保持完整工件 `size`/`bytes`；
   - `/api/modules` 与 `POST /api/module/dump` 切换至 `fetchAllMaps(sid)`，避免大 App 首屏 maps 截断导致 `404`。
9. **升级 `decrypthub-vmp-core >= 0.8.2`**：同步引入 Rust `dh-vmp-native` 8 页 `_TLS_BASE` 无重叠映射与全 8 页 checkpoint、动态 `dlsym` stub 钩子、Android LiveBridge JNI 返回值/参数修复、`BinaryIndexCache` 版本失效及 `normalize_trace_row` 完整寄存器/SIMD 保留。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.9.1.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.9.1-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.12.1`），或运行 `pip install -U android-decrypt-hub`。
