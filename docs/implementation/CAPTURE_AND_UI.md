# 采集、记录详情与 Host/API 投影：实现链路

> 当前实现入口；2026-12-29 核对。入口：[文档索引](../INDEX.md)。不是所有 Provider / App 的覆盖承诺。
>
> 2026-12-08 起浏览器工作台 `panel/` 已移除。采集、索引、脱壳和分析仍由 Host 负责，调用入口是 MCP、`adh` CLI 与显式 HTTP API；不要再引用已删除的 Vue 文件作为当前实现。

## 1. JCA 输入不是只看 digest / doFinal 的参数

```text
目标 MessageDigest / Mac / Cipher 实例
  → init / update / updateAAD / digest / doFinal / reset / clone 等生命周期 Hook
  → CryptoInputCapture（按实例关联、有界累计、缺口标记）
  → AdhJavaHookBridge + java_crypto（授权代际、安装依赖、事件）
  → Device Agent bulk → Host capture 接收 / 保存
  → shared crypto_view / Host capture_model 投影
  → MCP / CLI / HTTP API 调用方
```

| 范围 | 实现入口 | 定向检查 |
|---|---|---|
| 实例输入链 | [CryptoInputCapture](../../agent/java/com/adh/agent/CryptoInputCapture.java) · [AdhJavaHookBridge](../../agent/java/com/adh/agent/AdhJavaHookBridge.java) | `jca_input.test.ts`、`jca_input_build.py` |
| 家族开关、依赖完整性、安装回执 | [java_crypto](../../agent/src/hook/java_crypto.cpp) · [registry](../../agent/src/hook/java_crypto_registry.h) | `java_capture_control.test.ts`、`capture_methods.test.ts` |
| 原始记录的语义、展示元数据 | [crypto_view](../../shared/crypto_view.ts) · [capture_service](../../daemon/src/capture_service.ts) · [capture_model](../../daemon/src/capture_model.ts) | `crypto_view.test.ts`、`capture_display.test.ts` |

关键语义：本次 final 无直接入参不等于输入为空；此前 update 的累计输入必须关联到同一实例和有效生命周期。
真正空输入、未捕获、截断、存在缺口不能显示为同一种“0 B”。重置、异常、clone、重新 init 与权限代际变化不能串到其他实例。
AAD 与普通输入分别标记。安装不完整不能广告完整覆盖；有界 Hook 上限为 64，不靠无界增长解决遗漏。

修改 Java 源后用 [build_java_hook_bridge](../../tools/build_java_hook_bridge.sh) 重新生成嵌入桥；
核对生成字节、实际模块与进程载荷，不能只改 Java 文本就说手机已更新。
真实注入验收使用自有无内置 Agent 的 QA 沙盒，独立核对 SHA / HMAC / AES 结果，再恢复正常沙盒；普通 dlopen 夹具要另标。

## 2. 脱壳、SO、maps：编排在 Host

| 功能 | Host 责任入口 | 调用入口 | 定向检查 |
|---|---|---|---|
| 一键脱壳 | [runUnpackBundle](../../daemon/src/unpack_service.ts)：编排采集、产物、历史运行摘要 | MCP / `adh unpack` / `POST /api/unpack/run` | `dump_inventory.test.ts` |
| SO / DEX 清单与重建 | [dump_service](../../daemon/src/dump_service.ts)：`inventoryUnpack` / `reconstructSo` | MCP / HTTP API | `dump_inventory.test.ts` |
| maps 与 HTTP 视图 | [maps_query](../../daemon/src/maps_query.ts)：`queryMaps` / `summarizeMaps` · [http_exchange](../../daemon/src/http_exchange.ts)：`formatHttpExchangesView` | MCP (`memory_maps` / `maps_query` / `http_exchanges`) | `maps_query.test.ts`、`maps_view.test.ts`、`agent_friendly_views.test.ts` |
| `java_hook` 大参数产物与对象渲染 | [AdhJavaHookBridge](../../agent/java/com/adh/agent/AdhJavaHookBridge.java) · [java_hook_blobs](../../daemon/src/java_hook_blobs.ts) | MCP (`java_hook` / `live_captures` / `capture_detail` / `artifact_read`) | `bridge_lifecycle.test.ts`、`java_hook_blob.test.ts` |
| Native Hook VMP 防护与多线程池观测 | [vmp_patch_guard](../../daemon/src/vmp_patch_guard.ts) (`inspectArm64PatchWindow` / `checkLiveVmpHazard`) · [native_hook_all](../../daemon/src/native_hook_all.ts) (`NATIVE_HOOK_SLOT_CEILING=64`) · [qbdi_trace](../../agent/src/trace/qbdi_trace.h) (`ADH_QTRACE_MAX_THREAD_VMS=8`) · [native_hook_args](../../daemon/src/native_hook_args.ts) (`summarizeCapturesByThreadPool`) · [backtrace](../../daemon/src/backtrace.ts) (`stripArm64PacCandidates`) | MCP (`native_hook` / `native_hook_all` / `native_look` / `qbdi_trace` / `live_captures`) | `arch_vmp_threadpool_20261229.test.ts`、`audit_fixes_20261229.test.ts`、`native_hook_all.test.ts` |
| 百万级 VMP 追踪、流式分析与 TraceDB 导出 | [qbdi_trace](../../agent/src/trace/qbdi_trace.h) / [paged_store.c](../../agent/src/trace/paged_store.c) / [runtime_transfers.c](../../agent/src/bootstrap/runtime_transfers.c)（`full` 262k / `compact` 200万 / `edge` 100万 + Base64 二进制分页 `adh_qbdi_read_ex`）· [AgentCapabilities.kt](../../device/daemon/src/main/java/com/adh/daemon/device/AgentCapabilities.kt) / [runtime_gateway](../../daemon/src/runtime_gateway.ts)（`device-runtime` 原生 `format:"bin"` ≤4096/页）· [trace_store](../../daemon/src/trace_store.ts) / [tracedb_exporter](../../daemon/src/tracedb_exporter.ts)（流式锁步 `diffTraces` / `exportTraceDb` + IDA/Ghidra XREF 脚本）· [vmp_trace_analyzer](../../daemon/src/vmp_trace_analyzer.ts) / [trace_slicer](../../daemon/src/trace_slicer.ts)（`createVmpTraceAccumulator` + 内存跳跃反向污点切片）· 共享独立包 `decrypthub-vmp-core`（18 模块，Unicorn `edge`/零配置 `dispatcher` + `JNIEnv`/外部 `.so` 边界确定性回放、`profile_vm_architecture` Dispatcher Prelude + Register-VM `VRF` / Stack-VM `VSP` Handler 符号提升与超长 AST SSA 临时变量 CSE 分解、`merge_tracedbs`、`lift_trace_slice` SSA/MBA 化简） | MCP (`trace_session` / `vmp_emu_run` / `vmp_analyze_trace`) | `trace_vmp_million_20261229.test.ts`、`runtime_bulk_host.test.ts`、`AgentBulkTest.kt`、`cli/tests/test_vmp_million_scale_20261229.py`、`cli/tests/test_cross_lang_trace_parity.py` |
| split-APK 内嵌 `.so` 寻址 | [mem.c](../../agent/src/bootstrap/mem.c) · [got.c](../../agent/src/hook/got.c) (`dl_iterate_phdr`) | MCP (`memory_maps` / `native_symbols` / `native_hook`) | 真机 `liborbit-jni-spotify.so` 实测 |

“脱壳”是运行时 DEX / SO / 内存获取与重建的辅助工作流，不保证还原所有壳或自动获得原始 APK。
Agent 负责有界执行/读取，Device 负责认证路由与传输；不要把 bundle / 重建 / 索引放进目标进程。

## 3. 无浏览器工作台后的边界

- `/` 与 `/index.html` 不再返回 HTML 工作台；`/:package/mcp` 仍保留包名固定的 MCP 入口。
- `POST /mcp`、`adh` CLI 和必要的 `/api/*` 继续可用。写操作必须走共享 Host operation 层；不再有“本地面板点击”自动放行。
- `/ws` 仍是 Host 的机器可读实时事件流，但不是浏览器工作台，也不是 MCP 的前提。
- [shared](../../shared/package.json) 只放纯 DTO / 视图投影，不能导入 Host IO、进程状态或数据库。
- 相关边界门禁：[architecture_boundaries.test.ts](../../daemon/test/architecture_boundaries.test.ts)；无界面/API 存活验收：`tools/verify_v10_webui.sh`。

## 4. 继续深入时的最小范围

Native Hook / Trace / JNI / DEX：先看 [Agent MAP](../../agent/src/MAP.md)，再看 [Host MAP](../../daemon/src/MAP.md)。
权限、控制与 unknown：先读 [状态链](STATE_AND_OPERATIONS.md)，不要在调用方另写一套执行器。
验证选择与部署：[开发流程](DEVELOPMENT.md)。

### Native/Java fixture boundaries (2026-12-11)

`capture_methods.test.ts` covers unique-slot preparation, immutable resident TLS forwarding,
exact-prior restoration, ambiguous-slot rejection and stale-expected-value rejection. Seed an
exact-prior fixture **before its first publication**; retargeting a warmed TLS wrapper is
intentionally refused. Multi-prior ownership-ledger tests remain separate from TLS ABI retargeting.

`runtime_capture_authorization_native.test.ts` and `runtime_java_publication_native.test.ts`
retain expiry, owner/generation change, cached-wrapper and in-flight publication rejection.
TLS now copies target bytes safely before reaching the publication lock: the publication-race
fixture uses readable bytes to reach that barrier, while denied-wrapper tests still use poisoned
inputs and require no sampling. The Java adapter supplies the new install mutex; it does not
replace production policy or permit checks. `runtime_capture_wire_native.test.ts` retains strict
parsing, CAS, original-byte intent fingerprints and deduplication checks. These are local native/JVM
fixtures, not phone deployment or real ART backend acceptance.
