# 采集、记录详情与面板：实现链路

> 当前实现入口；2026-11-30 核对。入口：[文档索引](../INDEX.md)。不是所有 Provider / App 的覆盖承诺。

## 1. JCA 输入不是只看 digest / doFinal 的参数

```text
目标 MessageDigest / Mac / Cipher 实例
  → init / update / updateAAD / digest / doFinal / reset / clone 等生命周期 Hook
  → CryptoInputCapture（按实例关联、有界累计、缺口标记）
  → AdhJavaHookBridge + java_crypto（授权代际、安装依赖、事件）
  → Device Agent bulk → Host capture 接收 / 保存
  → shared crypto_view → Panel 列表、详情、导出
```

| 责任 | 实现文件 / 字面入口 | 对应检查 |
|---|---|---|
| 累计输入、ByteBuffer / 分片、生命周期 | [CryptoInputCapture](../../agent/java/com/adh/agent/CryptoInputCapture.java) | `jca_input.test.ts` / `jca_input_build.py` |
| Java 桥、调用前后关联与报告 | [AdhJavaHookBridge](../../agent/java/com/adh/agent/AdhJavaHookBridge.java) | `fixtures/JcaBridgeProbe.java` |
| 家族开关、依赖完整性、安装回执 | [java_crypto](../../agent/src/hook/java_crypto.cpp) · [registry](../../agent/src/hook/java_crypto_registry.h) | `java_capture_control.test.ts`、`capture_methods.test.ts` |
| 原始记录的语义、展示元数据 | [crypto_view](../../shared/crypto_view.ts) · [capture_service](../../daemon/src/capture_service.ts) | `crypto_view.test.ts`、`capture_display.test.ts` |
| 输入预览与详情 | [CapDetail](../../panel/src/components/CapDetail.vue) · [capview](../../panel/src/capview.ts) | `digest-input-chain.test.mjs`、`input-preview.test.mjs` |

关键语义：本次 final 无直接入参不等于输入为空；此前 update 的累计输入必须关联到同一实例和有效生命周期。
真正空输入、未捕获、截断、存在缺口不能显示为同一种“0 B”。重置、异常、clone、重新 init 与权限代际变化不能串到其他实例。
AAD 与普通输入分别标记。安装不完整不能广告完整覆盖；有界 Hook 上限为 64，不靠无界增长解决遗漏。

修改 Java 源后用 [build_java_hook_bridge](../../tools/build_java_hook_bridge.sh) 重新生成嵌入桥；
核对生成字节、实际模块与进程载荷，不能只改 Java 文本就说手机已更新。
真实注入验收使用自有无内置 Agent 的 QA 沙盒，独立核对 SHA / HMAC / AES 结果，再恢复正常沙盒；普通 dlopen 夹具要另标。

## 2. 脱壳、SO、maps：编排在 Host

| 功能 | Host 责任入口 | UI 入口 | 定向检查 |
|---|---|---|---|
| 一键脱壳 | [runUnpackBundle](../../daemon/src/unpack_service.ts)：编排采集、产物、历史运行摘要 | [DumpPanel](../../panel/src/components/DumpPanel.vue) | `unpack-feedback.test.mjs`、`dump_inventory.test.ts` |
| SO / DEX 清单与重建 | [dump_service](../../daemon/src/dump_service.ts)：`inventoryUnpack` / `reconstructSo` | 同一记录/产物详情区域 | `dump_inventory.test.ts`、`artifact-details.test.mjs` |
| maps | [maps_query](../../daemon/src/maps_query.ts)：`queryMaps` / `resolveAddress` | [MemoryMaps](../../panel/src/components/MemoryMaps.vue) | `maps_query.test.ts`、`maps_view.test.ts` |

“脱壳”是运行时 DEX / SO / 内存获取与重建的辅助工作流，不保证还原所有壳或自动获得原始 APK。
Agent 负责有界执行/读取，Device 负责认证路由与传输；不要把 bundle / 重建 / 索引放进目标进程。
列表保留在左、详情在右；选择记录不清空整个列表。任务受理、正在执行、成功产物与失败分开反馈，不能点了没有响应。

## 3. 页面空白 / 切换慢先查哪

- [App.vue](../../panel/src/App.vue)、[store](../../panel/src/store.ts)、[api](../../panel/src/api.ts)：目标/页面切换、请求与旧数据归属。
- [PanelLoadState](../../panel/src/components/PanelLoadState.vue)：加载、空结果、失败与重试；有数据刷新时保留上下文。
- [loading-feedback](../../panel/test/loading-feedback.test.mjs)、[runtime-archive-scope](../../panel/test/runtime-archive-scope.test.mjs)：状态与目标隔离回归。
- 异步返回先核对当前目标；失败不是成功的空列表，不通过清空列表掩盖超时。

面板源在 `panel/src`；构建产物是 `daemon/public/index.html`，**不要直接修生成 HTML**。
[shared](../../shared/package.json) 只放纯 DTO / 视图投影，不能导入 Host IO、进程状态或数据库。
相关边界门禁：[architecture_boundaries.test.ts](../../daemon/test/architecture_boundaries.test.ts)。

## 4. 继续深入时的最小范围

Native Hook / Trace / JNI / DEX：先看 [Agent MAP](../../agent/src/MAP.md)，再看 [Host MAP](../../daemon/src/MAP.md)。
权限、控制与 unknown：先读 [状态链](STATE_AND_OPERATIONS.md)，不要在 UI 另写一套执行器。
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
