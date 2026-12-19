# ADH v3.2.1 — JAVA_HOOK 长 String 产物、hookId 过滤、partial 报错解包与批量挂载

> 发布日期：2026-12-19｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.1**（`versionCode 43`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.0**

## 本版修复（针对真实协议逆向清单）

1. **`JAVA_HOOK` 长 `String` / `CharSequence` / `org.json.*` 完整产物捕获**：
   - 超 512 字符的文本参数与返回值自动按 UTF-8 快照写入 `JAVA_HOOK_BLOB` 通道（单 blob 上限 256 KiB），原文本保留 512 字预览并注明原字符数、字节数与 `blob=jb_<hookId>_<seq>` 引用。
   - Host 自动拼装并落盘去重，通过 `capture_detail(id, includeBlobs=true, blobFormat="utf8")` 或 `artifact_read(blobId=..., format="utf8")` 可逐字节取回完整长 JSON/协议帧。
2. **修复 `live_captures` 的 `hookId` 过滤对 `JAVA_HOOK` 失效**：
   - `capture_model.ts` / `capture_store.ts` 补齐 `JAVA_HOOK` 的 `hookId` 入库提取与历史回退解析，`live_captures(hookId=N)` 同时支持 Java 与 Native Hook。
   - 返回新增 `legacyTimerOn`、`runtimeOnline` 与 `hookStateNote`，消除 `on: false` 误判。
3. **修复 `runtimeState=partial` 吞错并输出候选签名 / ClassLoader**：
   - `runtime_gateway.ts` 的 `checkedResponse()` 在 `operation.state="partial"` / `"failed-before-dispatch"` 时完整解包 `operation.response.error`，自动归类 `CLASS_NOT_FOUND` / `METHOD_NOT_FOUND` / `AMBIGUOUS_METHOD`。
   - `java_hook` 方法签名不匹配时直接附带最多 12 个真实候选重载签名；`java_enum` / `java_hook` 类加载失败时带出实际 `ClassLoader` 与完整异常详情。
4. **`java_hook` 批量挂载与对象安全 `toString()`**：
   - 新增 `java_hook(action="batch", targets=[...])`（1..16 个目标），单次 `_operation` 挂载多个异类目标并逐项回执。
   - 对覆写 `Object.toString()` 的业务对象（如 Kotlin data/sealed class）在重入守卫与异常隔离下安全输出 `<ClassName>: <toString>`（超 512 字同样自动落盘为 blob）。
5. **`capture_controls` 增量 `patch` 与 `capture_start` 引导**：
   - `capture_controls` 的 `save`/`apply` 新增 `patch` 增量合并，传 `session` 自动补齐包名和设备 ID；`capture_start` 描述显式标注 `device-runtime` 首选 `capture_controls`。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.1.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.1-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.0`），或源码更新并运行 `pip install -U android-decrypt-hub`。
