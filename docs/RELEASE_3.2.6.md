# ADH v3.2.6 — ART ClassLinker 动态 ClassLoader 遍历、Chunked+Gzip 中文流式重组、TLS 提供方排除自槽与采集诊断增强

> 发布日期：2026-12-22｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.6**（`versionCode 48`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.4**

## 本版修复与增强

### 一、Agent 运行时与动态 ClassLoader

1. **以真实 ART `ClassLinker::VisitClassLoaders` 替换失效的 `VMDebug` 查找**：
   - 新增 `agent/src/runtime/art_classloaders.cpp`：通过 `libart.so` 导出的 `_ZTVN3art11ClassLinkerE` 在 `Runtime::instance_` 中零硬编码偏移定位 `art::ClassLinker*`，在 `ScopedGCCriticalSection` + `ScopedSuspendAll` 保护下遍历 `ClassLinker::VisitClassLoaders`，并经 `JNIEnvExt::NewLocalRef` 转出 GC 安全局部引用，真正覆盖未挂在线程或 `ActivityThread` 上的动态 `DexClassLoader` / `InMemoryDexClassLoader`（插件、动态 DEX、风控 SDK）。
   - `collect_secondary_loaders` 将 ART `ClassLinker` 遍历前置为首选热路径，命中后跳过昂贵的 `Thread.getAllStackTraces()`，并在兜底链中补齐 `android.app.ApplicationLoaders.mLoaders`。
2. **TLS 提供方自动解析排除自身 GOT 槽并支持多映射库**：
   - 新增 `adh_capture_got_replace_excluding` 与 `adh_resolve_sym_all`：当 `modules.crypto` 指向导出方库（如 `libssl.so`）时，自动遍历进程中所有可执行映射并仅挂载外部调用方模块的 GOT 槽，排除提供方自身内部槽，避免“0 调用方命中却回报 installed”的假成功。

### 二、Host HTTP 重组、Java Trace 与采集控制

3. **`http_exchanges` 完善 `chunked + gzip` 中文流式重组与容错**：
   - 截断的 `Transfer-Encoding: chunked` 响应先剥离分块帧再送入流式前缀解压（`Z_SYNC_FLUSH` / `BROTLI_OPERATION_FLUSH`），修复分块帧头导致流式解压必败的问题。
   - 截断或达到文本上限时安全裁剪末尾 1–3 字节不完整多字节 UTF-8 序列，避免中文 JSON 被误判为 `binary: true` 导致 `bodyText: ""`。
   - 0 字节 `Content-Encoding: gzip` 响应不再误报解压失败；分块尾损坏时保留已解析的状态行、响应头及前序完整分块。
4. **`JAVA_HOOK` 实例 `this` 透出到 `java_trace` 与显示投影**：
   - `java_trace` 的 `JavaTraceMethod.lastThis` / `timeline[].this` 与 `captureDisplayFields` 补齐 `this` 字段渲染，无参实例方法（如 `URL.openConnection()`）在列表与轨迹中均可见调用对象。
5. **`capture_controls` 分步耗时诊断与过期凭据自回传**：
   - `capture_controls(action="apply")` 新增分步 `timingsMs`（`preflight` / `drain` / `stop` / `select` / `policy` / `start` / `readback` / `total`）便于定位耗时瓶颈。
   - `STALE_CAPTURE_CONFIG` 失败时直接透出 `currentRevision`，`STALE_CAPTURE_RUNTIME` 失败时同时透出 `currentRevision` 与 `currentRuntimeToken`，减少重查往返。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.6.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.6-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.4`），或运行 `pip install -U android-decrypt-hub`。
