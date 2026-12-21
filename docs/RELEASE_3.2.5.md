# ADH v3.2.5 — 多 ClassLoader Java Hook、receiver(`this`) 与命中期过滤、TLS 提供方自动解析、HTTP 流式解压及更新镜像兜底

> 发布日期：2026-12-21｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.5**（`versionCode 47`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.3**

## 本版新增与修复

### 一、Agent 核心能力与防假成功

1. **`java_hook` / `java_enum` / `java_call` 全进程多 ClassLoader 查找（#1）**：
   - 新增共享解析器 `adh_jni_find_class`：首选主应用 `PathClassLoader`（快路径零开销），未命中时依次遍历 `WebViewFactory` provider、`ActivityThread` 已加载包、全部线程 `contextClassLoader` 以及 ART 堆上活跃 `BaseDexClassLoader` / `ClassLoader`（覆盖动态 dex、插件、风控 SDK 与 WebView `CookieManagerAdapter`）。
   - 配套 2 秒 `jweak` 弱引用缓存，批量查询不存在类时避免重复堆遍历；查找失败时报错明确标注已搜索的 ClassLoader 数量。
2. **Java Hook 事件补充 receiver（`this`）渲染（#2）**：
   - `AdhJavaHookBridge` 对非静态实例方法安全渲染 `this`（如 `URL.openConnection()` 直接输出完整 URL），随 `JAVA_HOOK` 事件的 `this` 字段与 `java_hook(action="status")` 的 `lastThis` 返回。
3. **`java_hook` 命中期过滤与流控（#3）**：
   - `java_hook`（含 `hook` / `hookAll` / `batch`）新增 `filter`（匹配 `this`/`arg`/`ret`/`error` 子串）、`maxEvents` 与 `throttleMs`，在目标进程回调内直接降噪而不改变原方法执行；`status` 新增 `emittedEvents` / `filteredEvents` / `limitedEvents` / `throttledEvents` 计数。
4. **拒绝抽象 / 接口方法静默安装（#4）**：
   - 安装时校验 `Modifier.isAbstract`，拒绝抽象/接口方法并返回结构化错误码 `ABSTRACT_METHOD` 及具体实现类指引；`hookAll` 自动跳过抽象方法。
5. **TLS `modules.crypto = "libssl.so"` 提供方误选自动解析（#9）**：
   - 当 `cryptoModule` 指向符号导出方（如 `libssl.so`）而非调用方时，Agent 通过 `dladdr` 识别并改为挂载实际导入方 GOT 槽（如 `libjavacrypto.so`），不再静默产出 0 命中假成功，并在 `capture_start` / `capture_controls apply` 中返回 `tlsResolvedFromProvider: true` 与 `tlsNote`。

### 二、Host 协议还原、编码、性能与 CLI / Manager 体验

6. **`http_exchanges` 未完结 gzip 流式解压与孤立响应修正（#7）**：
   - 对被截断的 `gzip` / `deflate` / `br` 响应改用流式前缀尽力解压（`Z_SYNC_FLUSH` / `BROTLI_OPERATION_FLUSH`），避免截断直接导致 `bodyText: ""` 与误判 `binary: true`。
   - 未配对到 `SSL_write` 的孤立 `SSL_read` 响应显式标记为 `(unmatched response) <statusLine>` 并附诊断说明，不再伪装成请求行。
7. **HTTP JSON 响应统一补 `; charset=utf-8`（#8）**：
   - Host HTTP 路由与错误响应默认返回 `application/json; charset=utf-8`，消除 Windows 非 UTF-8 客户端读取中文 `op` 字段乱码链路。
8. **`java_hook batch` 负缓存与 `capture_controls apply` 精简回读（#5 / #6）**：
   - `java_hook(action="batch")` 缓存批内 `CLASS_NOT_FOUND` 缺失类避免重复往返。
   - `capture_controls apply` 跳过未变动策略与未启动 Java 采集时的冗余 RPC，并在返回中增加 `armedSummary`（活跃方法、总槽位、TLS/Java 生效状态）。
9. **国内无代理更新检查兜底与 CLI 历史目录复用**：
   - 手机 Manager（`UpdateJson.kt`）与电脑 Host（`update_check.ts`）以 `raw.githubusercontent.com` 为首选，依次内置 3 个 jsDelivr CDN 镜像兜底并记住上次可用源；Manager 首页“检查失败”行支持直接点击重试。
   - `adh host start`（`0.5.3`）持久化并自动复用 `~/.config/adh/host.json` 中的历史 `hostDir`，在任意工作目录均可直接启动 Host。
   - `analysis_guide(topic="stuck")` 补充“挂 boot 类 `JSONObject.put` + `stack:true` 穿透动态 ClassLoader”模板。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.5.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.5-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.3`），或运行 `pip install -U android-decrypt-hub`。
