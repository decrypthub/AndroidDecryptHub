# ADH v3.9.2 — Wave-5 商业 App 实战深度修复：QBDI 真实线程栈防 ART JNI `StackOverflowError` 死锁、多 DEX 扇出与 2 GB SQLite 查询加速、`java.net.URI` 与 `uv` 自愈升级

> 发布日期：2027-01-02｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.9.2**（`versionCode 59`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.12.2**（依赖 `decrypthub-vmp-core >= 0.8.3`）

## 本版修复与改进（Wave-5 商业真机实战闭环）

### 一、QBDI 追踪真实线程栈切片与控制面透明诊断（消除 `INFLIGHT_UNRESOLVED` 永久卡死）

1. **QBDI Guest 真实 pthread 栈切片（`agent/src/trace/qbdi_trace.c`）**：
   - 修复此前 `allocateVirtualStack` 堆虚拟栈地址低于 `art::Thread::tlsPtr_.stack_end` 导致 JNI 函数（如 `libjdg.so`）回调 Java 时秒抛 `java.lang.StackOverflowError` → 下次 `FindClass` 触发 `AssertNoPendingException() → SIGABRT` → 目标 App 崩溃处理器死锁、进而永久卡死 `inflight=1` 的严重缺陷；
   - 改为 `pthread_getattr_np` + 外层 `alloca`（256–512 KiB，底部保留 ≥320 KiB 给 Host QBDI）+ `noinline` 内层执行 + 4 KiB 栈底红区守卫 + AArch64 实时 `x18` ShadowCallStack 错位保护，小栈线程自动回退虚拟栈；回执显式输出 `realStack` / `virtualStack`；
   - 同步补齐 `strip_pac_addr(lr)`、`run_stop = ctx.stop_pc` 与 `QBDI_EXEC_TRANSFER_CALL` 逃逸拦截，阻止跨未插桩模块 `RET` 静默逃离 `api->run()`。
2. **`INFLIGHT_UNRESOLVED` 错误透传（`daemon/src/runtime_gateway.ts`、`error_codes.ts`）**：修复设备运行时拒绝详情为空时仅报 `"device runtime operation failed without detail"` 的问题，透出具体 `controller` 状态与可操作恢复指引。

### 二、多 DEX 扇出检索与 2 GB+ SQLite 索引查询优化

3. **多 DEX 统一检索与精确类名分层匹配（`daemon/src/dex_multi.ts`、`dex.ts`、`dalvik.ts`、`mcp.ts`、`http/routes_analysis.ts`）**：
   - `dex_index_search` 与 `dex_method_code` 支持 `sha: "all"` / `"*"` 或省略 `sha`，按 `session` / `package` / `deviceId` 自动扇出至多 64 个 DEX 并标注每条命中所属 `sha` / `dexName`；
   - 单 DEX `dex_method_code` 0 命中时毫秒级提示真实定义该类的 `definedInOtherDex`；修复 ProGuard 短类名（如 `hs.a`、内部类 `hs.a$a`）误匹配与 `Loader` 前导 `L` 误剥离。
4. **2 GB+ `dex-index.sqlite` `callers` / `stringCallers` 查询加速（`daemon/src/dex_index.ts`）**：优先复用未截断的已命中 `methods`/`strings` 主键直查（0 命中直接 0 ms 短路），并显式使用 `INDEXED BY dex_callers_by_callee` + `CROSS JOIN`，消除 SQLite 优化器在百万级 `dex_calls` 表上的全覆盖索引扫描（实测 45 DEX / 2.13 GB 京东索引库由 >30 s 超时断连降至 2.53 s）。

### 三、`java_call` / `batch_ops` / `native_hook` / CLI 升级体验优化

5. **`java_call` 支持 `java.net.URI` / `java.net.URL` 与 `{"$uri": "..."}`（`daemon/src/java_call_args.ts`、`agent/src/runtime/java_call.cpp`）**：支持裸字符串与显式 `{"$uri": "..."}` 自动构造 `URI`/`URL` 实例，并将 `(numeric primitives...)` 错误提示严格限定在数值参数。
6. **`batch_ops`、`native_hook` 与 `devices` 易用性打磨（`daemon/src/operation_registry.ts`、`mcp.ts`、`error_codes.ts`）**：`batch_ops` 省略顶层 `session` 时若各 step 指定同一 `session` 自动继承；补齐 `native_hook` `memAfter` 512 B 上限与入口寄存器（`x0..x9`）语义说明及 `devices` 写控制 `operations(action="snapshot", tool="devices", ...)` 指引。
7. **CLI `adh update` 接入 `decrypthub-vmp-core >= 0.8.3`（`cli/src/adh/selfupdate.py`）**：自动检测被 `uv-receipt.toml` 锁死版本或陈旧缓存的 `uv tool` 安装并回退 `uv tool install --upgrade --refresh`。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.9.2.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.9.2-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.12.2`），或运行 `pip install -U android-decrypt-hub`。
