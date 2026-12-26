# ADH v3.5.0 — `root_watch` 零停顿内核态 `ebpf_uprobe` 后端、控制面死锁与全链路实战深度修复

> 发布日期：2026-12-26｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.5.0**（`versionCode 53`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.8.0**

## 本版新增能力与修复

### 一、`root_watch` 零停顿内核态 `ebpf_uprobe` 后端与强 VMP 加固

1. **零停顿内核态 `backend: "ebpf_uprobe"`**：直接内置于固定 SHA-pinned `adh-root-watch` 采集器（固定参数化前向 DAG eBPF 字节码模板，无任意字节码上传或远程 shell），自动经 `/proc/<pid>/maps` 解析文件映射路径与偏移（兼容 split-APK 内嵌 `.so`），通过 `PERF_TYPE_UPROBE` + `BPF_PROG_TYPE_KPROBE` + `BPF_MAP_TYPE_ARRAY` 在命中瞬间于内核态同步完成全 33 个 ARM64 寄存器、最多 **6 个 `mem=` 窗口**（最高 3 级指针解引用、单窗口 `<=1024 B`、总计 `<=4096 B`）及可选用户栈（`<=16384 B`）的 `bpf_probe_read_user` 采集，输出 `source: "ebpf-uprobe-in-kernel"`、`snapshotConsistent: true`，零 `SIGSTOP`、零用户态漂移；Linux 5.12+ 启用 `BPF_ATOMIC | BPF_FETCH`，Linux 5.10 自动平滑回退至 `BPF_XADD` 计数。
2. **突破 4 槽硬件断点上限 + 返回探针（`uretprobe`）**：`backend: "ebpf_uprobe"` 支持主地址 + 最多 **15 个附加 `breakpoints`**（单次同时挂 **16 个 uprobe/uretprobe 地址**），支持 `mode: "x"`（函数入口）与 `mode: "ret"`（函数返回），`tid` 省略/`0` 自动覆盖进程所有已有及新派生线程，`maxEvents` 支持至 `8192` 并回报精确 `totalMatchedHits`。
3. **跨后端 `regFilter` 与 `newThreadsOnly`**：全栈新增命中时寄存器白名单 `regFilter: { reg, values }`（最多 16 个十六进制值）与 `newThreadsOnly: true`（武装前快照 `/proc/<pid>/task`，仅捕获新派生工作线程）；`ebpf_uprobe` 在内核态零唤醒过滤，`perf` 在 `SIGSTOP`/`dynamicWatch`/配额前过滤。
4. **`perf` 采集器稳健性加固**：`perCpu` 环形缓冲扩至 `PAGES_PERCPU=128`（512 KiB/CPU）且 `poll()` 缩短至 `2ms`；`mem=` 放宽至 6 窗口 / `<=1024 B` / 总计 `<=4096 B`；注册 `SIGPIPE` / `SIGHUP` 的 `resume_target()`（`SIGCONT`）与 `ferror(stdout)` 防护消除管道断开引发目标进程 `SIGSTOP` 冻结隐患；所有 `return 2` 校验失败均打印明确 `stderr` 诊断；新增 `--self-test-uprobe` 确定性内核自测。

### 二、控制面死锁、对账崩溃与账本可见性修复

5. **修复 `devices(action="reconcile")` 传入子 `deviceOperationId` 崩溃**：`recordDeviceReconciliation` 与 `inferDeviceIdForOperations` 归一化至规范父操作 ID 并对映射同一父操作的多个 ID 去重，彻底消除 `TypeError: Cannot read properties of undefined (reading 'reconciliations')`。
6. **消除设备侧 `"device has unresolved side effects"` 盲死锁**：`DeviceOperations` 在拒写报错中直接列出阻塞 `operationId(method)`，`device.info` 同步暴露有界 `unresolvedCount` 与 `unresolvedOperations`（最多 16 条），Host `errorHint` 给出完整的 `operations.resolve` 精确恢复步骤。
7. **消除 Operator → AI 控制交接 `STALE_CONTROL` 死循环**：`errorHint` 区分旧运行态句柄失效与快照陈旧，精准指向 `capture_controls(action="recover", disposition="retain"|"cleanup")`；`operations(action="release")` 经 `inspectReleasedRuntimeControllers` 清理离线/过期/unknown 句柄并显式回报仍在线的 `staleControllers` 及恢复提示；补齐 `AUTH_FAILED`、`DEVICE_REQUIRED` 提示与 `deviceId` 大小写归一化。
8. **`quick_triage` 在线计数与只读路由刷新**：拆清在线 `connectedCount` 与历史 `totalConnections`，仅推荐在线连接；传入 `package` 且存在在线设备时执行只读 `agent.routes` 刷新（可用 `refresh: false` 关闭）。
9. **`java_hook(action="batch")` 致命错误立即止损**：遇到控制/会话/设备级错误时短路剩余目标并返回 `abortedRemaining`/`abortCode`/`abortError`，不再空转连撞 16 次。

### 三、Agent 原生能力、内存检索、看门狗与 CLI `0.8.0` 升级

10. **原生内存读/搜与 GOT/QBDI 完善**：
    - `memory_search` 新增 `perm`（如 `"rw"`/`"rx"`）与 `anonOnly: true`（直扫匿名/堆/栈跳过框架映射），序列化 `hits` 安全上限 `48 KiB`（`byteTruncated: true`）；
    - `memory_read` 在 `device-runtime` 支持 `>64 KiB`（最高 `1 MiB`）自动分片读，报错附带 `addr` 与 `size`；
    - `got_enum` 补齐 `DT_ANDROID_RELA`（`APS2`）压缩重定位解码；
    - `native_hook(action="unhook")` 严格校验非法/缺失 `hookId` 并列出活跃 ID；未加作用域过滤对 `clock_gettime`/`gettimeofday`/`nanosleep`/`futex` 做 `mode=inline` + `skipOriginal: true` 以 `UNSCOPED_CRITICAL_SKIP` 拦截；
    - `java_call` 补齐目标侧 `targetEnterWallMs`/`targetExitWallMs`/`invokeElapsedMs`（原始 `adh_raw_clock_gettime`）与 Host 侧耗时字段，支持 `detach: true` + `waitMs` 单次往返自适应退避轮询；
    - `qbdi` `compact` 与溢出兜底保留 `error` 诊断；修复 `/api/jni/env_hook` 遗漏透传 `tid`/`returnAddressRange`/`callerModule`。
11. **`service.sh` 守护进程持久看护**：移除 10 分钟（`300×2s`）后看门狗退出限制，改为首启 60s 内 2s 快检、稳态 10s 低开销持续守护，健康运行 5 分钟后重置崩溃计数预算。
12. **CLI `0.8.0` 易用性升级**：
    - `adh call --unwrap`（`-u`）直接输出解包后的内层工具 JSON；
    - `adh host restart-target` 新增 `--release`（配合 `--operator` 释放 `host` 后再以 AI 身份 `--claim`）、显式传 `triage: false`、输出结构化 `steps` 并在旧版 Host 仅非核心 `triage` 失败时降级为 `warnings`；
    - `adh tasks get <id>` 传入 `taskId` 时自动按 `taskId` 回退查询。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.5.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.5.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.8.0`），或运行 `pip install -U android-decrypt-hub`。
