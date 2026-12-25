# ADH v3.4.0 — VMP 级轨迹采集与离线分析引擎、`root_watch` 2.0、64 槽位精准过滤与实战稳定性加固

> 发布日期：2026-12-25｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.4.0**（`versionCode 51`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.7.0**

## 本版新增能力与修复

### 一、VMP 级 QBDI 轨迹采集与 Host 侧离线分析引擎

1. **QBDI 采集全面升级（Agent + Host `trace_session`）**：
   - 新增 `recordMem`（开启 `QBDI_MEMORY_READ_WRITE` 并在 `QBDI_POSTINST` 记录每条指令的读/写内存地址、宽度与值，最多 2 条/指令）。
   - 新增 `recordRegs`（全量 `x0..x30 + sp`，最多 32,768 条）、`onlyAtPcs`（最多 16 个检查点 PC，适合只采 VMP Dispatcher）、`pcRanges`（最多 8 段区间）与 `skipInsns`。
   - 单次执行预算提升至 `5M` 指令 / `30s`，bulk 分页传输改为 60 KB 自适应组包。
2. **Host 侧 VMP 离线分析引擎（`trace_session` 新增 `slice` / `diff` / `vmp`）**：
   - `slice`：**内存感知反向污点切片**，支持从寄存器或 `memAddr` 反向追踪并跨越 `str -> ldr` 虚拟寄存器内存槽。
   - `diff`：**差异轨迹对比**，一次给出首个 PC 控制流分叉点、首个寄存器/内存数据分叉点与差异内存写入列表。
   - `vmp`：**VMP 结构与密码学热点识别**，自动检测高扇出间接跳转 Dispatcher、折叠 Handler 执行序列、识别只读查表区（S-box / T-table / 白盒 AES LUT）、VM 状态区热点与高密码密度窗口。

### 二、`root_watch` 2.0（零插桩采样 + 全线程 + 两阶段动态硬件观察点）

3. **零改代码 CPU 热点采样（`mode="profile"`）**：基于 `PERF_COUNT_SW_CPU_CLOCK` 与 `periodUs`（`100..100000`、`maxEvents <= 8192`），不插桩、不走 `ptrace` 即可在重度反调试目标中定位热点 PC 与内核调用链。
4. **全进程 + 新建线程自动挂接（`allThreads: true`）**：周期扫描 `/proc/<pid>/task` 并自动为新创建线程补挂 perf 事件。
5. **两阶段动态硬件观察点（`dynamicWatch: { reg, offset?, width?, mode? }`）**：Stage-1 `mode="x"` 命中后按命中线程实时 `regs[reg] + offset` 自动挂上 Stage-2 `HW_BREAKPOINT_{W|R|RW}`，专门解决动态堆 Buffer 地址每次变化的问题。
6. 同步修复 `root_watch.c` 停止文件校验，同时兼容 `/data/local/tmp/adh-root-watch-stop-<uuid>` 与 `<filesDir>/root-watch/<uuid>.stop`。

### 三、高频实战修复与过滤增强

7. **原始内核 syscall 免疫目标 libc Hook**：Agent 新增 `adh_raw_clock_gettime` 与 `adh_raw_getpid`，避免目标或用户对 `clock_gettime`/`getpid` 的 Hook 拖死租约时钟或损坏身份校验。
8. **`native_hook` 扩展至 64 槽位并补齐过滤与导入兜底**：支持导入符号解析兜底、调用方过滤 `callerModule`/`returnAddressRange`、以及命中期安全内存过滤 `memFilter`（`[@]x<0-8>[+-off]:(prefix|contains|hex|hexcontains)=<pat>`）；`got_enum` 支持通配符与子串匹配。
9. **`jni_env_hook` 调用方精准过滤**：支持 `tid` / `callerModule` / `returnAddressRange` 在配额扣减前过滤，并为 `JNI_ENV` 事件补充 `tid` 与 `filtered` 计数。
10. **控制面与观测修复**：
    - `operations(action="resolve", acknowledge=true)` 成功后联动 `clearResolvedRuntimeController` 解除内存态 `unknown` 隔离，并支持已离线会话通过 `session` 定位既有资源。
    - `live_captures` 新增 `flush`（同步排空设备侧事件队列）、`kind`、`func` 过滤；心跳记录 `lastStateRevision`；`operations(get)`/`tasks(get)` 互认误传 ID 给出纠错提示；`hw_watch` 遇 SELinux `EACCES` 时直接提示切换 `root_watch`。
    - `AppProcessControl.kt` 在 Android 14/15 优先经 `/system/bin/cmd activity start` 拉起应用，规避 BAL 静默拦截。
11. **CLI `0.7.0`**：支持 `--auto-control` 显式开关。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.4.0.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.4.0-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.7.0`），或运行 `pip install -U android-decrypt-hub`。
