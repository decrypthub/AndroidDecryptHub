# Host ADH Daemon — 当前源码导航

> 任务先从[文档库索引](../../docs/INDEX.md)路由到本页；职责/入口变化时同一提交维护本 MAP 与机器索引。

Host 是模块化常驻进程，不按文件拆微服务。面板、CLI、MCP 共用操作层；目标执行仅走认证 Device/Runtime。

## 入口与协调

| 位置 | 职责 |
|---|---|
| index.ts、http/router.ts、http/routes_*.ts | 启动与 HTTP/WS 适配，不是第二套业务 |
| mcp.ts、cli.ts | MCP 目录与 CLI 客户端（`failureErrorPayload` 合并分类失败码与操作附加字段，显式业务码优先） |
| operation_host.ts、operation_registry.ts、execution_context.ts | 操作身份、版本、控制权、未知结果和执行证据（操作员 `resolve(acknowledge=true)` 成功后联动 `clearResolvedRuntimeController` 解除内存态 unknown 隔离；`snapshot`/`resolve` 支持已离线会话资源定位；`getOperation`/`getTask` 互认错传 ID 给出提示） |
| devices.ts、device_host.ts、device_bridge.ts、transport/（lan_device.ts 直连） | Device 身份、连接和 USB/LAN 适配（keepalive 心跳记录 `lastStateRevision`） |
| device_protocol.ts、device_data.ts、device_actions.ts | Device RPC 协议主体、数据投影、设备操作 |
| runtime_gateway.ts、runtime_event_receiver.ts、runtime_event_store.ts | Runtime 路由、独立 bulk、有界接收与原子事件/缺口/游标持久化 |
| runtime_commands.ts、runtime_discovery.ts、runtime_diagnostics.ts、runtime_lease_store.ts | 命令通道/进度、只读发现、typed Device 诊断快照、controller 租约持久化 |

`runtime_gateway.ts` 的 `checkedResponse` 保留嵌套/直接 Agent 业务错误的原始字符串或结构化消息；
目标与 unknown 围栏不变。`runtime_receipts.test.ts` 是本机解码反例，真实通道另由
`runtime_gateway.test.ts` 验证，不把夹具当作手机验收。

## 领域操作：直接导入所属模块

| 模块 | 唯一职责 |
|---|---|
| runtime_commands.ts | sendCmd、agentCmd、目标选择与命令进度；无 TCP/ADB 降级 |
| runtime_discovery.ts | 只读发现和接收器挂接，不隐式安装 Hook |
| memory_service.ts / memory.ts | 有界内存读（含 `hex` + `b64` 双输出）、确认写入、会话撤销；`resolveTargetAddress` 统一解析 `module+offset` 与 `"module+0xoff"` 供 `memory_read`/`native_hook`/`root_watch`/`trace_session` 复用 |
| capture_service.ts | 采集控制、接收器生命周期、同步 `flushRuntimeCaptures`（供 `live_captures(flush=true)` 即时拉取；健康态集合覆盖 `RuntimeReceiverHealth.state` 实际值 `idle`/`reading`/`committed` 避免 0-gap 误报）、已提交记录投影 |
| capture_controls.ts、capture_observation.ts、capture_persist.ts、capture_history.ts | 采集开关投影、只读观察快照、JSONL 归档、SQLite 历史 |
| hook_plans.ts、hook_plan_host.ts | Hook plan 宿主侧编排与下发 |
| artifact_service.ts | 缓冲区/流式产物持久化与显式维护 |
| dump_service.ts | DEX/SO 清单、完整读取、重建、导出 |
| dex.ts / dex_index.ts / dex_multi.ts / dalvik.ts | DEX 解析与分层类名匹配（`parseDexClassQuery`/`matchDexClassTier`/`listDexClassDefs`）、SQLite 倒排索引与多 DEX 检索（`searchDexIndexMulti`/`findClassDefsInIndex`）、`dex_index_search` / `dex_method_code` 多 DEX 扇出（上限 64 DEX）与同包 sibling DEX `definedInOtherDex` 提示、SDK `dexdump -d` 反汇编 |
| unpack_service.ts | 脱壳编排、bundle、历史运行摘要 |
| root_watch_model.ts / root_watch_device.ts / root_watch.ts | 纯归一化投影 / Device 适配 / 工作流，无循环依赖（2.0 支持 `mode=profile` 零插桩 CPU 采样、`allThreads:true` 全进程含新建线程自动挂接 [上限 1024 线程 / 2048 槽位并回报 `totalThreads`/`skippedThreads`/`threadsTruncated`/`attachErrors`]、`dynamicWatch` 两阶段动态硬件观察点） |
| trace_store.ts / tracedb_exporter.ts / vmp_trace_analyzer.ts / trace_slicer.ts | 宿主侧 QBDI 轨迹持久化（支持非阻塞 `arm`/`collect`/`disarm` 生命周期自动挂/硬卸临时 Hook、`prepare` 自动探测 Zygisk memfd QBDI、`full`/`compact`/`edge`/`heatmap`、`format:"bin"` 高速分页、`recordMem`/`recordRegs`/`onlyAtPcs`/`pcRanges`/`skipInsns`/`recordTimeMs`、统计优先 `traceStats` 与洁净 UUID/agentTraceId 区分）、`xdec` 兼容 `TraceDB` 流式导出（含 IDA/Ghidra XREF 脚本）、VMP 流式分发器/LUT/状态区分析与无环叶子层内存感知反向污点切片 `str->ldr` / `diff` |

service.ts 已删除，不通过 re-export 或通用代理恢复全能入口。旧 hello 自动 pre-arm、startup 配置和沙盒专属自动挂钩已删除；自动化使用显式当前 Hook plan。

原生 LAN：`Devices.connectLan` 接受 IP＋端口首次直连，无电脑 key/配对码/审批；`LanDeviceTransport.connect` 首次学习安装身份，已知目标与独立数据流继续核对身份。手机开关是开放入口，TLS 仅加密，不宣传首次鉴权。`ADH_LAN_ONLY=1` 在 adb_wire 与 ADB adapter 入口禁用 watcher/拨号。后台 RuntimeEventReceiver 的只读定时器独立于创建者操作期限，前台围栏不变。

## 状态所有权

| 模块 | 持有内容 |
|---|---|
| host_environment.ts / host_types.ts | 路径、日志 / Host 记录类型 |
| session_store.ts | Session、命令 ID、会话归属 |
| host_settings.ts | 配置与逐包采集选择 |
| artifact_store.ts | 产物元数据、来源恢复、显式保留规划 |
| event_store.ts | Host 事件和序列 |
| capture_model.ts | 分类与显示投影，不依赖可变采集存储 |
| capture_store.ts | 记录、历史、保留、健康计数 |
| live_events.ts / http_body.ts | 有界 WS 发布 / HTTP 请求体单次有界读取 |
| update_check.ts | 非阻塞只读版本更新检查（`/health` 与启动日志提示；测试/CI 与 `ADH_NO_UPDATE_CHECK=1` 自动跳过） |
| quick_triage.ts | AI Agent 零副作用只读首连入口：聚合 Host、设备、会话、捕获、产物与下一步可执行模板 |
| state.ts | 仅恢复、Session 维护与状态汇总组合；叶模块不得反向依赖 |

根 shared/ 的 capture_boards.ts、capture_snapshot.ts、crypto_view.ts 是 Host 与调用方共用的纯 DTO / 投影，保留单份纯实现；这些文件不得导入 daemon/src。DEX、ELF、ZIP、反汇编等分析引擎留在 Host，不进入手机。

## 验证

daemon 内运行 npm run typecheck、npm test。architecture_boundaries.test.ts 检查源码边界和静态循环；执行测试另行覆盖协议、授权、数据与持久化，静态门禁不替代执行。
真实 CLI 互通默认指向本仓 `cli/src`（可用 `ADH_CLI_SOURCE` 覆盖）；Kotlin 夹具用 device 的 :daemon:writeDeviceRpcFixtureClasspath 构建。本机可用的验证前提应补齐，不把 SKIP 当 PASS。

Cross-layer native fixtures: `capture_methods.test.ts` uses unique-slot/prepared-CAS relocation
adapters; `runtime_capture_authorization_native.test.ts` checks bootstrap-to-controller fencing
and delayed publication; `runtime_capture_wire_native.test.ts` / `runtime_java_publication_native.test.ts`
share the unavailable-JNI/install-mutex adapter. LAN reconciliation tests await the original durable
Device receipt without replaying an effect or resolving Host `unknown`. Fixture details and limits:
[development](../../docs/implementation/DEVELOPMENT.md), [capture](../../docs/implementation/CAPTURE_AND_UI.md),
[state](../../docs/implementation/STATE_AND_OPERATIONS.md). No production source ownership changed.
