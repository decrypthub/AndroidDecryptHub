# ADH 架构审查：哪些是过度设计

> 2026-11-30，按当前主仓源码审查，不把所有保护统称“鉴权”。本轮实现范围是删除电脑配对、完成 IP＋端口直连；下表其他风险是审查结论，不是已经实施的额外重构。实际无线与回滚结果见 PROGRESS.md。

## 1. 当前最短架构图

```text
手机 Manager ── 本机签名 Binder ───────────────┐
  只管开关/作用域/目标启停                    │
                                             ▼
Panel / CLI / MCP → Host 操作与分析 → Device Daemon → APP 内 Agent
                       │               │               │
                  PC 上存储/分析    转发/执行账本      Hook/读写/采集
                       │               │               │
                  Host 意图/暂停    Device CAS      目标代际/资源 epoch
```

连接边界：USB 可选；手机显式开启 LAN 后，电脑 IP＋端口直连。没有电脑审批服务、客户端公钥身份、授权账本或配对窗口。TLS 只负责传输加密和安装身份一致性；首次端点不是独立可信认证。

## 2. 逐项判断（按优先级）

| 项目 | 判断及实际代价 | 本轮处理 / 后续边界 | 可核对源码 |
|---|---|---|---|
| 首连要求电脑公钥、逐电脑 grant，再增加一次性码窗口、HMAC 证明和丢回执查询 | **明确过度设计。** 对“手机允许可信 LAN 调试”这一产品要求没有必要；连接变成持久化授权事务，排错要跨手机窗口/电脑 key/授权记录/操作账本 | **已删除 6 个专属生产模块（修改前合计 356 行），连同对应 Binder/API/界面/专属测试；没有兼容开关。** 历史数据文件不删除但不再参与授权 | [Devices](../daemon/src/devices.ts)、[LAN transport](../daemon/src/transport/lan_device.ts)、[手机监听](../device/daemon/src/main/java/com/adh/daemon/device/DeviceNetwork.kt)、[连接页](../device/manager/src/main/java/com/adh/manager/ui/connection/ConnectionScreen.kt) |
| 把连接身份、控制权和操作结果绑成一件事 | **产品交互过重，不应保留。** 看状态不能要求先占控制权，连接成功也不能代表旧写成功 | 采集快照已独立只读；主入口复验还发现连接被误分类为业务写、受旧暂停位阻挡，已改为 connectionOnly 生命周期（analysis），禁止其转成 Device 写；不 claim、不恢复旧写；同目标写冲突仍保留 | [CaptureControls.status](../daemon/src/capture_controls.ts)、[观察](../daemon/src/capture_observation.ts)、[资源域](../daemon/src/operation_scope.ts) |
| Host / Device / Agent 各有一套操作或版本 | **不是三套电脑授权，但复杂度高。** Host 管用户意图/暂停/编排；Device 记设备执行与 ACK；Agent 在实际效果位置拒绝迟到旧写。直接删任一层会失去不同的保证；通用 capabilities 调用确实暴露太多版本参数 | 本轮保留。后续应优先把常用流程收进已有 Host 领域方法，不新增认证平台或第四层协调器；不能靠客户端忽略版本实现“简化” | [Host Operations](../daemon/src/operations.ts)、[DeviceOperations.write](../device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt)、[Runtime controller](../agent/src/bootstrap/runtime_control.cpp) |
| Device 的 revision 和 unresolved-unknown 检查是整机级 | **已确认的耦合点，不能笼统说完全解耦。** 一个 Device revision 服务不同 APP；不相关操作也可能产生 STALE_DEVICE_STATE。Device 未决效果会隔离该 Device 后续非恢复写，不等于 Host 的逐 APP 控制锁 | 本轮不借删除鉴权改变 unknown 隔离。后续若做资源分域，须先补跨 APP 竞态/迟到写验收；这里只是源码确认，没有并发吞吐实测 | [DeviceOperations](../device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt)：expectedRevision、unresolved、securityOnly；[Host 范围](../daemon/src/operation_scope.ts) |
| 手机 LAN 只有 4 个 worker，连接会长期占用 worker；控制与 bulk 各自一条连接 | **连接容量限制，不是授权问题。** 两个完整 Host 的控制/数据流就可能占满 worker，额外握手可能排队超时，用户可能误以为授权失败 | 本轮保留有界执行；后续应单独量测连接容量/空闲回收后作最小调整，不能靠再次调整授权修复 | [DeviceNetwork](../device/daemon/src/main/java/com/adh/daemon/device/DeviceNetwork.kt)：ThreadPoolExecutor、ArrayBlockingQueue；[独立 DATA](../daemon/src/devices.ts)：openFreshDataConnection |
| 多语言协议/能力表各写一份 | **维护重复，实际分层不是完全无重复。** TS/Kotlin/C 必须对齐；缺少单一声明源会导致漏同步 | 当前保留互操作测试，避免为少量常量再造一个复杂注册框架。以后修改协议先从现有索引找到全部镜像点 | [TS 协议](../daemon/src/device_protocol.ts)、[Kotlin 协议](../device/core/src/main/java/com/adh/core/DeviceRpc.kt)、[Agent 分发](../agent/src/bootstrap/agent_cmds.c)、[互操作夹具](../daemon/test/device_fixture.ts) |
| 同一事实散在需求、历史设计、MAP、进度里 | **导致重复考古的流程问题。** 旧“USB 首配/只读阶段”不能继续当现状 | 当前 INDEX → 专题 → 文件/符号/测试；本轮更新原专题、索引和规则。历史证据保留并明确失效，不并行再造一份方案库 | [文档索引](INDEX.md)、[机器索引](implementation/index.json)、[维护规则](implementation/DEVELOPMENT.md) |

删除的模块：Host `lan_pairing.ts`、`device_client_identity.ts`；Device `LanPairing.kt`、`DevicePairings.kt`；Manager `LanPairingCard.kt`、`LanPairingCommand.kt`。直连命令生成是一个无授权状态的纯函数 `LanConnectionCommand`，不是把配对换名保留。

## 3. 明确保留的最小保护

- 手机 LAN 默认关闭，开启提示“能访问此端口的客户端都可调试”，关闭结束监听和已有连接；不对“局域网一定安全”作承诺。
- Agent 只允许本机 root broker、Manager Binder 验证调用进程：防本机其他 APP 冒充服务，不是电脑配对。
- boot/PID/starttime/agentInstanceId 和选中连接核对：防进程重启/PID 复用后写错目标。
- 同设备/APP 的写入冲突、版本、租约 epoch：防迟到命令覆盖接管者；读采集实况不需要这些控制权。
- 执行前预留回执、原 operationId 对账、unknown 不自动重放：超时不是没执行。保留历史而不是删掉失败记录制造“全绿”。

## 4. 排错不再围绕授权转圈

1. 连接拒绝：看手机是否开启、是否监听、IP/端口和路由是否可达。没有“重新授权电脑”步骤。
2. 连接成功但没采集：看实际目标代际、采集开关、Hook 和独立 DATA 接收器；不要反复配对。
3. 写入拒绝：明确显示 STALE_DEVICE_STATE / CONTROL_HELD / CONTROLLER_HANDLE_INVALID / UNKNOWN_EXECUTION 等原原因；重新观察不等于自动重发。
4. 结果未知：只查原回执；显式恢复沿用现有确认，不依据当前开关状态推断原操作结果。

**结论：电脑首连授权确实做过头，本轮直接删除；分层和写入一致性机制不能一刀切删。剩余最值得优化的是整机状态耦合、连接容量和常用写流程的对外复杂度，不是继续增加安全门槛。**
