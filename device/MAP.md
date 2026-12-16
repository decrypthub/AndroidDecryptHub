# Device — 当前能力与 Manager

> 2026-11-30 当前连接策略：手机显式开启后 IP＋端口直连，无电脑配对码/审批/公钥登记，也不依赖 ADB；旧授权内容仅为历史。当前入口见 [连接专题](../docs/implementation/CONNECTIONS.md)。目标代际、必要写入保护和 unknown 不重放保留。

> 任务先从[文档库索引](../docs/INDEX.md)路由到本页；职责/入口变化时同一提交维护本 MAP 与机器索引。

| 模块 | 职责 |
|---|---|
| :core | Device/Runtime、scope、身份和数据帧契约，AdhProtocol.VERSION 定义当前 Binder |
| :daemon | root app_process：认证、身份/进程代际、DeviceOperations、scope/证书/文件（files.list/read/writeText 沙盒 scoped）、Agent 路由/controller/bulk 代理、只读 /proc runtime diagnostics、固定 SHA root collector、early/hook-plan cache |
| :manager | Compose 管理 UI（底部四页：首页/应用/连接/证书），经 Binder 调用 Device；不读 /data/adb、不执行 su、不承载分析；hookPlanState/revokeHookPlan 管线已通到 Repository 但 UI 未接 |
| :p5sandbox / p5Fixture | 显式启用的隔离验收，不在正常产品图 |

Manager → DaemonBinderProvider → 当前 IAdhScopeService → RootScopeBinder → DeviceOperations。
USB/配对 LAN RPC 也进入同一个 DeviceOperations。

- Binder 24 不保留历史事务布局，Manager/Device Daemon 成对更新，协议不匹配明确不可用。
- ManagerDeviceRequests 使用 applications.list 分页与带完整进程快照的 process.control，不调用 legacy.*。
- Manager 仅 package-only scope CAS：先观察 scopeRevision/stateRevision，保留 Host 策略；冲突或 unknown 不重试、不整份覆盖。
- 已删除旧 scopeJson/setScopeJson、get/setHostEndpoint 和版本功能下限矩阵。Host 网页探测只提供浏览器地址，不生成 Agent 回拨地址。
- 发布 Binder 只接受 root；业务调用继续验证 UID、包名与签名。shell appCatalog/appIcon 旁路已删除。
- 证书导入与用户确认重启保留；重启为 Manager-only，不广告给远程 RPC。
- Manager 不调用 Runtime 分析；手机不承载 Host HTTP/MCP/数据库/重分析。

## 原生 LAN 首次配对

手机开启局域网调试后仅 IP＋端口直连，RootScopeBinder 仅负责本机开关和连接状态。没有电脑配对/授权窗口，关闭监听会断开所有 LAN 控制和数据连接。见 [连接专题](../docs/implementation/CONNECTIONS.md)。

## 验证与部署

### Wave 4A 资源与 CAS 边界（本机 JVM 验证；未部署）

- 持久 LAN/USB 会话各上限 16，握手 5 秒、空闲 30 秒；实际 RPC 共用独立 4 槽门限，DATA 另有 2 槽 bulk 限制。空闲会话不占 RPC 槽。
- Agent 本地连接按 PID/UID/starttime/bulk 分池：最多 8 条空闲、每代际 2 条、2 秒回收，16 条借用上限。内核身份与健康检查失败丢弃；仅在未发送前替换已关闭的缓存连接，发送或回包错误绝不重放。
- Agent 原始线帧上限与 Android JSON 重序列化大小分开；64 KiB decoded bulk 可在 AOSP 转义后通过 1 MiB Device 帧。scope 最终 UTF-8 文档写前限制 512 KiB；大回执保留 CAS 元数据。
- `DeviceOperations.writeReserved` 的 32 KiB 摘要仅落盘，同步回执保留完整 result；摘要另保留有界 target 身份。完整同步 envelope 仍受 1 MiB 帧限制，超限后不重放，查询原持久结算。回归见 `DeviceLiveReceiptTest`。
- Device effects 仍串行预留/执行，远程 I/O 不持有账本锁；预留 fsync 后立即检查绝对单调时限。过期回执为 failed / DEADLINE_EXCEEDED / mayHaveExecuted=false，不执行，也不判为 unknown。
- Controller 成功 claim/recover 后淘汰同进程旧代际句柄，并清理过期句柄；历史操作证据不删。续租独立于慢 effect。
- Manager dirty draft 固定原 scopeRevision，刷新不重基；显式放弃并重载后才能采用新基线。ScopeWriter 在 IO dispatcher 执行 Binder 保存；证书流只读上限加一字节。
- files.read/writeText/readback 统一使用 stat generation revision（内容 SHA 仅为 sha256 字段）。processes.list 默认 owner user 0，可显式列其他 userId；process.control 当前仅支持 user 0，拒绝跨 profile 的快照。EMFILE 等不可访问错误不伪装退出。
- PackageCatalog 有界并发 drain 与 5 秒 deadline；revision 由目录内容生成。early prepared bytes 按 package/UID/deployment/Agent+APK stat 缓存，变更或撤销失效，返回副本。
- 新回归：AgentBulkEscapingTest、Wave4BoundariesTest、DeviceFileRevisionTest、PreparedHookDeliveryTest、BoundedCommandOutputTest、Wave4ManagerTest，及现有 AgentControllers/DeviceNetwork/ProcessCatalog/DaemonScopeRepository 测试。Android UDS、Binder 与 SELinux 实机边界仍待部署后验收。

运行 :core:testDebugUnitTest、:daemon:testDebugUnitTest、:manager:testDebugUnitTest 与两 APK assembleDebug。
:daemon:writeDeviceRpcFixtureClasspath 用生产 Kotlin 域生成 Host 互通夹具，不装包、不连真机。
Gradle 测试会重生成 BuildConfig，真实部署须在测试后用 Manager 实际 signer pin 和固定 collector SHA 重建 Daemon，核 APK 内结果。
构建成功不等于已更新手机；核实际进程、磁盘/映射字节及 Binder 版本。Zygisk/loader 更新遵守部署边界，不重启其他被分析应用。

手机首页 HomeScreen 仅模块/设备状态；电脑 CLI 回环地址卡和 CliConnectionInfo 已删除。连接信息只在 ConnectionScreen 显示手机实际 IP/端口，由 LanConnectionCommand 生成直连参数。
