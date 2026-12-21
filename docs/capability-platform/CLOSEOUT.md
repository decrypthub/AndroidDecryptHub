# M2～M4：完整解耦与迁移交付计划

用户于2026-11-28追加授权：继续全部后续解耦、迁移、独立验收和统一收尾，不能把M1原型当最终交付。基座1f450bf；M1验收历史保留，本文是当前执行入口。

## 本轮交付合同

1. M2：Agent级进程控制权、真实写围栏、旧TCP写不可绕过、操作去重与unknown不重放、精确资源撤销；同一Device能力服务向本地SDK与Host开放。
2. M3：控制面与bulk数据面分开；独立消费者不偷POP；电脑端持久落盘、cursor重连和显式gap、背压、崩溃恢复；修正现有大日志整文件恢复及同步热路径问题。不宣称无限断网无损。
3. M4：现有Host/CLI/面板功能迁入同一调用网关，手机Manager只负责连接／授权／APP范围等当前产品入口；不复制业务编排、不做手机AI或新分析UI。所有未迁移旧路径必须逐项有明确去向，不能以隐式ADB兜底假装迁移。
4. 工程收尾：保持现有数据和未提交字节；核对旧逻辑／旧门禁／工作树，合并有用变更、保留可恢复来源；版本与构建／运行态对齐；所有源码、迁移表、责任、命令和已知边界落盘。
5. 最终验收：新建不继承实现上下文的子Agent，按产品使用路径和反例独立执行；修复其发现后复验，统一构建、实际运行、更新原四角色并验证回滚后再交付。此次不能停在M2或只给计划。

## 不变量

- 手机Runtime提供能力，Device服务仅轻量授权／路由／传输；MCP及当前日志编排／分析／持久业务在电脑。
- Actor不能来自不可信JSON自报；写必须同时满足真实目标代际、认证调用者、controller epoch／lease、Host和Device操作围栏。
- 同一进程先采用独占controller，因为families、capture sender、Java/Native Hook与trace共享状态；不能把slot指针所有权或mutex当调用方所有权。
- 断连／超时不等于未执行。未知操作不自动重放、不静默转另一设备、旧通道或shell；lease过期不能替未知副作用洗白。
- 事件读取与控制权分离；保留窗口／覆盖区间／已持久cursor有明确含义。大数据不用无限MCP JSON。
- 默认不打断其他APP；真机操作先核在线名册、服务来源与目标归属。部署按Host→Device→Agent能力协商，保留原数据并核运行版本。

## 分工与顺序

| 责任 | 工作区 | 首项动作 | 后续实现 |
|---|---|---|---|
| root | AndroidDecryptHub主目录 | 冻结契约、保留基线与四角色 | 集成、迁移矩阵、风险裁决、构建部署、独立验收与统一收尾 |
| Runtime负责人 | <isolated-worktree>/adh-runtime-closeout-20261128 | 审查全部dispatcher副作用和资源生命周期，给owner／data通道最小可执行设计 | Agent controller／旧通道fence、幂等执行、capture与sender分离、bulk／消费者 |
| Device负责人 | <isolated-worktree>/adh-device-closeout-20261128 | 审查认证principal、DeviceOperations／Binder／RPC、Manager边界 | 本地／USB／LAN同授权控制与bulk、SDK、Manager迁移及Android验收 |
| Host负责人 | <isolated-worktree>/adh-host-closeout-20261128 | 梳理session／agentCmd／存储／面板与CLI全部调用 | 单一网关、持久接收／恢复、产品功能迁移、去兜底与面板体验 |
| 新独立验收者 | 最终候选、只读验收空间 | 只给产品入口和验收任务，不继承开发对话 | 冷体验、反例、问题分级、修后复验 |

各开发工作树从1f450bf创建且开工status为空；提交前后均需记录status，源码范围不交叉。三方协议必须root冻结后实现。已有第一阶段三个干净树和两个旧脏树暂不删除；统一收尾逐一对账。

## M2契约草案（进入真实设计，不是安全放行）

controller绑定完整Runtime target、服务认证principal、单调epoch、随机LEASE及期限。所有非M1安全读的命令先保守视为controller-only；不能由客户端声明read来降权。旧TCP的隐式owner必须同样受fence约束，report／断连清理不得停掉别的owner sender。

执行结果需绑定operationId＋intent fingerprint；同ID同意图可查历史结果，不得二次派发；不同意图冲突。未确认effect进入unknown，控制权expiry／断开不能使新owner假装无旧效果。恢复／接管需要观察版本和明确授权，旧token永久失效。精确Hook／trace资源列表与现有pointer ownership一起决定可安全撤销的内容。

具体DTO／方法名在三位负责人审查后冻结到CONTROL.md；在此之前不广告写能力，也不发运行版。

## 完成门禁

- 本地与远程两个controller竞争、旧TCP绕过、租约到期／重启／断开、丢ACK、去重／冲突、unknown恢复、资源所有权丢失全部有真实生产代码反证。
- 数据源／消费者／Host持久cursor的同一代际闭环；多消费者、乱序／重复／过载、断网／Host崩溃／清空、十万级历史恢复有实证。
- 按功能迁移表逐项完成：设备／APP、加解密／系统／网络／文件、Hook设置、脱壳／dump、CLI/MCP、Manager；实际界面与真实输入验证，不能只有HTTP 200。
- 运行新版本不丢已有数据，scope／APP／进程正确；需要未连接设备时明确skip并保留协议反例，不把合成端点当真机。
- 独立验收无未关闭的新P1/P2；源码patch精确重建，独立副本回滚及重新施加目标均通过。最后交付当前代码、可运行产物／入口、验收结果、迁移表与责任记录。
