# 能力底座验收矩阵

范围：M1只读基础切片。下表为验收要求，不是完成声明。相关测试为主；不跑既有全部设备脚本，不清理用户数据。

| 编号 | 输入/场景 | 期望 |
|---|---|---|
| V01 | 默认构建旧Host连接 | 旧schema/行为兼容，本地入口默认关闭 |
| V02 | 显式启用独立Agent，无电脑Host | 本地可信客户端握手、ping/maps等真实成功 |
| V03 | 同Device实现经本地SDK/远程Host/CLI | 同目标/能力语义一致，来源可追溯 |
| V04 | 非root本地连接/错误socket peer | 未执行命令，明确拒绝 |
| V05 | 错device/boot/APP/PID/UID/starttime/instance | 每项在派发前拒绝，PID复用不认旧证明 |
| V06 | 未允许APP/缺read权限 | 无目标读取，不通过root绕过 |
| V07 | args覆写t/id/op/target、嵌套混淆、未知op/action | 拒绝，不进入错误生产处理器 |
| V08 | 请求/响应超限、非法type、半帧/断开/超时 | 有界失败，不截断成成功，不自动重放 |
| V09 | 本地请求与PC命令同时出现 | 无共享静态缓冲竞态，本地send不被无界背压饿死 |
| V10 | 任何Hook/trace/capture写或POP/释放请求 | M1一律unsupported/拒绝，旧Host消费者不被抢 |
| V11 | 旧/未启用Agent或旧Device服务 | 明确未启用/unsupported，不静默fallbackADB |
| V12 | 真实隔离Daemon + 真实Agent + 本地SDK | 不靠模拟backend证明本地能力；无8088参与 |
| V13 | 实际CLI → 隔离Host → 真设备服务 | 端到端结果真实；不修改当前reverse/原应用 |
| V14 | 断线/重连、名册换代、foreign mapping | 保留现有代际和所有权防护，不接管陌生设备 |
| V15 | 独立无实现上下文子Agent消费契约 | 能按文档使用，缺陷回到负责人修正后复验 |

## 原始结果与回滚

保留每条命令、输入、字面stdout/stderr/退出码、源码和构建哈希。既有四角色产物只扩展不替换；源代码基线→候选→独立回滚副本使用相同输入，恢复字节哈希一致后重应用目标。报告必须区别物理真机、协议夹具、编译和未验证范围。

手机验收只用自有隔离fixture，服务socket/state/bootstrap/scope及端口明确隔离；标准index自动扫描/建reverse不能被当成隔离。若需要升级生产DeviceDaemon/模块/重启手机，另行核对现场与授权，不因计划批准就假定所有设备可操作。

## M2/M3不得省略的后续门禁

Agent controller lease、旧Host写隔离、跨调用者句柄不可互删、断开后持有/撤销策略、未知写不重放、独立消费者游标/积压/丢失说明、控制/数据通道流量隔离、长期资源预算。没有这些证据，不开放本地Hook写，不将M1称为完整平台交付。


## M1E追加验收（与原M1不替换）

- E01：native capture_keyed与Java-rich真实生产源，在旧ring满／POP／reset／stop后仍独立留存；producer忙锁不等待。
- E02：两个stateless cursor可重复读同一保留事件；序号字符串uint64、分页、future／overflow、覆盖gap与busy gap真实，响应JSON／字节界限有效。
- E03：SDK／Device／Host／CLI同契约；缺扩展、错代际、越权、伪通用事件op、坏页／计数明确拒绝；CLI业务失败非零。
- E04：真实手机自有fixture通过现有EarlyPlanWire＋GOT getpid生成事件，先无电脑Host本地SDK看见，再电脑CLI看见同target／seq／payload。不增加测试导出、MCP手机服务或Native crypto旧预设。
- E05：最终实际映射SO哈希等于最终打包ELF；生产8088 uptime／旧Demo PID／scope／reverse／boot不变。按实际物理在线数量报告，不用JVM合成端点替代真机。
