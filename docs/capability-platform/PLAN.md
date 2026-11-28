# ADH 调用方无关能力底座：开发计划

状态：第一阶段M0／M1／M1E已冻结完成。用户于2026-11-28再次授权继续全部后续解耦/迁移；M2～M4现在执行，以M2_M3_CONTRACT.json为后续具体字段/安全语义真源，不把第一阶段当全项目完成。用户决策日期2026-11-28；实施基线1e133d0。本文件是本项目开发入口，契约见CONTRACT.md，责任见TEAM.md，验收见VALIDATION.md；可执行调用与定向命令见QUICKSTART.md，窄事件切片契约见EVENTS.md。它不把历史80项局部通过说成整个能力底座已完成。

## 目标与边界

把现有Runtime Agent作为可复用逆向能力底座，电脑面板/Host/CLI（MCP）和未来手机UI/AI通过统一能力契约调用。电脑端仍负责当前产品的编排/分析/日志；“当前在电脑编排”不是禁止未来手机客户端编排。Agent不认识UI/工作流，Device服务不装分析数据库、MCP或重分析引擎。

```text
电脑：面板 / CLI(MCP) → Host共享执行层 → USB/LAN适配 ┐
手机：未来UI / AI → 可信本地SDK → 本地认证适配     ├→ Device能力服务 → Runtime Agent
                                                ┘       同一身份/授权/协议
```

本轮不开发手机AI或新手机分析界面，不新增冷门Hook，不恢复已移除Native EVP/HMAC/ECDSA预设，不更换现有通信框架，不把TS编排复制进Python。现有CLI继续提供电脑侧stdio MCP；Host常驻核心保留。默认旧Agent/面板行为兼容。

## 工程判断与分阶段交付

代码核查发现：已有Hook的slot pointer所有权不等于不同调用方的控制权；capture_start/stop会改变共享sender，capture_drain具有POP语义。因此不能把“加一把命令锁＋root调用”当作可自由并发写。团队一致采用先安全只读、后真实owner/消费者租约的切片，不能为赶进度把危险接口广告成可用。

| 阶段 | 交付 | 负责人 | 完成条件 | 当前 |
|---|---|---|---|---|
| M0 | 目标、契约、责任、隔离工作树、验收矩阵 | root | 四份文档落盘，三位负责人确认契约 | 已完成 |
| M1 | 显式启用的Agent本地只读入口；同一Device服务的本地/远程调用；Host/CLI可达 | runtime/device/host | 生产代码夹具、协议一致性、Android/SO构建、无PC Host真实本地请求＋真实电脑侧请求，所有拒绝分支明确 | 已完成，详见ACCEPTANCE.md |
| M1E | 独立有界事件观察镜像＋stateless双消费者cursor | runtime/device/host | 两生产源、真实无Host本地事件与CLI相同事件、覆盖/gap/旧POP隔离 | 已完成，详见ACCEPTANCE.md |
| M2 | 真正Agent级controller lease与Hook/trace写能力 | runtime/device/root | 同本地/远程owner仲裁；旧Host不能绕过；断连/超时unknown不重放；精确撤销，不碰其他owner | 未开工，M1不能冒充此阶段完成 |
| M3 | 事件数据通道与消费者所有权 | runtime/device/host | 不偷抢共享POP；序号/积压/丢失区间/有界缓存；大数据不塞MCP；独立调用者可读自己事件 | 未开工 |
| M4 | 现有功能逐项迁移与旧逻辑收敛 | root/host | 能力协商决定路径；无静默权限fallback；旧设备保兼容；Manager只保留当前产品必需连接/授权入口 | 未开工 |

本轮“第一阶段”完成条件为M0＋M1＋M1E；M2～M4为后续路线图。M1E仅独立有界观察镜像，不是完整事件传输／存储迁移；Hook/trace写、bulk与持久恢复仍未迁移。全目标不能因M1读调用绿灯就关闭；必须有同一真实事件在无Host本地与电脑侧重读证据。

## 核心不变量

- 设备/boot/进程PID/UID/starttime/Agent实例完整绑定；相同包名/相同PID不等于相同目标。
- 本地可信SDK与远程请求走同一DeviceOperations授权/校验，不给root客户端业务旁路。
- 权限按能力声明；M1拒绝所有写/POP/释放动作，不混同“read工具”与任意JSON载荷。
- 新协议不支持就明确unsupported/未启用，不向旧Agent TCP或ADB silently fallback。
- 拔掉B不改变A；传输ID是连接代际，不是身份；未知写不自动重放。
- 默认不动8088、现有reverse、scope、模块或其他APP。真实验收仅用自有隔离fixture和数据目录，若需更新运行组件，先核对归属及授权。

## 可追溯性

每个任务对应TEAM.md责任、分支、限定文件、提交、相关测试及剩余风险。协议变更须root裁决并同步C/Kotlin/TS；子Agent不得自行增减字段。根集成前核对主目录初始dirty（仅现有生成页）与工作树前后status。既有脏worktree不合并/删除。


## 后续执行（2026-11-28继续授权）

M2先完成Agent级单controller、服务端认证owner、旧TCP写围栏和精确句柄归属；M3完成独立data channel、非消耗游标/trace chunk和调用侧持久checkpoint；M4将现有Host共有executor/Manager必要控制迁到同一能力通道，并逐项对账/清理。三位负责人各在新专属worktree作业，root裁决跨层字段、集成/实际设备验证，最后派无实现上下文的独立Agent验收及不同Agent复核，统一扩展原四角色并交付。未完成的操作不能用unsupported绿灯冒称已迁移，敏感前提缺失明确记录。

本轮不修改IDH或他人generated HTML，不重启8088或真实目标，不新增手机AI/新专业手机UI，不恢复退役Native crypto，也不正式发布。新平台构建开关只有在关键门禁通过后才进入新候选默认构建路径；旧设备走明确协商的旧路径，不自动fallback。
