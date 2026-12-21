# 团队责任与任务追溯

## 2026-11-28 最终接手收尾

- root：承接原检查点，先保护主目录六项未提交文档；补合复核工作树中漏集成的 `21aa084` 两个源码/测试文件，完成真实基线、修改、独立副本回滚和重新施加。后续 UI 三项状态一致性修复均先副本反例，再进入主线。
- 独立冷验收 `cold_acceptance_resume`：不继承实现对话，实际浏览器初验与修后补验；F1 文件失败归属、真实断连/重连选择、F2 缺权威快照的未知状态均已复验，结论 **PASS_SCOPED**。未测边界和工具错误单独保留；没有把根侧真机读取冒充本人执行。
- root：最终 Host 1070、面板 228 项通过；同一四角色累计更新。对剩余四个工作树逐项比较源码/已提交来源，保全 ZIP、Git bundle/ref、3 项脏字节并实际恢复验证后退役；累计 14 个完成任务的工作树已退休，当前只保留主工作树。恢复快照不是并列产品，也不重放旧实现。
- 最终 Host 已从当前代码重新载入，原设备/boot/原 Demo 进程未变；成品 HTML 与独立冷验收同 SHA，实际映射 ELF 与统一 Android bundle 一致。本轮本机交付，不默默推送或公开发布。

下文 M1 团队分工为历史记录；最终范围以 FINAL_ACCEPTANCE.md 为准。

当前M2～M4团队及收尾授权见CLOSEOUT.md；本页原M1分工和“暂不清理工作树”是第一阶段记录，不是本轮停止条件。最终退役只能在源码已承接、脏字节／Git历史及证据完整备份并核验之后，不能直接清空。

用户于2026-11-28明确授权子Agent团队、隔离开发与文档落盘。负责人是可追溯的Agent角色，不虚构人类开发者。

| 负责人 | 任务/限定范围 | 隔离分支 | 状态 |
|---|---|---|---|
| root | 架构裁决、契约/计划、主线集成、安全审查、隔离部署与真实验收、进度和回滚证据 | main | 进行中 |
| /root/capability_runtime | agent/、CMake、新runtime_local_native生产夹具；统一dispatcher、本地入口 | feat/adh-runtime-core-20261128 | M1＋M1E已完成 |
| /root/capability_device | device/core、device/daemon及测试；本地/远程共用能力服务、SDK与验证 | feat/adh-device-capabilities-20261128 | M1＋M1E已完成 |
| /root/capability_host | daemon/src、相关daemon/test（不含runtime_local_native）；MCP/CLI协议接入 | feat/adh-host-capabilities-20261128 | M1＋M1E已完成 |
| 两轮独立冷审Agent | 只给契约/消费入口，不继承实现上下文；尝试调用并报告问题 | 集成候选只读审查 | 已执行并闭环 |

## 工作规则

- 三个工作树均从1e133d0建立，开工git status --porcelain为空；依赖node_modules仅共享同仓安装，源码不共享写入。根主目录原有生成页改动保留。
- 工作树位于聚合工作区 `<isolated-worktree>/adh-{runtime-core,device-capabilities,host-capabilities}-20261128`；既有 `.tmp` 两个脏工作树不是本团队产物，禁止清理。
- 每位负责人提交前后各报告git status；只改自己的文件范围。跨层契约先发消息给root，三方同步冻结后再实施。
- 不部署手机、不碰8088、不跑ADB/全量设备脚本；真实部署只有root执行，先检查归属与授权。
- 交付必须包含提交SHA、文件、实际命令、字面stdout/stderr/退出状态、已验证和未完成项。测试缺前置必须明确skip/阻塞，不编造通过。
- root集成必须审查代码/负对照/兼容性，不能直接以子Agent“已完成”代替验收；冷审独立于实现者。

## 决策记录

- D01：MCP仅电脑侧；CLI是统一入口，Host是共享常驻核心，不迁移/复制TS编排到Python。
- D02：未来手机UI/AI也可用同一底座，但当前不开发这些产品。
- D03：源码查明capture_start/stop会改变sender、drain会POP，现有Hook slot所有权不区分调用方；M1只读，M2必须Agent级owner。
- D04：compat_probe会主动dlopen，三方同步移出只读集合，不改旧PC语义。
- D05：标准index即使换端口仍可能扫描设备/改reverse，不能把“换端口”当真实隔离。验收需不启动这些副作用的隔离入口。

提交与验收记录：下表和ACCEPTANCE.md；所有代码均以独立提交进入主仓。

- D06：独立冷审真实复现FIFO占锁与长路径JSON截断；修复文件通道类型／本地FS／有界读取和JSON容量，并将四个复杂读取退出新通道（五op）。不删旧PC引擎，不以socket timeout声称硬取消。
- D07：本地hello从真实cmdline绑定process；显式package/nice_name只作为需核对的交付参数，不覆盖进程事实。

- D08：仅agent.events.read的Device wrapper诚实提升Native业务失败的ok/code，保留完整response；Host仅透传明确code，不推测执行结果。旧五op返回不混改。
- D09：当前兼容方向是新Host→旧Device；旧Host严格方法表校验不能连接新Device，升级顺序Host先／Device后。CLI不变，旧Agent TCP独立保留；不冒称任意版本双向兼容。
- D10：第一阶段事件能力采用EVENTS.md的独立16槽producer镜像、8项有界页和stateless cursor，不开放写、不偷共享POP。M2控制权与M3完整bulk／持久通道不因此关闭。


## 已交付追溯（原分支 → 主仓集成）

| 负责人 | 原提交 | 主仓提交 | 实际责任 |
|---|---|---|---|
| capability_runtime | be082dd / 2fdd2e2 / b924ef2 / 8a8a612 / 8571a44 | 82a808c / b4fd770 / efe7618 / adf49d4 / 5f0f424 | dispatcher、UDS、文件安全、真实进程、mirror、Unicode与握手交接 |
| capability_device | 6772524 / 1f1a632 / 4de516f / 18a3b52 / 98e582a | d7ef26d / f9ed9dd / 226398d / 115a69f / 17d3ee8 | SDK／认证、scope／proc／peer、协议／分页、fixture、严格UTF8 |
| capability_host | 6a26121 / 2f1d188 | 7862d0a / 488d3db | devices统一入口、目标／cursor验证、原CLI、错误透传、兼容方向 |
| root | 首次计划67e46c9，随后集成与收尾提交 | main | 契约裁决、前后基线、审查、真实单机SDK／CLI、数据保护、回滚与文档 |
| platform_cold_acceptance | 无实现提交 | 独立只读报告 | FIFO／长路径／进程身份与可执行文档复验 |
| platform_events_cold | 无实现提交 | 独立只读报告 | 自建消费者、54页／145坏页、Unicode8场景、交叉层及物理账本复核 |

- D11：非法UTF8不可由Decoder替换后当成功；源端按码点保留，JNI MUTF8正确转码并报告截断／非法字段；Device再做严格帧防线。
- D12：单本地执行连接保留；连续调用握手只短等真实旧serve收尾（250ms），不是加固定sleep、扩并发执行或重放。
