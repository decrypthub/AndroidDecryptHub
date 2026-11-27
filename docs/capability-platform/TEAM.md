# 团队责任与任务追溯

用户于2026-11-28明确授权子Agent团队、隔离开发与文档落盘。负责人是可追溯的Agent角色，不虚构人类开发者。

| 负责人 | 任务/限定范围 | 隔离分支 | 状态 |
|---|---|---|---|
| root | 架构裁决、契约/计划、主线集成、安全审查、隔离部署与真实验收、进度和回滚证据 | main | 进行中 |
| /root/capability_runtime | agent/、CMake、新runtime_local_native生产夹具；统一dispatcher、本地入口 | feat/adh-runtime-core-20261128 | M1进行中 |
| /root/capability_device | device/core、device/daemon及测试；本地/远程共用能力服务、SDK与验证 | feat/adh-device-capabilities-20261128 | M1进行中 |
| /root/capability_host | daemon/src、相关daemon/test（不含runtime_local_native）；MCP/CLI协议接入 | feat/adh-host-capabilities-20261128 | M1进行中 |
| 独立冷审Agent（待空出槽位） | 只给契约/消费入口，不继承实现上下文；尝试调用并报告问题 | 集成候选只读审查 | 待M1候选 |

## 工作规则

- 三个工作树均从1e133d0建立，开工git status --porcelain为空；依赖node_modules仅共享同仓安装，源码不共享写入。根主目录原有生成页改动保留。
- 工作树位于聚合工作区 `.worktrees/adh-{runtime-core,device-capabilities,host-capabilities}-20261128`；既有 `.tmp` 两个脏工作树不是本团队产物，禁止清理。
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

提交与验收记录：开发中，逐项完成后更新，不提前填通过数。
