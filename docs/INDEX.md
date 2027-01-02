# ADH 文档库：从这里开始

> 当前导航，核对日期：2027-01-02。**先读本页，再按任务只读相关专题与代码；改完回到同一专题更新。**
> 本页描述 main，可能早于正式 Release；发布范围在专题中另标。本页是文档入口，不是另一份路线图。需求、实现和验收分别标注，不能把计划或旧通过数当成当前能力。

## 1. 先选任务，不先全仓搜索

| 要做什么 | 先读 | 再定位代码 / 检查 |
|---|---|---|
| 理解架构、决定改哪层 | [实际架构](architecture.md) | [Agent MAP](../agent/src/MAP.md) · [Host MAP](../daemon/src/MAP.md) · [Device MAP](../device/MAP.md) |
| USB / LAN、直连、手机连接页、CLI 地址 | [连接与纯 LAN 直连](implementation/CONNECTIONS.md) | `Devices.connectLan`、`DeviceNetwork`、`ConnectionScreen`；`device_lan*.test.ts` |
| 看采集状态、控制锁、续租、unknown、账本 | [状态与操作链](implementation/STATE_AND_OPERATIONS.md) | `CaptureObserver`、`CaptureControls.status`、`executeManaged`、`TOOL_POLICIES`、`inspectSessionControlHealth` |
| SHA / HMAC / AES 输入链、Hook 安装、采集详情 | [采集与 Host/API 投影](implementation/CAPTURE_AND_UI.md) | `CryptoInputCapture` → `AdhJavaHookBridge` → Host → shared → MCP/CLI/API |
| 脱壳 / SO / maps、结果查询 | [采集与 Host/API 投影](implementation/CAPTURE_AND_UI.md) | `runUnpackBundle`、`reconstructSo`、`queryMaps`、MCP/CLI/API |
| Java / native Hook、Trace、DEX、文件等其他能力 | [实际架构](architecture.md) + 对应 MAP | [Agent](../agent/src/MAP.md) · [Host](../daemon/src/MAP.md)，不重新全仓考古 |
| 改 Manager、Binder、注入与模块交付 | [Device MAP](../device/MAP.md) · [Injector MAP](../injector/MAP.md) | [能力契约](capability-platform/CONTRACT.md)；Manager 与 Daemon 成对核验 |
| 改 `adh` CLI / stdio MCP 网关与桌面组件打包 | [CLI README](../cli/README.md) · [CLI AGENTS](../cli/AGENTS.md) | `cli/src/adh/`、`cli/scripts/build_component.py`；`pytest` in `cli/` |
| 选测试、打包发布、交接、更新文档 | [开发与文档维护](implementation/DEVELOPMENT.md) | [工具 MAP](../tools/MAP.md) · [v3.9.0 发布说明](RELEASE_3.9.0.md) |

精确的**专题 → 文件 → 字面符号 → 测试**关系在 [机器可校验索引](implementation/index.json)。
它只定位入口，不扫描依赖、数据、构建目录。找不到任务入口时，先补一个小条目，再定向查代码。

架构审查与过度设计判断：[2026-11-30 审查](ARCHITECTURE_REVIEW_2026-11-30.md)。

## 2. 哪些文档回答哪种问题

| 文档 | 权威范围 | 怎么用 |
|---|---|---|
| [REQUIREMENTS](REQUIREMENTS.md) | 要做什么，包括未实现需求 | 规格不是实现证明；纯 LAN 首次接入要求见文首 |
| [architecture](architecture.md) + 五层 MAP | 当前如何分层、入口在哪里 | 对照当前源码；不要把旧 Agent TCP / reverse 业务通道带回来 |
| [implementation/](implementation/DEVELOPMENT.md) | 跨层实际调用链、边界、定向验证 | 本轮新增；每次涉及这些链路都同步维护 |
| [线协议](../proto/PROTOCOL.md) / [迁移表](capability-platform/MIGRATION.md) | 当前传输与能力归属 | 实际能力由 `DeviceRpc` / `device_protocol.ts`、`DeviceOperations.capabilities()` 与 Agent 分发表核对；M1 `CONTRACT.md` 是历史冻结，不是当前只读限制 |
| [PROGRESS](PROGRESS.md) | 按日期的已做/未做和证据 | **只读最新相关条目**，不要全文加载这个历史账本 |
| [FEATURE_STATUS](FEATURE_STATUS.md) | 发布范围和历史验收分类 | 文首是摘要；旧日期的通过数不代表当前运行实例 |
| [DEVELOPMENT_PLAN](DEVELOPMENT_PLAN.md) | 路线与历史规划 | 不把计划中的步骤当现成实现或自动恢复的 TODO |
| [HANDOVER](HANDOVER.md)、P0–P5、`docs/archive/` | 历史设计、故障经验、当次验收 | 不是默认入口；手机/端口/版本/缺口用前重核，不按旧现场操作 |

## 3. 已知缺口：不能用文档掩盖

- **当前版本为 v3.9.0（Agent-First）**：提供 100 项 Host MCP 工具 + 9 项独立共享包 `decrypthub-vmp-core 0.8.1` PC 侧 VMP 工具，完成 Wave 1–3 真机闭环收敛（Linux 5.10 Mode-0 `ebpf_uprobe` + `breakpoints[0]` 自动提升、断连陈旧数据流自恢复、QBDI `mode="heatmap"` 40B 排空 + `topEdges` + `VMP_PATCH_HAZARD` 中段守卫、`oracle` 路径规范化与防空改、`hook_plans` `schema`/字段校验/`PLAN_NOT_FOUND`、`script_eval` `{base}` 解包、`native_hook(unhook)` `hookId` 回显、`java_enum` `jniStubKind`、`batch_ops` 纯离线免 session、纯 ASCII TLS 视图、`fs_read` 可读提示及 `adh control recover` 顺序修复），配套仓内 `cli/`（`android-decrypt-hub 0.12.0`），发布与升级说明见 [v3.9.0 说明](RELEASE_3.9.0.md)。
- 手机纯 LAN 直连默认关闭；开启后仅 IP＋端口连接，无配对码/电脑审批/USB/ADB，完整路径与风险边界见 [连接专题](implementation/CONNECTIONS.md)。
- 自有沙盒通过不等于全部 App、ROM、JCA Provider 都通过；模拟注入不等于真实 Zygisk 注入。
- 历史缓存、当前状态与某次写入结果分开；未知操作不重放、不凭状态相同改判成功。

## 4. 最短工作循环

1. `AGENTS.md` → 本页 → 对应专题 / MAP；只读必要记忆与最新相关进度。
2. 用索引里的文件与符号定位，核对当前 Git、运行版本和现有工作；再修改。
3. 跑命中的定向检查，记录 PASS / FAIL / SKIP 及前提；不因小改动全量扫描、刷机或重启 Host。
4. **同一提交**更新专题、索引关系和相关 MAP / 进度；说明实现、未实现与验证范围。
5. 提交前运行：`node tools/check_docs_index.mjs` 和 `node --test tools/test_docs_index.mjs`。

链接与符号检查能防悬空引用，**不能证明文档语义永远正确，也不能代替功能验收**。
