# 2.0.0 本机候选：验收范围与交付记录

日期：2026-11-28。本机候选已完成本文限定范围的验证；独立冷体验结论为 **PASS_SCOPED**。本文区分生产代码夹具、Android 真机、独立浏览器体验和未测边界；不把某一路径的通过扩大成全产品保证。迁移入口见 [MIGRATION.md](MIGRATION.md)，控制与数据契约分别见 [CONTROL.md](CONTROL.md)、[DATA.md](DATA.md)。

## 已观察到的结果

| 层面 | 实际证据 | 范围 |
|---|---|---|
| Host | 最终完整 runner **1070 pass / 0 fail / 0 skip**，TypeScript typecheck exit 0 | 包含 Runtime 原生生产夹具、认证/代际、控制权、未知操作、独立数据面、真实 SQLite 磁盘配额失败及默认重连不夹带旧 reverse/断拨 |
| 面板 | 最终生产源码 **228 pass / 0 fail / 0 skip**，Vite 生产构建 exit 0 | 设备/连接身份、旧历史、设置、采集状态、文件失败恢复及在途回包隔离；不以测试替代实际浏览器体验 |
| Android JVM | 已有候选记录 147 tests，0 failures / 0 errors / 1 skipped | `DeviceRootWatchScratchTest` 一项跳过；不是 147 项全部执行通过，也不是所有 Android/SELinux 分支已实测 |
| 真机统一候选 | 一台 PGP110、API 35、arm64；同一 Agent ELF 的本地 SDK 与电脑 MCP/Python CLI 读/写/续租/交还闭环 | 没有电脑 Host 的手机本地 SDK 已实际调用；完整手机 AI/分析 UI 不在本次范围 |
| 真正采集 | 已有统一部署记录同时产生 crypto/system/file/net 新记录；Java/TLS/系统/文件源均非合成记录 | 只覆盖自有 `com.adh.sandbox`；不等于所有目标、协议、算法或 ROM 都支持 |
| 生命周期 | 原连接真实采集中→根侧断开→独立页面显示连接已断开；同机重连不自动切换选择、不自动恢复采集 | 其它在线连接未被删除；没有启停其它 APP。未取得权威 Runtime 快照时，应显示状态未确认，不能显示未采集 |
| 数据保全 | 原 SQLite **657127** 行中缺失/变化 **0**，`quick_check=ok`；51 个原备份共 **6498926547 bytes** 的 SHA 全部吻合 | 原 JSONL 前缀保留；历史来源不被重写成当前连接。快照总行数会增加，不作固定值约定 |

## 本次收尾修复与反例

1. `store.appSessions`、`BoardCaptureControl.connectionLost`：已确认关闭的连接不再借用旧在线 Agent 快照；旧记录保留，不静默切换到同机另一连接。设备行明确标注连接/已断开连接及短 ID。
2. `FilesPanel.failDirectory/load/readSeq`：读目录失败回退到上次成功路径，明确指出失败请求与保留内容的来源；重试仍请求原失败路径；旧目录在途预览不能落入成功切换后的目录。
3. `BoardCaptureControl.unconfirmed`：没有权威 Runtime 快照时显示状态未确认并禁用开关；连接在线、保存了配置、保留了旧回执均不等于正在/停止采集。
4. `reconnectDevice` 的 `legacyCompatibility` 分支：只有可信的显式 legacy 选项才执行旧 reverse/Agent 断拨；默认新协议只报告 Device 通道成败。此补丁原先留在复核工作树，本次已承接到主线。

同输入反证：面板新 9 项原版 **2 pass / 7 fail，exit 1**，修改后 **9/9，exit 0**，独立副本执行原有 `ROLLBACK.sh --panel-recovery` 后恢复 **2/7，exit 1**，重新施加目标后 **9/9**。重连 12 项原版 **10/2，exit 1**，修改后 **12/0**，同一回滚入口的 `--device-actions-recovery` 模式恢复 **10/2**，重新施加后 **12/0**。两套还原文件 SHA 均等于各自原始字节。

累计主回滚仍验证：缺少认证 Device 通道时，旧版会发 ADB/`pidof`，新版明确 `DEVICE_CAPABILITY_REQUIRED` 且 ADB 调用数 0；独立副本回滚重现旧行为，重新施加目标后再次拒绝旁路。回滚绝不对真实 Git 工作树或没有所属标记的目录执行。

## 身份与恢复边界

- Host、面板、Android 载荷分开核对：Android bundle/实际 ELF 来自 `8350548` 的统一构建；后续 Host 默认重连修复与面板状态修复没有改变该 ELF，不为这两项重刷手机。
- 本轮权限反例先观察到 `CONTROLLER_BUSY` 和 `OPERATOR_REQUIRED`，没有当成功。对自有 Demo 的已到期、0 in-flight、非 unknown 控制，仅用现有本机 operator 鉴权与 controller/resource 双版本显式 cleanup 恢复，再交还 Runtime/Host 维护权；成功回执继续使用，不重放已执行恢复。
- 原失败断连操作仍为 unknown；新断连的 succeeded 不覆盖、洗白或自动重放旧操作。重连后的权威只读观测为 expired、in-flight 0，独立 journal headSeq 在 2500ms 内保持 8339；这只证明该观察窗口无新出版，不声称所有历史增量都是实时采集。
- 成品 HTML 必须与当前 `daemon/public/index.html` 字节一致；Host 进程还必须在源码更新后明确加载当前代码，不能以磁盘文件已更新冒称运行版本已更新。

## 独立冷体验与未测边界

独立验收者未继承实现上下文，使用实际浏览器查看真实加解密/系统/网络详情、Demo 文件预览、历史搜索、设置及 390px 页面；根侧独占执行控制/断连，验收者只观察。文件 P2、断连选择和无权威快照的未知状态标签均已复验，F1/F2 已关闭，最终结论 PASS_SCOPED。额外详情截图两次工具超时如实保留；对应详情使用成功的语义快照/字节断言，未虚构截图。

根侧随后仅刷新 Host 进程使漏合入的默认重连围栏真正载入：未启停手机/APP，重新认证相同 device/boot/daemon；再次确认原 Demo 进程、同一映射 ELF、历史 unknown 不变，服务端 HTML 与已冷验的 `60fa61d429a73acae8aca17cc396e42c71037dae1f7f1ebdc12cf8acef286515` 完全一致（1467929 bytes）。此段是根侧证据，不冒称独立验收者重新执行。

本次不承诺双真机、任意 ROM、多进程竞争全部组合、长期持续压力、无限离线无损、所有分析/DEX/SO/trace 操作都在真机上完整验过。独立冷体验未自行执行控制写、真实脱壳/转储、安装/刷机、删除/清空或公网发布；底层写能力的真机/夹具结果单独归档，不挪用为其浏览器实测。

本轮是本机候选交付，未自动推送主线、发布 GitHub Release 或上传 PyPI。

## 证据与复现

### 后续用户反馈：沙盒一键脱壳（2026-11-28）

在上述收尾后追加验证，不倒填为原独立冷验收者执行。Root 在实际浏览器复现了 `CONTROLLER_BUSY` 被通用“无 DEX”提示掩盖的问题；本次只改面板调用与反馈，没有修改 Runtime 控制权围栏或默默恢复/抢占旧控制。

新版保留真实错误和操作回执、执行中状态、部分失败与 unknown；显式“重启此 APP 并脱壳”需确认且冻结设备/连接/包，取消不派发，unknown 不允许自动重放。仅重启自有沙盒后实际导出 4 个 DEX，再用普通按钮复用在线进程成功导出；没有重启手机或其他 APP。浏览器下载、ZIP CRC/清单与逐 DEX SHA、头签名/校验和均已核对。这里仍是已加载 DEX 导出，不声称自动恢复未加载、抽取或虚拟化的方法体。

本次 10 项定向回归、238 项完整面板及构建通过；独立副本回滚重现原 9 项失败后重新施加通过。未把原 1070 项 Host 记录冒称本次重跑，未单独新增一轮独立 Agent 冷审。追加证据见 `X:/Project/github/DecryptHub-all/ADH/_live/decoupling-closeout-20261128/unpack-feedback/REPORT.md`，四角色仍使用下述原路径。

本机累计证据：`X:/Project/github/DecryptHub-all/ADH/_live/decoupling-closeout-20261128/`。最终同一四角色位于 `X:/Project/github/DecryptHub-all/ADH/_live/overnight-20261127/analysis-view-transaction/`：`MODIFIED_FILE.tar`、`DIFF_FILE.patch`、`VERIFICATION.txt`、可执行 `ROLLBACK.sh`；基线 tar 为同目录补充依赖，不能单独搬走脚本。最终重开/哈希/补丁重建/回滚结果登记在该证据目录 `RESULT.json`，不在本文硬编码会漂移的进程 ID 或在线连接 ID。

```powershell
# 从 ADH 主仓执行；原生夹具所需前置按仓内文档配置。
Set-Location X:/Project/github/DecryptHub-all/ADH/AndroidDecryptHub/daemon
npm run typecheck
node test/run.mjs 'test/*.test.ts'
Set-Location X:/Project/github/DecryptHub-all/ADH/AndroidDecryptHub/panel
node --test 'test/*.test.mjs'
node node_modules/vite/bin/vite.js build
```
