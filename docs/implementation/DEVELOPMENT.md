# 开发、验证与文档维护

> 强制工作流，2026-11-30 用户明确要求。入口：[文档索引](../INDEX.md)。可移植规则在 [AGENTS](../../AGENTS.md)。

## 1. 每次先读索引，不重复考古

1. 仓库规则 / 本机记忆索引 → `docs/INDEX.md` → 命中的专题和分层 MAP。
2. 按 `implementation/index.json` 的文件 / 字面符号定位，只检查与任务相关的实现、测试和最新进度。
3. 文档不足：定向查找并补入口，不先遍历全部仓库、依赖、产物或整份 `PROGRESS.md`。
4. 实际操作前核对当前 Git 和运行状态；路径 / 版本 / 端口等历史快照不能直接当事实。
5. 改完回写**原专题与同一索引**，同一提交交付实现、测试、文档。没有语义变化时说明原因，不机械制造无意义文档 diff。

不是禁止看代码：文档负责缩小定位范围；代码和实际执行证据负责核真。发现矛盾当轮修正，不复制第二份“新方案”长期并存。

## 2. 哪种变化更新哪里

| 变化 | 必须回写 |
|---|---|
| 层职责 / 模块移动 / 公共符号改名 | `architecture.md`、相应 MAP、机器索引 sources / symbols |
| 跨层调用、状态、权限、失败 / 恢复语义 | 连接 / 状态 / 采集专题及对应测试入口 |
| 新功能 / 未实现要求 | `REQUIREMENTS.md`；索引状态标 gap / current，不能提前把验收写成通过 |
| 新命令 / 测试 / 打包或发布入口 | 本页、`tools/MAP.md`、相关交付说明 |
| 验证 / 发布边界变化 | `PROGRESS.md` 最新条目、`FEATURE_STATUS.md` 当前摘要、对应 Release 说明 |
| 会话经验 | 本机 `MEMORY.md` / 模块记忆，只追加可复用且有证据的结论；不复制凭据 |

一条事实只留一个维护位置，其他地方链接。历史报告不重写其当时结果；在入口明确标历史和替代位置。
纯 LAN 首次接入要求见 [连接专题](CONNECTIONS.md)，主仓已实现、正式发布另标；禁止用“已配对无线成功”替换这个验收目标。

## 3. 最短检查（从仓根运行）

```bash
node tools/check_docs_index.mjs
node --test tools/test_docs_index.mjs
node tools/verify_pick.mjs
```

前两项仅本地文件读取 / 临时夹具，不访问网络、ADB、Host 或用户数据；CI 在依赖安装前也运行。
校验 JSON schema、条目 ID、文档/代码/测试存在性、字面符号、当前入口链接与站内链接/标题锚点。
负例覆盖缺失路径、重复 ID、逃逸/软链接、错误符号/锚点、历史冒充当前；**它不证明代码语义与文档承诺一致**。
`verify_pick` 默认仅推荐，不执行，不因没有定向规则而自动跑全量。

### 按影响选择验证，不默认全量

| 本次变化 | 命中验证 | 不应顺带执行 |
|---|---|---|
| 纯文档 / 规则 / 记忆 | 文档索引检查及 19 个现有负例；核对规则没有互相冲突 | Panel 构建、Host 全量、设备安装/重启 |
| 可执行导航 / 测试工具 | 文档索引、该工具及负例；涉及 TS 时追加类型检查 | 未涉及的业务套件、真机全量 |
| 局部调用面 / 文案 | 受影响模块编译/相关测试、实际 CLI/API/MCP 返回；按本次差异保留恢复证据 | 无关通信/授权重构、全套刷机发布 |
| Host / Device / Agent 行为 | 命中单测/互操作与旧状态反例，确认实际用户入口；原数据只读或对已授权目标受控验证 | 与本次无关的功能扩建 |
| 发版 / 广泛协议或核心执行改动 | 按相关发布契约补齐全量、部署和必要真机验收 | 未经要求扩大发布范围 |

先定义“这次怎样算完成”，再选最小但充分的验证。已有可靠结果复用；失败先分清产品、断言和环境，不盲目重跑。回滚保留同一基线和原证据，只补本次变化，不因一行文案另造全项目交付工程。

定向 TS 测试用 `node test/run.mjs test/NAME.test.ts`，由 launcher 隔离数据根，**不要直接导入模块并沿用操作者数据目录**。
没有设备 / 工具等外部前提要明确 SKIP，产品断言失败仍为 FAIL，不伪造绿灯。

### Cross-layer fixture convergence (2026-12-11)

- Before Host interoperability tests, regenerate the **current** Device JVM classpath with
  `cd device && ./gradlew :daemon:writeDeviceRpcFixtureClasspath` (Windows: `gradlew.bat`).
  Stale fixture classes are not evidence about the current Device source.
- Native fixtures compile shipping translation units. Their relocation adapters must model
  `adh_got_unique_slot` and `adh_capture_got_replace_prepared` with ambiguity rejection and
  expected-value CAS; Java stop uses a real fixture install mutex, not a no-op lock.
- The unavailable-JNI adapter exhausts the unchanged worker retry count without loader-backoff
  sleeps. Real lease-expiry delays and publication barriers remain in the C fixture. These tests
  do not validate ART/LSPlant installation or retry timing on Android.
- `verify_runner.test.ts` checks failure-over-skip precedence using the unmodified runner and
  one available synthetic script. This avoids unrelated shell-process fan-out without dropping
  the nonzero exit, exact failure count, or no-ADB/no-bootstrap assertions.

## 4. 真机和发版边界

- 文档、索引、纯 Host 单测不刷模块、不重启手机或共享 8088；不用全量 `verify_all.sh` 代替选测试。
- 真实能力改动先夹具，再自有 `com.adh.sandbox`；需要更新全局模块时核对实际载荷，模拟注入与 Zygisk 结果分别记录。
- 保护现有配对身份、范围、原数据、手动暂停与 unknown；不隐式恢复 / 认领 / 重放。
- 升级 / 发版看 [v2.1.1 范围与验收](../RELEASE_2.1.1.md)、[版本检查](../../tools/check_release_versions.mjs)、[Host 打包](../../tools/build_host_release.mjs)。
- 新 LAN 配套安装物与本地候选边界见 [v2.2.0 候选](../RELEASE_2.2.0.md)。`build_host_release.mjs --candidate` 在 README 与清单标记本地候选，使用 `adh connect` → 电脑 Host、`run devices` → 手机 IP/port、`tasks get` 追踪原操作；不再生成 USB 首连前提或已删除的手机首页 CLI 卡片说明。候选构建不发布远程 update.json/latest。
- GitHub Actions 工作流默认 `permissions: contents: read`，仅 `release.yml` 的 `publish` job 与 `cli-release.yml` 的 `publish` job 提权 `contents: write`；所有 `actions/checkout` 设置 `persist-credentials: false`，CLI 发布先在上游 job 构建产物再由 publish job 下载并安装 twine 上传。
  KernelSU / Magisk 更新手机模块，Host 单独交付；不把有清单等同于实际完成在线安装和重启。
- 需要隔离 Host 时使用独立端口和数据根，并核进程归属；不能重用生产数据当测试夹具。
- Windows 的 shell 脚本显式用 Git Bash：`C:\Program Files\Git\bin\bash.exe`；不要误用 PATH 上的 WSL bash。

## 5. 单一状态与停止条件

- 最新相关 `PROGRESS.md` 条目就是交接入口，不另建平行状态库。用 **代码 / 本机运行 / 测试机 / 正式 Release** 四个维度说明已验、未验、不涉及，附实际证据；版本/路径用前核对。
- 开工只锁定一句目标、修改边界与验收事件。途中仅处理阻断本次结果的问题；其他建议进入已有审查，不自动实施。
- 实际入口验收达成、相关文档与提交完成即停止。不能用一项完成声称全项目完成，也不能为未请求的优化拖延当前交付。
- 记忆只保存稳定决策、入口与经验；历史待办完成后明确标“已替代/已完成”。不把旧部署快照、旧权限模型或已退休实现恢复成新任务。

## 6. 交付自检

- 索引是否能让下一个 Agent 不全仓搜索就找到本次文件、符号、测试？
- 文档里的“已实现 / 待实现 / 仅夹具验证 / 真机通过”是否分开？
- 修改版、原版、独立回滚副本是否用相同输入验证，恢复字节是否核对？原数据是否未动？
- 规则、索引、实现、测试是否在同一提交？本机附加规则 / 记忆是否也更新了入口？
- 未通过或未执行的项目是否明确留下，而不是用“收尾完成”覆盖缺口？
