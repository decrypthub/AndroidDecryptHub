# 采集观察与精确控制域

## 范围

本次是 main 开发候选，不是新的正式 Release；不修改公开 v2.0.1 更新清单。
仅拆采集观察路径及收窄 Host 控制冲突域。原 Runtime 写入、续租、恢复协议保持；
完整代际、权限、版本和 unknown 不重放仍是执行前提。

## 观察，不是取得控制权

- Device 方法 `agent.capture.snapshot` 只接受完整 `target`；不能携带 handle、op、action、args。
- Agent 的专用 `capture_snapshot` 返回 schemaVersion、单调时钟采样时间、resourceVersion、
  changing、Native/Java 开关和有效采集家族，以及无凭据的有限控制状态。
- Native 使用有界状态/安装证据，Java 只复制注册表的已确认回执及当前授权门控；
  不执行 JNI 查询、目录发现、Hook 安装或新 worker。忙碌时不捏造确定的关闭状态。
- Device 在连接、派发及返回阶段检查授权和 PID/UID/starttime/Agent instance/boot/device/package/process。
  新方法没有扩大普通 request.read、controlledRead、events 或 bulk 的访问集合。
- Host `capture_controls action:observe` 与 `/api/capture/controls?action=observe` 共用 DTO。
  原 `runtime()` 继续服务显式写入前后的完整校验；观察快照没有 runtimeToken，不能拿来写入。
- 新鲜度根据 Device 采样年龄及 Host 本次往返时间估计；5秒是显示策略，不是延迟 SLA。
  缓存必须标为历史，授权、身份或格式拒绝不返回缓存；进程换代不借用旧快照。
- `on` 不代表所有 Hook 仍有效，也不代表补丁已移除。有效家族包含当前授权门控，
  Java 安装证据限于最近确认的注册表状态，不代替逐方法目录或 Provider 覆盖验收。

UI 分别显示采集实况、控制权、上次操作结果。当前状态吻合或找不到账本记录，
都不构成旧写入成功/未执行的证明；原 operationId 的权威回执才可对账。

## 控制域

| 资源 | 冲突范围 |
|---|---|
| `host` | 明确的 Host 全局修改；原全局暂停及操作员规则保留 |
| `device:DEVICE_ID` | 此设备的整机写入，与此设备的 APP/进程修改冲突，不影响其他设备 |
| `app:DEVICE_ID:PACKAGE` | 明确 APP 的 Device 操作及采集配置草稿 |
| `target:...` + 不可变归属 | 由已认证 Runtime 路由绑定 deviceId/package；同 APP 多进程共享冲突域 |

归属不能由调用参数中的任意 scope 提示指定，也不能将已绑定目标改绑。
Device 操作按固定能力语义分类：例如 process.control 的包名是 APP 目标，
scope.replace 的任意 package 提示不能把整机写入缩成 APP 写入。
执行适配器仍检查当前操作是否覆盖实际派发的设备、APP 和进程代际。

父级接管/交还、连接代际失效会使相关子资源旧 epoch 失效；已排队冲突写入不跨交接执行，
执行中的后续步骤和原续租元数据也不能跨过去。互斥、暂停、unknown 检查使用同一归属函数。
历史无归属记录保留原键和原结果，不当作新目标的路由证明或跨设备全局锁；
明确归属的设备级 unknown 仍隔离该设备，APP 级 unknown 仍隔离对应 APP，绝不自动清理或重放。

## 验证

- Host 999/999，面板 296/296，CLI 16/16，Host 打包检查 3/3；
  JVM 163 项中162通过、1项既有 RootWatch 环境跳过，不把 skip 算 pass。
- 生产原生可控时钟、派发前/实际效果后屏障证明迟到旧写入被拒绝，未归定的原操作挡住交接；
  丢回执、缺失记录仍不推断成功、不重放。
- 独立授权 TLS 两调用方在 PGP110 复验过期、B接管、A重连观察，重连观察段没有 claim/renew/旧写重放。
  120次成功快照读取：P95约65.15ms，P99约66.00ms；每次一个快照 RPC；Device端快照年龄P95/P99为3/4ms。
  这是此设备、此环境的一次基线，不承诺其他 ROM、网络或客户端的固定延迟。
- 独立64KiB bulk慢消费者未阻塞快照；撤权后读/重连拒绝；旧进程代际拒绝。
- 两只自有 APP `com.adh.sandbox` / `com.adh.sandbox.scopeb` 走真实 Zygisk/Device 链路：
  A被接管仍可只读查看，A写入在Device派发前拒绝；B实际重启、打开、草稿保存成功。
  CLI call/run、任务结果持久化、stdio MCP、HTTP 与真实浏览器均验证，非仅静态页面测试。
- 跨设备隔离在确定性夹具复验；真机只有一台，不冒称已做两台物理设备实验。
- 同一四角色账本增加本轮命名回滚：原版 → 修改版 → 回滚 → 重应用。
  基线的错误限制是预期的回归对照，不是当前版本仍有未通过的功能。

四角色包括源码/部署副本、可重建补丁、逐命令证据、只接受标记验证副本的自包含回滚脚本。
测试不解除原用户暂停、不清空原数据、不以当前快照改写原 unknown。
