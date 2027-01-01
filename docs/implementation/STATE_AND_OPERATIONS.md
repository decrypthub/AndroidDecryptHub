# 状态、控制与操作结果：跨层实现导航

> 当前实现；2026-12-29 核对。入口：[文档索引](../INDEX.md)。线协议见 [协议现状](../../proto/PROTOCOL.md)，业务契约以当前三方源码与能力目录为准；旧 M1 CONTRACT 是历史冻结。

## 1. 观察和写入分路

```text
MCP / CLI / explicit API callers
  ├─ capture_controls observe → CaptureControls.status(observationOnly)
  │    → CaptureObserver → agent.capture.snapshot → Device 完整身份/权限校验
  │    → Agent capture_snapshot → 已确认状态 / resourceVersion / changing / sample age
  └─ 修改意图 → executeManaged / Operations → Runtime gateway
       → DeviceOperations / Agent controller → 真正改变资源的位置再次围栏
       → 持久权威回执，或 unknown
```

- [CaptureControls.status](../../daemon/src/capture_controls.ts) 把观察快照与写入用 `runtime()` 分开。
  只读没有 controller 也能看已确认实况；不把通用 `controlledRead` 整体放开。
- [CaptureObserver](../../daemon/src/capture_observation.ts) 使用窄 RPC；不 discover、不创建 worker、不 claim / renew。
  缓存仅在允许的失败场景下标为历史，权限/身份拒绝不回退旧缓存。
- [AgentCaptureSnapshot](../../device/core/src/main/java/com/adh/core/AgentCaptureSnapshot.kt) 与
  [shared DTO](../../shared/capture_snapshot.ts) 定义有界快照；它不提供写入所需 runtimeToken。
- 观察状态、控制权、上次操作结果是三个维度。`fresh` 是带采样年龄的实况，不是某次写入成功证明。

## 2. 哪层持有什么

| 层 / 入口 | 所有权 | 不能做 |
|---|---|---|
| [operation_host](../../daemon/src/operation_host.ts)：`executeManaged` / `targetResource`；[operation_registry](../../daemon/src/operation_registry.ts)：`TOOL_POLICIES` | Host 意图、100 项 MCP 工具唯一真源策略表、设备/APP 归属、协调与结果投影 | 用另一 APP 的控制锁拦住当前 APP，或在多张表间重复维护工具分类 |
| [operation_scope](../../daemon/src/operation_scope.ts) | 明确的设备与包名冲突关系 | 单纯按任意字符串前缀扩大冲突域 |
| [runtime_gateway](../../daemon/src/runtime_gateway.ts)：`maintainRuntimeController` / `inspectSessionControlHealth` | 当前租约 / 代际、有界续租、命令编排与只读控制锁健康诊断（由 `quick_triage` 暴露恢复建议） | 续租变认领、过期自动接管、unknown 自动重发 |
| [DeviceOperations](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt) | Device revision、操作去重/回执、派发前容量检查 | 已执行却把回执丢失当作未执行 |
| [AgentControl](../../device/core/src/main/java/com/adh/core/AgentControl.kt) + Agent Runtime | 完整目标代际、控制 epoch、资源变更位置的围栏 | 只检查入口，不检查排队后真正生效的位置 |
| shared / client projections | 展示数据和纯投影 | 自行发控制请求来“确认”只读状态 |

锁范围：同设备、同 APP 多进程仍冲突；整机写入与本机 APP 写入有交叉；其他设备 / APP 不误锁。
Host 显式全局暂停与操作员写授权保留，不能和目标控制锁混为一谈。

## 3. 失败和重连语义

- 连接恢复只恢复已授权观察/查询，不隐式创建控制权或重放写入。
- `operations(action="cancel")` 接受已记录的子 `deviceOperationId` 别名，并统一按规范父操作 ID 写入和返回；不按后缀猜测未知 ID。
- 有效原租约才能走原身份、同目标代际/epoch、匹配版本的窄续租（按 Device 能力上限协商租约时长，最高 120s，瞬时繁忙/离线不提前放弃续期）；失效后需通过 `capture_controls(action="recover", disposition="retain"|"cleanup")` 或 `adh control recover --session <sid>` 显式恢复，无需杀死目标进程即可保住现场证据。续租被 Agent 明确拒绝时恢复续租 CAS 版本并记录该 `operationId` 的确定拒绝，新意图可重新尝试；不确定回执保持 unknown、不回滚序号且不重放。
- `checkedResponse` 逐层解包内嵌业务错误（包括 `operation.state="partial"` / `"failed-before-dispatch"` 下的 `operation.response.error`）并保留真实内层错误码（`CLASS_NOT_FOUND` / `METHOD_NOT_FOUND` / `AMBIGUOUS_METHOD` / `CONTROLLER_BUSY` 等，避免 `DEVICE_OPERATION_FAILED` 套娃或 `without detail (runtimeState=partial)` 吞错）。
- 派发后断连 / 超时保留 `unknown`；`found=false` 不代表未发送。只有对应权威回执才能确认那笔操作。2026-12-25 起，操作员显式执行 `operations(action="resolve", ..., acknowledge=true)` 成功后，Host 通过 `clearResolvedRuntimeController` 同步解除对应会话内存态 `controllers` 的 `unknown` 隔离（绝不自动重放、续租或认领），以便随后显式执行 `capture_controls(action="recover")` 继续工作而无需强杀目标进程；对已离线/崩溃会话执行控制面 `snapshot`/`resolve` 时允许通过 `--session <sid>` 定位其既有 `target:<sid>:<pid>:<uid>:<ticks>` 资源。
- MCP 工具错误回复（含 `batch_ops` 步骤）通过 [mcp.ts](../../daemon/src/mcp.ts) 的 `failureErrorPayload` 合并 `errorPayload` 分类与 `operationFailure` 附加字段：显式业务错误码优先，未提供时保留 `NO_SESSION` / `BAD_ARG` 等分类码与 hint，不再被通用 `OPERATION_FAILED` 覆盖；本机回归见 `daemon/test/mcp_error_classification.test.ts`。
- APP 重启即使复用 PID，也必须区分 `uid/starttimeTicks/agentInstanceId/boot`；旧快照不冒充新进程。
- Device 账本当前预算 **8 MiB / 1024 条 / 每条结果 32 KiB**；派发前预留回执空间，容量不足先拒绝。
  不自动删除历史记录来腾空间。容量边界、序列化和实际效果见 `DeviceLedgerCapacityTest.kt`。

32 KiB 只限制持久账本结果；新执行的同步回执保留完整 `result`，含 `target` / `response`，
但完整 UTF-8 RPC envelope 仍不得超过 1 MiB。持久摘要保留有界 Runtime `target`、CAS 字段、
`ok`、原始 UTF-8 字节数及 SHA-256。重查/重复意图返回原持久摘要，不重放效果。
超帧结果在持久结算后返回 `RESULT_TOO_LARGE` / uncertain，调用者必须查原操作，不能重发。
Host `checkedResponse` 保留 Agent 字符串或 `{code,message}` 业务错误的原始消息；
人类消息使用 `AGENT_REJECTED`，不把消息当作错误码，也不覆盖目标/unknown 围栏。
本机回归见 `DeviceLiveReceiptTest`、`runtime_receipts.test.ts`；不等于手机 AOSP/ART 验收。

Cross-layer fixture clarification (2026-12-11): independent Device receipt readers no longer wait
behind a delayed effect, so reconciliation may correctly observe `running`. LAN tests poll only
the original recorded receipt until it settles; the Host operation stays `unknown`, execution count
stays one, and no write is retried. The public-entrypoint fixture drops its response **after the
effect-entry marker** instead of assuming a 50ms budget survives reservation fsync. A durable
pre-dispatch deadline failure is definitely unsent, not the lost-response scenario.

Local early-plan bootstrap may use epoch zero before the first controller claim/recovery.
An active bootstrap resource blocks ordinary acquire (`CONTROLLER_BUSY`); explicit recovery is
required. Recovery closes bootstrap permanently, does not adopt retained wrappers, and revoke
does not reopen epoch zero. The authorization fixture tests this boundary with unchanged production
controller code; it does not grant remote callers an epoch-zero bypass.

后台 bulk/事件定时器不继承创建它的已完成操作上下文；仅这一只读生命周期使用 `detached`。固定 target/connection 与授权检查继续执行，前台 `poll()` 与 Runtime 写入围栏不放开。测试见 `runtime_event_store.test.ts`。

## 4. 定向检查

从 `daemon/`：

```bash
node test/run.mjs test/capture_observation.test.ts test/capture_status_semantics.test.ts test/operation_scope.test.ts test/runtime_lease_gateway.test.ts
```

Android：`:daemon:testReleaseUnitTest`（重点 `DeviceLedgerCapacityTest`、`AgentControllersTest`）。
夹具应含可控时钟、执行屏障、交接后的迟到旧写、ACK 丢失、代际改变与撤权反例。
真机验收需两个独立授权调用方和自有沙盒；不能拿夹具替代部署证明。

历史设计及当次范围：[观察与控制域专题](../CAPTURE_OBSERVATION_AND_SCOPED_CONTROL.md)、[P1](../P1_OPERATIONS.md)、[LAN 操作对账](../P4_LAN_AUTH.md)。
其发布时态以 [最新进度](../PROGRESS.md) 为准，不能照旧“候选 / 未发布”措辞判断当前版本。
