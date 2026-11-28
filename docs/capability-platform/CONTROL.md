# M2 控制权与执行契约（2026-11-28）

本文件是本轮 C / Kotlin / TypeScript 的共同实现合同。M1 的五个普通安全读、完整 RuntimeTarget 和 adh.runtime/1 保持兼容；不能把本文当作已完成的验收报告。范围、分工与最终门禁见 CLOSEOUT.md。

## 权限与身份

- RuntimeTarget 仍为 `{deviceId,bootId,package,process,pid,uid,starttimeTicks,agentInstanceId}`。Device 逐次验证设备、boot、scope、PM UID、proc 代际、Agent kernel peer 与 hello；传到进程内只删除 deviceId/bootId，不能从客户端放宽目标。
- DevicePrincipal 只能由认证后的 RPC 会话或已验证 Binder UID/签名构造。USB/root bootstrap 是可信管理凭据，不证明电脑上的自然人或 AI 身份；不同服务端 session 的 owner 不同。LAN 权限取当前 durable grant，每次派发复核。JSON actor 只可作审计提示，不能选择 operator/manage、owner 或权限。
- Agent 的实际控制证明是随机 256-bit token、单调 epoch、完整进程代际及 SO_PEERCRED 的 broker PID/UID/starttime。principalId 是 Device 派生的审计归属，不替代 token/kernel proof。恶意 root 可替换进程/读 root 凭据，不属于隔离承诺；不以 first-root-wins 冒充安装服务认证。
- Device 对外只给随机 opaque handle，绑定 principal、session、完整 target；raw Agent token 只留 Device 内存，不落盘、不回页面/CLI、不写日志。Device 重启不能靠持久 raw token 偷续旧控制权。

## 方法与线协议

Device READ：`agent.controller.status`、`agent.operations.get`、`agent.request.controlledRead`。前两项必须限制敏感结果归属；manage inspect 是显式权限。controlledRead 必须提供现存 handle，不能自动 claim。

Device WRITE：`agent.controller.claim`、`agent.controller.renew`、`agent.controller.release`、`agent.controller.recover`、`agent.request.write`。WRITE 继续走 shared DeviceOperations 的认证、目标、expectedRevision 与 durable operation；lease-only 更新若独立 CAS/去重实现，须明确保持 write 权限，不能伪装 READ。恢复需 manage、观察版本、acknowledge；正常 AI write 不能自报 operator 恢复。

```text
ControllerHandle = opaque 64 lowercase hex
Claim   = {target,leaseMs,expectedControllerVersion}
Renew   = {target,handle,leaseMs,expectedRenewalVersion}
Release = {target,handle,expectedControllerVersion,cleanup:"owned-only"}
Recover = {target,observedControllerVersion,acknowledge:true,...observedEvidence}
Request = {target,handle,op,args}
WriteMeta = {operationId,expectedRevision,budgetMs}
```

Agent 顶层普通 cmd framing 不变，新增 controller_acquire/status/renew/revoke/recover/operation_get/dispatch。C 适配层可以为这些字段使用严格 DTO，但以下语义与名字必须跨端一致：`principalId,controllerId,epoch,leaseToken,leaseMs,expectedControllerVersion,operationId,operationSeq,intentFingerprint,command`；command 是 `{op,args}`，不能覆盖顶层 id/op/target/controller 保留字段。claim/recover 等最终确切字段需在同一提交同步本文件的 conformance 表，不允许三方各自广告不一致接口。

默认 lease 60,000 ms，允许 1,000..120,000 ms；epoch、controllerVersion、operationSeq 均 canonical uint64 十进制字符串，不经浮点数。token 为 64 lowercase hex。lease proof 必须绑定同一 broker 内核代际，不能仅绑定可重用 PID 或一次短连接 fd。

Agent hello 广告 controller 协议、受控原始 op 集合及限制。无此扩展的 Agent 仅显式 legacy-compat，不能失败后回退。M1 safe-read 集合保持五项；其余命令只有 Runtime 权威的纯操作表可经 controller_dispatch（不带 operation 元数据，仅权威纯表），要求现存 controller 但不占 effect ledger。status/read/list 等 action 需按实际副作用分类；`java_call`、`compat_probe`、release/POP、安装 worker 不是普通读。Host/Device 不能通过自报 mode 把写降权。

## 不重放与持久记账

1. Device durable fingerprint 覆盖完整 target、真实 principal、controller epoch 和业务 op/args；Agent intentFingerprint 为 compact exact command JSON 的 SHA256，target/principal/controller/epoch 另外由 proof 与 ledger key 强绑定；与外部 operationId 绑定。副作用前先 durable reserve，保存失败不派发。
2. Agent 再验证 proof，按单调 operationSeq + operationId + fingerprint 进入同一真实 dispatcher。重复同意图返回原结果；同 ID 不同意图拒绝。highWater 以下且结果已淘汰返回 RESULT_EXPIRED/DO_NOT_REPLAY，绝不再次执行；unknown/running 不能自动淘汰。
3. 写出后断连、超时、不可核验 ACK 均 unknown。查询原操作只读，不重发业务；不能把“not found”当未执行，不能换 TCP/ADB/设备重试。普通 failed 与 uncertain 必须区分。
4. 账本不能因每秒状态轮询写满。已完成结果若压缩/外置，至少保留不可重放 tombstone 和原 fingerprint；不因清理结果允许旧 operationId 再执行。持久化、授权失败及容量上限明确拒绝，不悄悄遗忘 unknown。

## 共享资源、legacy 与恢复

- 初版为每进程独占 controller。families、capture、Java/Native Hook、trace 等共享状态不能假装按 slot 已隔离。旧 TCP 的所有非安全读也必须进入同一仲裁；legacy connection generation 是隐式 owner，不允许绕过新控制权。
- report/断连只清理该 owner 的 sender；短 UDS capture_start 只启 producer，不绑定 sender，不重设另一消费者的 cursor。旧 POP 只供明确 legacy-owner compatibility，不能进入新 bulk 数据面。
- 异步安装 worker 也携带 epoch，发布资源前再次 fence。capture/Java manual 机制角色不是 controller owner。撤销按真实 owner 的资源 ID/安装代际执行，禁止 unhook(0)/全局 stop 冒充精确撤销。
- 只自动还原可证明仍为本 owner patch 的资源；GOT CAS、inline 当前 patch 比对、异步 publish 都要有反证。无法证明时软停并报告 residual/ownership-lost，不声称已恢复原字节。write/native_call/trigger/load_so/object_invoke 等不可逆效果保留审计，不自动反向调用。
- lease expiry、断线、Device 重启均不替 unknown 或残留资源洗白。bootstrap early plan 注册明确 bootstrap owner；允许在无 inflight、观察版本一致、显式确认 retain/adopt 后接管，不能静默制造 unowned effects。
- recover 要求观察版本与状态匹配、无 inflight、manage+acknowledge；旧 epoch/token 永失效，原 unknown 证据保留。不能仅清 mutex 就称恢复。

## 验收

真实生产 dispatcher 验证：双 caller 冲突、伪 actor/handle/token、过期/旧 epoch、PID 复用、旧 TCP 绕过、bootstrap/adopt、同 ID 去重/冲突、高水位过期、丢 ACK/进程重启 unknown、异步 worker 发布 fence、精确资源撤销与 residual。三端测试不得只运行互相复刻的假模型。


## 三端实现 conformance（同轮冻结）

# M2 控制权与执行契约（2026-11-28）

本文件是本轮 C / Kotlin / TypeScript 的共同实现合同。M1 的五个普通安全读、完整 RuntimeTarget 和 adh.runtime/1 保持兼容；不能把本文当作已完成的验收报告。范围、分工与最终门禁见 CLOSEOUT.md。

## 权限与身份

- RuntimeTarget 仍为 `{deviceId,bootId,package,process,pid,uid,starttimeTicks,agentInstanceId}`。Device 逐次验证设备、boot、scope、PM UID、proc 代际、Agent kernel peer 与 hello；传到进程内只删除 deviceId/bootId，不能从客户端放宽目标。
- DevicePrincipal 只能由认证后的 RPC 会话或已验证 Binder UID/签名构造。USB/root bootstrap 是可信管理凭据，不证明电脑上的自然人或 AI 身份；不同服务端 session 的 owner 不同。LAN 权限取当前 durable grant，每次派发复核。JSON actor 只可作审计提示，不能选择 operator/manage、owner 或权限。
- Agent 的实际控制证明是随机 256-bit token、单调 epoch、完整进程代际及 SO_PEERCRED 的 broker PID/UID/starttime。principalId 是 Device 派生的审计归属，不替代 token/kernel proof。恶意 root 可替换进程/读 root 凭据，不属于隔离承诺；不以 first-root-wins 冒充安装服务认证。
- Device 对外只给随机 opaque handle，绑定 principal、session、完整 target；raw Agent token 只留 Device 内存，不落盘、不回页面/CLI、不写日志。Device 重启不能靠持久 raw token 偷续旧控制权。

## 方法与线协议

Device READ：`agent.controller.status`、`agent.operations.get`、`agent.request.controlledRead`。前两项必须限制敏感结果归属；manage inspect 是显式权限。controlledRead 必须提供现存 handle，不能自动 claim。

Device WRITE：`agent.controller.claim`、`agent.controller.renew`、`agent.controller.release`、`agent.controller.recover`、`agent.request.write`。WRITE 继续走 shared DeviceOperations 的认证、目标、expectedRevision 与 durable operation；lease-only 更新若独立 CAS/去重实现，须明确保持 write 权限，不能伪装 READ。恢复需 manage、观察版本、acknowledge；正常 AI write 不能自报 operator 恢复。

```text
ControllerHandle = opaque 64 lowercase hex
Claim   = {target,leaseMs,expectedControllerVersion}
Renew   = {target,handle,leaseMs}
Release = {target,handle,expectedControllerVersion,cleanup:"owned-only"}
Recover = {target,observedControllerVersion,acknowledge:true,...observedEvidence}
Request = {target,handle,op,args}
WriteMeta = {operationId,expectedRevision,budgetMs}
```

Agent 顶层普通 cmd framing 不变，新增 controller_acquire/status/renew/revoke/recover/operation_get/dispatch/read。C 适配层可以为这些字段使用严格 DTO，但以下语义与名字必须跨端一致：`principalId,controllerId,epoch,leaseToken,leaseMs,expectedControllerVersion,operationId,operationSeq,intentFingerprint,command`；command 是 `{op,args}`，不能覆盖顶层 id/op/target/controller 保留字段。claim/recover 等最终确切字段需在同一提交同步本文件的 conformance 表，不允许三方各自广告不一致接口。

默认 lease 60,000 ms，允许 1,000..120,000 ms；epoch、controllerVersion、operationSeq 均 canonical uint64 十进制字符串，不经浮点数。token 为 64 lowercase hex。lease proof 必须绑定同一 broker 内核代际，不能仅绑定可重用 PID 或一次短连接 fd。

Agent hello 广告 controller 协议、受控原始 op 集合及限制。无此扩展的 Agent 仅显式 legacy-compat，不能失败后回退。M1 safe-read 集合保持五项；其余命令只有 Runtime 权威的纯操作表可经 controller_read，要求现存 controller 但不占 effect ledger。status/read/list 等 action 需按实际副作用分类；`java_call`、`compat_probe`、release/POP、安装 worker 不是普通读。Host/Device 不能通过自报 mode 把写降权。

## 不重放与持久记账

1. Device 自算 intent fingerprint，覆盖完整 target、真实 principal、controller epoch 和业务 op/args；与外部 operationId 绑定。副作用前先 durable reserve，保存失败不派发。
2. Agent 再验证 proof，按单调 operationSeq + operationId + fingerprint 进入同一真实 dispatcher。重复同意图返回原结果；同 ID 不同意图拒绝。highWater 以下且结果已淘汰返回 RESULT_EXPIRED/DO_NOT_REPLAY，绝不再次执行；unknown/running 不能自动淘汰。
3. 写出后断连、超时、不可核验 ACK 均 unknown。查询原操作只读，不重发业务；不能把“not found”当未执行，不能换 TCP/ADB/设备重试。普通 failed 与 uncertain 必须区分。
4. 账本不能因每秒状态轮询写满。已完成结果若压缩/外置，至少保留不可重放 tombstone 和原 fingerprint；不因清理结果允许旧 operationId 再执行。持久化、授权失败及容量上限明确拒绝，不悄悄遗忘 unknown。

## 共享资源、legacy 与恢复

- 初版为每进程独占 controller。families、capture、Java/Native Hook、trace 等共享状态不能假装按 slot 已隔离。旧 TCP 的所有非安全读也必须进入同一仲裁；legacy connection generation 是隐式 owner，不允许绕过新控制权。
- report/断连只清理该 owner 的 sender；短 UDS capture_start 只启 producer，不绑定 sender，不重设另一消费者的 cursor。旧 POP 只供明确 legacy-owner compatibility，不能进入新 bulk 数据面。
- 异步安装 worker 也携带 epoch，发布资源前再次 fence。capture/Java manual 机制角色不是 controller owner。撤销按真实 owner 的资源 ID/安装代际执行，禁止 unhook(0)/全局 stop 冒充精确撤销。
- 只自动还原可证明仍为本 owner patch 的资源；GOT CAS、inline 当前 patch 比对、异步 publish 都要有反证。无法证明时软停并报告 residual/ownership-lost，不声称已恢复原字节。write/native_call/trigger/load_so/object_invoke 等不可逆效果保留审计，不自动反向调用。
- lease expiry、断线、Device 重启均不替 unknown 或残留资源洗白。bootstrap early plan 注册明确 bootstrap owner；允许在无 inflight、观察版本一致、显式确认 retain/adopt 后接管，不能静默制造 unowned effects。
- recover 要求观察版本与状态匹配、无 inflight、manage+acknowledge；旧 epoch/token 永失效，原 unknown 证据保留。不能仅清 mutex 就称恢复。

## 验收

真实生产 dispatcher 验证：双 caller 冲突、伪 actor/handle/token、过期/旧 epoch、PID 复用、旧 TCP 绕过、bootstrap/adopt、同 ID 去重/冲突、高水位过期、丢 ACK/进程重启 unknown、异步 worker 发布 fence、精确资源撤销与 residual。三端测试不得只运行互相复刻的假模型。


## Device 实现 conformance（M2，2026-11-28）

- Device `Renew` 精确为 `{target,handle,leaseMs,expectedRenewalVersion}`；expectedRenewalVersion 是 canonical uint64 字符串。claim/recover 的公开 controller 初值 `renewalVersion:"0"`。每次成功独立 CAS 递增；立即重复同意图回旧结果不延长期限，旧版本拒绝 STALE_RENEWAL；不占普通持久业务操作行，重启/断连 handle 失效，绝不续旧 token。
- Runtime acquire：`{principalId,leaseMs,expectedControllerVersion,operationId}`；recover：`{principalId,expectedControllerVersion,acknowledge:true,disposition:"retain"|"cleanup",leaseMs,operationId}`；renew：proof + leaseMs + operationId + operationSeq；revoke：proof + expectedControllerVersion + cleanup:"owned-only" + operationId。
- proof 为服务内存的 `{principalId,controllerId,epoch,leaseToken}`。principalId=SHA256(真实 DevicePrincipal.id + NUL + server sessionId)，不是客户端 actor。Agent broker peer PID/starttime 另由内核校验。
- dispatcher 外层为 `controller_dispatch`，`command={op,args}`。纯读省略 operationId/operationSeq/intentFingerprint；effect 必须带全套。指纹是发送的 compact exact command JSON UTF-8 的 SHA256；Device durable 指纹还绑定完整 target、Device 主体/session、handle/epoch意图和预期版本。
- Runtime响应 `cmdResult.op` 始终是外层 controller op。dispatch effect 在 `operation={operationId,operationSeq,epoch,intentFingerprint,state,mayHaveExecuted,response:业务cmdResult}`；纯读在 `response:业务cmdResult`。已取到业务失败/partial不是“未派发”；未知 ACK 不重放。
- claim/recover 的 Runtime token 精确在 `controller.leaseToken`，Device删除它并替换为 opaque `controller.handle` 和 renewalVersion。token不入 operations.json / CLI / UI。所有 Device WRITE沿原ledger record包装：`{operationId,state,stateRevision,result:{target,response:RuntimeResult}}`；renew附leaseMetadataOnly:true。
- Device READ result为 `{target,response:RuntimeResult,stateRevision}`；`agent.operations.get={target,operationId}` 只接受原 Device operationId，由持久runtime evidence取旧epoch/operationSeq/principalId调用确切 Runtime op `operation_get`，返回 `{target,operationId,originalState,response,replayed:false,deviceStateUnchanged:true}`，不改原unknown历史。
- 每个Device Session只选择control或bulk一个数据平面（info/capabilities/state不选平面）；混用返回BULK_CONNECTION_REQUIRED。bulk必须另建相同认证的RPC连接，不继承controller handle。
