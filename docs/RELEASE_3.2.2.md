# ADH v3.2.2 — 会话存活即时下线、无参自动重连发现、控制器所有权诊断与 Hook 代际标注

> 发布日期：2026-12-20｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.2.2**（`versionCode 44`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.5.1**

## 本版修复与改进

1. **进程退出（`TARGET_NOT_FOUND`）即时下线与无参自动重发现**：
   - Host 侧 `runtime_event_receiver`、`capture_service` 与 `runtime_gateway` 现将 `TARGET_NOT_FOUND` 与 `TARGET_CHANGED` 同等处理，进程被 `force-stop` 或退出后在首次轮询内立即关闭接收器、释放控制器句柄、将旧会话置为 `online: false` 并广播 `agent.close`。
   - `process_list({})` 无参调用现合并刷新所有已知 `device-runtime` 包（含已离线包）与设备注入白名单 `scope.json`，单次冷启动即可自动发现新 PID/会话，不再需要手动传 `package`。
   - Device Daemon 的 `agent.routes` 新增 `processSnapshotComplete` 字段，区分“`/proc` 扫描完整”与“个别进程暂不可连”；Host 对既不在 `routes` 也不在 `unavailable` 的旧会话执行单点存活核验。
2. **控制器所有权与 Hook 代际状态可诊断**：
   - `java_hook(action="status")` 每条钩子新增 `controllerEpoch`、`epochActive`、`ownedByCurrentController` 与 `stale` 字段，顶层新增 `currentControllerEpoch`、`ownedCount`、`staleCount`，Host 重启而目标未重启时可一眼区分本代钩子与上代残留钩子。
   - `Java method already owned` / `unrevoked old controller` 错误现由 Agent 带出占用方 `hookId`、`owner`、`controllerEpoch`、`currentEpoch` 与 `epochActive`，并由 Host 统一归类为 `RESOURCE_OWNERSHIP` 且附带精确恢复 `hint`。
   - `CONTROLLER_BUSY` 现附带刚观察到的 `state`、`epoch`、`expiresInMs`、`inflight`、`unknown`、`resourceVersion` 与 `capture_controls(action="recover", disposition="cleanup"|"retain")` 指引；`RESOURCE_OWNERSHIP` 不再返回裸错误码。
3. **v3.2.1 复测细节打磨一并合入**：
   - `capture_start` 的 `NO_HOOKS_INSTALLED` 明确提示 `device-runtime` 首选 `capture_controls(action="discover" -> "apply")`。
   - `capture_controls(action="apply")` 区分缺失/过期 `runtimeToken` 与配置 `revision` 冲突并附带完整刷新步骤。
   - `java_hook(action="batch")` 部分成功返回 `code: "PARTIAL"`、全败返回 `code: "BATCH_FAILED"`；`capture_detail.blobs[]` 标注 `artifactPathScope: "host-local"` 与跨端 `readVia`；`live_captures` 为参数截断行标注 `argTruncated: true` 与 `blobIds`。

## 运维与恢复注意事项

- **Host 重启后需显式重连设备**：Host 进程重启后不会自动重连手机，请先调用 `devices(action="connect", transport="adb", serial="<serial>")`（或 LAN 连接），再调用 `process_list({})` 自动发现运行中的白名单会话。
- **Host 重启后的 `java_hook status` 调用顺序**：`java_hook(action="status")` 属于受控读取（`controlledRead`），新 Host 尚未接管控制器时会返回 `CONTROLLER_REQUIRED`；正确顺序为先执行 `capture_controls(action="recover", ...)` 或 `claim`，再查 `java_hook(action="status")`。
- **`recover` 的 `retain` 与 `cleanup` 区别**：`disposition="retain"` 用于保留上代控制器的证据与既有钩子，但**不会解除**方法与抓包注册表占用；如需对同一方法重新挂载钩子或重新配置抓包，请使用 `disposition="cleanup"` 清理上代残留后立即重挂。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.2.2.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.2.2-{windows-x64,darwin-arm64,linux-x64}.zip`（内置 `adh 0.5.1`），或运行 `pip install -U android-decrypt-hub`。
