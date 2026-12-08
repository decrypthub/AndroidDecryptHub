# 连接：手机开启局域网后，电脑 IP＋端口直连

> 当前 main 实现，2026-11-30 用户明确裁定：**不做电脑配对、配对码、电脑审批，也不要求 USB/ADB。** 配套 Host 和 Binder 24 的 Manager/Device Daemon 必须一起更新；公开 v2.1.1 的旧配对协议不保留兼容入口。当前源码/测试机更新不等于已发布新 GitHub Release。

本次配套安装物为 [v2.2.0 本地候选](../RELEASE_2.2.0.md)，版本与包 SHA 见交付清单；只完成离线/构建核验，不冒称本轮已连接用户手机或正式发布。CLI 的 0.2.1 源码构建随 Windows 包取得，不把它写成 PyPI 已发布版本。

## 1. 正常连接只有这些步骤

1. 手机本地安装模块及配套 Manager，在可互通的可信局域网开启 **局域网调试**。第一次开启确认的是网络开放风险，不是批准某台电脑。默认关闭。
2. 手机显示实际网卡 IPv4、端口和接口；例如 `192.168.1.217:8762`。`0.0.0.0` 只是绑定地址，不是电脑要连接的地址。
3. 电脑启动配套 Host，再用已发布的 `adh` CLI：

```bash
adh connect 127.0.0.1:8088
adh run devices --arguments '{"action":"connect","transport":"lan","address":"192.168.1.217","port":8762}' --json
adh tasks get OPERATION_ID --include-result --json
```

不传 deviceId、电脑公钥、密码或授权码。CLI queued/running 只是排队，查询原操作至 `state=succeeded` 并返回 LAN connectionId 才代表连接完成。手机可复制同样的电脑连接命令；不把 CLI 的 `--endpoint` 指向手机。

4. 关闭手机开关会停止监听并关闭已有控制/数据连接；再次开启后电脑显式重连。连接恢复不重放旧业务操作、不接管 APP controller。

USB 仍是可选安装/转发适配器，不是 LAN 的前置步骤，也不是失败后的降级路径。纯 LAN Host 可设 `ADH_LAN_ONLY=1`，同时禁止 ADB watcher、ADB server TCP 拨号和 ADB adapter；只卸掉 adb.exe 不是充分证明，因为 Host 的 ADB 实现直接连 server socket。

## 2. 地址和调用链

```text
AI / MCP 客户端 / adh CLI ── HTTP/MCP/WS ── 电脑 Host :8088
                                           │ numeric IP＋port / TLS
                                    手机 Device Daemon :8762（用户开启）
                                           │ 本机 root 核验的 UDS
                                    APP 内 libadh_agent.so
```

手机首页只显示模块与设备状态，不再放电脑 CLI 命令或电脑回环地址；连接相关信息统一在 [ConnectionScreen](../../device/manager/src/main/java/com/adh/manager/ui/connection/ConnectionScreen.kt)，展示手机真实 IP＋端口及对应直连命令。`adh connect 127.0.0.1:8088` 只属于电脑上 CLI → 同电脑 Host 的文档步骤，不是手机接入地址，不能把 127 简单替换为手机 IP。监听失败、未取得 IPv4、网络不可达各自显示真实错误；不静默改网络或依赖无线 ADB。

界面状态用“局域网调试已开启 / 未开启”，不显示 TLS/监听术语。该状态仅说明手机端点是否开放，不代表电脑已建立连接；不能用开关状态冒充已连接。

## 3. 信任边界：开放调试，不伪装成强鉴权

- **开启后，任何能访问该端口的设备都可以调试手机。** 没有按电脑分权限或撤销某台电脑；关闭开关是网络入口的关闭方式。只在可信网络开启，不直接暴露公网。
- TLS 保留用于传输加密。首次 IP＋端口接触直接学习安装身份，不是独立证明对端可信，不能宣传防首次中间人攻击。已有明确 deviceId 重连与独立 bulk 连接保留安装身份/boot/daemon/APP 完整代际核对，防止把旧句柄用于另一目标。
- Host 内随机 `lanOwner` 是公开的连接关联标签，不是密码、公钥身份或电脑授权；Device 的每条流仍有独立 sessionId，供 controller/数据票据隔离使用。新 Host 不生成 `device-client.json`。
- USB 的本机 token/kernel UID、Manager Binder 的 UID/包名/签名核验和 Agent 的 root 本地 UDS 核验保留：这些是本机进程边界，不是新增电脑审批。
- 旧 `pairings.json`、旧 Host key 和历史操作保留为原数据，**新代码不加载或使用其授权**，不做迁移/兼容重试。新能力目录没有 `pairings.*`，工具没有 `pair`/`pair_lan`。

## 4. 写入保护仍然存在

[状态和操作专题](STATE_AND_OPERATIONS.md) 的 Host 操作版本、设备/APP 锁范围、Device CAS/目标代际/执行预算/账本预留、Agent 最终资源位置的 controller 围栏不变。

读取采集快照不需要 controller。不同设备/APP 不误锁；同一目标的冲突写仍需协调。监听代际在每次派发及 Device 写入持锁位置检查，防关闭后的排队连接继续获得访问。已开始的效果不能因断连就宣布取消。

断线或 ACK 丢失产生的 `unknown` 保留原 operationId，只查原回执，不自动重发、不凭状态一致判成功。显式恢复仍保留原人工确认与版本条件。连接/断开在 Host 中属于 connectionOnly 的连接生命周期（analysis），不占业务写锁，不因旧 APP/Host 暂停位而要求人工接管；该上下文禁止调用 Device 写入。正常直连不需要操作员凭据；危险写入走现有 Host 操作层。

## 5. 实现和验证入口

| 职责 | 源码 | 检查 |
|---|---|---|
| 手机开关/监听/关闭所有流 | [DeviceNetwork](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceNetwork.kt) | [DeviceNetworkTest](../../device/daemon/src/test/java/com/adh/daemon/device/DeviceNetworkTest.kt) |
| 无配对 hello、原写入口 | [DeviceRpcSession](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceRpcSession.kt) · [DevicePrincipal](../../device/daemon/src/main/java/com/adh/daemon/device/DevicePrincipal.kt) | [DevicePrincipalTest](../../device/daemon/src/test/java/com/adh/daemon/device/DevicePrincipalTest.kt) |
| IP/port 首连、独立数据连接 | [Devices.connectLan](../../daemon/src/devices.ts) · [LanDeviceTransport](../../daemon/src/transport/lan_device.ts) | [device_lan](../../daemon/test/device_lan.test.ts) · [公开入口](../../daemon/test/device_lan_entrypoints.test.ts) |
| 手机实际端点/复制命令 | [ConnectionScreen](../../device/manager/src/main/java/com/adh/manager/ui/connection/ConnectionScreen.kt) · [LanConnectionCommand](../../device/manager/src/main/java/com/adh/manager/data/LanConnectionCommand.kt) | [命令测试](../../device/manager/src/test/java/com/adh/manager/data/LanConnectionCommandTest.kt) |

定向测试覆盖全新 Host、无电脑 key/登记文件、关闭后的控制与 DATA 断开、错设备/明文端口、旧 API 不存在、丢 ACK 后 unknown 不重放、CAS 和无效 controller handle 拒绝。后台只读 [RuntimeEventReceiver.start](../../daemon/src/runtime_event_receiver.ts) 保留上一轮修复：不继承已完成父操作期限，前台/写入围栏不放开。

真机证据与原版/修改版/回滚结果见 [进度](../PROGRESS.md)。范围是专用 PGP110/API35、自有正常沙盒的实际 Wi-Fi；ADB 只用于 QA 安装/手机本地操作，Host 的连接和业务 RPC 均为原生无线，并有拒绝型 ADB socket 计数。Agent.so 未改变；不把普通自带 Agent 沙盒冒充新全局 Zygisk 注入发布验收。IPv6-only 和其他 ROM 未做真机承诺。
