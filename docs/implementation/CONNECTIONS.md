# 连接：实际链路、地址与纯 LAN 要求

> 状态：当前实现 + 明确缺口；2026-11-30 对照源码。入口：[文档索引](../INDEX.md)。

## 1. 两条连接不是同一件事

```text
AI / adh CLI / 浏览器 ── HTTP / MCP / WS ── 电脑 Host :8088
                                                │
                   ADB bootstrap + forward 或已配对 LAN TLS
                                                │
                                       手机 Device Daemon :8762（LAN 显式开启）
                                                │ 本机抽象 UDS
                                       目标 APP 的 libadh_agent.so
```

| 地址 | 含义 | 不能当成什么 |
|---|---|---|
| `adh connect 127.0.0.1:8088` | CLI 与同一台电脑的 Host 连接；远程 CLI 应填其可达 Host 地址 | 不是手机 LAN RPC 地址 |
| `PHONE_IP:8762` | Host 访问手机的原生 LAN TLS 端点，端口以实际配置为准 | 不是浏览器 / CLI 的 Host 地址 |
| `0.0.0.0` | 手机监听配置的通配绑定地址 | 不是可复制给电脑使用的手机 IP |

Manager 的 CLI 提示由 [CliConnectionInfo](../../device/manager/src/main/java/com/adh/manager/data/CliConnectionInfo.kt) 生成。
用户需要的“电脑 CLI 连接地址”和“手机无线接入地址”应在不同语境清楚展示，不能互相替换。

## 2. 当前代码怎么连

| 步骤 / 所有者 | 实现入口 | 关键行为 |
|---|---|---|
| Host 设备连接与登记 | [Devices](../../daemon/src/devices.ts)：`connectLan`、`pair` | `connectLan` 先要求本机已有 pairing；`pair` 只接受 `transport === 'adb'` |
| 手机 LAN 监听 | [DeviceNetwork](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceNetwork.kt) | 默认关闭；显式配置数值绑定地址/端口，持久化 `lan.json`；开启失败保留旧配置 |
| LAN 信任与 RPC | [lan_device](../../daemon/src/transport/lan_device.ts) · [DeviceRpcSession](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceRpcSession.kt) | 固定 Device 身份 / TLS、公钥挑战、grant 权限和撤销；每次请求继续校验 |
| 手机连接页 | [ConnectionScreen](../../device/manager/src/main/java/com/adh/manager/ui/connection/ConnectionScreen.kt) | 配置监听、查看状态/授权、撤销；不是完整的首次无线配对向导 |
| 手机 UI 受信调用 | [RootScopeBinder](../../device/daemon/src/main/java/com/adh/daemon/RootScopeBinder.kt) | 现有连接状态 / LAN 配置 / 撤销 Binder；没有首次 Host 授权确认入口 |

代码的 `TRUSTED_USB_REQUIRED` 实际检查 **ADB 传输**，不是“是否插着实体 USB 线”。
已建立的无线 ADB 也不是原生无 ADB 首次配对。不要用这条旁路声称新用户纯 LAN 入门已完成。

Device 和 Agent 当前业务能力走认证 Device/Runtime；Agent 仅监听本地 UDS，**无旧 TCP 回拨 / 自动 reverse 降级**。
不要根据旧 P4“未迁移”矩阵判断当前能力；以 [能力迁移表](../capability-platform/MIGRATION.md) 和 `DeviceOperations.capabilities()` 为准。

## 3. 用户硬要求与未完成项

**要求：首次、后续、重启后的正常连接都可以纯局域网完成；USB / ADB 只能是可选适配器，不是首次授权前置。**

当前阻塞明确在首次信任建立：新 Host 无 pairing 时 `connectLan` 拒绝，`pair` 又要求 ADB。
Manager 尚无新 Host 的受控授权申请/批准流程，也没有可直接使用的无线端点发现/展示闭环。
因此本项标记 **gap**；这轮仅建文档库，未改协议、未更改手机网络设置、未宣称真无线验收通过。

后续实现的边界（要求，不是已实现协议）：

- 手机上显式开启无线接入，展示实际可达地址和监听失败原因；不把通配绑定地址当 IP。
- 通过手机本地明确确认等方式建立新 Host 信任；若采用短时配对码 / 二维码，需单独设计其过期、尝试预算、绑定与取消语义。
- 继续固定 Device 身份、加密链路、逐请求权限/完整目标代际、撤销和必要写入围栏；不以“免 USB”为由开放匿名写入。
- 只读观察不要求控制权；控制锁只影响对应设备 / APP；`unknown` 不自动重放。
- 不新增旧协议兼容层，不默认扩大监听或自动发现、认领控制权。

## 4. 实现后必须补的验收

| 用例 | 可观察通过条件 |
|---|---|
| 新 Host / 新配对身份，禁用所有 ADB 调用 | 手机与电脑同 LAN，从首次授权到查询、观察、自有沙盒 Hook / bulk / 产物读取全链路完成 |
| 手机 / Host 重启，地址变化 | 同一受信身份可重新连接；失败明确显示原因，不静默走 ADB |
| 拒绝 / 过期 / 错误配对 / 撤销 | 未批准的 Host 不能读写；撤销立即作用于已有连接 |
| 两个 Host 访问不同 APP / 同一 APP | 不同目标不误锁；同目标写入仍受保护；观察不抢控制权 |
| 旧写 ACK 丢失、断线再连 | 读旧 `operationId`；找不到记录或状态吻合均不重放、不伪造结果 |

现有检查：`device_lan.test.ts`、`device_lan_entrypoints.test.ts`、`DeviceNetworkTest.kt`。
它们验证当前连接/权限行为，**不代表上表尚未实现的首次纯 LAN 流程通过**。
历史设计：[P4_LAN_AUTH](../P4_LAN_AUTH.md)；原生 TLS 夹具与真机无线验收必须分开记录。
