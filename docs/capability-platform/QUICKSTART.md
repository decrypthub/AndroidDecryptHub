# 2.0.0：调用与使用入口

当前合同：[控制权](CONTROL.md)、[独立数据面](DATA.md)、[迁移表](MIGRATION.md)。运行范围与未验证项以 [FINAL_ACCEPTANCE.md](FINAL_ACCEPTANCE.md) 为准；M1 的 ACCEPTANCE.md 是历史切片，不再代表写能力被禁用。

## 面板

1. 启动配套电脑 Host，打开 `http://127.0.0.1:8088/`；选择明确的设备、APP，再打开目标 APP。
2. 当前板块的总开关控制实际采集，不是显示过滤；设置按功能／方法两级配置。普通设置不会替用户重启 APP。
3. 实时更新可暂停；历史记录来自电脑归档。搜索／筛选只影响查看，不改变手机的 Hook。详情和导出使用已固定的设备／APP 归属。
4. 离线连接必须明确重连。未确认的写入不会自动重放、切到旧 TCP、切另一台手机或用 ADB shell 兜底。未知／残留要先核对原操作，不是点“重试”猜结果。

手机 Manager 只管理 APP 注入范围、连接／授权及模块维护，不处理算法日志。Agent 默认启用本地 Runtime、禁用旧 TCP；无需为默认新协议配置 Agent `adb reverse`。自有 Demo 的 HTTPS 测试服务器反向映射是测试夹具，不是产品传输依赖。

## CLI / MCP

断连后先区分“设备安装身份”与“本次连接”：设备窗口会保留已选旧连接并明确标记断开，新连接需要显式选择；不会借用同机另一连接、重放未知操作或恢复采集。没有当前进程的权威 Runtime 快照时，顶栏显示“状态未确认”且总开关禁用；这不等于已经停采。到设置核查/取得当前进程控制后，才能读取和操作真实采集状态。已到期且留有资源的控制权须按 CONTROL.md 显式恢复，不能靠反复点连接或换通道解决。

电脑 CLI 是薄代理；MCP 由 `adh mcp` 提供，编排仍在 Host，不复制进 Python。使用与本轮配套的 CLI；本机 0.2.1 已验证，但不意味着本轮自动上传了 PyPI。

```powershell
adh --version
adh call devices --arguments '{"action":"discover"}' --endpoint http://127.0.0.1:8088
adh call devices --arguments '{"action":"list"}' --endpoint http://127.0.0.1:8088
# 将发现结果中明确选定的 SERIAL / TRANSPORT_ID 填入；run 进入共享任务／操作层。
adh run devices --arguments '{"action":"connect","serial":"SERIAL","transportId":"TRANSPORT_ID","usbMode":"stdio"}' --endpoint http://127.0.0.1:8088
adh tasks get OPERATION_ID --endpoint http://127.0.0.1:8088
adh mcp --endpoint http://127.0.0.1:8088
```

连接返回的 `deviceId` 是安装身份，`connectionId` 是当前连接；不能互换为 ADB serial/transport-id。进程还必须绑定 boot、PID、UID、starttime 和 Agent 实例。MCP 能力目录返回实际可用项，拒绝不支持的调用，不暗中扩权。

## 没有电脑 Host 的可信手机 SDK

以下代码在已授权的可信 root 环境中运行，直接使用 `device/core` 的同一 Device 服务。普通 APP 并不因此获得 root 令牌；未来普通手机 UI 需要自己的认证接入，不能放宽现有端点。

```kotlin
TrustedLocalDeviceClient.connect().use { client ->
    val routes = client.read("agent.routes", JSONObject().put("package", "com.example.target"))
        .getJSONArray("routes")
    check(routes.length() == 1) // 多进程由调用方明确选，不取“第一台/第一个”。
    val target = routes.getJSONObject(0).getJSONObject("target")
    val ping = client.read("agent.request.read", JSONObject()
        .put("target", target).put("op", "ping").put("args", JSONObject()))
    check(ping.getJSONObject("response").getBoolean("ok"))
}
```

写入用 `RuntimeController.claim / write / renew / release`，每次携带已观察版本和唯一 operationId。获取失败或结果 unknown 时查询原记录，不重复发写。`RuntimeController.recover` 还要求明确 controller/resource 双版本及处理残留的决定；租约到期不代表旧效果已清理。

大数据由第二条认证 DeviceClient 的 DATA 连接读取。每 chunk 最多 64KiB；file/trace 先取得固定来源和有界授权，再用 `RuntimeBulkGrant.read`。票据不等于认证，也不能带到别的设备、来源或连接代际。

## 维护验证

Windows 必须显式用 Git Bash，PATH 上的 `bash` 可能是 WSL。下列命令不安装、不重启手机；设备夹具是生产 Kotlin 协议实现的隔离 JVM 测试，不等于真机验收。

```powershell
$Repo = 'X:/Project/github/DecryptHub-all/ADH/AndroidDecryptHub'
$env:ANDROID_HOME = 'C:/Users/diiho/AppData/Local/Android/Sdk'
& 'C:/Program Files/Git/bin/bash.exe' "$Repo/device/gradlew" -p "$Repo/device" :core:testDebugUnitTest :daemon:testDebugUnitTest :daemon:writeDeviceRpcFixtureClasspath --offline --console=plain
if ($LASTEXITCODE -ne 0) { throw 'Kotlin verification failed' }
$env:ADH_DEVICE_JVM_FIXTURE = "$Repo/device/daemon/build/device-rpc-fixture-classpath.json"
Push-Location "$Repo/daemon"
try {
  node test/run.mjs test/runtime_device.test.ts test/runtime_device_entrypoints.test.ts test/runtime_bulk_host.test.ts test/runtime_capture_wire_native.test.ts
  if ($LASTEXITCODE -ne 0) { throw 'related verification failed' }
  node node_modules/typescript/bin/tsc -p tsconfig.json
  if ($LASTEXITCODE -ne 0) { throw 'typecheck failed' }
} finally { Pop-Location }
```

改什么测什么；仅大规模协议迁移／交付才跑完整 Host 门禁。真实部署必须核对映射 ELF、APK、当前服务来源和原数据目录，不能以 `/health` 的版本号或 HTTP 200 代替功能验收。
