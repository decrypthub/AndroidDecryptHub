# M1：开发者最小调用与定向验收

这是已集成的只读能力切片，不是手机新UI或完整Hook／事件迁移。先读CONTRACT.md及EVENTS.md。普通读为ping/maps/read/list_dir/read_file，另有专用agent.events.read；写与POP明确不支持。

## 前提

- 调用对象：已明确允许的APP，真实Agent使用 `-DADH_AGENT_LOCAL_RUNTIME=ON` 构建；默认OFF的旧Agent不会出现本地route。
- 设备服务必须包含本次三个方法（routes、request.read、events.read）；root可信调用者使用SDK。普通手机APP不能读取root token，未来普通UI需另做认证broker，不能放宽权限来凑通。
- 电脑使用已更新Host的现有devices工具，CLI仍是原有Python代理。不要把生产8088上的旧进程误当新代码，也不要为验证运行会自动扫描／修改reverse的index.ts。

## 手机本地SDK（没有电脑Host依赖）

以下Kotlin在可信root进程中运行；所有调用仍进入正式DeviceRpcSession与DeviceOperations，不能绕过scope、包UID、boot、进程代际和socket peer校验。

```kotlin
TrustedLocalDeviceClient.connect().use { client ->
    val routes = client.read("agent.routes", JSONObject().put("package", "com.example.target"))
    val rows = routes.getJSONArray("routes")
    check(rows.length() == 1) // 多进程应让调用者明确选，不随机取一个
    val target = rows.getJSONObject(0).getJSONObject("target")
    val ping = client.read("agent.request.read", JSONObject()
        .put("target", target).put("op", "ping").put("args", JSONObject()))
    check(ping.getJSONObject("response").getBoolean("ok"))
}
```

SDK类位于device/core。若routes为空，看unavailable中的原因；没有自动注入、启停目标、连接旧TCP或ADB降级。目标退出后旧target失效，需调用者明确重新发现。

## 电脑CLI（同一设备能力实现）

PowerShell。ENDPOINT是你控制的新版Host地址；SERIAL和TRANSPORT_ID来自明确设备发现，不使用“第一台”。CLI源码测试须固定PYTHONPATH，避免导入本机旧安装。

```powershell
$Repo = 'X:/Project/github/DecryptHub-all/ADH/AndroidDecryptHub'
$env:PYTHONPATH = 'X:/Project/github/DecryptHub-all/ADH/adh-cli/src'
$Endpoint = 'http://HOST:PORT'
function Invoke-Adh($Tool, $Arguments) {
  $wire = python -m adh call $Tool --arguments ($Arguments | ConvertTo-Json -Depth 15 -Compress) --json --endpoint $Endpoint
  if ($LASTEXITCODE -ne 0) { throw 'CLI failed' }
  $envelope = $wire | ConvertFrom-Json
  if ($envelope.error) { throw ($envelope.error | ConvertTo-Json -Compress) }
  $body = $envelope.result.content[0].text | ConvertFrom-Json
  if ($body.ok -eq $false) { throw "$($body.code): $($body.error)" }
  return $body
}
$discovery = Invoke-Adh devices @{ action='discover' }
$discovery.transports # 明确选择SERIAL、TRANSPORT_ID
$snapshot = Invoke-Adh operations @{ action='snapshot'; resource='host' }
$connection = Invoke-Adh devices @{
  action='connect'; serial='SERIAL'; transportId='TRANSPORT_ID'; usbMode='stdio'
  _operation=@{ expectedRevision=$snapshot.revision; controlEpoch=$snapshot.epoch; hostEpoch=$snapshot.hostEpoch }
}
$base = @{ action='call'; deviceId=$connection.deviceId; connectionId=$connection.connectionId }
$routes = Invoke-Adh devices ($base + @{ method='agent.routes'; params=@{ package='com.example.target' } })
$routes.result.routes # 多进程明确选择，下面仅示例唯一进程
if ($routes.result.routes.Count -ne 1) { throw 'select one explicit process route' }
$target = $routes.result.routes[0].target
$ping = Invoke-Adh devices ($base + @{ method='agent.request.read'; params=@{ target=$target; op='ping'; args=@{} } })
$ping.result.response
```

这里的“connect”仅建认证设备RPC连接，不是自动启动目标APP。read_file请求只需将op改成read_file、args设为@{path='APP可读的普通本地文件路径'}。业务失败与传输失败分开：例如TARGET_NOT_FOUND表示选定进程已不存在，TARGET_CHANGED表示目标代际不符；都不重绑定、不重放。

## 不碰设备的相关验证命令

```powershell
$env:ANDROID_HOME = 'C:/Users/diiho/AppData/Local/Android/Sdk'
& "$Repo/device/gradlew.bat" -p "$Repo/device" :core:testDebugUnitTest :daemon:testDebugUnitTest :daemon:writeDeviceRpcFixtureClasspath --offline --console=plain
if ($LASTEXITCODE -ne 0) { throw 'Kotlin verification failed' }
$env:ADH_DEVICE_JVM_FIXTURE = "$Repo/device/daemon/build/device-rpc-fixture-classpath.json"
$env:ADH_CLI_SOURCE = 'X:/Project/github/DecryptHub-all/ADH/adh-cli/src'
Push-Location "$Repo/daemon"
try {
  node test/run.mjs test/runtime_local_native.test.ts test/agent_caps.test.ts test/runtime_device.test.ts test/runtime_device_entrypoints.test.ts test/runtime_events_entrypoints.test.ts test/device_protocol.test.ts test/device_entrypoints.test.ts
  if ($LASTEXITCODE -ne 0) { throw 'related tests failed' }
  npm.cmd run typecheck
  if ($LASTEXITCODE -ne 0) { throw 'typecheck failed' }
} finally { Pop-Location }
```

Native夹具真实编译生产C translation units；Host/CLI端到端中的JVM Agent端点仍是合成端点，不能替代下面的Android验收。依赖不在时skip有原因，不回落真设备。

## 专用事件：两个调用者不互相偷记录

先检查所选route的events.protocol为adh.events/1；没有扩展就明确不支持，不调用capture_drain或泛型events_read降级。镜像16槽、每页最多8条，是短观察窗口，不是可靠历史存储；日志编排与持久化仍归调用方。

手机可信SDK：把下面片段放进上面use块结束前，与client/rows/target处于同一作用域：

~~~kotlin
check(rows.getJSONObject(0).optJSONObject("events")?.optString("protocol") == "adh.events/1")
val request = JSONObject().put("target", target).put("afterSeq", "0").put("limit", 8)
val first = client.read("agent.events.read", request)
check(first.getBoolean("ok"))
val again = client.read("agent.events.read", request) // 第二个逻辑消费者同cursor可重读
check(again.getBoolean("ok"))
val page = first.getJSONObject("response")
val records = page.getJSONArray("records")
val gaps = page.getJSONArray("gaps") // 必须保留/提示，不伪装成完整历史
val next = page.getString("nextSeq") // 保存处理成功后的checkpoint；始终保留为字符串
~~~

电脑CLI（接上面的Invoke-Adh/$base/$target/$routes）：

~~~powershell
$route = $routes.result.routes[0]
if ($route.events.protocol -ne 'adh.events/1') { throw 'event extension not available' }
$query = $base + @{ method='agent.events.read'; params=@{ target=$target; afterSeq='0'; limit=8 } }
$consumerA = Invoke-Adh devices $query
$consumerB = Invoke-Adh devices $query
$consumerA.result.response.records
$consumerB.result.response.records
$consumerA.result.response.gaps
$next = [string]$consumerA.result.response.nextSeq
# 处理并保存records/gaps后，再用afterSeq=$next继续；不要强转成JavaScript浮点数。
~~~

相同cursor在保留窗口内可重读相同事件；覆盖后必须处理gaps。FUTURE_CURSOR、目标换代和缺扩展是错误，不自动改成0、切目标或重放。空页不证明APP没运行、Hook已开启或没有发生操作。

覆盖仅真实capture_keyed与Java-rich两个源，包括其push_text观察；不包含HW watch、独立QBDI、Dump、Host重组HTTP等全部Agent流。旧源已有过滤、采样与截断仍然存在。此方法不安装Hook，不恢复Native EVP预设，不做手机分析数据库。

## 隔离Android最小验收

仅 `-PadhP5Sandbox=true` 的debug构建包含RuntimeDeviceFixture/RuntimeLocalProbe；默认APK无此入口。用自有com.adh.p5sandbox、独立CMake目录／端口28761、本轮独立scope和nonce根，不安装覆盖生产DeviceDaemon。

1. 构建Agent开启local runtime，明确stage到p5sandbox，不用会stage默认Demo的tools/build_agent.sh。
2. 构建p5sandbox与fixture daemon APK。**期望SHA取APK中的lib/arm64-v8a/libadh_agent.so**；Gradle stripDebugSymbols会改变原始CMake SO字节。启动后还要核实际receipt／映射，不把raw build SHA当运行SHA。
3. 建root0700目录 `/data/local/tmp/adh-runtime-NONCE`（NONCE=12位小写hex），socket=`adh_p5_NONCE`，只允许com.adh.p5sandbox；token／私钥只存在该目录，禁止输出到报告。
4. 自有ProbeService传agentSha进行self-load。随后可打开自有ProbeActivity防cached-app freezer；不要误把后台冻结造成的AGENT_UNAVAILABLE当新目标或自动重放。服务本身120秒后退出。
5. 手机上root执行：

```sh
R=/data/local/tmp/adh-runtime-NONCE
S=adh_p5_NONCE
CLASSPATH=$R/fixture.apk app_process /system/bin com.adh.daemon.RuntimeDeviceFixture "$R" "$S"
# 另一个root终端；同一个认证SDK，没有电脑Host：
CLASSPATH=$R/fixture.apk app_process /system/bin com.adh.daemon.RuntimeLocalProbe "$R" "$S"
```

fixture.apk为显式fixture daemon APK，不是Manager。probe检查routes、ping、maps，另可在R/probe-request.json放一个只读请求（省略target会绑定刚发现的实际route）。结果在R/sdk-result.json；必须检查ok与实际字节。电脑侧用隔离HTTP handler＋生产Device RPC relay连接同一socket，再走原CLI；不启动index.ts，不改现有reverse。

停止只创建R/stop（有15分钟自动退出），不能kill通用app_process或重启手机。只卸载本轮确认原先不存在的自有fixture包，恢复原前台，保留生产APP／scope／数据。

## 升级与兼容顺序

先更新电脑Host，再更新Device服务，最后按需启用Agent。旧Host的设备hello严格校验方法表，不能接受新Device广告的新方法；这不等于USB坏了。已验证兼容方向是“新Host连旧Device并明确拒绝未广告方法”，不是“双向任意版本兼容”。CLI代理本轮无需修改；旧Agent TCP通道保留。当前真实验收使用隔离服务，未把候选手机Daemon安装进生产模块。
