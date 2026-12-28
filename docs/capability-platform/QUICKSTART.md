# 2.0.0: invocation and usage entry points

Current contracts: [Control](CONTROL.md), [Independent data plane](DATA.md), [Migration table](MIGRATION.md). Runtime scope and unverified items are governed by [FINAL_ACCEPTANCE.md](FINAL_ACCEPTANCE.md); M1's ACCEPTANCE.md is a historical slice and no longer means write capability is disabled.

## Panel

1. Start the companion desktop Host, open `http://127.0.0.1:8088/`; select an explicit device and APP, then open the target APP.
2. The current board's master switch controls actual capture, not display filtering; settings are configured in two levels: feature/method. Ordinary settings do not restart the APP on the user's behalf.
3. Live updates can be paused; history comes from desktop archives. Search/filter only affects viewing and does not change the phone's Hook. Details and export use the already fixed device/APP ownership.
4. Offline connections must be explicitly reconnected. Unconfirmed writes are not automatically replayed, switched to old TCP, switched to another phone, or covered by an ADB fallback shell. For unknown/residual, first check the original operation; do not click "retry" to guess the result.

Phone Manager only manages APP injection scope, connection/authorization, and module maintenance, and does not handle algorithm logs. Agent enables local Runtime by default and disables old TCP; there is no need to configure Agent `adb reverse` for the default new protocol. The own Demo's HTTPS test server reverse mapping is a test fixture, not a product transport dependency.

## CLI / MCP

After disconnect, first distinguish "device installation identity" from "this connection": the device window keeps the selected old connection and clearly marks it disconnected; a new connection requires explicit selection; it does not borrow another connection on the same device, replay unknown operations, or resume capture. When there is no authoritative Runtime snapshot for the current process, the top bar shows "status unconfirmed" and the master switch is disabled; this does not mean capture has stopped. Only after checking in settings/obtaining current process control can real capture status be read and operated. Expired control with residual resources must be explicitly recovered per CONTROL.md and cannot be resolved by repeatedly clicking connect or switching channels.

The desktop CLI is a thin proxy; MCP is provided by `adh mcp`, orchestration remains in Host, and is not copied into Python. Use the CLI paired with this round; local 0.2.1 is verified, but that does not mean this round automatically uploaded to PyPI.

```powershell
adh --version
adh call devices --arguments '{"action":"discover"}' --endpoint http://127.0.0.1:8088
adh call devices --arguments '{"action":"list"}' --endpoint http://127.0.0.1:8088
# Fill in the SERIAL / TRANSPORT_ID explicitly selected in the discovery result; run enters the shared task/operation layer.
adh run devices --arguments '{"action":"connect","serial":"SERIAL","transportId":"TRANSPORT_ID","usbMode":"stdio"}' --endpoint http://127.0.0.1:8088
adh tasks get OPERATION_ID --endpoint http://127.0.0.1:8088
adh mcp --endpoint http://127.0.0.1:8088
```

The `deviceId` returned by connect is the installation identity, and `connectionId` is the current connection; they cannot be interchanged with ADB serial/transport-id. A process must also bind boot, PID, UID, starttime, and Agent instance. The MCP capability catalog returns actually available items, rejects unsupported calls, and does not secretly escalate privileges.

## Trusted phone SDK without desktop Host

The following code runs in an authorized trusted root environment and directly uses the same Device service from `device/core`. Ordinary APPs do not thereby obtain a root token; future ordinary phone UI needs its own authenticated access and cannot relax existing endpoints.

```kotlin
TrustedLocalDeviceClient.connect().use { client ->
    val routes = client.read("agent.routes", JSONObject().put("package", "com.example.target"))
        .getJSONArray("routes")
    check(routes.length() == 1) // Multiple processes are explicitly selected by the caller; do not take the "first device/first one".
    val target = routes.getJSONObject(0).getJSONObject("target")
    val ping = client.read("agent.request.read", JSONObject()
        .put("target", target).put("op", "ping").put("args", JSONObject()))
    check(ping.getJSONObject("response").getBoolean("ok"))
}
```

Writes use `RuntimeController.claim / write / renew / release`, each carrying the observed version and a unique operationId. When acquisition fails or the result is unknown, query the original record and do not resend the write. `RuntimeController.recover` also requires explicit controller/resource dual versions and a decision on handling residual; lease expiry does not mean old effects are cleaned up.

Large data is read from the DATA connection of a second authenticated DeviceClient. Each chunk is at most 64KiB; file/trace first obtains a fixed source and bounded authorization, then uses `RuntimeBulkGrant.read`. A ticket is not authentication and cannot be carried to another device, source, or connection generation.

## Maintenance verification

Windows must explicitly use Git Bash; `bash` on PATH may be WSL. The following commands do not install or restart the phone; device fixtures are isolated JVM tests of the production Kotlin protocol implementation and are not equal to physical-device acceptance.

```powershell
$Repo = (Get-Location).Path
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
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

Test what you change; run the full Host gate only for large-scale protocol migration/delivery. Real deployment must verify the mapped ELF, APK, current service source, and original data directory; a version number from `/health` or HTTP 200 cannot replace functional acceptance.
