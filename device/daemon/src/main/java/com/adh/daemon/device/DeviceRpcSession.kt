package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONObject
import java.io.InputStream
import java.io.OutputStream

/** Framing/dispatch can be reused by a future authenticated TLS transport unchanged. */
internal class DeviceRpcSession(private val operations: DeviceOperations, private val localPeer: DeviceLocalPeer? = null) {
    fun serve(input: InputStream, output: OutputStream, lan: Boolean = false, lanGuard: () -> Unit = {}, connected: () -> Unit = {}) {
        val hello = DeviceRpc.read(input) ?: return
        val helloId = validEnvelope(hello)
        val params = hello.optJSONObject("params") ?: JSONObject()
        val auth = params.optJSONObject("authentication") ?: JSONObject()
        val nonce = params.optString("clientNonce")
        val authorized = try {
            require(hello.optString("method") == "device.hello" && Regex("[a-f0-9]{64}").matches(nonce))
            if (lan) require(auth.optString("type") == "lan-open" && runCatching { java.util.UUID.fromString(auth.getString("clientId")) }.isSuccess)
            else require(auth.optString("type") == "usb-token" && operations.identity.authenticated(auth.optString("credential")))
            true
        } catch (_: Exception) { false }
        if (!authorized) {
            DeviceRpc.write(output, DeviceRpc.failure(helloId, "AUTH_FAILED", "invalid device hello")); return
        }
        // LAN ownership labels correlate streams only; they are explicitly not credentials.
        val principal = if (lan) DevicePrincipal.lan(auth.getString("clientId"), guard = lanGuard)
            else DevicePrincipal.usb(operations.identity.fingerprint, localPeer ?: throw DeviceFault("AUTH_FAILED", "kernel local peer identity is required"))
        connected()
        fun check(method: String) = principal.authorize(method)
        fun capabilities(): JSONObject {
            val value = operations.capabilities(); val methods = value.getJSONObject("methods"); val denied = org.json.JSONArray()
            for (method in methods.keys().asSequence().toList()) if (runCatching { check(method) }.isFailure) { methods.remove(method); denied.put(method) }
            return value.put("deniedMethods", denied).put("connection", JSONObject().put("transport", if (lan) "lan" else "adb"))
        }
        DeviceRpc.write(output, DeviceRpc.response(helloId, operations.identity.signHello(helloId, nonce, operations.read("device.info", principal = principal), capabilities())))
        var selectedPlane: String? = null
        try { while (true) {
            val request = DeviceRpc.read(input) ?: return
            val received = System.nanoTime()
            var id = "invalid"
            val reply = try {
                id = validEnvelope(request)
                val target = request.getJSONObject("target")
                val identity = operations.identity
                if (target.optString("deviceId") != identity.deviceId || target.optString("bootId") != identity.bootId || target.optString("daemonInstanceId") != identity.instanceId) throw DeviceFault("TARGET_CHANGED", "device/boot/daemon generation differs")
                val method = request.getString("method")
                if (method !in setOf("device.info", "device.capabilities", "device.state")) {
                    val plane = if (method in com.adh.core.AgentBulk.DATA_METHODS || method in setOf("rootWatch.read", "files.read", "files.list", "applications.list", "applications.icon", "applications.metadata")) "bulk" else "control"
                    if (selectedPlane != null && selectedPlane != plane) throw DeviceFault("BULK_CONNECTION_REQUIRED", "bulk and control require independent authenticated Device connections")
                    selectedPlane = plane
                }
                val arguments = request.optJSONObject("params") ?: JSONObject()
                val result = operations.rpc { when (method) {
                    in DeviceRpc.READ_METHODS -> operations.read(method, arguments, principal = principal).let { if (method == "device.capabilities") capabilities().put("stateRevision", it.getLong("stateRevision")) else it }
                    in DeviceRpc.WRITE_METHODS -> {
                        val meta = request.getJSONObject("meta")
                        val budget = meta.getLong("budgetMs"); require(budget in 1..DeviceRpc.MAX_BUDGET_MS)
                        // A full replacement must carry scope CAS, even on authenticated RPC.
                        if (method in setOf("scope.patch", "scope.replace")) require(Regex("[a-f0-9]{64}").matches(arguments.optString("scopeRevision")))
                        operations.write(method, arguments, meta.getString("operationId"), meta.getLong("expectedRevision"), principal, budget, received, actor=meta.optString("actor").takeIf { it.isNotEmpty() })
                    }
                    else -> throw DeviceFault("UNSUPPORTED_METHOD", "method not advertised by this device protocol")
                } }
                DeviceRpc.response(id, result)
            } catch (error: DeviceFault) { DeviceRpc.failure(id, error.code, error.message, error.uncertain) }
            catch (_: IllegalArgumentException) { DeviceRpc.failure(id, "INVALID_ARGUMENT", "invalid device RPC arguments") }
            catch (_: org.json.JSONException) { DeviceRpc.failure(id, "INVALID_ARGUMENT", "missing or malformed device RPC field") }
            catch (_: Exception) { DeviceRpc.failure(id, "DEVICE_UNAVAILABLE", "device request could not be confirmed", true) }
            DeviceRpc.write(output, reply)
        } } finally { operations.disconnected(principal) }
    }
    private fun validEnvelope(value: JSONObject): String {
        require(value.optString("protocol") == DeviceRpc.PROTOCOL)
        val id = value.getString("id"); require(Regex("[A-Za-z0-9_-]{1,128}").matches(id)); return id
    }
}
