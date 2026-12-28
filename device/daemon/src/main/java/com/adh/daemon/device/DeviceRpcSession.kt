package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** Framing/dispatch can be reused by a future authenticated TLS transport unchanged. */
internal class DeviceRpcSession(private val operations: DeviceOperations, private val localPeer: DeviceLocalPeer? = null) {
    fun serve(input: InputStream, output: OutputStream, lan: Boolean = false, lanGuard: () -> Unit = {}, connected: () -> Unit = {}) {
        val hello = try { DeviceRpc.read(input) } catch (_: Throwable) { return } ?: return
        val helloId = try { validEnvelope(hello) } catch (_: Throwable) { return }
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
            writeReply(output, helloId, DeviceRpc.failure(helloId, "AUTH_FAILED", "invalid device hello")); return
        }
        // LAN ownership labels correlate streams only; they are explicitly not credentials.
        val principal = if (lan) DevicePrincipal.lan(auth.getString("clientId"), guard = lanGuard)
            else DevicePrincipal.usb(operations.identity.fingerprint, localPeer ?: throw DeviceFault("AUTH_FAILED", "kernel local peer identity is required"))
        try {
            connected()
            fun check(method: String) = principal.authorize(method)
            fun capabilities(): JSONObject {
                val value = operations.capabilities(); val methods = value.getJSONObject("methods"); val denied = org.json.JSONArray()
                for (method in methods.keys().asSequence().toList()) if (runCatching { check(method) }.isFailure) { methods.remove(method); denied.put(method) }
                return value.put("deniedMethods", denied).put("connection", JSONObject().put("transport", if (lan) "lan" else "adb"))
            }
            val helloReply = try {
                DeviceRpc.response(helloId, operations.identity.signHello(helloId, nonce, operations.read("device.info", principal = principal), capabilities()))
            } catch (_: Throwable) { return }
            if (!writeReply(output, helloId, helloReply)) return
            var selectedPlane: String? = null
            while (true) {
                // Malformed or over-deep frames close this stream cleanly; never propagate Error to workers.
                val request = try { DeviceRpc.read(input) } catch (_: Throwable) { return } ?: return
                val received = System.nanoTime()
                var id = "invalid"
                var closeAfterReply = false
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
                catch (_: Throwable) {
                    // StackOverflowError and other connection-scoped Errors must not kill the daemon.
                    closeAfterReply = true
                    DeviceRpc.failure(id, "DEVICE_UNAVAILABLE", "device request failed; connection closed", true)
                }
                if (!writeReply(output, id, reply)) return
                if (closeAfterReply) return
            }
        } finally { runCatching { operations.disconnected(principal) } }
    }

    /** A response that cannot be framed gets one bounded structured error instead of an escaping exception. */
    private fun writeReply(output: OutputStream, id: String, reply: JSONObject): Boolean {
        return try {
            DeviceRpc.write(output, reply); true
        } catch (error: Throwable) {
            if (error is IOException) return false
            val failure = if (error is IllegalArgumentException)
                DeviceRpc.failure(id, "RESULT_TOO_LARGE", "device response exceeds frame limit")
            else DeviceRpc.failure(id, "DEVICE_UNAVAILABLE", "device response could not be written")
            try { DeviceRpc.write(output, failure); true } catch (_: Throwable) { false }
        }
    }

    private fun validEnvelope(value: JSONObject): String {
        require(value.optString("protocol") == DeviceRpc.PROTOCOL)
        val id = value.getString("id"); require(Regex("[A-Za-z0-9_-]{1,128}").matches(id)); return id
    }
}
