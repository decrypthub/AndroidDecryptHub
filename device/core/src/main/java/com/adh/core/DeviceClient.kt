package com.adh.core

import org.json.JSONObject
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.UUID

class DeviceClientFault(val code: String, message: String, val uncertain: Boolean = false, val operationId: String? = null) : RuntimeException(message)

/**
 * Small trusted-client SDK for the SAME authenticated device dispatcher used remotely.
 * Owns one connection; failed writes are never reconnected, resent or auto-resolved.
 * A caller must persist operationId before a write and use operations.get to reconcile.
 */
class DeviceClient private constructor(
    private val input: InputStream,
    private val output: OutputStream,
    private val transport: Closeable,
    private val hello: JSONObject,
) : Closeable {
    private var closed = false
    @Volatile private var observedRevision = hello.getJSONObject("info").getLong("stateRevision")
    val target: JSONObject get() = JSONObject().also { value ->
        for (key in listOf("deviceId", "bootId", "daemonInstanceId")) value.put(key, hello.getString(key))
    }
    val capabilities: JSONObject get() = JSONObject(hello.getJSONObject("capabilities").toString())
    val stateRevision: Long get() = observedRevision

    @Synchronized fun read(method: String, params: JSONObject = JSONObject()): JSONObject {
        if (method !in DeviceRpc.READ_METHODS) throw DeviceClientFault("INVALID_EFFECT", "read requires an explicitly read-only device capability")
        return request(method, params, null)
    }

    @Synchronized fun write(method: String, params: JSONObject, operationId: String, expectedRevision: Long, budgetMs: Long, actor: String = "operator"): JSONObject {
        if (method !in DeviceRpc.WRITE_METHODS) throw DeviceClientFault("INVALID_EFFECT", "write requires an explicitly mutating device capability")
        require(Regex("[A-Za-z0-9_-]{1,128}").matches(operationId) && expectedRevision >= 0 && budgetMs in 1..DeviceRpc.MAX_BUDGET_MS)
        val meta = JSONObject().put("operationId", operationId).put("expectedRevision", expectedRevision).put("budgetMs", budgetMs).put("actor", actor)
        return request(method, params, meta)
    }

    private fun request(method: String, params: JSONObject, meta: JSONObject?): JSONObject {
        check(!closed) { "device client is closed; no automatic reconnection" }
        val effect = if (meta == null) "read" else "write"
        if (capabilities.getJSONObject("methods").optString(method) != effect) throw DeviceClientFault("UNSUPPORTED_METHOD", "capability/effect not negotiated")
        val id = UUID.randomUUID().toString()
        val value = JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", id).put("target", target).put("method", method).put("params", params)
        if (meta != null) value.put("meta", meta)
        val reply = try {
            DeviceRpc.write(output, value)
            checkNotNull(DeviceRpc.read(input)).also { require(it.optString("id") == id && it.optString("protocol") == DeviceRpc.PROTOCOL) }
        } catch (_: Exception) {
            close()
            throw DeviceClientFault(if (meta == null) "DEVICE_DISCONNECTED" else "UNKNOWN_EXECUTION", "device reply not confirmed; no replay", meta != null, meta?.getString("operationId"))
        }
        if (!reply.getBoolean("ok")) {
            val error = reply.getJSONObject("error")
            throw DeviceClientFault(error.getString("code"), error.optString("message"), error.optBoolean("uncertain"), meta?.getString("operationId"))
        }
        return reply.getJSONObject("result").also { if (it.has("stateRevision")) observedRevision = it.getLong("stateRevision") }
    }

    @Synchronized override fun close() {
        if (!closed) { closed = true; runCatching { transport.close() } }
    }

    companion object {
        /** Caller supplies the installation pin learned over its trusted local bootstrap. */
        fun open(input: InputStream, output: OutputStream, transport: Closeable, credential: String, expectedFingerprint: String): DeviceClient {
            require(Regex("[a-f0-9]{64}").matches(credential) && Regex("[a-f0-9]{64}").matches(expectedFingerprint))
            try {
                val nonce = ByteArray(32).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
                val id = UUID.randomUUID().toString()
                DeviceRpc.write(output, JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", id).put("method", "device.hello")
                    .put("params", JSONObject().put("clientNonce", nonce).put("authentication", JSONObject().put("type", "usb-token").put("credential", credential))))
                val envelope = checkNotNull(DeviceRpc.read(input))
                require(envelope.optString("protocol") == DeviceRpc.PROTOCOL && envelope.optString("id") == id && envelope.getBoolean("ok"))
                val result = envelope.getJSONObject("result")
                val keyBytes = Base64.getDecoder().decode(result.getString("publicKey"))
                require(DeviceRpc.sha256(keyBytes) == expectedFingerprint)
                val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(keyBytes))
                val payload = Base64.getDecoder().decode(result.getString("payload"))
                require(Signature.getInstance("SHA256withRSA").run { initVerify(key); update(payload); verify(Base64.getDecoder().decode(result.getString("signature"))) })
                val hello = JSONObject(String(payload, Charsets.UTF_8))
                require(hello.getString("protocol") == DeviceRpc.PROTOCOL && hello.getString("requestId") == id && hello.getString("clientNonce") == nonce && hello.getString("identityFingerprint") == expectedFingerprint)
                for (field in listOf("deviceId", "bootId", "daemonInstanceId")) UUID.fromString(hello.getString(field))
                require(hello.getJSONObject("capabilities").getString("protocol") == DeviceRpc.PROTOCOL)
                return DeviceClient(input, output, transport, hello)
            } catch (_: Exception) {
                runCatching { transport.close() }
                throw DeviceClientFault("AUTH_FAILED", "trusted device hello or installation pin could not be verified")
            }
        }
    }
}
