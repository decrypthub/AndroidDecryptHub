package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class DevicePrincipalTest {
    private fun domain(unknown: Boolean = false): DeviceOperations {
        val files = DeviceFiles(Files.createTempDirectory("adh-principal-").toFile())
        return DeviceOperations(DeviceIdentity(files, "00000000-0000-4000-8000-000000000001"), files, DeviceBackend { method, _ ->
            if (unknown && method == "certificates.put") throw DeviceFault("FIXTURE_ACK_LOST", "effect unconfirmed", true)
            JSONObject().put("ok", true)
        })
    }
    private fun pairings(): DevicePairings = DevicePairings(DeviceFiles(Files.createTempDirectory("adh-principal-grants-").toFile()))
    private fun key() = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private fun grant(pairings: DevicePairings, key: KeyPair, vararg permissions: String): JSONObject = pairings.grant(JSONObject()
        .put("publicKey", Base64.getEncoder().encodeToString(key.public.encoded)).put("permissions", JSONArray(permissions.toList())))

    /** Production session and auth transcript over an independent real stream, not a copied dispatcher. */
    private class Lan(private val ops: DeviceOperations, pairings: DevicePairings, key: KeyPair, grant: JSONObject) : AutoCloseable {
        private val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        private val worker = Executors.newSingleThreadExecutor()
        private val task = worker.submit { server.accept().use { DeviceRpcSession(ops).serve(it.getInputStream(), it.getOutputStream(), pairings) } }
        private val socket = Socket(InetAddress.getLoopbackAddress(), server.localPort).apply { soTimeout = 3000 }
        init {
            DeviceRpc.write(socket.getOutputStream(), JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", "challenge").put("method", "device.challenge"))
            val challenge = DeviceRpc.read(socket.getInputStream())!!.getJSONObject("result").getString("challenge")
            val nonce = "a".repeat(64); val id = "hello"
            val proof = DeviceRpc.lanProof(listOf(DeviceRpc.PROTOCOL, "lan-auth/1", ops.identity.deviceId, ops.identity.bootId, ops.identity.instanceId, challenge, nonce, id, grant.getString("clientId"), grant.getString("grantId")))
            val signature = Signature.getInstance("SHA256withRSA").run { initSign(key.private); update(proof); sign() }
            val auth = JSONObject().put("type", "client-signature").put("clientId", grant.getString("clientId")).put("grantId", grant.getString("grantId")).put("signature", Base64.getEncoder().encodeToString(signature))
            DeviceRpc.write(socket.getOutputStream(), JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", id).put("method", "device.hello").put("params", JSONObject().put("clientNonce", nonce).put("authentication", auth)))
            assertTrue(DeviceRpc.read(socket.getInputStream())!!.getBoolean("ok"))
        }
        fun request(method: String, params: JSONObject, meta: JSONObject? = null): JSONObject {
            val request = JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", "request").put("target", ops.identity.descriptor()).put("method", method).put("params", params)
            if (meta != null) request.put("meta", meta)
            DeviceRpc.write(socket.getOutputStream(), request)
            return checkNotNull(DeviceRpc.read(socket.getInputStream()))
        }
        override fun close() { socket.close(); server.close(); task.get(3, TimeUnit.SECONDS); worker.shutdownNow() }
    }
    private fun meta(id: String, revision: Long, actor: String) = JSONObject().put("operationId", id).put("expectedRevision", revision).put("budgetMs", 1000).put("actor", actor)

    @Test fun forgedOperatorActorCannotManufactureManageButManageDoesNotDependOnActor() {
        val restored = domain(unknown = true)
        assertEquals("unknown", restored.write("certificates.put", JSONObject(), "uncertain", 0, TEST_OPERATOR, 1000).getString("state"))
        val pairings = pairings(); val writerKey = key(); val writer = grant(pairings, writerKey, "read", "write")
        Lan(restored, pairings, writerKey, writer).use { client ->
            val denied = client.request("operations.resolve", JSONObject().put("operationId", "uncertain").put("acknowledge", true), meta("forged", 1, "operator"))
            assertEquals("PERMISSION_DENIED", denied.getJSONObject("error").getString("code")); assertEquals(1L, restored.revision())
        }
        val managerKey = key(); val manager = grant(pairings, managerKey, "read", "manage")
        Lan(restored, pairings, managerKey, manager).use { client ->
            val resolved = client.request("operations.resolve", JSONObject().put("operationId", "uncertain").put("acknowledge", true), meta("manage-proof", 1, "ai"))
            assertEquals("succeeded", resolved.getJSONObject("result").getString("state"))
            val original = restored.read("operations.get", JSONObject().put("operationId", "uncertain")); assertEquals("unknown", original.getString("state")); assertTrue(original.has("resolvedAt"))
        }
    }

    @Test fun operationAttributionAndResultAccessComeFromAuthenticationNotActorJson() {
        val ops = domain(); val pairings = pairings(); val key = key(); val grant = grant(pairings, key, "read", "write")
        Lan(ops, pairings, key, grant).use { client ->
            val result = client.request("certificates.put", JSONObject().put("base64", "AA=="), meta("audited", 0, "operator")).getJSONObject("result")
            assertEquals("operator", result.getString("actor")) // inert audit hint only
            assertEquals("lan:${grant.getString("clientId")}:${grant.getString("grantId")}", result.getString("principalId"))
            assertEquals("lan-client-key", result.getString("principalSource"))
        }
        val otherKey = key(); val other = grant(pairings, otherKey, "read", "write")
        Lan(ops, pairings, otherKey, other).use { client ->
            val denied = client.request("operations.get", JSONObject().put("operationId", "audited"))
            assertEquals("PERMISSION_DENIED", denied.getJSONObject("error").getString("code"))
        }
    }

    @Test fun dynamicRevocationPrecedesIdempotentResultAndCachedCapabilities() {
        val ops = domain(); val pairings = pairings(); val key = key(); val grant = grant(pairings, key, "read", "write")
        Lan(ops, pairings, key, grant).use { client ->
            val args = JSONObject().put("base64", "AA==")
            assertTrue(client.request("certificates.put", args, meta("once", 0, "ai")).getBoolean("ok"))
            pairings.revoke(JSONObject().put("grantId", grant.getString("grantId")))
            assertEquals("AUTH_REVOKED", client.request("certificates.put", args, meta("once", 0, "operator")).getJSONObject("error").getString("code"))
            assertEquals(1L, ops.revision())
        }
    }

    @Test fun validUsbTokenWithoutKernelPeerIsNotAnAuthenticatedSession() {
        val ops = domain()
        val hello = JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", "hello").put("method", "device.hello").put("params", JSONObject().put("clientNonce", "a".repeat(64)).put("authentication", JSONObject().put("type", "usb-token").put("credential", ops.identity.token)))
        val bytes = ByteArrayOutputStream().apply { DeviceRpc.write(this, hello) }.toByteArray()
        assertEquals("AUTH_FAILED", (runCatching { DeviceRpcSession(ops).serve(ByteArrayInputStream(bytes), ByteArrayOutputStream()) }.exceptionOrNull() as DeviceFault).code)
        val a = DevicePrincipal.usb(ops.identity.fingerprint, TEST_LOCAL_PEER); val b = DevicePrincipal.usb(ops.identity.fingerprint, TEST_LOCAL_PEER)
        assertEquals(a.id, b.id); assertNotEquals(a.sessionId, b.sessionId)
        assertEquals("PERMISSION_DENIED", (runCatching { DevicePrincipal.manager(10000, "pinned-signer", "binder-session").authorize("agent.request.read") }.exceptionOrNull() as DeviceFault).code)
    }
}
