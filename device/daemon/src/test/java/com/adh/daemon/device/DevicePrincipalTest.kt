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
    @Test fun openLanHasNoGrantButRetainsIndependentOwnershipSessions() {
        val id = java.util.UUID.randomUUID().toString()
        val a = DevicePrincipal.lan(id); val b = DevicePrincipal.lan(id)
        a.authorize("scope.get"); a.authorize("certificates.put"); a.authorize("agent.controller.recover")
        assertEquals(a.id, b.id); assertNotEquals(a.sessionId, b.sessionId)
        assertEquals("open-lan", a.source)
        assertFalse(a.audit().has("sourceGrant"))
        assertTrue(runCatching { DevicePrincipal.lan("invalid") }.isFailure)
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
