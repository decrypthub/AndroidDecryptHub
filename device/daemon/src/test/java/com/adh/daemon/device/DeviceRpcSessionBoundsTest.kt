package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.file.Files

class DeviceRpcSessionBoundsTest {
    private fun rawFrame(payload: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        DataOutputStream(this).apply {
            writeInt(payload.size)
            write(payload)
        }
    }.toByteArray()

    private fun hello(value: DeviceOperations, id: String = "hello"): JSONObject = JSONObject()
        .put("protocol", DeviceRpc.PROTOCOL)
        .put("id", id)
        .put("method", "device.hello")
        .put("params", JSONObject()
            .put("clientNonce", "a".repeat(64))
            .put("authentication", JSONObject().put("type", "usb-token").put("credential", value.identity.token)))

    private fun request(value: DeviceOperations, id: String, method: String, params: JSONObject = JSONObject()): JSONObject =
        JSONObject()
            .put("protocol", DeviceRpc.PROTOCOL)
            .put("id", id)
            .put("target", value.identity.descriptor())
            .put("method", method)
            .put("params", params)

    private fun fixture(): Pair<DeviceOperations, java.io.File> {
        val dir = Files.createTempDirectory("adh-session-bounds-").toFile()
        val files = DeviceFiles(dir)
        val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
        val operations = DeviceOperations(identity, files, DeviceBackend { method, _ ->
            when (method) {
                "device.info" -> JSONObject().put("model", "fixture")
                "scope.get" -> JSONObject().put("ok", true)
                else -> JSONObject().put("ok", true)
            }
        })
        return operations to dir
    }

    @Test fun deeplyNestedFramesCloseCleanlyWithoutEscapingAsStackOverflow() {
        val (operations, dir) = fixture()
        try {
            // Over-deep hello closes with no reply and no exception.
            val nested = ("[".repeat(200) + "]".repeat(200)).toByteArray()
            val helloOut = ByteArrayOutputStream()
            DeviceRpcSession(operations, TEST_LOCAL_PEER).serve(ByteArrayInputStream(rawFrame(nested)), helloOut)
            assertEquals(0, helloOut.size())

            // Over-deep request after authentication closes the stream cleanly after the hello.
            val helloBytes = ByteArrayOutputStream().apply { DeviceRpc.write(this, hello(operations)) }.toByteArray()
            val out = ByteArrayOutputStream()
            DeviceRpcSession(operations, TEST_LOCAL_PEER).serve(ByteArrayInputStream(helloBytes + rawFrame(nested)), out)
            val replies = ByteArrayInputStream(out.toByteArray())
            assertTrue(DeviceRpc.read(replies)!!.getBoolean("ok"))
            assertNull(DeviceRpc.read(replies))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun oversizedResponseBecomesStructuredResultTooLargeFailureWithoutEscaping() {
        val dir = Files.createTempDirectory("adh-session-big-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            val operations = DeviceOperations(identity, files, object : DeviceBackend {
                override fun execute(method: String, params: JSONObject): JSONObject = when (method) {
                    "device.info" -> JSONObject().put("model", "fixture")
                    "scope.get" -> JSONObject().put("blob", "x".repeat(DeviceRpc.MAX_FRAME + 1024))
                    else -> JSONObject().put("ok", true)
                }
            })
            val input = ByteArrayOutputStream().apply {
                DeviceRpc.write(this, hello(operations))
                DeviceRpc.write(this, request(operations, "big", "scope.get"))
            }.toByteArray()
            val output = ByteArrayOutputStream()
            DeviceRpcSession(operations, TEST_LOCAL_PEER).serve(ByteArrayInputStream(input), output)
            val replies = ByteArrayInputStream(output.toByteArray())
            assertTrue(DeviceRpc.read(replies)!!.getBoolean("ok"))
            val failure = DeviceRpc.read(replies)!!
            assertFalse(failure.getBoolean("ok"))
            assertEquals("big", failure.getString("id"))
            assertEquals("RESULT_TOO_LARGE", failure.getJSONObject("error").getString("code"))
            assertNull(DeviceRpc.read(replies))
        } finally {
            dir.deleteRecursively()
        }
    }
}
