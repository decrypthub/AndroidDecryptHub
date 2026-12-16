package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

class DeviceLiveReceiptTest {
    private val target = JSONObject().put("deviceId", "fixture-device").put("bootId", "fixture-boot")
        .put("package", "com.adh.sandbox").put("process", "com.adh.sandbox").put("pid", 123)
        .put("uid", 10001).put("starttimeTicks", "456").put("agentInstanceId", "c".repeat(32))

    @Test fun fullLiveReceiptAndBoundedDurableReceiptAreIndependent() {
        val dir = Files.createTempDirectory("adh-live-receipt-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            var effects = 0
            val response = JSONObject().put("ok", true).put("slots", "槽".repeat(14000))
            val result = JSONObject().put("ok", true).put("target", target).put("response", response)
                .put("scopeRevision", "a".repeat(64)).put("stateRevision", 7).put("revision", "next")
            val backend = DeviceBackend { _, _ -> effects++; JSONObject(result.toString()) }
            val service = DeviceOperations(identity, files, backend)
            val receipt = service.write("certificates.put", JSONObject(), "large-live", 0, TEST_WRITER, 10000)
            assertEquals("succeeded", receipt.getString("state"))
            assertEquals(result.toString(), receipt.getJSONObject("result").toString())
            assertFalse(receipt.getJSONObject("result").has("omitted"))
            assertTrue(DeviceRpc.response("x".repeat(128), receipt).toString().toByteArray(Charsets.UTF_8).size < DeviceRpc.MAX_FRAME)
            // Live JSON is not the mutable journal object.
            receipt.getJSONObject("result").getJSONObject("target").put("pid", 999)
            val reopened = DeviceOperations(identity, files, backend)
            val stored = reopened.read("operations.get", JSONObject().put("operationId", "large-live"), principal = TEST_WRITER).getJSONObject("result")
            assertTrue(stored.getBoolean("omitted"))
            assertEquals(result.toString().toByteArray(Charsets.UTF_8).size, stored.getInt("bytes"))
            assertEquals(DeviceRpc.sha256(result.toString().toByteArray(Charsets.UTF_8)), stored.getString("sha256"))
            assertEquals(target.toString(), stored.getJSONObject("target").toString())
            assertEquals("a".repeat(64), stored.getString("scopeRevision"))
            assertEquals(7, stored.getInt("stateRevision")); assertEquals("next", stored.getString("revision"))
            assertTrue(stored.getBoolean("ok")); assertFalse(stored.has("response"))
            assertTrue(stored.toString().toByteArray(Charsets.UTF_8).size < 32768)
            assertTrue(File(dir, "operations.json").length() < 32768)
            val duplicate = reopened.write("certificates.put", JSONObject(), "large-live", 0, TEST_WRITER, 10000)
            assertTrue(duplicate.getJSONObject("result").getBoolean("omitted")); assertEquals(1, effects)
            println("LIVE_FULL_UTF8_BYTES=${stored.getInt("bytes")}; DURABLE_OMITTED_WITH_TARGET; SHA256_MATCH; EFFECTS=1; NO_REPLAY")
        } finally { dir.deleteRecursively() }
    }

    @Test fun nearFrameBoundLivesInReplyButOversizeNeverCorruptsDurableReceipt() {
        for (size in listOf(DeviceRpc.MAX_FRAME - 12000, DeviceRpc.MAX_FRAME + 1)) {
            val dir = Files.createTempDirectory("adh-receipt-frame-").toFile()
            try {
                val files = DeviceFiles(dir)
                val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
                var effects = 0
                val service = DeviceOperations(identity, files, DeviceBackend { _, _ -> effects++; JSONObject().put("ok", true).put("target", target).put("response", "x".repeat(size)) })
                val attempted = runCatching { service.write("certificates.put", JSONObject(), "frame-$size", 0, TEST_WRITER, 10000) }
                if (size < DeviceRpc.MAX_FRAME) {
                    assertEquals(size, attempted.getOrThrow().getJSONObject("result").getString("response").length)
                } else {
                    val fault = attempted.exceptionOrNull() as DeviceFault
                    assertEquals("RESULT_TOO_LARGE", fault.code); assertTrue(fault.uncertain)
                }
                val stored = service.read("operations.get", JSONObject().put("operationId", "frame-$size"))
                assertEquals("succeeded", stored.getString("state")); assertTrue(stored.getJSONObject("result").getBoolean("omitted"))
                assertEquals(target.toString(), stored.getJSONObject("result").getJSONObject("target").toString())
                assertEquals(1, effects)
            } finally { dir.deleteRecursively() }
        }
    }

    @Test fun failedBusinessReplyAlsoRetainsFullLiveError() {
        val dir = Files.createTempDirectory("adh-receipt-error-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            val response = JSONObject().put("ok", false).put("error", "fixture business refusal").put("detail", "x".repeat(40000))
            val service = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject().put("ok", false).put("target", target).put("response", response) })
            val receipt = service.write("certificates.put", JSONObject(), "large-failure", 0, TEST_WRITER, 10000)
            assertEquals("failed", receipt.getString("state")); assertEquals(response.toString(), receipt.getJSONObject("result").getJSONObject("response").toString())
            assertFalse(service.read("operations.get", JSONObject().put("operationId", "large-failure")).getJSONObject("result").getBoolean("ok"))
        } finally { dir.deleteRecursively() }
    }
}
