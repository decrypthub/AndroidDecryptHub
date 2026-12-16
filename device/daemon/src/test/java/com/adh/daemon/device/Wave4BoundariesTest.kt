package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class Wave4BoundariesTest {
    private fun files() = DeviceFiles(Files.createTempDirectory("adh-wave4-").toFile())
    private fun ops(files: DeviceFiles, backend: DeviceBackend) = DeviceOperations(DeviceIdentity(files, "00000000-0000-4000-8000-000000000001"), files, backend)

    @Test fun oversizedScopePatchReplaceAndRestoreNeverPoisonDiskOrRevision() {
        val files = files(); val file = File(files.directory, "scope.json")
        file.writeText(JSONObject().put("version", 2).put("packages", JSONArray()).put("future", "x".repeat(ScopeDocuments.MAX_BYTES - 100)).toString())
        val scopes = ScopeDocuments(file, files); val before = file.readBytes(); val revision = scopes.snapshot().getString("scopeRevision")
        val oversized = JSONObject().put("version", 2).put("packages", JSONArray()).put("future", "\u20ac".repeat(200000)).toString()
        val attempts = listOf<() -> Unit>(
            { scopes.patch(JSONObject().put("scopeRevision", revision).put("add", JSONArray().put("com." + "a".repeat(300)))) },
            { scopes.replace(oversized, revision) },
            { scopes.restoreExact(oversized, revision) },
        )
        for (attempt in attempts) {
            assertEquals("SCOPE_TOO_LARGE", (runCatching(attempt).exceptionOrNull() as DeviceFault).code)
            assertArrayEquals(before, file.readBytes()); assertEquals(revision, scopes.snapshot().getString("scopeRevision"))
        }
    }

    @Test fun largeScopeReceiptPreservesMandatoryCasMetadata() {
        val files = files(); val revision = "a".repeat(64)
        val service = ops(files, DeviceBackend { _, _ -> JSONObject().put("document", "x".repeat(40000)).put("scopeRevision", revision).put("stateRevision", 7L).put("revision", "next").put("ok", true) })
        val receipt = service.write("scope.patch", JSONObject(), "large-scope", 0, TEST_OPERATOR, 10000)
        assertEquals("x".repeat(40000), receipt.getJSONObject("result").getString("document"))
        assertFalse(receipt.getJSONObject("result").has("omitted"))
        val result = service.read("operations.get", JSONObject().put("operationId", "large-scope")).getJSONObject("result")
        assertTrue(result.getBoolean("omitted")); assertEquals(revision, result.getString("scopeRevision"))
        assertEquals(7L, result.getLong("stateRevision")); assertEquals("next", result.getString("revision")); assertTrue(result.getBoolean("ok"))
        assertTrue(result.has("sha256") && result.getInt("bytes") > 32768)
    }

    @Test fun expirationDuringValidationAndReservationIsDefinitelyNotExecuted() {
        for (duringFsync in listOf(false, true)) {
            val root = Files.createTempDirectory("adh-deadline-").toFile(); var delay = false; var calls = 0
            val files = DeviceFiles(root, { file, _ -> if (delay && duringFsync && file.name.startsWith(".operations")) Thread.sleep(80) })
            val service = ops(files, object : DeviceBackend {
                override fun validate(method: String, params: JSONObject) { if (!duringFsync) Thread.sleep(80) }
                override fun execute(method: String, params: JSONObject): JSONObject { calls++; return JSONObject().put("ok", true) }
            })
            delay = true
            val result = service.write("scope.patch", JSONObject(), "expired", 0, TEST_OPERATOR, 40)
            assertEquals("failed", result.getString("state")); assertEquals("DEADLINE_EXCEEDED", result.getString("code"))
            assertFalse(result.getBoolean("mayHaveExecuted")); assertFalse(result.getBoolean("uncertain")); assertEquals(0, calls)
            val original = service.read("operations.get", JSONObject().put("operationId", "expired"))
            assertFalse(original.getBoolean("mayHaveExecuted")); assertEquals(1L, service.revision())
        }
    }

    @Test fun slowEffectDoesNotHoldLedgerOrUnrelatedReadLocks() {
        val files = files(); val entered = CountDownLatch(1); val release = CountDownLatch(1)
        val service = ops(files, DeviceBackend { method, _ ->
            if (method == "process.control") { entered.countDown(); check(release.await(3, TimeUnit.SECONDS)) }
            JSONObject().put("ok", true)
        })
        val thread = Thread { service.write("process.control", JSONObject(), "slow", 0, TEST_OPERATOR, 10000) }.apply { start() }
        try {
            assertTrue(entered.await(1, TimeUnit.SECONDS))
            val start = System.nanoTime()
            assertEquals("running", service.read("operations.get", JSONObject().put("operationId", "slow")).getString("state"))
            service.read("scope.get"); service.read("device.info"); service.read("module.status")
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 500)
        } finally { release.countDown(); thread.join(2000) }
    }

    @Test fun persistentSessionSlotsAndRpcExecutionCapacityAreIndependentAndBounded() {
        val workers = deviceSessionWorkers(); val entered = CountDownLatch(16); val release = CountDownLatch(1)
        try {
            repeat(16) { workers.execute { entered.countDown(); release.await(3, TimeUnit.SECONDS) } }
            assertTrue(entered.await(1, TimeUnit.SECONDS))
            assertTrue(runCatching { workers.execute {} }.exceptionOrNull() is java.util.concurrent.RejectedExecutionException)
            val service = ops(files(), DeviceBackend { _, _ -> JSONObject() })
            val held = CountDownLatch(4); val done = CountDownLatch(1)
            val threads = (1..4).map { Thread { service.rpc { held.countDown(); done.await(2, TimeUnit.SECONDS) } }.apply { start() } }
            try {
                assertTrue(held.await(1, TimeUnit.SECONDS))
                assertEquals("DEVICE_BUSY", (runCatching { service.rpc {} }.exceptionOrNull() as DeviceFault).code)
                service.read("device.info") // handshake metadata remains available
            } finally { done.countDown(); threads.forEach { it.join(1000) } }
        } finally { release.countDown(); workers.shutdownNow() }
    }
}
