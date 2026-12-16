package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Base64

class PreparedHookDeliveryTest {
    @Test fun deliveryBytesAreImmutableAndRevalidatedOnPlanUidStatOrScopeChanges() {
        val dir = Files.createTempDirectory("adh-prepared-plan-").toFile(); val files = DeviceFiles(dir)
        val pkg = "com.adh.fixture"; val binding = JSONObject().put("uid", 10101).put("agentSha256", "a".repeat(64))
        val wire = byteArrayOf(1, 2, 3)
        val entry = JSONObject().put("package", pkg).put("binding", binding).put("state", "validated-cache").put("expiresAt", System.currentTimeMillis()/1000 + 60)
            .put("wire", Base64.getEncoder().encodeToString(wire)).put("wireSha256", DeviceRpc.sha256(wire)).put("deploymentId", "plan-1")
        File(dir, "hook-cache.json").writeText(JSONObject().put("schemaVersion", 1).put("revision", 1).put("entries", JSONObject().put(pkg, entry)).put("migrations", JSONObject()).toString())
        val scopeFile = File(dir, "scope.json").apply { writeText("""{"version":2,"packages":["com.adh.fixture"],"hookPlans":{"com.adh.fixture":{"authority":"host-plans/1"}}}""") }
        val operations = DeviceOperations(DeviceIdentity(files, "00000000-0000-4000-8000-000000000001"), files, DeviceBackend { _, _ -> JSONObject() })
        var stat = "stat-1"; var inspections = 0; var changed = false
        val cache = HookPlanCache(operations, files, ScopeDocuments(scopeFile, files), object : HookBindingProbe {
            override fun deliveryKey(packageName: String) = stat
            override fun inspect(packageName: String): JSONObject { inspections++; return JSONObject(binding.toString()).apply { if (changed) put("agentSha256", "b".repeat(64)) } }
        })
        assertArrayEquals(wire, cache.forProcess(pkg, 10101)); cache.forProcess(pkg, 10101)!![0] = 9
        repeat(20) { assertArrayEquals(wire, cache.forProcess(pkg, 10101)) }
        assertEquals(1, inspections)
        assertNull(cache.forProcess(pkg, 10102)); stat = "stat-2"; changed = true
        assertNull(cache.forProcess(pkg, 10101)); assertTrue(inspections > 1)
        scopeFile.writeText("""{"version":2,"packages":[]}"""); assertNull(cache.forProcess(pkg, 10101))
    }

    @Test fun callerProtocolFailureInvalidatesConnectionBeforeCloseAndNeverReplays() {
        var invalidated = false; var closed = false; var requests = 0
        val connection = object : AgentConnection {
            override val hello = JSONObject()
            override fun request(command: JSONObject): JSONObject { requests++; return JSONObject() }
            override fun invalidate() { invalidated = true }
            override fun close() { closed = true; assertTrue(invalidated) }
        }
        assertTrue(runCatching { connection.checkedUse { it.request(JSONObject()); throw DeviceFault("AGENT_INVALID_REPLY", "fixture") } }.isFailure)
        assertTrue(closed); assertEquals(1, requests)
    }
}
