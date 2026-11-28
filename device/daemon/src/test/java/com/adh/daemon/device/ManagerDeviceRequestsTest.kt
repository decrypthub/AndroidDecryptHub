package com.adh.daemon.device

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files

class ManagerDeviceRequestsTest {
    private val principal = DevicePrincipal.manager(10123, "fixture-signer", "current-manager")

    @Test fun catalogUsesCurrentPaginationAndStableRevision() {
        val pages = mutableListOf<Int>()
        val root = Files.createTempDirectory("adh-manager-catalog-").toFile()
        try {
            val files = DeviceFiles(root)
            val ops = DeviceOperations(DeviceIdentity(files, java.util.UUID.randomUUID().toString()), files, DeviceBackend { method, params ->
                assertEquals("applications.list", method)
                val offset = params.getInt("offset"); pages.add(offset)
                assertEquals(if (offset == 0) 0L else 7L, params.getLong("revision"))
                val rows = JSONArray()
                for (i in offset until minOf(offset + 500, 1001)) rows.put(JSONObject().put("p", "com.fixture.app$i").put("l", "App $i").put("s", false))
                JSONObject().put("applications", rows).put("revision", 7).put("nextOffset", if (offset + 500 < 1001) offset + 500 else JSONObject.NULL)
            })
            assertEquals(1001, JSONArray(ManagerDeviceRequests.applications(ops, principal)).length())
            assertEquals(listOf(0, 500, 1000), pages)
            assertEquals(0L, ops.revision())
        } finally { root.deleteRecursively() }
    }

    @Test fun currentProcessControlCarriesExactIdentityAndObservedState() {
        val root = Files.createTempDirectory("adh-manager-control-").toFile()
        try {
            val files = DeviceFiles(root); var writes = 0; var complete = true
            val processes = JSONArray().put(JSONObject().put("pid", 123).put("uid", 10123).put("starttimeTicks", "987"))
            val ops = DeviceOperations(DeviceIdentity(files, java.util.UUID.randomUUID().toString()), files, DeviceBackend { method, params ->
                when (method) {
                    "processes.list" -> JSONObject().put("processes", processes).put("total", 1).put("complete", complete)
                    "process.control" -> {
                        writes++; assertEquals("com.example.target", params.getString("package"))
                        assertEquals("stop", params.getString("action"))
                        assertEquals(processes.toString(), params.getJSONArray("expectedProcesses").toString())
                        JSONObject().put("ok", true).put("verdict", "ok")
                    }
                    else -> error("retired method must not be dispatched: $method")
                }
            })
            assertEquals("ok", ManagerDeviceRequests.control(ops, principal, "com.example.target", "stop"))
            assertEquals(1, writes); assertEquals(1L, ops.revision())
            complete = false
            assertEquals("failed", ManagerDeviceRequests.control(ops, principal, "com.example.target", "stop"))
            assertEquals(1, writes); assertEquals(1L, ops.revision())
            val methods = ops.capabilities().getJSONObject("methods")
            for (retired in listOf("host.get", "host.set", "legacy.icon", "legacy.applications", "legacy.process", "device.reboot")) assertFalse(methods.has(retired))
        } finally { root.deleteRecursively() }
    }

    @Test fun nonAdvancingCatalogCursorIsRejectedWithoutLooping() {
        val root = Files.createTempDirectory("adh-manager-cursor-").toFile()
        try {
            val files = DeviceFiles(root); var calls = 0
            val ops = DeviceOperations(DeviceIdentity(files, java.util.UUID.randomUUID().toString()), files, DeviceBackend { _, _ ->
                calls++; JSONObject().put("applications", JSONArray()).put("revision", 1).put("nextOffset", 0)
            })
            assertTrue(runCatching { ManagerDeviceRequests.applications(ops, principal) }.isFailure)
            assertEquals(1, calls)
        } finally { root.deleteRecursively() }
    }
}
