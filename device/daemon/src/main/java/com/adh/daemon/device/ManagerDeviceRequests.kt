package com.adh.daemon.device

import org.json.JSONObject

/** Current Manager adapters over the same Device operations; no legacy backend methods. */
internal object ManagerDeviceRequests {
    fun applications(operations: DeviceOperations, principal: DevicePrincipal): String {
        val applications = org.json.JSONArray()
        var offset = 0
        var revision = 0L
        do {
            val page = operations.managerRead("applications.list", JSONObject().put("offset", offset).put("limit", 500).put("revision", revision), principal)
            revision = page.getLong("revision")
            val rows = page.getJSONArray("applications")
            for (i in 0 until rows.length()) applications.put(rows.getJSONObject(i))
            check(applications.length() <= 100000) { "catalog limit exceeded" }
            if (page.isNull("nextOffset")) break
            val next = page.getInt("nextOffset")
            check(next > offset) { "catalog cursor did not advance" }
            offset = next
        } while (true)
        return applications.toString()
    }

    fun control(operations: DeviceOperations, principal: DevicePrincipal, packageName: String?, action: String?): String = runCatching {
        val pkg = packageName ?: ""
        val snapshot = operations.managerRead("processes.list", JSONObject().put("package", pkg).put("limit", 128), principal)
        check(snapshot.getBoolean("complete") && snapshot.getInt("total") <= 128) { "process identity snapshot incomplete" }
        val params = JSONObject().put("package", pkg).put("action", action ?: "").put("expectedProcesses", snapshot.getJSONArray("processes"))
        val record = operations.write("process.control", params, java.util.UUID.randomUUID().toString(), snapshot.getLong("stateRevision"), principal, 60000)
        check(record.getString("state") == "succeeded") { "process control unconfirmed; refresh actual state" }
        record.getJSONObject("result").getString("verdict")
    }.getOrDefault("failed")
}
