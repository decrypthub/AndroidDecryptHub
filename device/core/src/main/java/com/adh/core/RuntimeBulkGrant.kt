package com.adh.core

import org.json.JSONObject

/** Read-only delegation used on a separately authenticated DeviceClient. No automatic prepare/release. */
class RuntimeBulkGrant internal constructor(private val target: JSONObject, private val source: String, private val sourceId: String, private val ticket: String) {
    fun read(dataClient: DeviceClient, offset: String, count: Int): JSONObject {
        AgentControl.sequence(offset)
        require(count in 1..if (source == "file") AgentBulk.MAX_BYTES else 128)
        val device = dataClient.target
        if (device.getString("deviceId") != target.getString("deviceId") || device.getString("bootId") != target.getString("bootId"))
            throw DeviceClientFault("TARGET_CHANGED", "data client is connected to another device or boot")
        val params = JSONObject().put("target", JSONObject(target.toString())).put("source", source).put("dataTicket", ticket).put("offset", offset)
            .put(if (source == "file") "transferId" else "traceId", sourceId).put(if (source == "file") "size" else "limit", count)
        return dataClient.read("agent.bulk.read", params)
    }
}
