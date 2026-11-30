package com.adh.manager.data

import org.json.JSONObject

/** CLI talks to the PC Host; this argument selects the phone endpoint, not /mcp. */
object LanConnectionCommand {
    fun create(endpoint: JSONObject): String {
        val address = endpoint.getString("address")
        require(Regex("[0-9a-fA-F:.]{2,64}").matches(address))
        val port = endpoint.getInt("port"); require(port in 1..65535)
        return "adh run devices --arguments '" + JSONObject().put("action", "connect").put("transport", "lan").put("address", address).put("port", port).toString() + "' --json"
    }
}
