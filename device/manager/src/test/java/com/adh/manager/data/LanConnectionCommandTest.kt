package com.adh.manager.data
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
class LanConnectionCommandTest {
    @Test fun onlyIpPortAndNoPhoneHostEndpointOverride() {
        val command=LanConnectionCommand.create(JSONObject().put("address","192.168.1.50").put("port",8762))
        assertTrue(command.contains("connect")); assertTrue(command.contains("192.168.1.50"))
        for (field in listOf("pair", "deviceId", "--endpoint", "token", "credential")) assertFalse(command.contains(field))
        assertTrue(runCatching { LanConnectionCommand.create(JSONObject().put("address","1.2.3.4'; whoami").put("port",8762)) }.isFailure)
    }
}
