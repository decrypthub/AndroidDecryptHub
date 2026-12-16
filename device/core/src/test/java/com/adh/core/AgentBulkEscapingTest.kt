package com.adh.core

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.*

class AgentBulkEscapingTest {
    @Test fun rawAgentAndReserializedDeviceFramesHaveDifferentCaps() {
        val body = ByteArray(AgentBulk.MAX_BYTES) { 0xff.toByte() }
        val raw = JSONObject().put("b64", java.util.Base64.getEncoder().encodeToString(body)).toString().toByteArray()
        assertTrue(raw.size < AgentBulk.MAX_WIRE_BYTES)
        val wire = ByteArrayOutputStream().apply { DataOutputStream(this).apply { writeInt(raw.size); writeByte(AgentFrame.JSON); write(raw) } }.toByteArray()
        val parsed = AgentFrame.read(ByteArrayInputStream(wire), AgentBulk.MAX_WIRE_BYTES)
        val aosp = parsed.toString().replace("/", "\\/").toByteArray()
        assertTrue(aosp.size > AgentBulk.MAX_WIRE_BYTES)
        assertTrue(aosp.size < DeviceRpc.MAX_FRAME)
        val outer = ByteArrayOutputStream().apply { DataOutputStream(this).apply { writeInt(aosp.size); write(aosp) } }
        assertArrayEquals(body, java.util.Base64.getDecoder().decode(DeviceRpc.read(ByteArrayInputStream(outer.toByteArray()))!!.getString("b64")))
    }
}
