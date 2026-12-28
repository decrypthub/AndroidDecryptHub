package com.adh.core

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

class JsonDepthTest {
    private fun nested(depth: Int) = "{\"a\":" + "[".repeat(depth - 1) + "1" + "]".repeat(depth - 1) + "}"
    private fun rpcFrame(payload: ByteArray) = ByteArrayOutputStream().apply {
        DataOutputStream(this).apply { writeInt(payload.size); write(payload) }
    }.toByteArray()
    private fun agentFrame(payload: ByteArray) = ByteArrayOutputStream().apply {
        DataOutputStream(this).apply { writeInt(payload.size); writeByte(AgentFrame.JSON); write(payload) }
    }.toByteArray()

    @Test fun rpcAndAgentFrameAcceptNestingAtLimitAndRejectDeeperBeforeJsonObject() {
        val atLimit = nested(JsonDepth.MAX_DEPTH).toByteArray()
        assertEquals(JsonDepth.MAX_DEPTH, countDepth(atLimit))
        assertTrue(DeviceRpc.read(ByteArrayInputStream(rpcFrame(atLimit)))!!.has("a"))
        assertTrue(AgentFrame.read(ByteArrayInputStream(agentFrame(atLimit))).has("a"))

        val tooDeep = nested(JsonDepth.MAX_DEPTH + 1).toByteArray()
        val rpcError = runCatching { DeviceRpc.read(ByteArrayInputStream(rpcFrame(tooDeep))) }.exceptionOrNull()
        assertTrue(rpcError is JsonDepthException)
        val agentError = runCatching { AgentFrame.read(ByteArrayInputStream(agentFrame(tooDeep))) }.exceptionOrNull()
        assertTrue(agentError is AgentFrameFault)
        assertTrue(agentError!!.cause is JsonDepthException)
    }

    @Test fun depthScannerIgnoresBracketsInsideStringsAndEscapedQuotes() {
        val brackets = "[".repeat(200) + "{".repeat(200)
        val json = JSONObject()
            .put("s", brackets + "\\\"[{{")
            .put("b", "\\\\\"[{".repeat(30))
            .put("t", "ok")
        DeviceRpc.read(ByteArrayInputStream(rpcFrame(json.toString().toByteArray())))
        AgentFrame.read(ByteArrayInputStream(agentFrame(json.toString().toByteArray())))
    }

    @Test fun thousandsOfNestedContainersAreControlledNotAStackOverflow() {
        val payload = ("{".repeat(4000) + "}".repeat(4000)).toByteArray()
        val error = runCatching { DeviceRpc.read(ByteArrayInputStream(rpcFrame(payload))) }.exceptionOrNull()
        assertTrue(error is JsonDepthException)
    }

    private fun countDepth(bytes: ByteArray): Int {
        var depth = 0
        var max = 0
        var inString = false
        var escaped = false
        for (raw in bytes) {
            val c = raw.toInt() and 0xff
            if (inString) {
                when {
                    escaped -> escaped = false
                    c == '\\'.code -> escaped = true
                    c == '"'.code -> inString = false
                }
                continue
            }
            when (c) {
                '"'.code -> inString = true
                '{'.code, '['.code -> { depth++; if (depth > max) max = depth }
                '}'.code, ']'.code -> depth--
            }
        }
        return max
    }
}
