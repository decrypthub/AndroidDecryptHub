package com.adh.daemon.device

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AgentRequestUnicodeTest {
    private fun target() = JSONObject().put("deviceId", "00000000-0000-4000-8000-000000000001")
        .put("bootId", "00000000-0000-4000-8000-000000000002").put("package", "com.adh.fixture")
        .put("process", "com.adh.fixture").put("pid", 42001).put("uid", 10101).put("starttimeTicks", "12345")
        .put("agentInstanceId", "a".repeat(32))
    private fun write(args: JSONObject) = JSONObject().put("target", target()).put("handle", "f".repeat(64)).put("op", "write").put("args", args)
    private fun invalid(params: JSONObject) {
        val fault = runCatching { AgentRequests.validate("agent.request.write", params) }.exceptionOrNull()
        assertTrue("malformed Unicode must be rejected before ledger reservation or dispatch", fault is DeviceFault && fault.code == "INVALID_ARGUMENT")
    }
    @Test fun loneSurrogatesInNestedValuesAndKeysAreRejected() {
        for (bad in listOf("\ud800", "\udc00", "a\ud800b")) {
            invalid(write(JSONObject().put("value", JSONObject().put("nested", JSONArray().put(bad)))))
            invalid(write(JSONObject().put(bad, "value")))
        }
    }
    @Test fun excessiveNestingIsRejectedWithoutStackOverflow() {
        var value = JSONObject().put("value", "ok")
        repeat(20) { value = JSONObject().put("nested", value) }
        invalid(write(value))
    }
    @Test fun validSupplementaryUnicodeAndOrdinaryArgumentsAreUnchanged() {
        val params = write(JSONObject().put("value", "\uD83D\uDE00中文").put("bytes", JSONArray().put(0).put(255)))
        val before = params.toString()
        AgentRequests.validate("agent.request.write", params)
        assertEquals(before, params.toString())
        AgentRequests.validate("agent.request.read", JSONObject().put("target", target()).put("op", "ping").put("args", JSONObject()))
    }
}
