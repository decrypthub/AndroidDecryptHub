package com.adh.daemon.device

import com.adh.core.AgentEvents
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AgentEventRepliesTest {
    private fun page(after: String = "0", limit: Int = 8) = SyntheticAgentEvents.reply(JSONObject().put("id", "events-test").put("afterSeq", after).put("limit", limit))
    private fun invalid(reply: JSONObject, after: String = "0", limit: Int = 8) {
        val error = runCatching { AgentEventReplies.validate(reply, after, limit) }.exceptionOrNull()
        assertTrue(error is DeviceFault); assertEquals("AGENT_INVALID_REPLY", (error as DeviceFault).code)
    }

    @Test fun repeatablePagesEmptyTailAndAgentErrorsRespectTheSameCursorSchema() {
        for ((after, limit) in listOf("0" to 1, "0" to 8, "1" to 1, "2" to 8)) {
            val a = page(after, limit); val b = page(after, limit)
            AgentEventReplies.validate(a, after, limit); assertEquals(a.toString(), b.toString())
        }
        val future = page("3"); AgentEventReplies.validate(future, "3", 8)
        assertFalse(future.getBoolean("ok")); assertEquals("FUTURE_CURSOR", future.getString("error")); assertFalse(future.has("schema"))
    }

    @Test fun gapsAreValidatedAsBoundedIntervalsWithoutEnumeratingUint64Space() {
        val after = "18446744073709551613"
        val reply = JSONObject().put("ok", true).put("schema", AgentEvents.PROTOCOL).put("afterSeq", after)
            .put("nextSeq", "18446744073709551615").put("headSeq", "18446744073709551615").put("oldestSeq", "18446744073709551614")
            .put("records", JSONArray().put(JSONObject().put("seq", "18446744073709551614").put("kind", "native").put("payload", JSONObject())))
            .put("gaps", JSONArray().put(JSONObject().put("fromSeq", "18446744073709551615").put("toSeq", "18446744073709551615").put("reason", "not-retained")))
            .put("more", false).put("dropped", JSONObject().put("busy", "1").put("overwritten", "0"))
        AgentEventReplies.validate(reply, after, 1)
        val emptyAtMaximum = JSONObject(reply.toString()).put("afterSeq", "18446744073709551615").put("records", JSONArray()).put("gaps", JSONArray())
        AgentEventReplies.validate(emptyAtMaximum, "18446744073709551615", 1)
        val noRetained = JSONObject().put("ok", true).put("schema", AgentEvents.PROTOCOL).put("afterSeq", "0").put("nextSeq", "9").put("headSeq", "9").put("oldestSeq", "0")
            .put("records", JSONArray()).put("gaps", JSONArray().put(JSONObject().put("fromSeq", "1").put("toSeq", "9").put("reason", "not-retained")))
            .put("more", false).put("dropped", JSONObject().put("busy", "9").put("overwritten", "0"))
        AgentEventReplies.validate(noRetained, "0", 8)
    }

    @Test fun malformedPagesCannotImpersonateSchemaCursorRecordsGapsOrCounts() {
        for ((field, value) in listOf("schema" to "wrong", "afterSeq" to "1", "nextSeq" to "3", "headSeq" to "1", "oldestSeq" to "0", "more" to true, "headSeq" to "18446744073709551616")) {
            invalid(page().put(field, value))
        }
        invalid(page().also { it.getJSONArray("records").getJSONObject(1).put("seq", "1") })
        invalid(page().also { it.getJSONArray("records").getJSONObject(0).put("kind", "trace") })
        invalid(page().also { it.getJSONArray("records").getJSONObject(0).put("payload", "not-an-object") })
        invalid(page().also { it.getJSONArray("records").getJSONObject(0).put("seq", 1) })
        invalid(page(), limit = 1)
        invalid(page().put("gaps", JSONArray().put(JSONObject().put("fromSeq", "1").put("toSeq", "2").put("reason", "not-retained"))))
        invalid(page().put("records", JSONArray())) // missing intervals cannot silently advance the cursor
        invalid(page().also { it.getJSONObject("dropped").put("busy", "00") })
        invalid(page().also { it.getJSONObject("dropped").put("overwritten", "3") })
        AgentEventReplies.validate(JSONObject().put("ok", false).put("error", JSONObject()), "0", 8) // D08 maps opaque errors to a bounded rejection.
    }
}
