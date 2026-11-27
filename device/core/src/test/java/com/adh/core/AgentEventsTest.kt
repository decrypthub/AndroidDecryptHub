package com.adh.core

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AgentEventsTest {
    @Test fun canonicalUint64StringsHaveExactZeroAndMaximumBounds() {
        assertEquals("0", AgentEvents.sequence("0").toString())
        assertEquals("18446744073709551615", AgentEvents.sequence("18446744073709551615").toString())
        for (value in listOf<Any?>(null, JSONObject.NULL, 0, 1.0, "", "00", "01", "+1", "-1", " 1", "1 ", "1.0", "1e1", "18446744073709551616", "999999999999999999999")) {
            assertTrue("must reject $value", runCatching { AgentEvents.sequence(value) }.isFailure)
        }
    }

    @Test fun eventsAreSeparatelyNegotiatedAndNeverJoinTheFiveGenericReadOps() {
        assertTrue(AgentEvents.negotiated(AgentEvents.descriptor()))
        assertEquals(setOf("ping", "maps", "read", "list_dir", "read_file"), AgentRuntime.READ_OPS)
        assertFalse(AgentEvents.OP in AgentRuntime.READ_OPS)
        assertTrue("agent.events.read" in DeviceRpc.READ_METHODS)
        assertFalse("agent.events.read" in DeviceRpc.WRITE_METHODS)
        for ((key, value) in listOf("protocol" to "adh.events/999", "mode" to "pop", "capacity" to 17, "maxPage" to 9, "op" to "capture_drain")) {
            assertFalse(AgentEvents.negotiated(AgentEvents.descriptor().put(key, value)))
        }
        assertFalse(AgentEvents.negotiated(AgentEvents.descriptor().put("maxPage", 8.0)))
        assertFalse(AgentEvents.negotiated(AgentEvents.descriptor().put("future", true)))
    }
}
