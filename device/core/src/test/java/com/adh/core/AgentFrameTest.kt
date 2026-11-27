package com.adh.core

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

class AgentFrameTest {
    @Test fun m1D06ManifestContainsOnlyTheFiveBoundedLocalReads() {
        assertEquals(setOf("ping", "maps", "read", "list_dir", "read_file"), AgentRuntime.READ_OPS)
        assertTrue(setOf("got_enum", "search", "scan_magic", "art_dexfiles").none { it in AgentRuntime.READ_OPS })
    }

    @Test fun usesExistingFiveByteAgentHeaderAndUtf8Length() {
        val value = JSONObject().put("t", "cmd").put("id", "one").put("op", "ping").put("text", "设备")
        val bytes = ByteArrayOutputStream().apply { AgentFrame.write(this, value) }.toByteArray()
        assertEquals(AgentFrame.JSON, bytes[4].toInt())
        assertEquals(value.toString().toByteArray(Charsets.UTF_8).size, java.nio.ByteBuffer.wrap(bytes, 0, 4).int)
        assertEquals(value.toString(), AgentFrame.read(ByteArrayInputStream(bytes)).toString())
    }

    @Test fun rejectsUnknownTruncatedAndOversizeBeforeAllocatingPayload() {
        for ((size, type) in listOf(-1 to 1, 0 to 1, (AgentFrame.MAX_RESPONSE_BYTES + 1) to 1, 1 to 2)) {
            val bytes = ByteArrayOutputStream().apply { DataOutputStream(this).apply { writeInt(size); writeByte(type) } }.toByteArray()
            assertTrue(runCatching { AgentFrame.read(ByteArrayInputStream(bytes)) }.isFailure)
        }
        val truncated = byteArrayOf(0, 0, 0, 10, 1, '{'.code.toByte())
        assertTrue(runCatching { AgentFrame.read(ByteArrayInputStream(truncated)) }.isFailure)
        assertTrue(runCatching { AgentFrame.write(ByteArrayOutputStream(), JSONObject().put("s", "x".repeat(65536))) }.isFailure)
    }
}
