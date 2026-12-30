package com.adh.core

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

class AgentFrameTest {
    private fun frame(payload: ByteArray) = ByteArrayOutputStream().apply {
        DataOutputStream(this).apply { writeInt(payload.size); writeByte(AgentFrame.JSON); write(payload) }
    }.toByteArray()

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
        assertTrue(runCatching { AgentFrame.write(ByteArrayOutputStream(), JSONObject().put("s", "x".repeat(AgentFrame.MAX_REQUEST_BYTES))) }.isFailure)
    }

    @Test fun validChineseEmojiAndAnExplicitReplacementCharacterRoundTripUnchanged() {
        val value = JSONObject().put("text", "中文设备😀𐐷\ufffd").put("op", "ping")
        val encoded = ByteArrayOutputStream().apply { AgentFrame.write(this, value) }.toByteArray()
        assertEquals(value.toString(), AgentFrame.read(ByteArrayInputStream(encoded)).toString())
    }

    @Test fun malformedTruncatedOverlongSurrogateAndOutOfRangeUtf8NeverBecomeReplacementText() {
        val prefix = "{\"text\":\"".toByteArray(); val suffix = "\"}".toByteArray()
        for (bad in listOf(byteArrayOf(0xe4.toByte()), byteArrayOf(0xe4.toByte(), 0xb8.toByte()), byteArrayOf(0x80.toByte()),
            byteArrayOf(0xc0.toByte(), 0xaf.toByte()), byteArrayOf(0xed.toByte(), 0xa0.toByte(), 0x80.toByte()),
            byteArrayOf(0xf4.toByte(), 0x90.toByte(), 0x80.toByte(), 0x80.toByte()), byteArrayOf(0xff.toByte()))) {
            val error = runCatching { AgentFrame.read(ByteArrayInputStream(frame(prefix + bad + suffix))) }.exceptionOrNull()
            assertTrue(error is AgentFrameFault)
            assertTrue(error!!.cause is java.nio.charset.CharacterCodingException)
        }
        val tail = "{\"text\":\"".toByteArray() + byteArrayOf(0xf0.toByte(), 0x9f.toByte(), 0x98.toByte())
        assertTrue(runCatching { AgentFrame.read(ByteArrayInputStream(frame(tail))) }.exceptionOrNull() is AgentFrameFault)
    }

    @Test fun realColdNativePayloadIsRejectedBeforeJsonOrEventPageValidation() {
        val raw = javaClass.getResourceAsStream("/agent-events-native-invalid-utf8.bin")!!.use { it.readBytes() }
        assertEquals(625, raw.size)
        assertEquals("f328a3f8040d04e53ba385256a4eb8ce6c137f9c26f44714f6fcf01d2f0cd6ad", DeviceRpc.sha256(raw))
        val error = runCatching { AgentFrame.read(ByteArrayInputStream(frame(raw))) }.exceptionOrNull()
        assertTrue(error is AgentFrameFault); assertTrue(error!!.cause is java.nio.charset.CharacterCodingException)
    }

    @Test fun malformedJsonIsAProtocolFaultRatherThanAUsableReply() {
        assertTrue(runCatching { AgentFrame.read(ByteArrayInputStream(frame("not a JSON object".toByteArray()))) }.exceptionOrNull() is AgentFrameFault)
    }
}
