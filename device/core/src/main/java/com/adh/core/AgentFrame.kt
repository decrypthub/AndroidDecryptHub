package com.adh.core

import org.json.JSONObject
import org.json.JSONException
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** A complete Agent frame violated the wire contract; callers must close, never repair/replay. */
class AgentFrameFault(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/** The existing Agent JSON frame, not an adh.device/1 frame. No events are drained here. */
object AgentFrame {
    const val JSON = 1
    const val MAX_REQUEST_BYTES = 64 * 1024
    // A device RPC reply must still fit the outer 1 MiB frame after wrapping.
    const val MAX_RESPONSE_BYTES = 768 * 1024

    fun read(input: InputStream, maxBytes: Int = MAX_RESPONSE_BYTES): JSONObject {
        val data = DataInputStream(input)
        val length = data.readInt()
        if (length !in 1..maxBytes) throw AgentFrameFault("Agent frame exceeds negotiated bound")
        if (data.readUnsignedByte() != JSON) throw AgentFrameFault("unsupported Agent frame type")
        val bytes = ByteArray(length)
        data.readFully(bytes)
        try { JsonDepth.check(bytes) }
        catch (error: JsonDepthException) { throw AgentFrameFault("Agent frame payload exceeds JSON nesting depth limit", error) }
        val text = try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString()
        } catch (error: CharacterCodingException) { throw AgentFrameFault("Agent frame payload is not valid UTF-8", error) }
        return try { JSONObject(text) }
        catch (error: JSONException) { throw AgentFrameFault("Agent frame payload is not a JSON object", error) }
    }

    fun write(output: OutputStream, value: JSONObject, maxBytes: Int = MAX_REQUEST_BYTES) {
        val bytes = value.toString().toByteArray(Charsets.UTF_8)
        require(bytes.size in 1..maxBytes) { "Agent request exceeds negotiated bound" }
        DataOutputStream(output).apply {
            writeInt(bytes.size)
            writeByte(JSON)
            write(bytes)
            flush()
        }
    }
}
