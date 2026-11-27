package com.adh.core

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream

/** The existing Agent JSON frame, not an adh.device/1 frame. No events are drained here. */
object AgentFrame {
    const val JSON = 1
    const val MAX_REQUEST_BYTES = 64 * 1024
    // A device RPC reply must still fit the outer 1 MiB frame after wrapping.
    const val MAX_RESPONSE_BYTES = 768 * 1024

    fun read(input: InputStream, maxBytes: Int = MAX_RESPONSE_BYTES): JSONObject {
        val data = DataInputStream(input)
        val length = data.readInt()
        require(length in 1..maxBytes) { "Agent frame exceeds negotiated bound" }
        require(data.readUnsignedByte() == JSON) { "unsupported Agent frame type" }
        val bytes = ByteArray(length)
        data.readFully(bytes)
        return JSONObject(String(bytes, Charsets.UTF_8))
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
