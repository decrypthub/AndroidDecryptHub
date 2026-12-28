package com.adh.core

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

/** Transport-independent device RPC; deliberately unrelated to the legacy target agent framing. */
object DeviceRpc {
    const val PROTOCOL = "adh.device/1"
    const val SOCKET_NAME = "adh_device_rpc_v1"
    const val MAX_FRAME = 1024 * 1024
    const val MAX_BUDGET_MS = 60_000L
    val READ_METHODS = setOf("device.info", "device.metrics", "device.capabilities", "device.state", "module.status", "scope.get", "applications.list", "applications.icon", "applications.metadata", "processes.list", "runtime.diagnostics", "runtime.oopMaps", "runtime.oopMemoryRead", "files.list", "files.read", "rootWatch.status", "rootWatch.authorize", "rootWatch.read", "certificates.list",  "operations.get", "operations.reconcile", "lan.status", "early.prepare", "early.status", "hooks.migration.preview",  "agent.routes", "agent.request.read", "agent.events.read") + AgentControl.READ_METHODS + AgentBulk.READ_METHODS + AgentCaptureSnapshot.METHOD
    val WRITE_METHODS = setOf("scope.patch", "scope.replace", "process.control", "runtime.thaw", "files.writeText", "rootWatch.prepare", "rootWatch.start", "rootWatch.stop", "certificates.put", "certificates.delete",  "operations.resolve", "lan.configure", "early.stage", "early.revoke", "hooks.migration.apply", "hooks.migration.rollback") + AgentControl.WRITE_METHODS
    // Reboot and arbitrary shell/helper execution are NOT remote RPC capabilities in P3.
    fun read(input: InputStream): JSONObject? {
        val first = input.read()
        if (first < 0) return null
        val data = DataInputStream(input)
        val length = (first shl 24) or (data.readUnsignedByte() shl 16) or (data.readUnsignedByte() shl 8) or data.readUnsignedByte()
        require(length in 1..MAX_FRAME) { "invalid device RPC frame length" }
        val payload = ByteArray(length)
        data.readFully(payload)
        JsonDepth.check(payload)
        val utf8 = Charsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT).onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        return JSONObject(utf8.decode(java.nio.ByteBuffer.wrap(payload)).toString())
    }
    fun write(output: OutputStream, value: JSONObject) {
        val payload = value.toString().toByteArray(Charsets.UTF_8)
        require(payload.size in 1..MAX_FRAME) { "device RPC response exceeds frame limit" }
        DataOutputStream(output).apply { writeInt(payload.size); write(payload); flush() }
    }
    fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    // Android's org.json escapes '/', desktop org.json and JSON.stringify do not.
    // Keep the authentication transcript byte-identical without changing persisted op hashes.
    private fun wireQuote(value:String):String = buildString {
        append('"');for((i,c) in value.withIndex())when(c){
            '"'->append("\\\"");'\\'->append("\\\\");'\b'->append("\\b");'\u000c'->append("\\f");'\n'->append("\\n");'\r'->append("\\r");'\t'->append("\\t")
            else->{val loneHigh=c.isHighSurrogate()&&(i+1==value.length||!value[i+1].isLowSurrogate());val loneLow=c.isLowSurrogate()&&(i==0||!value[i-1].isHighSurrogate());if(c.code<32||loneHigh||loneLow)append("\\u"+c.code.toString(16).padStart(4,'0'))else append(c)}
        };append('"')
    }
    // Recursive over the parsed tree. Input frames are depth-bounded by JsonDepth (<= 64)
    // before parsing, so this recursion is bounded; never pass unbounded caller JSON here.
    fun canonical(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is JSONObject -> value.keys().asSequence().toList().sorted().joinToString(",", "{", "}") { JSONObject.quote(it) + ":" + canonical(value.get(it)) }
        is org.json.JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonical(value.get(it)) }
        is String -> JSONObject.quote(value)
        is Boolean, is Number -> value.toString()
        else -> throw IllegalArgumentException("unsupported JSON value")
    }
    fun response(id: String, result: JSONObject): JSONObject = JSONObject().put("protocol", PROTOCOL).put("id", id).put("ok", true).put("result", result)
    fun failure(id: String, code: String, message: String, uncertain: Boolean = false): JSONObject = JSONObject().put("protocol", PROTOCOL).put("id", id).put("ok", false)
        .put("error", JSONObject().put("code", code).put("message", message).put("uncertain", uncertain))
}
