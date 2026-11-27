package com.adh.daemon.device

import com.adh.core.AgentRuntime
import com.adh.core.PackageControl
import org.json.JSONObject

/** No effects, no implicit target or action defaults, and no caller-provided envelope fields. */
internal object AgentRequests {
    val targetFields = setOf("deviceId", "bootId", "package", "process", "pid", "uid", "starttimeTicks", "agentInstanceId")
    private val arguments = mapOf(
        "ping" to emptySet(), "maps" to emptySet(), "art_dexfiles" to emptySet(),
        "read" to setOf("addr", "size", "via"), "list_dir" to setOf("path"), "read_file" to setOf("path"),
        "got_enum" to setOf("module", "filter"), "search" to setOf("pat", "limit", "minAddr", "maxAddr"),
        "scan_magic" to setOf("minAddr", "maxAddr"),
    )
    private fun integer(value: Any, minimum: Long, maximum: Long) =
        value is Number && value !is Double && value !is Float && value.toLong() in minimum..maximum

    fun validate(method: String, params: JSONObject) {
        try {
            if (method == "agent.routes") {
                require(params.keys().asSequence().toSet() == setOf("package") && PackageControl.mayControl(params.getString("package")))
                return
            }
            require(method == "agent.request.read")
            require(params.keys().asSequence().toSet() == setOf("target", "op", "args"))
            val target = params.getJSONObject("target")
            require(target.keys().asSequence().toSet() == targetFields)
            for (key in targetFields - setOf("pid", "uid")) require(target.get(key) is String)
            java.util.UUID.fromString(target.getString("deviceId")); java.util.UUID.fromString(target.getString("bootId"))
            val pkg = target.getString("package"); val process = target.getString("process")
            require(PackageControl.mayControl(pkg) && process.length <= 512 && (process == pkg || process.startsWith("$pkg:") && process.length > pkg.length + 1))
            require(integer(target.get("pid"), 1, Int.MAX_VALUE.toLong()) && integer(target.get("uid"), 0, Int.MAX_VALUE.toLong()))
            require(Regex("[0-9]{1,24}").matches(target.getString("starttimeTicks")) && Regex("[a-f0-9]{32}").matches(target.getString("agentInstanceId")))
            val op = params.getString("op")
            if (op !in AgentRuntime.READ_OPS) throw DeviceFault("UNSUPPORTED_AGENT_OPERATION", "operation is not part of the read-only runtime capability")
            val args = params.getJSONObject("args")
            require(args.keys().asSequence().all { it in arguments.getValue(op) })
            // No nested JSON: the existing Agent parser reads scalar command arguments.
            for (key in args.keys()) require(if (key in setOf("size", "limit")) args.get(key) is Number else args.get(key) is String)
            for (key in listOf("addr", "minAddr", "maxAddr")) if (args.has(key)) require(Regex("(?:0x)?[0-9a-fA-F]{1,16}").matches(args.getString(key)))
            when (op) {
                "read" -> { require(args.has("addr") && integer(args.get("size"), 1, 256 * 1024)); if (args.has("via")) require(args.getString("via") in setOf("auto", "proc", "direct")) }
                "list_dir", "read_file" -> { val path = args.getString("path"); require(path.length in 1..2047 && !path.contains('\u0000')) }
                "got_enum" -> { for (key in listOf("module", "filter")) if (args.has(key)) require(args.getString(key).length <= 127 && !args.getString(key).contains('\u0000')) }
                "search" -> { require(args.getString("pat").length in 1..512); if (args.has("limit")) require(integer(args.get("limit"), 1, 256)) }
            }
        } catch (error: DeviceFault) { throw error }
        catch (_: Exception) { throw DeviceFault("INVALID_ARGUMENT", "explicit bounded Agent target/op/args required; nothing dispatched") }
    }
}
