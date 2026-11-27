package com.adh.daemon.device

import com.adh.core.AgentRuntime
import com.adh.core.AgentEvents
import com.adh.core.PackageControl
import org.json.JSONObject

/** No effects, no implicit target or action defaults, and no caller-provided envelope fields. */
internal object AgentRequests {
    val targetFields = setOf("deviceId", "bootId", "package", "process", "pid", "uid", "starttimeTicks", "agentInstanceId")
    private val arguments = mapOf(
        "ping" to emptySet(), "maps" to emptySet(),
        "read" to setOf("addr", "size", "via"), "list_dir" to setOf("path"), "read_file" to setOf("path"),
    )
    private fun integer(value: Any, minimum: Long, maximum: Long) =
        value is Number && value !is Double && value !is Float && value.toLong() in minimum..maximum

    fun validate(method: String, params: JSONObject) {
        try {
            if (method == "agent.routes") {
                require(params.keys().asSequence().toSet() == setOf("package") && PackageControl.mayControl(params.getString("package")))
                return
            }
            val events = method == "agent.events.read"
            require(method == "agent.request.read" || events)
            require(params.keys().asSequence().toSet() == if (events) setOf("target", "afterSeq", "limit") else setOf("target", "op", "args"))
            val target = params.getJSONObject("target")
            require(target.keys().asSequence().toSet() == targetFields)
            for (key in targetFields - setOf("pid", "uid")) require(target.get(key) is String)
            java.util.UUID.fromString(target.getString("deviceId")); java.util.UUID.fromString(target.getString("bootId"))
            val pkg = target.getString("package"); val process = target.getString("process")
            require(PackageControl.mayControl(pkg) && process.length <= 511 && (process == pkg || process.startsWith("$pkg:") && process.length > pkg.length + 1))
            require(integer(target.get("pid"), 1, Int.MAX_VALUE.toLong()) && integer(target.get("uid"), 0, Int.MAX_VALUE.toLong()))
            require(Regex("[0-9]{1,24}").matches(target.getString("starttimeTicks")) && Regex("[a-f0-9]{32}").matches(target.getString("agentInstanceId")))
            if (events) {
                AgentEvents.sequence(params.get("afterSeq"))
                require(integer(params.get("limit"), 1, AgentEvents.MAX_PAGE.toLong()))
                return
            }
            val op = params.getString("op")
            if (op !in AgentRuntime.READ_OPS) throw DeviceFault("UNSUPPORTED_AGENT_OPERATION", "operation is not part of the read-only runtime capability")
            val args = params.getJSONObject("args")
            require(args.keys().asSequence().all { it in arguments.getValue(op) })
            // No nested JSON: the existing Agent parser reads scalar command arguments.
            for (key in args.keys()) require(if (key == "size") args.get(key) is Number else args.get(key) is String)
            if (args.has("addr")) require(Regex("(?:0x)?[0-9a-fA-F]{1,16}").matches(args.getString("addr")))
            when (op) {
                "read" -> { require(args.has("addr") && integer(args.get("size"), 1, 256 * 1024)); if (args.has("via")) require(args.getString("via") in setOf("auto", "proc", "direct")) }
                "list_dir", "read_file" -> { val path = args.getString("path"); require(path.length in 1..2047 && !path.contains('\u0000')) }
            }
        } catch (error: DeviceFault) { throw error }
        catch (_: Exception) { throw DeviceFault("INVALID_ARGUMENT", "explicit bounded Agent target/op/args required; nothing dispatched") }
    }
}
