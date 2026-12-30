package com.adh.daemon.device

import com.adh.core.AgentRuntime
import com.adh.core.AgentEvents
import com.adh.core.AgentControl
import com.adh.core.AgentBulk
import com.adh.core.PackageControl
import org.json.JSONObject

/** No effects, no implicit target or action defaults, and no caller-provided envelope fields. */
internal object AgentRequests {
    val targetFields = setOf("deviceId", "bootId", "package", "process", "pid", "uid", "starttimeTicks", "agentInstanceId")
    private val arguments = mapOf(
        "ping" to emptySet(), "maps" to setOf("offset", "limit", "path", "perm", "addr"),
        "read" to setOf("addr", "size", "via"), "list_dir" to setOf("path"), "read_file" to setOf("path"),
    )
    private fun integer(value: Any, minimum: Long, maximum: Long) =
        value is Number && value !is Double && value !is Float && value.toLong() in minimum..maximum

    private fun validateUnicode(value: Any, depth: Int = 0) {
        require(depth <= 18)
        when (value) {
            is JSONObject -> for (key in value.keys()) {
                validateUnicode(key, depth + 1)
                validateUnicode(value.get(key), depth + 1)
            }
            is org.json.JSONArray -> for (index in 0 until value.length()) validateUnicode(value.get(index), depth + 1)
            is String -> {
                var index = 0
                while (index < value.length) {
                    val character = value[index++]
                    require(!character.isLowSurrogate())
                    if (character.isHighSurrogate()) {
                        require(index < value.length && value[index].isLowSurrogate())
                        index++
                    }
                }
            }
        }
    }

    fun validate(method: String, params: JSONObject) {
        try {
            // Reject malformed keys/values before JSON encoding can replace bytes or an effect is reserved.
            validateUnicode(params)
            if (method == com.adh.core.AgentCaptureSnapshot.METHOD) {
                require(params.keys().asSequence().toSet() == setOf("target"))
                target(params.getJSONObject("target")); return
            }
            if (method in AgentControl.METHODS) { control(method, params); return }
            if (method == "agent.bulk.events") {
                require(params.keys().asSequence().toSet() == setOf("target", "afterSeq", "limit"))
                target(params.getJSONObject("target")); AgentEvents.sequence(params.get("afterSeq")); require(integer(params.get("limit"), 1, AgentBulk.MAX_PAGE.toLong()))
                return
            }
            if (method == "agent.bulk.read") {
                val source = params.optString("source")
                target(params.getJSONObject("target"))
                when (source) {
                    "memory" -> {
                        require(params.keys().asSequence().toSet() == setOf("target", "source", "addr", "size"))
                        require(params.get("addr") is String && Regex("(?:0x)?[0-9a-fA-F]{1,16}").matches(params.getString("addr")))
                        require(integer(params.get("size"), 1, AgentBulk.MAX_BYTES.toLong()))
                    }
                    "file" -> {
                        require(params.keys().asSequence().toSet() == setOf("target", "source", "dataTicket", "transferId", "offset", "size"))
                        AgentControl.handle(params.get("dataTicket")); AgentControl.sequence(params.get("offset"))
                        AgentControl.handle(params.get("transferId"))
                        require(integer(params.get("size"), 1, AgentBulk.MAX_BYTES.toLong()))
                    }
                    "trace" -> {
                        val keys = params.keys().asSequence().toSet()
                        val hasFormat = "format" in keys
                        val expected = if (hasFormat) setOf("target", "source", "dataTicket", "traceId", "offset", "limit", "format")
                        else setOf("target", "source", "dataTicket", "traceId", "offset", "limit")
                        require(keys == expected)
                        val fmt = if (hasFormat) (params.get("format") as? String ?: throw IllegalArgumentException()).also { require(it == "json" || it == "bin") } else "json"
                        val maxLimit = if (fmt == "bin") AgentBulk.MAX_TRACE_BIN_LIMIT.toLong() else AgentBulk.MAX_TRACE_JSON_LIMIT.toLong()
                        AgentControl.handle(params.get("dataTicket")); AgentControl.sequence(params.get("offset"))
                        AgentControl.sequence(params.get("traceId"))
                        require(integer(params.get("limit"), 1, maxLimit))
                    }
                    else -> throw DeviceFault("UNSUPPORTED_SOURCE", "bulk source is not implemented; no control/ADB fallback")
                }
                return
            }
            if (method == "agent.bulk.authorize") {
                val source = params.getString("source"); require(source in setOf("file", "trace"))
                val id = if (source == "file") "transferId" else "traceId"
                require(params.keys().asSequence().toSet() == setOf("target", "handle", "source", id))
                target(params.getJSONObject("target")); AgentControl.handle(params.get("handle"))
                if (source == "file") AgentControl.handle(params.get(id)) else AgentControl.sequence(params.get(id))
                return
            }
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
            for (key in args.keys()) require(if (key in setOf("size", "offset", "limit")) args.get(key) is Number else args.get(key) is String)
            if (args.has("addr")) require(Regex("(?:0x)?[0-9a-fA-F]{1,16}").matches(args.getString("addr")))
            when (op) {
                "maps" -> {
                    if (args.has("offset")) require(integer(args.get("offset"), 0, 1_000_000))
                    if (args.has("limit")) require(integer(args.get("limit"), 1, 10_000))
                    if (args.has("path")) { val p = args.getString("path"); require(p.length in 1..512 && !p.contains('\u0000')) }
                    if (args.has("perm")) { val p = args.getString("perm"); require(p.length in 1..8 && !p.contains('\u0000')) }
                }
                "read" -> { require(args.has("addr") && integer(args.get("size"), 1, 256 * 1024)); if (args.has("via")) require(args.getString("via") in setOf("auto", "proc", "direct")) }
                "list_dir", "read_file" -> { val path = args.getString("path"); require(path.length in 1..2047 && !path.contains('\u0000')) }
            }
        } catch (error: DeviceFault) { throw error }
        catch (_: Exception) { throw DeviceFault("INVALID_ARGUMENT", "explicit bounded Agent target/op/args required; nothing dispatched") }
    }

    fun target(target: JSONObject) = validate("agent.request.read", JSONObject().put("target", target).put("op", "ping").put("args", JSONObject()))

    private fun control(method: String, params: JSONObject) {
        val required = when (method) {
            "agent.controller.status" -> setOf("target")
            "agent.operations.get" -> setOf("target", "operationId")
            "agent.controller.claim" -> setOf("target", "leaseMs", "expectedControllerVersion")
            "agent.controller.renew" -> setOf("target", "handle", "leaseMs", "expectedRenewalVersion")
            "agent.controller.release" -> setOf("target", "handle", "expectedControllerVersion", "cleanup")
            "agent.controller.recover" -> setOf("target", "observedControllerVersion", "observedResourceVersion", "acknowledge", "disposition", "leaseMs")
            else -> setOf("target", "handle", "op", "args")
        }
        require(params.keys().asSequence().toSet() == required)
        target(params.getJSONObject("target"))
        if (params.has("handle")) AgentControl.handle(params.get("handle"))
        if (params.has("leaseMs")) AgentControl.lease(params.get("leaseMs"))
        for (key in listOf("expectedControllerVersion", "observedControllerVersion", "observedResourceVersion", "expectedRenewalVersion")) if (params.has(key)) AgentControl.sequence(params.get(key))
        if (params.has("cleanup")) require(params.getString("cleanup") == "owned-only")
        if (params.has("acknowledge")) require(params.get("acknowledge") == true && params.getString("disposition") in setOf("retain", "cleanup"))
        if (params.has("operationId")) require(Regex("[A-Za-z0-9_-]{1,128}").matches(params.getString("operationId")))
        if (params.has("op")) {
            val op = params.getString("op"); require(Regex("[a-z][a-z0-9_]{0,63}").matches(op) && !op.startsWith("controller_"))
            val args = params.getJSONObject("args")
            val reserved = setOf("t", "id", "op", "target", "principalId", "controllerId", "epoch", "leaseToken", "operationId", "operationSeq", "intentFingerprint", "command", "expectedControllerVersion", "expectedResourceVersion", "leaseMs")
            require(args.keys().asSequence().none { it in reserved })
            val maxBytes = if (op == "script_eval") 144 * 1024 else 60 * 1024
            require(params.toString().toByteArray(Charsets.UTF_8).size <= maxBytes)
        }
    }
}
