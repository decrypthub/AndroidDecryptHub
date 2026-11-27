package com.adh.daemon.device

import com.adh.core.AgentFrame
import com.adh.core.AgentEvents
import com.adh.core.AgentRuntime
import com.adh.core.ScopeJson
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

internal interface AgentConnection : AutoCloseable {
    val hello: JSONObject
    fun request(command: JSONObject): JSONObject
}

internal fun interface AgentConnector {
    /** Implementations must verify kernel socket peer PID/UID and bound I/O before returning. */
    fun connect(process: JSONObject, timeoutMs: Int): AgentConnection
}

internal fun interface AgentPackageVerifier {
    /** Installed package UID attribution, independent of a process-controlled cmdline. */
    fun verify(packageName: String, uid: Int)
}

/** Caller-independent device capability implementation. No Host socket, ADB, analysis or POP. */
internal class AgentCapabilities(
    private val operations: DeviceOperations,
    private val scopes: ScopeDocuments,
    private val processes: ProcessCatalog,
    private val connector: AgentConnector,
    private val packages: AgentPackageVerifier,
) {
    val methods = setOf("agent.routes", "agent.request.read", "agent.events.read")
    init { operations.agents = this }

    fun execute(method: String, params: JSONObject): JSONObject {
        AgentRequests.validate(method, params)
        return when (method) {
            "agent.routes" -> routes(params.getString("package"))
            "agent.request.read" -> request(params)
            "agent.events.read" -> request(params, events = true)
            else -> throw DeviceFault("UNSUPPORTED_METHOD", "Agent write capability requires controller ownership and is not implemented")
        }
    }

    private fun scope(pkg: String) {
        if (!ScopeJson.decode(scopes.raw()).contains(pkg)) throw DeviceFault("TARGET_DENIED", "Agent package is not in the current injection allowlist")
    }

    private fun metadata(): JSONObject = JSONObject().put("protocol", AgentRuntime.PROTOCOL).put("readOnly", true).put("writeSupported", false)
        .put("unsupportedMethod", "agent.request.write").put("unsupportedReason", "controller lease is not implemented; writes and destructive POP queues are unavailable; events use a bounded stateless mirror")
        .put("maxRoutes", AgentRuntime.MAX_ROUTES).put("maxRequestBytes", AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES)

    private fun verifyProcess(target: JSONObject): JSONObject {
        if (target.getString("deviceId") != operations.identity.deviceId || target.getString("bootId") != operations.identity.bootId)
            throw DeviceFault("TARGET_CHANGED", "Agent device or boot identity differs")
        scope(target.getString("package"))
        val actual = processes.identity(target.getInt("pid"))
        for (key in listOf("package", "process", "pid", "uid", "starttimeTicks")) if (actual.get(key).toString() != target.get(key).toString())
            throw DeviceFault("TARGET_CHANGED", "Agent process generation differs")
        packages.verify(target.getString("package"), actual.getInt("uid"))
        return actual
    }

    private fun hello(connection: AgentConnection, actual: JSONObject, expectedInstance: String? = null): JSONObject {
        val hello = connection.hello
        if (hello.optString("t") != "runtimeHello" || hello.optString("protocol") != AgentRuntime.PROTOCOL)
            throw DeviceFault("UNSUPPORTED_AGENT_PROTOCOL", "Agent local runtime protocol not negotiated")
        if (listOf("package", "process", "starttimeTicks", "agentInstanceId").any { hello.opt(it) !is String } ||
            listOf("pid", "uid").any { hello.opt(it) !is Int && hello.opt(it) !is Long })
            throw DeviceFault("UNSUPPORTED_AGENT_PROTOCOL", "Agent hello identity types are invalid")
        for (key in listOf("package", "process", "pid", "uid", "starttimeTicks")) if (!hello.has(key) || hello.get(key).toString() != actual.get(key).toString())
            throw DeviceFault("TARGET_CHANGED", "Agent hello does not prove the selected process")
        val instance = hello.optString("agentInstanceId")
        if (!Regex("[a-f0-9]{32}").matches(instance) || expectedInstance != null && instance != expectedInstance)
            throw DeviceFault("TARGET_CHANGED", "Agent runtime instance differs")
        val readOps = hello.optJSONArray("readOps") ?: throw DeviceFault("UNSUPPORTED_AGENT_PROTOCOL", "Agent did not advertise read capabilities")
        if (readOps.length() > 64 || (0 until readOps.length()).any { readOps.opt(it) !is String })
            throw DeviceFault("UNSUPPORTED_AGENT_PROTOCOL", "invalid Agent capability manifest")
        val limits = hello.optJSONObject("limits") ?: throw DeviceFault("UNSUPPORTED_AGENT_PROTOCOL", "Agent did not advertise frame limits")
        if (listOf("maxRequestBytes", "maxResponseBytes").any { limits.opt(it) !is Int && limits.opt(it) !is Long } ||
            limits.optLong("maxRequestBytes") !in 1..AgentFrame.MAX_REQUEST_BYTES.toLong() || limits.optLong("maxResponseBytes") !in 1..AgentFrame.MAX_RESPONSE_BYTES.toLong())
            throw DeviceFault("UNSUPPORTED_AGENT_PROTOCOL", "Agent frame limits are incompatible")
        val allowed = (0 until readOps.length()).map { readOps.getString(it) }.toSet().intersect(AgentRuntime.READ_OPS)
        val route = JSONObject().put("target", JSONObject(actual.toString()).put("deviceId", operations.identity.deviceId).put("bootId", operations.identity.bootId).put("agentInstanceId", instance))
            .put("protocol", AgentRuntime.PROTOCOL).put("readOps", JSONArray(allowed.sorted())).put("limits", JSONObject(limits.toString())).put("writeSupported", false)
        hello.optJSONObject("events")?.takeIf { AgentEvents.negotiated(it) }?.let { route.put("events", JSONObject(it.toString())) }
        return route
    }

    private fun routes(pkg: String): JSONObject {
        scope(pkg)
        val snapshot = processes.list(pkg, 0, AgentRuntime.MAX_ROUTES)
        val routes = JSONArray(); val unavailable = JSONArray()
        val rows = snapshot.getJSONArray("processes")
        val deadline = System.nanoTime() + 3_000_000_000L
        for (n in 0 until rows.length()) {
            val row = rows.getJSONObject(n)
            if (System.nanoTime() >= deadline) { unavailable.put(JSONObject().put("pid", row.getInt("pid")).put("code", "DEADLINE_EXCEEDED")); continue }
            try {
                scope(pkg)
                val actual = processes.identity(row.getInt("pid"))
                for (key in listOf("package", "process", "pid", "uid", "starttimeTicks")) if (actual.get(key).toString() != row.get(key).toString()) throw DeviceFault("TARGET_CHANGED", "process changed during route discovery")
                packages.verify(pkg, actual.getInt("uid"))
                connector.connect(actual, 250).use { connection ->
                    val route = hello(connection, actual)
                    verifyProcess(route.getJSONObject("target"))
                    routes.put(route)
                }
            } catch (error: DeviceFault) { unavailable.put(JSONObject().put("pid", row.getInt("pid")).put("code", error.code)) }
            catch (_: Exception) { unavailable.put(JSONObject().put("pid", row.getInt("pid")).put("code", "AGENT_UNAVAILABLE")) }
        }
        return metadata().put("routes", routes).put("unavailable", unavailable).put("package", pkg)
            .put("complete", snapshot.getBoolean("complete") && snapshot.getInt("total") <= AgentRuntime.MAX_ROUTES && unavailable.length() == 0)
            .put("totalProcesses", snapshot.getInt("total"))
    }

    private fun request(params: JSONObject, events: Boolean = false): JSONObject {
        val target = params.getJSONObject("target"); val op = if (events) AgentEvents.OP else params.getString("op")
        val actual = verifyProcess(target)
        try {
            connector.connect(actual, AgentRuntime.REQUEST_BUDGET_MS).use { connection ->
                val route = hello(connection, actual, target.getString("agentInstanceId"))
                if (events) {
                    if (!route.has("events")) throw DeviceFault("UNSUPPORTED_AGENT_OPERATION", "Agent does not negotiate the stateless events extension")
                } else {
                    val advertised = route.getJSONArray("readOps")
                    if ((0 until advertised.length()).none { advertised.getString(it) == op }) throw DeviceFault("UNSUPPORTED_AGENT_OPERATION", "Agent does not advertise this read capability")
                }
                verifyProcess(target) // after authenticated connection, immediately before command send
                val id = UUID.randomUUID().toString()
                val command = JSONObject().put("t", "cmd").put("id", id).put("op", op)
                val args = if (events) JSONObject().put("afterSeq", params.getString("afterSeq")).put("limit", params.getInt("limit")) else params.getJSONObject("args")
                for (key in args.keys()) command.put(key, args.get(key))
                command.put("target", JSONObject(target.toString()).apply { remove("deviceId"); remove("bootId") })
                val reply = connection.request(command)
                if (reply.optString("t") != "cmdResult" || reply.optString("id") != id || reply.optString("op") != op || reply.opt("ok") !is Boolean)
                    throw DeviceFault("AGENT_INVALID_REPLY", "Agent reply does not match the dispatched read")
                if (events) AgentEventReplies.validate(reply, params.getString("afterSeq"), params.getInt("limit"))
                verifyProcess(target) // never attribute a reply to a reused PID or revoked scope
                val result = JSONObject().put("target", JSONObject(target.toString())).put("protocol", AgentRuntime.PROTOCOL)
                    .put("response", reply).put("readOnly", true).put("writeSupported", false)
                if (events) {
                    result.put("ok", reply.getBoolean("ok"))
                    if (!reply.getBoolean("ok")) {
                        val code = (reply.opt("error") as? String)?.takeIf { Regex("[A-Z][A-Z0-9_]{0,63}").matches(it) } ?: "AGENT_REJECTED"
                        result.put("code", code).put("error", "Agent event read rejected ($code)")
                    }
                }
                return result
            }
        } catch (error: DeviceFault) { throw error }
        catch (_: java.net.SocketTimeoutException) { throw DeviceFault("AGENT_TIMEOUT", "Agent read exceeded budget; no retry or fallback") }
        catch (_: Exception) { throw DeviceFault("AGENT_UNAVAILABLE", "Agent read could not be confirmed; no retry or fallback") }
    }
}
