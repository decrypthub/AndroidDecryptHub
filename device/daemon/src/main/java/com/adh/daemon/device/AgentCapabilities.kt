package com.adh.daemon.device

import com.adh.core.AgentFrame
import com.adh.core.AgentCaptureSnapshot
import com.adh.core.AgentEvents
import com.adh.core.AgentRuntime
import com.adh.core.AgentControl
import com.adh.core.AgentBulk
import com.adh.core.DeviceRpc
import com.adh.core.ScopeJson
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

internal interface AgentConnection : AutoCloseable {
    val hello: JSONObject
    fun request(command: JSONObject): JSONObject
    /** Protocol validation failed outside the transport: never return this socket to a pool. */
    fun invalidate() {}
}

internal inline fun <T> AgentConnection.checkedUse(block: (AgentConnection) -> T): T =
    try { block(this) } catch (error: Throwable) { invalidate(); throw error } finally { close() }

internal fun interface AgentConnector {
    /** Implementations must verify kernel socket peer PID/UID and bound I/O before returning. */
    fun connect(process: JSONObject, timeoutMs: Int): AgentConnection
    fun connectBulk(process: JSONObject, timeoutMs: Int): AgentConnection = throw DeviceFault("UNSUPPORTED_METHOD", "independent Agent bulk connector is unavailable")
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
    val methods = setOf("agent.routes", "agent.request.read", "agent.events.read", AgentCaptureSnapshot.METHOD) + AgentControl.METHODS + AgentBulk.READ_METHODS
    private val controllers = AgentControllers.withBudget(::controllerRequest)
    private val bulkSlots = java.util.concurrent.Semaphore(2)
    init { operations.agents = this }

    fun execute(method: String, params: JSONObject, principal: DevicePrincipal? = null): JSONObject {
        AgentRequests.validate(method, params)
        return when (method) {
            "agent.routes" -> routes(params.getString("package"))
            AgentCaptureSnapshot.METHOD -> captureSnapshot(params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated observation context required"))
            "agent.request.read" -> request(params)
            "agent.events.read" -> request(params, events = true)
            "agent.bulk.authorize" -> controllers.authorizeData(params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated base controller context required"))
            in AgentBulk.DATA_METHODS -> bulkRead(method, params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated bulk context required"))
            in AgentControl.READ_METHODS -> controllers.read(method, params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated controller context required"))
            else -> throw DeviceFault("UNSUPPORTED_METHOD", "Agent writes require the shared durable Device operation path")
        }
    }

    private fun scope(pkg: String) {
        if (!ScopeJson.decode(scopes.raw()).contains(pkg)) throw DeviceFault("TARGET_DENIED", "Agent package is not in the current injection allowlist")
    }

    private fun metadata(): JSONObject = JSONObject().put("protocol", AgentRuntime.PROTOCOL).put("readOnly", true).put("writeSupported", false)
        .put("controllerProtocol", AgentControl.PROTOCOL).put("unsupportedReason", "legacy Agents without a negotiated controller remain safe-read only; POP is not a new-consumer source")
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
        val route = JSONObject().put("target", JSONObject(actual.toString()).apply { remove("userId") }.put("deviceId", operations.identity.deviceId).put("bootId", operations.identity.bootId).put("agentInstanceId", instance))
            .put("protocol", AgentRuntime.PROTOCOL).put("readOps", JSONArray(allowed.sorted())).put("limits", JSONObject(limits.toString())).put("writeSupported", false)
        hello.optJSONObject("events")?.takeIf { AgentEvents.negotiated(it) }?.let { route.put("events", JSONObject(it.toString())) }
        hello.optJSONObject("controller")?.takeIf { AgentControl.manifest(it) }?.let { route.put("controller", JSONObject(it.toString())).put("writeSupported", true) }
        hello.optJSONObject("bulk")?.takeIf { it.optString("protocol") == AgentBulk.PROTOCOL }?.let { route.put("bulk", JSONObject(it.toString())) }
        (hello.opt("agentVer") as? String)?.takeIf { it.length in 1..128 }?.let { route.put("agentVer", it) }
        (hello.opt("agentAbi") as? String)?.takeIf { Regex("[A-Za-z0-9_-]{1,64}").matches(it) }?.let { route.put("agentAbi", it) }
        (hello.opt("legacyTcp") as? Boolean)?.let { route.put("legacyTcp", it) }
        return route
    }

    private fun bulkRead(method: String, params: JSONObject, principal: DevicePrincipal): JSONObject {
        val dataRead = method == "agent.bulk.read"
        val source = if (dataRead) params.getString("source") else "events"
        val memory = source == "memory"
        val op = if (dataRead) "bulk_read" else "events_read"
        val target = params.getJSONObject("target"); val actual = verifyProcess(target)
        principal.authorize(method)
        val delegated = if (dataRead && !memory) controllers.bulkProof(params, principal) else null
        if (!bulkSlots.tryAcquire()) throw DeviceFault("BULK_BUSY", "bounded bulk workers are busy; control capacity remains available")
        try {
            connector.connectBulk(actual, AgentRuntime.REQUEST_BUDGET_MS).checkedUse { connection ->
                val hello = connection.hello
                if (hello.optString("protocol") != AgentBulk.PROTOCOL || hello.optString("t") !in setOf("bulkHello", "runtimeHello")) throw DeviceFault("UNSUPPORTED_AGENT_PROTOCOL", "independent bulk hello is not negotiated")
                if (listOf("package", "process", "starttimeTicks", "agentInstanceId").any { hello.opt(it) !is String } || listOf("pid", "uid").any { hello.opt(it) !is Int && hello.opt(it) !is Long }) throw DeviceFault("AGENT_INVALID_REPLY", "bulk identity field types differ")
                for (key in listOf("package", "process", "pid", "uid", "starttimeTicks", "agentInstanceId")) if (hello.opt(key)?.toString() != target.get(key).toString()) throw DeviceFault("TARGET_CHANGED", "bulk Agent generation differs")
                verifyProcess(target); principal.authorize(method)
                val id = UUID.randomUUID().toString()
                val command = JSONObject().put("t", "cmd").put("id", id).put("op", op)
                    .put("target", JSONObject(target.toString()).apply { remove("deviceId"); remove("bootId") })
                if (memory) command.put("source", "memory").put("addr", params.getString("addr")).put("size", params.getInt("size"))
                else if (dataRead) {
                    command.put("source", source).put("offset", params.getString("offset"))
                    if (source == "file") command.put("transferId", params.getString("transferId")).put("size", params.getInt("size"))
                    else {
                        command.put("traceId", params.getString("traceId")).put("limit", params.getInt("limit"))
                        if (params.has("format")) command.put("format", params.getString("format"))
                    }
                    for (key in delegated!!.fields.keys()) command.put(key, delegated.fields.get(key))
                }
                else command.put("afterSeq", params.getString("afterSeq")).put("limit", params.getInt("limit"))
                val reply = connection.request(command)
                // The raw Agent frame cap is enforced by readAgentReply. AOSP JSONStringer
                // escapes every '/', so a valid 64 KiB base64 body can nearly double here.
                if (reply.optString("t") != "cmdResult" || reply.optString("id") != id || reply.optString("op") != op || reply.opt("ok") !is Boolean)
                    throw DeviceFault("AGENT_INVALID_REPLY", "bulk page identity or byte cap differs")
                if (memory && reply.getBoolean("ok")) {
                    try {
                        val bytes = java.util.Base64.getDecoder().decode(reply.getString("b64"))
                        require(java.util.Base64.getEncoder().encodeToString(bytes) == reply.getString("b64") && bytes.size <= minOf(params.getInt("size"), AgentBulk.MAX_BYTES))
                        require(reply.getString("source") == "memory" && reply.getInt("read") == bytes.size && reply.opt("complete") is Boolean && reply.getBoolean("complete") == (bytes.size == params.getInt("size")))
                        require(reply.getString("consistency") == "live-nonatomic")
                    } catch (_: Exception) { throw DeviceFault("AGENT_INVALID_REPLY", "bulk memory byte count or completeness differs") }
                } else if (source == "file" && reply.getBoolean("ok")) validateFilePage(reply, params)
                else if (source == "trace" && reply.getBoolean("ok")) validateTracePage(reply, params)
                else if (!dataRead) AgentEventReplies.validate(reply, params.getString("afterSeq"), params.getInt("limit"))
                verifyProcess(target); principal.authorize(method)
                delegated?.finish?.invoke(if (source == "file" && reply.getBoolean("ok")) reply.getInt("read") else reply.toString().toByteArray(Charsets.UTF_8).size)
                return JSONObject().put("target", JSONObject(target.toString())).put("protocol", AgentBulk.PROTOCOL).put("response", reply).put("ok", reply.getBoolean("ok")).also {
                    // Reserve ample space for the Device response envelope and state revision.
                    if (it.toString().toByteArray(Charsets.UTF_8).size > DeviceRpc.MAX_FRAME - 4096) throw DeviceFault("AGENT_INVALID_REPLY", "bulk response exceeds Device framing budget")
                }
            }
        } catch (error: DeviceFault) { throw error }
        catch (_: Exception) { throw DeviceFault("AGENT_UNAVAILABLE", "bulk page unconfirmed; cursor not acknowledged and no fallback") }
        finally { bulkSlots.release() }
    }

    private fun validateFilePage(reply: JSONObject, params: JSONObject) {
        try {
            require(reply.getString("source") == "file" && reply.getString("transferId") == params.getString("transferId"))
            val offset = AgentEvents.sequence(reply.get("offset")); val next = AgentEvents.sequence(reply.get("nextOffset")); val total = AgentEvents.sequence(reply.get("totalBytes"))
            val body = java.util.Base64.getDecoder().decode(reply.getString("b64"))
            require(java.util.Base64.getEncoder().encodeToString(body) == reply.getString("b64") && body.size <= minOf(params.getInt("size"), AgentBulk.MAX_BYTES) && reply.getInt("read") == body.size)
            require(offset == AgentEvents.sequence(params.get("offset")) && next == offset + java.math.BigInteger.valueOf(body.size.toLong()) && next <= total)
            require(reply.opt("complete") is Boolean && reply.getBoolean("complete") == (java.math.BigInteger.valueOf(body.size.toLong()) == (total - offset).min(java.math.BigInteger.valueOf(params.getInt("size").toLong()))))
            require(reply.opt("eof") is Boolean && reply.getBoolean("eof") == (next == total) && reply.getString("consistency") == "fixed-inode-live-version-checked")
        } catch (_: Exception) { throw DeviceFault("AGENT_INVALID_REPLY", "fixed-file bulk page violates offset, byte or completeness proof") }
    }
    private fun validateTracePage(reply: JSONObject, params: JSONObject) {
        try {
            fun number(value: Any): java.math.BigInteger = if (value is String) AgentEvents.sequence(value) else {
                require(value is Int || value is Long); java.math.BigInteger.valueOf((value as Number).toLong()).also { require(it.signum() >= 0) }
            }
            require(reply.getString("source") == "trace" && number(reply.get("traceId")) == AgentEvents.sequence(params.get("traceId")))
            val offset = number(reply.get("offset")); val next = number(reply.get("nextOffset")); val total = number(reply.get("total"))
            require(offset == AgentEvents.sequence(params.get("offset")) && next <= total)
            if (params.optString("format") == "bin") {
                require(reply.getString("format") == "bin")
                val mode = reply.getString("mode")
                require(mode == "compact" || mode == "edge" || mode == "heatmap" || mode == "full")
                val recBytes = reply.getInt("recordBytes")
                require((mode == "compact" && recBytes == 8) || (mode == "edge" && recBytes == 24) || (mode == "heatmap" && recBytes == 40) || (mode == "full" && recBytes == 0))
                val cnt = next - offset
                require(cnt > java.math.BigInteger.ZERO && cnt <= java.math.BigInteger.valueOf(params.getInt("limit").toLong()))
                require(number(reply.get("count")) == cnt)
                val b64 = reply.getString("dataB64")
                val raw = java.util.Base64.getDecoder().decode(b64)
                require(java.util.Base64.getEncoder().encodeToString(raw) == b64)
                if (mode == "full") {
                    require(raw.size >= 8 && raw[0] == 'Q'.code.toByte() && raw[1] == 'F'.code.toByte() && raw[2] == 'L'.code.toByte() && raw[3] == '1'.code.toByte() && raw.size <= AgentBulk.MAX_BYTES)
                } else {
                    require(raw.size.toLong() == cnt.toLong() * recBytes.toLong() && raw.size <= AgentBulk.MAX_BYTES)
                }
                return
            }
            val rows = reply.getJSONArray("insns")
            require(rows.length() <= params.getInt("limit") && next == offset + java.math.BigInteger.valueOf(rows.length().toLong()))
            for (n in 0 until rows.length()) { val row = rows.getJSONObject(n); require(number(row.get("seq")) == offset + java.math.BigInteger.valueOf(n.toLong())); require(row.get("addr") is String && row.get("text") is String) }
            require(reply.toString().toByteArray(Charsets.UTF_8).size <= 33280)
        } catch (_: Exception) { throw DeviceFault("AGENT_INVALID_REPLY", "trace bulk page violates source, cursor or byte budget") }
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
                connector.connect(actual, 250).checkedUse { connection ->
                    val route = hello(connection, actual)
                    verifyProcess(route.getJSONObject("target"))
                    routes.put(route)
                }
            } catch (error: DeviceFault) { unavailable.put(JSONObject().put("pid", row.getInt("pid")).put("code", error.code)) }
            catch (_: Exception) { unavailable.put(JSONObject().put("pid", row.getInt("pid")).put("code", "AGENT_UNAVAILABLE")) }
        }
        val writable = (0 until routes.length()).any { routes.getJSONObject(it).optBoolean("writeSupported") }
        val processSnapshotComplete = snapshot.getBoolean("complete") && snapshot.getInt("total") <= AgentRuntime.MAX_ROUTES
        return metadata().put("routes", routes).put("unavailable", unavailable).put("package", pkg).put("writeSupported", writable).put("readOnly", !writable)
            .put("processSnapshotComplete", processSnapshotComplete)
            .put("complete", processSnapshotComplete && unavailable.length() == 0)
            .put("totalProcesses", snapshot.getInt("total"))
    }

    private fun captureSnapshot(params: JSONObject, principal: DevicePrincipal): JSONObject {
        val method = AgentCaptureSnapshot.METHOD
        val target = params.getJSONObject("target"); val actual = verifyProcess(target)
        principal.authorize(method)
        try {
            connector.connect(actual, AgentRuntime.REQUEST_BUDGET_MS).checkedUse { connection ->
                hello(connection, actual, target.getString("agentInstanceId"))
                if (connection.hello.optJSONObject("captureSnapshot")?.optString("protocol") != AgentCaptureSnapshot.PROTOCOL)
                    throw DeviceFault("UNSUPPORTED_AGENT_OPERATION", "dedicated capture snapshot is not advertised; no discovery/fallback")
                verifyProcess(target); principal.authorize(method)
                val id = UUID.randomUUID().toString()
                val reply = connection.request(JSONObject().put("t", "cmd").put("id", id).put("op", AgentCaptureSnapshot.OP)
                    .put("target", JSONObject(target.toString()).apply { remove("deviceId"); remove("bootId") }))
                if (reply.optString("t") != "cmdResult" || reply.optString("id") != id || reply.optString("op") != AgentCaptureSnapshot.OP || reply.opt("ok") !is Boolean || reply.toString().toByteArray(Charsets.UTF_8).size > 4096)
                    throw DeviceFault("AGENT_INVALID_REPLY", "capture snapshot reply identity or bound differs")
                if (reply.getBoolean("ok")) try { AgentCaptureSnapshot.validate(reply.getJSONObject("snapshot")) }
                catch (_: Exception) { throw DeviceFault("AGENT_INVALID_REPLY", "capture snapshot schema differs") }
                verifyProcess(target); principal.authorize(method)
                return JSONObject().put("target", JSONObject(target.toString())).put("protocol", AgentCaptureSnapshot.PROTOCOL).put("sampleAgeMs", (System.nanoTime() / 1_000_000L - reply.optJSONObject("snapshot").let { it?.optString("sampledAtUptimeMs")?.toLongOrNull() ?: System.nanoTime() / 1_000_000L }).coerceAtLeast(0)).put("response", reply)
            }
        } catch (error: DeviceFault) { throw error }
        catch (_: Exception) { throw DeviceFault("AGENT_UNAVAILABLE", "capture observation unavailable; no control, discovery or fallback") }
    }

    private fun request(params: JSONObject, events: Boolean = false): JSONObject {
        val target = params.getJSONObject("target"); val op = if (events) AgentEvents.OP else params.getString("op")
        val actual = verifyProcess(target)
        try {
            connector.connect(actual, AgentRuntime.REQUEST_BUDGET_MS).checkedUse { connection ->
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
        catch (error: com.adh.core.AgentFrameFault) { throw DeviceFault("AGENT_FRAME_TOO_LARGE", error.message ?: "Agent reply exceeded frame limit") }
        catch (_: java.net.SocketTimeoutException) { throw DeviceFault("AGENT_TIMEOUT", "Agent read exceeded budget; no retry or fallback") }
        catch (_: Exception) { throw DeviceFault("AGENT_UNAVAILABLE", "Agent read could not be confirmed; no retry or fallback") }
    }

    fun prepareWrite(method: String, params: JSONObject, principal: DevicePrincipal, operationId: String, budgetMs: Int = AgentRuntime.REQUEST_BUDGET_MS): PreparedAgentWrite {
        AgentRequests.validate(method, params)
        verifyProcess(params.getJSONObject("target"))
        if (method in setOf("agent.controller.release", "agent.controller.recover")) operations.rootWatch?.assertNoActive(params.getJSONObject("target"))
        return controllers.prepare(method, params, principal, operationId, budgetMs)
    }
    fun renew(params: JSONObject, principal: DevicePrincipal, operationId: String): JSONObject {
        AgentRequests.validate("agent.controller.renew", params)
        verifyProcess(params.getJSONObject("target"))
        return controllers.renew(params, principal, operationId)
    }
    fun operation(params: JSONObject, principal: DevicePrincipal, record: JSONObject): JSONObject {
        AgentRequests.validate("agent.operations.get", params)
        return controllers.operation(params, principal, record)
    }
    fun disconnected(principal: DevicePrincipal) = controllers.disconnected(principal)
    fun requireControllerOwner(params: JSONObject, principal: DevicePrincipal): String {
        AgentRequests.target(params.getJSONObject("target"))
        verifyProcess(params.getJSONObject("target"))
        return controllers.requireOwner(params, principal)
    }

    private fun controllerRequest(target: JSONObject, op: String, fields: JSONObject, principal: DevicePrincipal, effect: Boolean, budgetMs: Int = AgentRuntime.REQUEST_BUDGET_MS): JSONObject {
        val actual = verifyProcess(target)
        val permission = when (op) {
            "controller_acquire" -> "agent.controller.claim"
            "controller_recover" -> "agent.controller.recover"
            "controller_revoke" -> "agent.controller.release"
            "controller_renew" -> "agent.controller.renew"
            "controller_dispatch" -> if (effect) "agent.request.write" else "agent.request.controlledRead"
            "operation_get" -> "agent.operations.get"
            else -> "agent.controller.status"
        }
        val effectiveBudgetMs = budgetMs.coerceIn(1, AgentRuntime.MAX_REQUEST_BUDGET_MS)
        var sent = false
        try {
            connector.connect(actual, effectiveBudgetMs).checkedUse { connection ->
                val route = hello(connection, actual, target.getString("agentInstanceId"))
                if (!route.has("controller")) throw DeviceFault("UNSUPPORTED_AGENT_OPERATION", "Runtime controller protocol is not negotiated; no fallback")
                principal.authorize(permission)
                verifyProcess(target)
                val id = UUID.randomUUID().toString()
                val command = JSONObject(fields.toString()).put("t", "cmd").put("id", id).put("op", op)
                    .put("target", JSONObject(target.toString()).apply { remove("deviceId"); remove("bootId") })
                sent = true
                val reply = connection.request(command)
                if (reply.optString("t") != "cmdResult" || reply.optString("id") != id || reply.optString("op") != op || reply.opt("ok") !is Boolean)
                    throw DeviceFault("AGENT_INVALID_REPLY", "Runtime controller acknowledgement differs", effect)
                principal.authorize(permission)
                verifyProcess(target)
                return reply
            }
        } catch (error: DeviceFault) { if (effect && sent && !error.uncertain) throw DeviceFault(error.code, error.message, true); throw error }
        catch (_: Exception) { throw DeviceFault(if (effect && sent) "UNKNOWN_EXECUTION" else "AGENT_UNAVAILABLE", "Runtime reply unconfirmed; no reconnect, fallback or replay", effect && sent) }
    }
}
