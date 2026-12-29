package com.adh.daemon.device

import com.adh.core.AgentControl
import com.adh.core.AgentRuntime
import com.adh.core.DeviceRpc
import org.json.JSONObject
import java.math.BigInteger
import java.security.SecureRandom

internal class PreparedAgentWrite(val evidence: JSONObject, val dispatch: () -> JSONObject)

/** Server-owned opaque handles. Raw Runtime tokens never leave this in-memory broker. */
internal class AgentControllers private constructor(
    private val callWithBudget: (JSONObject, String, JSONObject, DevicePrincipal, Boolean, Int) -> JSONObject,
    private val now: () -> Long,
) {
    constructor(call: (JSONObject, String, JSONObject, DevicePrincipal, Boolean) -> JSONObject, now: () -> Long) :
        this({ target, op, fields, principal, effect, _ -> call(target, op, fields, principal, effect) }, now)
    constructor(call: (JSONObject, String, JSONObject, DevicePrincipal, Boolean) -> JSONObject) : this(call, System::nanoTime)
    companion object {
        fun withBudget(
            call: (JSONObject, String, JSONObject, DevicePrincipal, Boolean, Int) -> JSONObject,
            now: () -> Long = System::nanoTime,
        ): AgentControllers = AgentControllers(call, now)
    }
    private fun call(target: JSONObject, op: String, fields: JSONObject, principal: DevicePrincipal, effect: Boolean, budgetMs: Int = AgentRuntime.REQUEST_BUDGET_MS): JSONObject =
        callWithBudget(target, op, fields, principal, effect, budgetMs)
    private data class Lease(val handle: String, val owner: String, val target: String, val id: String, val epoch: String, val token: String, val principal: DevicePrincipal, @Volatile var expiresAt: Long,
        var operationSeq: BigInteger = BigInteger.ZERO, var renewalSeq: BigInteger = BigInteger.ZERO, var renewal: Renewal? = null)
    private data class Renewal(val id: String, val fingerprint: String, var result: JSONObject? = null, var rejection: DeviceFault? = null)
    private val leases = java.util.concurrent.ConcurrentHashMap<String, Lease>()
    private fun expired() { leases.entries.removeAll { it.value.expiresAt <= now() } }
    private fun sameProcess(left: String, right: JSONObject): Boolean {
        val old = JSONObject(left)
        return listOf("deviceId", "bootId", "package", "process", "uid").all { old.opt(it) == right.opt(it) }
    }
    private fun capacity(t: JSONObject) {
        expired()
        // A successful transition replaces this process's old authority; a failed
        // transition must not retire any still-valid handle.
        if (leases.size >= 128 && leases.values.none { sameProcess(it.target, t) }) throw DeviceFault("CONTROLLER_LIMIT", "bounded active controller handle table is full")
    }
    private val random = SecureRandom()
    private data class Delegation(val lease: Lease, val target: JSONObject, val source: String)
    private val dataTickets = DeviceDataTickets<Delegation>()
    internal class BulkProof(val fields: JSONObject, val finish: (Int) -> Unit)
    private fun owner(principal: DevicePrincipal) = DeviceRpc.sha256((principal.id + "\u0000" + principal.sessionId).toByteArray(Charsets.UTF_8))
    private fun target(params: JSONObject) = params.getJSONObject("target")
    private fun lease(params: JSONObject, principal: DevicePrincipal): Lease {
        expired()
        val value = leases[AgentControl.handle(params.get("handle"))] ?: throw DeviceFault("CONTROLLER_HANDLE_INVALID", "controller handle is unavailable; inspect and recover explicitly")
        if (value.owner != owner(principal) || value.target != DeviceRpc.canonical(target(params))) throw DeviceFault("PERMISSION_DENIED", "controller handle belongs to another authenticated session or target")
        return value
    }
    private fun fields(principal: DevicePrincipal) = JSONObject().put("principalId", owner(principal))
    private fun proof(value: Lease, principal: DevicePrincipal) = fields(principal).put("controllerId", value.id).put("epoch", value.epoch).put("leaseToken", value.token)
    private fun next(value: BigInteger): BigInteger = value.add(BigInteger.ONE).also { AgentControl.sequence(it.toString()) }
    private fun checked(reply: JSONObject): JSONObject {
        if (!reply.getBoolean("ok")) {
            val code = reply.optString("error").takeIf { Regex("[A-Z][A-Z0-9_]{0,63}").matches(it) } ?: "AGENT_REJECTED"
            throw DeviceFault(code, "Runtime controller rejected the request ($code)", reply.optBoolean("uncertain"))
        }
        return reply
    }
    private fun safe(reply: JSONObject): JSONObject = JSONObject(reply.toString()).apply {
        optJSONObject("controller")?.remove("leaseToken")
        remove("leaseToken")
    }

    fun read(method: String, params: JSONObject, principal: DevicePrincipal): JSONObject {
        principal.authorize(method)
        val t = target(params)
        if (method == "agent.controller.status") {
            val reply = checked(call(t, "controller_status", fields(principal), principal, false))
            val public = safe(reply)
            // Status is a version-discovery API, not permission to read another owner's
            // resources or operation results. A manage caller may inspect explicitly via
            // the Device operation evidence path.
            public.optJSONObject("controller")?.apply { remove("principalId"); remove("resources"); remove("residuals") }
            return JSONObject().put("target", JSONObject(t.toString())).put("response", public)
        }
        if (method != "agent.request.controlledRead") throw DeviceFault("UNSUPPORTED_METHOD", "use the original Device operation id to query execution")
        val value = lease(params, principal)
        val command = JSONObject().put("op", params.getString("op")).put("args", params.getJSONObject("args"))
        // No effect metadata: the Runtime's authoritative pure-operation table MUST
        // reject a disguised write before dispatch. No persistent ledger row per poll.
        val reply = checked(call(t, "controller_dispatch", proof(value, principal).put("command", command), principal, false))
        return JSONObject().put("target", JSONObject(t.toString())).put("response", safe(reply)).put("readOnly", true)
    }

    fun prepare(method: String, params: JSONObject, principal: DevicePrincipal, operationId: String, budgetMs: Int = AgentRuntime.REQUEST_BUDGET_MS): PreparedAgentWrite {
        principal.authorize(method)
        val t = target(params)
        val command: JSONObject
        val runtimeOp: String
        var selected: Lease? = null
        when (method) {
            "agent.controller.claim" -> {
                capacity(t)
                runtimeOp = "controller_acquire"
                command = fields(principal).put("leaseMs", params.getInt("leaseMs")).put("expectedControllerVersion", params.getString("expectedControllerVersion")).put("operationId", operationId)
            }
            "agent.controller.recover" -> {
                principal.authorize("operations.resolve")
                capacity(t)
                val observed = checked(call(t, "controller_status", fields(principal), principal, false)).getJSONObject("controller")
                val resourceVersion = observed.opt("resourceVersion")
                try { AgentControl.sequence(resourceVersion) } catch (_: Exception) {
                    throw DeviceFault("UNSUPPORTED_AGENT_OPERATION", "Runtime resource-version CAS is not negotiated; recovery is unavailable, never assume zero")
                }
                if (params.getString("observedResourceVersion") != resourceVersion) throw DeviceFault("STALE_RESOURCE_VERSION", "Runtime resources changed; observe again without replay")
                runtimeOp = "controller_recover"
                command = fields(principal).put("expectedControllerVersion", params.getString("observedControllerVersion")).put("acknowledge", true)
                    .put("expectedResourceVersion", params.getString("observedResourceVersion"))
                    .put("disposition", params.getString("disposition")).put("leaseMs", params.getInt("leaseMs")).put("operationId", operationId)
            }
            "agent.controller.release" -> {
                selected = lease(params, principal); runtimeOp = "controller_revoke"
                command = proof(selected, principal).put("expectedControllerVersion", params.getString("expectedControllerVersion")).put("cleanup", "owned-only").put("operationId", operationId)
            }
            "agent.request.write" -> {
                selected = lease(params, principal); runtimeOp = "controller_dispatch"
                val business = JSONObject().put("op", params.getString("op")).put("args", params.getJSONObject("args"))
                selected.operationSeq = next(selected.operationSeq)
                command = proof(selected, principal).put("operationId", operationId).put("operationSeq", selected.operationSeq.toString())
                    .put("intentFingerprint", DeviceRpc.sha256(business.toString().toByteArray(Charsets.UTF_8))).put("command", business)
            }
            else -> throw DeviceFault("UNSUPPORTED_METHOD", "not a controller effect method")
        }
        val evidence = JSONObject().put("runtimeOp", runtimeOp).put("target", JSONObject(t.toString())).put("principalId", owner(principal))
        for (key in listOf("controllerId", "epoch", "operationId", "operationSeq", "intentFingerprint", "expectedControllerVersion", "expectedResourceVersion", "disposition")) if (command.has(key)) evidence.put(key, command.get(key))
        val active = selected
        val effectiveBudgetMs = budgetMs.coerceIn(1, AgentRuntime.MAX_REQUEST_BUDGET_MS)
        return PreparedAgentWrite(evidence) {
            val raw = checked(call(t, runtimeOp, command, principal, true, effectiveBudgetMs))
            val clean = safe(raw)
            if (method == "agent.controller.claim" || method == "agent.controller.recover") {
                val controller = raw.getJSONObject("controller")
                val token = AgentControl.handle(controller.get("leaseToken"))
                val id = controller.getString("controllerId"); require(id.length in 1..128)
                val epoch = AgentControl.sequence(controller.get("epoch"))
                AgentControl.sequence(controller.get("controllerVersion"))
                val handle = ByteArray(32).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
                synchronized(this) {
                    expired()
                    leases.entries.removeAll { sameProcess(it.value.target, t) }
                    leases[handle] = Lease(handle, owner(principal), DeviceRpc.canonical(t), id, epoch, token, principal,
                        now() + minOf(params.getLong("leaseMs"), controller.optLong("expiresInMs", params.getLong("leaseMs"))).coerceAtLeast(0) * 1_000_000L)
                }
                clean.getJSONObject("controller").put("handle", handle).put("renewalVersion", "0")
            } else if (method == "agent.controller.release") {
                synchronized(this) { leases.remove(active!!.handle) }
            } else {
                val effect = raw.getJSONObject("operation")
                if (effect.getString("operationId") != operationId || effect.getString("operationSeq") != command.getString("operationSeq") ||
                    effect.getString("intentFingerprint") != command.getString("intentFingerprint") || effect.getString("epoch") != active!!.epoch)
                    throw DeviceFault("AGENT_INVALID_REPLY", "Runtime operation acknowledgement does not match the reserved intent", true)
                if (effect.getString("state") in setOf("running", "unknown")) throw DeviceFault("UNKNOWN_EXECUTION", "Runtime effect is not settled", true)
                clean.put("ok", effect.optJSONObject("response")?.optBoolean("ok", false) == true)
            }
            JSONObject().put("target", JSONObject(t.toString())).put("response", clean).put("ok", clean.optBoolean("ok", true))
        }
    }

    /** Independent per-controller CAS. Duplicates do not extend a lease a second time. */
    fun renew(params: JSONObject, principal: DevicePrincipal, operationId: String): JSONObject {
        principal.authorize("agent.controller.renew")
        val value = lease(params, principal)
        return synchronized(value) {
        val fingerprint = DeviceRpc.sha256(DeviceRpc.canonical(params).toByteArray(Charsets.UTF_8))
        value.renewal?.takeIf { it.id == operationId }?.let {
            if (it.fingerprint != fingerprint) throw DeviceFault("IDEMPOTENCY_CONFLICT", "renewal id identifies another intent")
            it.rejection?.let { error -> throw DeviceFault(error.code, error.message, false) }
            return it.result?.let { result -> JSONObject(result.toString()) } ?: throw DeviceFault("UNKNOWN_EXECUTION", "renewal acknowledgement is unknown; not replayed", true)
        }
        if (params.getString("expectedRenewalVersion") != value.renewalSeq.toString()) throw DeviceFault("STALE_RENEWAL", "renewal CAS version differs; observe, do not replay")
        val previousSeq = value.renewalSeq
        val nextSeq = next(previousSeq)
        val pending = Renewal(operationId, fingerprint); value.renewal = pending
        value.renewalSeq = nextSeq
        val command = proof(value, principal).put("leaseMs", params.getInt("leaseMs")).put("operationId", operationId).put("operationSeq", nextSeq.toString())
        val raw = try {
            checked(call(target(params), "controller_renew", command, principal, true))
        } catch (error: DeviceFault) {
            if (!error.uncertain) {
                // Definite Agent rejection: restore the CAS version so a fresh attempt can
                // proceed, and record this operationId's definite outcome.
                value.renewalSeq = previousSeq
                pending.rejection = error
            }
            throw error
        } catch (_: Exception) {
            throw DeviceFault("UNKNOWN_EXECUTION", "renewal acknowledgement is unconfirmed; not replayed", true)
        }
        val clean = safe(raw)
        value.expiresAt = now() + minOf(params.getLong("leaseMs"), raw.getJSONObject("controller").optLong("expiresInMs", params.getLong("leaseMs"))).coerceAtLeast(0) * 1_000_000L
        clean.getJSONObject("controller").put("renewalVersion", nextSeq.toString())
        return JSONObject().put("target", JSONObject(target(params).toString())).put("response", clean).put("ok", true).also { pending.result = JSONObject(it.toString()) }
        }
    }

    fun operation(params: JSONObject, principal: DevicePrincipal, record: JSONObject): JSONObject {
        val evidence = record.optJSONObject("runtime") ?: throw DeviceFault("OPERATION_NOT_FOUND", "original Device operation has no Runtime effect proof")
        if (!evidence.has("operationSeq") || !evidence.has("epoch")) throw DeviceFault("UNSUPPORTED_METHOD", "this controller transition has no business effect sequence; inspect controller status and Device evidence")
        if (DeviceRpc.canonical(evidence.getJSONObject("target")) != DeviceRpc.canonical(target(params))) throw DeviceFault("TARGET_CHANGED", "operation belongs to another Runtime generation")
        val query = JSONObject().put("principalId", evidence.getString("principalId")).put("operationId", record.getString("operationId"))
        for (key in listOf("epoch", "operationSeq")) query.put(key, evidence.getString(key))
        val reply = checked(call(target(params), "operation_get", query, principal, false))
        return JSONObject().put("target", JSONObject(target(params).toString())).put("operationId", record.getString("operationId"))
            .put("originalState", record.getString("state")).put("response", safe(reply)).put("replayed", false).put("deviceStateUnchanged", true)
    }

    @Synchronized fun disconnected(principal: DevicePrincipal) {
        // Forget secrets/handles only. A closed stream does not undo Runtime effects,
        // revoke another owner, or resolve an unknown durable operation.
        leases.entries.removeAll { it.value.owner == owner(principal) }
        dataTickets.disconnected(principal)
    }

    fun requireOwner(params: JSONObject, principal: DevicePrincipal): String {
        val value = lease(params, principal)
        val controller = checked(call(target(params), "controller_status", fields(principal), principal, false)).getJSONObject("controller")
        if (controller.optString("controllerId") != value.id || controller.optString("epoch") != value.epoch || controller.optLong("expiresInMs", 0) <= 0)
            throw DeviceFault("STALE_CONTROLLER", "controller generation or lease no longer owns this target")
        return "${value.id}:${value.epoch}"
    }

    private fun dataSource(params: JSONObject): String {
        val source = params.getString("source")
        return DeviceRpc.canonical(JSONObject().put("target", target(params)).put("source", source).put("id", params.getString(if (source == "file") "transferId" else "traceId")))
    }
    fun authorizeData(params: JSONObject, principal: DevicePrincipal): JSONObject {
        principal.authorize("agent.bulk.authorize"); principal.authorize("agent.request.write")
        requireOwner(params, principal)
        val value = lease(params, principal)
        return dataTickets.issue(principal, dataSource(params), Delegation(value, JSONObject(target(params).toString()), dataSource(params)))
            .put("target", JSONObject(target(params).toString()))
    }
    fun bulkProof(params: JSONObject, principal: DevicePrincipal): BulkProof {
        principal.authorize("agent.bulk.read")
        val source = dataSource(params)
        val access = dataTickets.acquire(params.getString("dataTicket"), principal, source)
        val delegation = access.value; val value = delegation.lease
        fun check() {
            if (leases[value.handle] !== value) throw DeviceFault("DATA_TICKET_INVALID", "base controller session is no longer present")
            value.principal.authorize("agent.bulk.authorize"); value.principal.authorize("agent.request.write"); principal.authorize("agent.bulk.read")
            requireOwner(JSONObject().put("target", delegation.target).put("handle", value.handle), value.principal)
        }
        check()
        return BulkProof(proof(value, value.principal)) { bytes -> check(); dataTickets.consume(access, principal, source, bytes) }
    }
}
