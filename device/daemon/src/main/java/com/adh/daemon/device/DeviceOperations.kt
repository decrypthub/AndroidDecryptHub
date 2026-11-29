package com.adh.daemon.device

import com.adh.core.DeviceRpc
import com.adh.core.AgentControl
import org.json.JSONObject
import java.io.File
import java.util.UUID

internal class DeviceFault(val code: String, override val message: String, val uncertain: Boolean = false) : RuntimeException(message)
internal fun interface DeviceBackend {
    fun execute(method: String, params: JSONObject): JSONObject
    fun execute(method: String, params: JSONObject, principal: DevicePrincipal?): JSONObject = execute(method, params)
    fun validate(method: String, params: JSONObject) {} // no effects; reject invalid intent before reservation
}

/** Single writer shared by authenticated Binder and RPC; device coordination, never analysis. */
internal class DeviceOperations(val identity: DeviceIdentity, private val files: DeviceFiles, private val backend: DeviceBackend, private val allowedMethods: Set<String>? = null) {
    private val maxLedgerBytes = 8 * 1024 * 1024
    private val maxResultBytes = 32 * 1024
    // Final state, result wrapper, error and completion metadata must fit before dispatch.
    private val receiptReserveBytes = maxResultBytes + 4096
    private val stateFile = File(files.directory, "operations.json")
    private val lock = Any()
    private var state: JSONObject
    // Only publish a revision after the corresponding persistence call succeeds.
    // Neutral liveness and DATA metadata never inspect the mutable ledger JSON.
    @Volatile private var durableRevision = 0L
    private var storageUnavailable = false
    var network: DeviceNetwork? = null
    var hookCache: HookPlanCache? = null
    var agents: AgentCapabilities? = null
    var rootWatch: DeviceRootWatch? = null
    init {
        check(!stateFile.exists() || stateFile.length() <= maxLedgerBytes) { "device operation ledger exceeds limit" }
        state = if (stateFile.exists()) JSONObject(stateFile.readText()) else JSONObject().put("schemaVersion", 1).put("revision", 0L).put("operations", JSONObject())
        check(state.getInt("schemaVersion") == 1 && state.getLong("revision") >= 0)
        check(records().length() <= 1024)
        for (id in records().keys()) {
            val record = records().getJSONObject(id)
            if (record.getString("state") == "running") record.put("state", "unknown").put("code", "DAEMON_RESTARTED").put("uncertain", true)
        }
        save()
        durableRevision = state.getLong("revision")
    }
    private fun records() = state.getJSONObject("operations")
    private fun encoded(value: JSONObject): String { val text = value.toString(); if (text.toByteArray(Charsets.UTF_8).size > maxLedgerBytes) throw DeviceFault("LEDGER_FULL", "device operation ledger full; no automatic pruning"); return text }
    private fun save() { files.write(stateFile, encoded(state)) }
    fun revision(): Long = durableRevision
    fun capabilities(): JSONObject = JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("maxFrameBytes", DeviceRpc.MAX_FRAME).put("maxBudgetMs", DeviceRpc.MAX_BUDGET_MS)
        .put("methods", JSONObject().also { methods -> DeviceRpc.READ_METHODS.filter { available(it) }.forEach { methods.put(it, "read") }; DeviceRpc.WRITE_METHODS.filter { available(it) }.forEach { methods.put(it, "write") } })
        .put("transports", JSONObject().put("usb", true).put("lanTls", network != null))
        .put("unsupported", JSONObject().put("agent.events.history", "bounded source window, not unlimited history or POP/drain").put("fs.arbitrary", "only installed package authorized roots are available").put("root.helper", if (rootWatch?.enabled == true) "only the fixed SHA-pinned rootWatch collector is available" else "collector build SHA pin is not configured").put("shell", "no arbitrary remote root shell").put("reboot", "Manager-only").put("bulk.sources", "events/memory/file/trace require per-Runtime advertised bulk capabilities; undeclared sources are rejected without fallback"))
    private fun enabled(method: String) { if (allowedMethods != null && method !in allowedMethods) throw DeviceFault("UNSUPPORTED_METHOD", "method is not enabled in this device domain; nothing dispatched") }
    private fun available(method: String): Boolean {
        if (allowedMethods != null && method !in allowedMethods) return false
        if (method.startsWith("rootWatch.")) return rootWatch?.enabled == true
        return if (method.startsWith("agent.")) method in (agents?.methods ?: emptySet()) else if(method.startsWith("early.")||method.startsWith("hooks.migration."))hookCache!=null else method !in setOf("lan.status", "lan.configure", "pairings.list", "pairings.grant", "pairings.revoke") || network != null
    }
    private fun execute(method: String, params: JSONObject,sourceGrant:String?=null, principal: DevicePrincipal? = null): JSONObject = if (method.startsWith("agent.")) (agents ?: throw DeviceFault("UNSUPPORTED_METHOD", "Agent local routing is not configured")).execute(method, params, principal) else if (method.startsWith("rootWatch.")) (rootWatch ?: throw DeviceFault("UNSUPPORTED_METHOD", "fixed collector is not configured")).execute(method, params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated collector context required")) else if(method in(hookCache?.methods?:emptySet()))hookCache!!.execute(method,params,sourceGrant)else if (method in (network?.methods ?: emptySet())) network!!.execute(method, params) else backend.execute(method, params, principal)
    fun read(method: String, params: JSONObject = JSONObject(), authorize: () -> Unit = {}, principal: DevicePrincipal? = null): JSONObject {
        if (method == "device.state") {
            // A neutral heartbeat must not queue behind another stream's Agent
            // I/O or durable writer. Identity is immutable; revision is a scalar
            // last-durable snapshot, not a concurrent JSONObject traversal.
            principal?.authorize(method); authorize(); enabled(method)
            val result = identity.descriptor().put("stateRevision", revision())
            principal?.authorize(method); authorize()
            return result
        }
        // Stateless Agent reads and bulk metadata do not inspect the durable ledger.
        // Never hold its writer lock while connecting to a frozen target process:
        // Binder module/scope reads must remain usable while Agent I/O is pending.
        // Controller reads and agent.operations.get retain their serialized authority path.
        if (method == com.adh.core.AgentCaptureSnapshot.METHOD || method in setOf("agent.routes", "agent.request.read", "agent.events.read", "applications.icon", "applications.list", "applications.metadata", "device.metrics", "runtime.diagnostics", "files.list", "files.read", "rootWatch.status", "rootWatch.read") || method in com.adh.core.AgentBulk.DATA_METHODS) {
            principal?.authorize(method); authorize()
            enabled(method)
            val result = execute(method, params, principal = principal)
            principal?.authorize(method); authorize()
            return result.put("stateRevision", revision())
        }
        return synchronized(lock) {
            principal?.authorize(method); authorize()
            enabled(method)
            when (method) {
                "device.info" -> identity.descriptor().put("info", backend.execute(method, params)).put("stateRevision", revision())
                "device.capabilities" -> capabilities().put("stateRevision", revision())
                "operations.get" -> {
                    val id = params.getString("operationId")
                    val record = records().optJSONObject(id) ?: throw DeviceFault("OPERATION_NOT_FOUND", "no recorded device operation")
                    authorizeRecord(record, principal)
                    JSONObject(record.toString()).put("stateRevision", revision())
                }
                "operations.reconcile" -> {
                    val ids = params.getJSONArray("operationIds"); require(ids.length() in 1..100)
                    val rows = org.json.JSONArray()
                    for (n in 0 until ids.length()) { val id = ids.getString(n); require(Regex("[A-Za-z0-9_-]{1,128}").matches(id))
                        rows.put(records().optJSONObject(id)?.let { authorizeRecord(it, principal); JSONObject(it.toString()).put("found", true) } ?: JSONObject().put("operationId", id).put("found", false))
                    }
                    JSONObject().put("operations", rows).put("notFoundDoesNotProveUnsent", true).put("replayed", false).put("stateRevision", revision())
                }
                "agent.operations.get" -> {
                    val record = records().optJSONObject(params.getString("operationId")) ?: throw DeviceFault("OPERATION_NOT_FOUND", "no original Device operation proof; not-found does not prove unsent")
                    authorizeRecord(record, principal)
                    (agents ?: throw DeviceFault("UNSUPPORTED_METHOD", "Agent routing unavailable")).operation(params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated operation context required"), record).put("stateRevision", revision())
                }
                else -> execute(method, params, principal = principal).put("stateRevision", revision())
            }
        }
    }
    private fun authorizeRecord(record: JSONObject, principal: DevicePrincipal?) {
        if (principal != null && record.optString("principalId") != principal.id) principal.authorize("operations.resolve")
    }
    fun write(method: String, params: JSONObject, operationId: String, expectedRevision: Long, principal: DevicePrincipal, budgetMs: Long, receivedAt: Long = System.nanoTime(), authorize: () -> Unit = {},sourceGrant:String?=principal.grantId, actor: String? = null): JSONObject = synchronized(lock) {
        principal.authorize(method); authorize()
        enabled(method)
        if (method.startsWith("agent.") && (method !in AgentControl.WRITE_METHODS || agents == null)) throw DeviceFault("UNSUPPORTED_METHOD", "Agent write method is not configured; nothing dispatched")
        require(Regex("[A-Za-z0-9_-]{1,128}").matches(operationId))
        if (storageUnavailable) throw DeviceFault("DEVICE_LEDGER_UNAVAILABLE", "ledger persistence failed; writes disabled until inspected restart")
        if (method == "agent.controller.renew") {
            if ((System.nanoTime() - receivedAt) / 1_000_000 >= budgetMs) throw DeviceFault("DEADLINE_EXCEEDED", "expired before lease dispatch")
            if (expectedRevision != revision()) throw DeviceFault("STALE_DEVICE_STATE", "device changed before renewal; observe again")
            return JSONObject().put("operationId", operationId).put("state", "succeeded").put("result", agents!!.renew(params, principal, operationId)).put("stateRevision", revision()).put("leaseMetadataOnly", true)
        }
        val fingerprint = DeviceRpc.sha256(DeviceRpc.canonical(JSONObject().put("method", method).put("params", params).put("bootId", identity.bootId).put("expectedRevision", expectedRevision).put("principalId", principal.id).put("principalSessionId", principal.sessionId)).toByteArray())
        val existing = records().optJSONObject(operationId)
        if (existing != null) {
            if (existing.has("principalId") && existing.getString("principalId") != principal.id) throw DeviceFault("PERMISSION_DENIED", "operation belongs to another authenticated principal")
            if (existing.getString("fingerprint") != fingerprint) throw DeviceFault("IDEMPOTENCY_CONFLICT", "device operation id identifies another intent")
            return JSONObject(existing.toString()).put("stateRevision", revision())
        }
        if ((System.nanoTime() - receivedAt) / 1_000_000 >= budgetMs) throw DeviceFault("DEADLINE_EXCEEDED", "expired before device dispatch")
        if (expectedRevision != revision()) throw DeviceFault("STALE_DEVICE_STATE", "device was modified; observe again, do not retry old intent")
        val unresolved = records().keys().asSequence().map { records().getJSONObject(it) }.filter { it.optString("state") == "unknown" && !it.has("resolvedAt") }.toList()
        val securityOnly = method=="early.revoke"||method == "pairings.revoke" || method == "lan.configure" && params.opt("enabled") == false || method == "agent.controller.recover" || method == "rootWatch.stop"
        if (unresolved.isNotEmpty() && method != "operations.resolve" && !securityOnly) throw DeviceFault("UNKNOWN_EXECUTION", "device has unresolved side effects")
        if (method == "operations.resolve") {
            // The authenticated context, never meta.actor, decides management authority.
            principal.authorize("operations.resolve")
            if (!params.optBoolean("acknowledge")) throw DeviceFault("OPERATOR_REQUIRED", "explicit operator inspection required")
        }
        if (method == "operations.resolve") {
            val old = records().optJSONObject(params.optString("operationId")) ?: throw DeviceFault("OPERATION_NOT_FOUND", "no uncertain operation")
            if (old.optString("state") != "unknown" || old.has("resolvedAt")) throw DeviceFault("INVALID_STATE", "operation is not unresolved unknown")
        } else if(method in AgentControl.WRITE_METHODS) AgentRequests.validate(method, params) else if (method.startsWith("rootWatch.")) (rootWatch ?: throw DeviceFault("UNSUPPORTED_METHOD", "fixed collector is not configured")).validate(method, params) else if(method in(hookCache?.methods?:emptySet()))hookCache!!.validate(method,params)else if (method in (network?.methods ?: emptySet())) network!!.validate(method, params) else backend.validate(method, params)
        if (records().length() >= 1024) throw DeviceFault("LEDGER_FULL", "device ledger needs explicit archival; nothing dispatched")
        val agentWrite = if (method in AgentControl.WRITE_METHODS) agents!!.prepareWrite(method, params, principal, operationId) else null
        val record = JSONObject().put("operationId", operationId).put("method", method).put("bootId", identity.bootId).put("fingerprint", fingerprint)
            .put("principalId", principal.id).put("principalSource", principal.source).put("principalSessionId", principal.sessionId)
            .put("actor", actor?.take(128) ?: principal.source).put("state", "running").put("mayHaveExecuted", true).put("startedAt", System.currentTimeMillis())
        if (agentWrite != null) record.put("runtime", agentWrite.evidence)
        val candidate = JSONObject(state.toString()).put("revision", revision() + 1)
        candidate.getJSONObject("operations").put(operationId, record)
        val reservation = encoded(candidate) // capacity rejection must not advance in-memory state
        if (reservation.toByteArray(Charsets.UTF_8).size > maxLedgerBytes - receiptReserveBytes) {
            throw DeviceFault("LEDGER_FULL", "device ledger has no receipt capacity; nothing dispatched; explicit archival required")
        }
        try { files.write(stateFile, reservation) } catch (_: Exception) {
            storageUnavailable = true // rename/fsync may have reached disk; never retry a reservation
            throw DeviceFault("DEVICE_LEDGER_UNAVAILABLE", "reservation persistence failed; no business operation dispatched")
        }
        state = candidate // durable reservation BEFORE side effects
        durableRevision = candidate.getLong("revision")
        try {
            val result = if (method == "operations.resolve") {
                val old = records().optJSONObject(params.getString("operationId")) ?: throw DeviceFault("OPERATION_NOT_FOUND", "no uncertain operation")
                if (old.optString("state") != "unknown") throw DeviceFault("INVALID_STATE", "operation is not unknown")
                old.put("resolvedAt", System.currentTimeMillis()); JSONObject().put("ok", true).put("originalState", "unknown")
            } else agentWrite?.dispatch?.invoke() ?: execute(method, params,sourceGrant, principal)
            val encoded = result.toString().toByteArray()
            record.put("result", if (encoded.size <= maxResultBytes) result else JSONObject().put("omitted", true).put("bytes", encoded.size).put("sha256", DeviceRpc.sha256(encoded)))
            record.put("state", if (result.optBoolean("ok", true)) "succeeded" else "failed")
        } catch (error: DeviceFault) {
            record.put("state", if (error.uncertain) "unknown" else "failed").put("code", error.code).put("uncertain", error.uncertain)
        } catch (_: Exception) {
            record.put("state", "unknown").put("code", "DEVICE_EFFECT_UNCONFIRMED").put("uncertain", true)
        }
        record.put("finishedAt", System.currentTimeMillis())
        try { save() } catch (_: Exception) {
            storageUnavailable = true
            record.put("state", "unknown").put("code", "DEVICE_LEDGER_UNAVAILABLE").put("uncertain", true)
            throw DeviceFault("DEVICE_LEDGER_UNAVAILABLE", "effect dispatched but result persistence is unconfirmed", true)
        }
        JSONObject(record.toString()).put("stateRevision", revision())
    }
    fun managerRead(method: String, params: JSONObject = JSONObject(), principal: DevicePrincipal) = read(method, params, principal = principal)
    fun managerConnections(principal: DevicePrincipal): JSONObject = synchronized(lock) {
        principal.authorize("lan.status"); principal.authorize("pairings.list")
        val service = network ?: throw DeviceFault("UNSUPPORTED_METHOD", "connection authorization is not configured")
        JSONObject().put("device", identity.descriptor()).put("lan", service.execute("lan.status", JSONObject())).put("grants", service.execute("pairings.list", JSONObject()).getJSONArray("grants"))
            .put("stateRevision", revision())
    }
    fun disconnected(principal: DevicePrincipal) { agents?.disconnected(principal); rootWatch?.disconnected(principal) }
    fun managerWrite(method: String, params: JSONObject, principal: DevicePrincipal): JSONObject = synchronized(lock) { write(method, params, UUID.randomUUID().toString(), revision(), principal, DeviceRpc.MAX_BUDGET_MS) }
}
