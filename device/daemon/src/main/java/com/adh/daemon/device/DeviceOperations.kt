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
    private val maxLedgerEntries = 1024
    private val retainTerminalEntries = 512
    private val archiveDir = File(files.directory, "archive")
    private val stateFile = File(files.directory, "operations.json")
    private val lock = Any()
    private val writer = Any() // effects remain single-writer; ledger readers never wait for Agent I/O
    private val rpcSlots = java.util.concurrent.Semaphore(4)
    fun <T> rpc(block: () -> T): T {
        if (!rpcSlots.tryAcquire()) throw DeviceFault("DEVICE_BUSY", "bounded in-flight RPC capacity reached; nothing dispatched")
        try { return block() } finally { rpcSlots.release() }
    }
    private var state: JSONObject
    // Only publish a revision after the corresponding persistence call succeeds.
    // Neutral liveness and DATA metadata never inspect the mutable ledger JSON.
    @Volatile private var durableRevision = 0L
    @Volatile private var storageUnavailable = false
    var network: DeviceNetwork? = null
    var hookCache: HookPlanCache? = null
    var agents: AgentCapabilities? = null
    var rootWatch: DeviceRootWatch? = null
    init {
        check(!stateFile.exists() || stateFile.length() <= maxLedgerBytes) { "device operation ledger exceeds limit" }
        state = if (stateFile.exists()) JSONObject(stateFile.readText()) else JSONObject().put("schemaVersion", 1).put("revision", 0L).put("operations", JSONObject())
        check(state.getInt("schemaVersion") == 1 && state.getLong("revision") >= 0)
        for (id in records().keys()) {
            val record = records().getJSONObject(id)
            if (record.getString("state") == "running") record.put("state", "unknown").put("code", "DAEMON_RESTARTED").put("uncertain", true)
        }
        if (records().length() > maxLedgerEntries) archiveOldestTerminalLocked()
        check(records().length() <= maxLedgerEntries)
        save()
        durableRevision = state.getLong("revision")
    }
    private fun isTerminalRecord(record: JSONObject): Boolean {
        val s = record.optString("state")
        return s == "succeeded" || s == "failed" || (s == "unknown" && record.has("resolvedAt"))
    }
    /** Atomically archive oldest settled records when the 1024-entry bound is reached.
     *  Active `running` and unresolved `unknown` records are NEVER pruned or archived. */
    private fun archiveOldestTerminalLocked(): Int {
        val ops = records()
        val terminal = mutableListOf<Pair<String, Long>>()
        for (id in ops.keys()) {
            val rec = ops.getJSONObject(id)
            if (isTerminalRecord(rec)) {
                val ts = rec.optLong("finishedAt", rec.optLong("startedAt", 0L))
                terminal.add(id to ts)
            }
        }
        val activeCount = ops.length() - terminal.size
        // Keep up to retainTerminalEntries when active records allow; when many unresolved
        // records occupy the ledger, still archive enough oldest terminal entries to free space
        // instead of stalling at LEDGER_FULL while settled records remain archivable.
        val maxRetainForCapacity = maxOf(0, maxLedgerEntries - activeCount - 64)
        val effectiveRetain = minOf(retainTerminalEntries, maxRetainForCapacity)
        if (terminal.size <= effectiveRetain) return 0
        terminal.sortWith(compareBy<Pair<String, Long>>({ it.second }, { it.first }))
        val toArchiveCount = terminal.size - effectiveRetain
        val archivedOps = JSONObject()
        val toRemove = mutableListOf<String>()
        for (i in 0 until toArchiveCount) {
            val id = terminal[i].first
            archivedOps.put(id, ops.getJSONObject(id))
            toRemove.add(id)
        }
        if (toRemove.isEmpty()) return 0
        val archivePayload = JSONObject()
            .put("schemaVersion", 1)
            .put("archivedAt", System.currentTimeMillis())
            .put("stateRevision", state.getLong("revision"))
            .put("count", toRemove.size)
            .put("operations", archivedOps)
        if (!archiveDir.exists()) archiveDir.mkdirs()
        val archiveFile = File(archiveDir, "operations-auto-${System.currentTimeMillis()}-r${state.getLong("revision")}.json")
        files.write(archiveFile, archivePayload.toString())
        for (id in toRemove) ops.remove(id)
        save()
        return toRemove.size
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
        return if (method.startsWith("agent.")) method in (agents?.methods ?: emptySet()) else if(method.startsWith("early.")||method.startsWith("hooks.migration."))hookCache!=null else method !in setOf("lan.status", "lan.configure") || network != null
    }
    private fun execute(method: String, params: JSONObject, principal: DevicePrincipal? = null): JSONObject = if (method.startsWith("agent.")) (agents ?: throw DeviceFault("UNSUPPORTED_METHOD", "Agent local routing is not configured")).execute(method, params, principal) else if (method.startsWith("rootWatch.")) (rootWatch ?: throw DeviceFault("UNSUPPORTED_METHOD", "fixed collector is not configured")).execute(method, params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated collector context required")) else if(method in(hookCache?.methods?:emptySet()))hookCache!!.execute(method,params)else if (method in (network?.methods ?: emptySet())) network!!.execute(method, params) else backend.execute(method, params, principal)
    fun read(method: String, params: JSONObject = JSONObject(), authorize: () -> Unit = {}, principal: DevicePrincipal? = null): JSONObject {
        if (method !in setOf("operations.get", "operations.reconcile", "agent.operations.get", "device.info", "device.capabilities", "device.state")) {
            principal?.authorize(method); authorize(); enabled(method)
            val result = execute(method, params, principal)
            principal?.authorize(method); authorize()
            return result.put("stateRevision", revision())
        }
        if (method == "device.info") {
            principal?.authorize(method); authorize(); enabled(method)
            val unresolvedSummary = synchronized(lock) {
                val list = records().keys().asSequence()
                    .map { records().getJSONObject(it) }
                    .filter { it.optString("state") == "unknown" && !it.has("resolvedAt") }
                    .sortedWith(compareBy<JSONObject>({ it.optLong("startedAt", 0L) }, { it.optString("operationId") }))
                    .toList()
                val arr = org.json.JSONArray()
                for (rec in list.take(16)) {
                    arr.put(JSONObject()
                        .put("operationId", rec.optString("operationId"))
                        .put("method", rec.optString("method"))
                        .put("code", rec.optString("code", ""))
                        .put("bootId", rec.optString("bootId", ""))
                        .put("startedAt", rec.optLong("startedAt", 0L)))
                }
                list.size to arr
            }
            val result = identity.descriptor()
                .put("info", backend.execute(method, params))
                .put("unresolvedCount", unresolvedSummary.first)
                .put("unresolvedOperations", unresolvedSummary.second)
                .put("stateRevision", revision())
            principal?.authorize(method); authorize()
            return result
        }
        if (method == "agent.operations.get") {
            principal?.authorize(method); authorize(); enabled(method)
            val record = synchronized(lock) {
                val value = records().optJSONObject(params.getString("operationId")) ?: throw DeviceFault("OPERATION_NOT_FOUND", "no original Device operation proof")
                authorizeRecord(value, principal); JSONObject(value.toString())
            }
            val result = (agents ?: throw DeviceFault("UNSUPPORTED_METHOD", "Agent routing unavailable")).operation(params, principal ?: throw DeviceFault("AUTH_FAILED", "authenticated operation context required"), record).put("stateRevision", revision())
            principal.authorize(method); authorize()
            return result
        }
        if (method == "device.state") {
            // A neutral heartbeat must not queue behind another stream's Agent
            // I/O or durable writer. Identity is immutable; revision is a scalar
            // last-durable snapshot, not a concurrent JSONObject traversal.
            principal?.authorize(method); authorize(); enabled(method)
            val result = identity.descriptor().put("stateRevision", revision())
            principal?.authorize(method); authorize()
            return result
        }
        return synchronized(lock) {
            principal?.authorize(method); authorize()
            enabled(method)
            when (method) {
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
                else -> execute(method, params, principal = principal).put("stateRevision", revision())
            }
        }
    }
    private fun authorizeRecord(record: JSONObject, principal: DevicePrincipal?) {
        if (principal != null && record.optString("principalId") != principal.id) principal.authorize("operations.resolve")
    }
    fun write(method: String, params: JSONObject, operationId: String, expectedRevision: Long, principal: DevicePrincipal, budgetMs: Long, receivedAt: Long = System.nanoTime(), authorize: () -> Unit = {}, actor: String? = null): JSONObject {
        require(budgetMs in 1..DeviceRpc.MAX_BUDGET_MS)
        if (method == "agent.controller.renew") {
            principal.authorize(method); authorize(); enabled(method)
            require(Regex("[A-Za-z0-9_-]{1,128}").matches(operationId))
            if (storageUnavailable) throw DeviceFault("DEVICE_LEDGER_UNAVAILABLE", "ledger persistence failed; writes disabled until inspected restart")
            if ((System.nanoTime() - receivedAt) / 1_000_000 >= budgetMs) throw DeviceFault("DEADLINE_EXCEEDED", "expired before lease dispatch")
            if (expectedRevision != revision()) throw DeviceFault("STALE_DEVICE_STATE", "device changed before renewal (current stateRevision=${revision()}); observe again")
            return JSONObject().put("operationId", operationId).put("state", "succeeded").put("result", (agents ?: throw DeviceFault("UNSUPPORTED_METHOD", "Agent unavailable")).renew(params, principal, operationId)).put("stateRevision", revision()).put("leaseMetadataOnly", true)
        }
        return synchronized(writer) { writeReserved(method, params, operationId, expectedRevision, principal, budgetMs, receivedAt, authorize, actor) }
    }
    private fun writeReserved(method: String, params: JSONObject, operationId: String, expectedRevision: Long, principal: DevicePrincipal, budgetMs: Long, receivedAt: Long, authorize: () -> Unit, actor: String?): JSONObject {
        principal.authorize(method); authorize()
        enabled(method)
        if (method.startsWith("agent.") && (method !in AgentControl.WRITE_METHODS || agents == null)) throw DeviceFault("UNSUPPORTED_METHOD", "Agent write method is not configured; nothing dispatched")
        require(Regex("[A-Za-z0-9_-]{1,128}").matches(operationId))
        if (storageUnavailable) throw DeviceFault("DEVICE_LEDGER_UNAVAILABLE", "ledger persistence failed; writes disabled until inspected restart")
        val fingerprint = DeviceRpc.sha256(DeviceRpc.canonical(JSONObject().put("method", method).put("params", params).put("bootId", identity.bootId).put("expectedRevision", expectedRevision).put("principalId", principal.id).put("principalSessionId", principal.sessionId)).toByteArray())
        val existing = records().optJSONObject(operationId)
        if (existing != null) {
            if (existing.has("principalId") && existing.getString("principalId") != principal.id) throw DeviceFault("PERMISSION_DENIED", "operation belongs to another authenticated principal")
            if (existing.getString("fingerprint") != fingerprint) throw DeviceFault("IDEMPOTENCY_CONFLICT", "device operation id identifies another intent")
            return JSONObject(existing.toString()).put("stateRevision", revision())
        }
        if ((System.nanoTime() - receivedAt) / 1_000_000 >= budgetMs) throw DeviceFault("DEADLINE_EXCEEDED", "expired before device dispatch")
        if (expectedRevision != revision()) throw DeviceFault("STALE_DEVICE_STATE", "device was modified (current stateRevision=${revision()}); observe again, do not retry old intent")
        val unresolved = records().keys().asSequence().map { records().getJSONObject(it) }.filter { it.optString("state") == "unknown" && !it.has("resolvedAt") }
            .sortedWith(compareBy<JSONObject>({ it.optLong("startedAt", 0L) }, { it.optString("operationId") })).toList()
        val securityOnly = method=="early.revoke"||method == "lan.configure" && params.opt("enabled") == false || method == "agent.controller.recover" || method == "rootWatch.stop"
        if (unresolved.isNotEmpty() && method != "operations.resolve" && !securityOnly) {
            val preview = unresolved.take(8).joinToString(", ") { "${it.optString("operationId")}(${it.optString("method")})" }
            val extra = if (unresolved.size > 8) ", +${unresolved.size - 8} more" else ""
            throw DeviceFault("UNKNOWN_EXECUTION", "device has unresolved side effects [${unresolved.size} unresolved: $preview$extra; resolve via operations.resolve with operator credential and acknowledge=true]")
        }
        if (method == "operations.resolve") {
            // The authenticated context, never meta.actor, decides management authority.
            principal.authorize("operations.resolve")
            if (!params.optBoolean("acknowledge")) throw DeviceFault("OPERATOR_REQUIRED", "explicit operator inspection required")
        }
        if (method == "operations.resolve") {
            val old = records().optJSONObject(params.optString("operationId")) ?: throw DeviceFault("OPERATION_NOT_FOUND", "no uncertain operation")
            if (old.optString("state") != "unknown" || old.has("resolvedAt")) throw DeviceFault("INVALID_STATE", "operation is not unresolved unknown")
        } else if(method in AgentControl.WRITE_METHODS) AgentRequests.validate(method, params) else if (method.startsWith("rootWatch.")) (rootWatch ?: throw DeviceFault("UNSUPPORTED_METHOD", "fixed collector is not configured")).validate(method, params) else if(method in(hookCache?.methods?:emptySet()))hookCache!!.validate(method,params)else if (method in (network?.methods ?: emptySet())) network!!.validate(method, params) else backend.validate(method, params)
        if (records().length() >= maxLedgerEntries) {
            synchronized(lock) {
                try { archiveOldestTerminalLocked() } catch (_: Exception) {
                    // Archive failure leaves existing ledger untouched; fall through to LEDGER_FULL.
                }
            }
        }
        if (records().length() >= maxLedgerEntries) throw DeviceFault("LEDGER_FULL", "device ledger needs explicit archival; nothing dispatched")
        val remainingBudgetMs = (budgetMs - (System.nanoTime() - receivedAt) / 1_000_000L).coerceIn(1L, DeviceRpc.MAX_BUDGET_MS).toInt()
        val agentWrite = if (method in AgentControl.WRITE_METHODS) agents!!.prepareWrite(method, params, principal, operationId, remainingBudgetMs) else null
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
        synchronized(lock) { try { files.write(stateFile, reservation) } catch (_: Exception) {
            storageUnavailable = true // rename/fsync may have reached disk; never retry a reservation
            throw DeviceFault("DEVICE_LEDGER_UNAVAILABLE", "reservation persistence failed; no business operation dispatched")
        }
        state = candidate // durable reservation BEFORE side effects
        durableRevision = candidate.getLong("revision")
        }
        // This private receipt is not shared with ledger readers until settlement.
        val settled = JSONObject(record.toString())
        var liveResult: JSONObject? = null
        try {
            // Validation, controller preparation and reservation fsync may consume the budget.
            // Definitely-unsent is durable, not an unknown effect and never dispatches late.
            if (System.nanoTime() - receivedAt >= budgetMs * 1_000_000L) {
                settled.put("mayHaveExecuted", false)
                throw DeviceFault("DEADLINE_EXCEEDED", "expired after reservation; nothing dispatched")
            }
            val result = if (method == "operations.resolve") {
                synchronized(lock) {
                val old = records().optJSONObject(params.getString("operationId")) ?: throw DeviceFault("OPERATION_NOT_FOUND", "no uncertain operation")
                if (old.optString("state") != "unknown") throw DeviceFault("INVALID_STATE", "operation is not unknown")
                old.put("resolvedAt", System.currentTimeMillis()); JSONObject().put("ok", true).put("originalState", "unknown")
                }
            } else agentWrite?.dispatch?.invoke() ?: execute(method, params, principal)
            val encoded = result.toString().toByteArray(Charsets.UTF_8)
            liveResult = result
            settled.put("result", if (encoded.size <= maxResultBytes) result else JSONObject().put("omitted", true).put("bytes", encoded.size).put("sha256", DeviceRpc.sha256(encoded)).also { compact ->
                for (key in listOf("scopeRevision", "stateRevision", "ok", "revision")) {
                    val value = result.opt(key)
                    if (value is Boolean || value is Number || value is String && value.length <= 256) compact.put(key, value)
                }
                // Runtime identity survives journal compaction. Validated Runtime targets are
                // small; never let an arbitrary backend target bypass the per-record bound.
                result.optJSONObject("target")?.let { target ->
                    if (target.toString().toByteArray(Charsets.UTF_8).size <= 4096) compact.put("target", JSONObject(target.toString()))
                }
            })
            settled.put("state", if (result.optBoolean("ok", true)) "succeeded" else "failed")
        } catch (error: DeviceFault) {
            settled.put("state", if (error.uncertain) "unknown" else "failed").put("code", error.code).put("uncertain", error.uncertain)
        } catch (_: Exception) {
            settled.put("state", "unknown").put("code", "DEVICE_EFFECT_UNCONFIRMED").put("uncertain", true)
        }
        settled.put("finishedAt", System.currentTimeMillis())
        return synchronized(lock) {
        records().put(operationId, settled)
        try { save() } catch (_: Exception) {
            storageUnavailable = true
            settled.put("state", "unknown").put("code", "DEVICE_LEDGER_UNAVAILABLE").put("uncertain", true)
            throw DeviceFault("DEVICE_LEDGER_UNAVAILABLE", "effect dispatched but result persistence is unconfirmed", true)
        }
        val reply = JSONObject(settled.toString()).put("stateRevision", revision())
        // Only disk history is bounded to 32 KiB. The executing caller needs the full
        // acknowledgement, including target/response, after the durable settlement.
        liveResult?.let { reply.put("result", JSONObject(it.toString())) }
        if (DeviceRpc.response("x".repeat(128), reply).toString().toByteArray(Charsets.UTF_8).size > DeviceRpc.MAX_FRAME) {
            // The effect is already durable, so never imply this is safe to replay.
            throw DeviceFault("RESULT_TOO_LARGE", "effect completed but live receipt exceeds Device RPC frame; inspect the original operation without replay", true)
        }
        reply
        }
    }
    fun managerRead(method: String, params: JSONObject = JSONObject(), principal: DevicePrincipal) = read(method, params, principal = principal)
    fun managerConnections(principal: DevicePrincipal): JSONObject = synchronized(lock) {
        principal.authorize("lan.status")
        val service = network ?: throw DeviceFault("UNSUPPORTED_METHOD", "connection authorization is not configured")
        JSONObject().put("device", identity.descriptor()).put("lan", service.execute("lan.status", JSONObject()))
            .put("stateRevision", revision())
    }
    fun disconnected(principal: DevicePrincipal) { agents?.disconnected(principal); rootWatch?.disconnected(principal) }
    fun managerWrite(method: String, params: JSONObject, principal: DevicePrincipal, operationId: String = UUID.randomUUID().toString()): JSONObject = write(method, params, operationId, revision(), principal, DeviceRpc.MAX_BUDGET_MS)
}
