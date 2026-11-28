package com.adh.daemon.device

import org.json.JSONObject
import java.security.SecureRandom

/** Bounded in-memory read delegation, never authentication or permission to execute an effect. */
internal class DeviceDataTickets<T>(private val now: () -> Long = System::nanoTime) {
    private data class Ticket<T>(val subject: String, val originSession: String, val source: String, val value: T, val expires: Long,
        var dataSession: String? = null, var remaining: Long = MAX_BYTES)
    internal class Access<T> internal constructor(internal val token: String, val value: T)
    private val tickets = LinkedHashMap<String, Ticket<T>>()
    private val random = SecureRandom()

    @Synchronized fun issue(principal: DevicePrincipal, source: String, value: T): JSONObject {
        tickets.entries.removeAll { it.value.expires <= now() }
        if (tickets.size >= 128) throw DeviceFault("DATA_TICKET_LIMIT", "bounded data delegation table is full")
        val token = ByteArray(32).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        tickets[token] = Ticket(principal.id, principal.sessionId, source, value, now() + TTL_MS * 1_000_000)
        return JSONObject().put("dataTicket", token).put("expiresInMs", TTL_MS).put("maxBytes", MAX_BYTES)
    }
    @Synchronized fun acquire(token: String, principal: DevicePrincipal, source: String): Access<T> {
        if (!Regex("[a-f0-9]{64}").matches(token)) throw DeviceFault("DATA_TICKET_INVALID", "opaque data ticket required")
        val ticket = tickets[token] ?: throw DeviceFault("DATA_TICKET_INVALID", "data delegation is unavailable; authorize reads again, never replay prepare")
        if (ticket.expires <= now()) { tickets.remove(token); throw DeviceFault("DATA_TICKET_EXPIRED", "data delegation expired") }
        if (ticket.subject != principal.id || ticket.source != source || ticket.dataSession != null && ticket.dataSession != principal.sessionId)
            throw DeviceFault("PERMISSION_DENIED", "data ticket belongs to another subject, source or data session")
        if (ticket.remaining <= 0) throw DeviceFault("DATA_BUDGET_EXHAUSTED", "authorize another bounded read delegation")
        ticket.dataSession = principal.sessionId
        return Access(token, ticket.value)
    }
    @Synchronized fun consume(access: Access<T>, principal: DevicePrincipal, source: String, bytes: Int) {
        require(bytes >= 0)
        acquire(access.token, principal, source)
        val ticket = tickets.getValue(access.token)
        if (bytes > ticket.remaining) { tickets.remove(access.token); throw DeviceFault("DATA_BUDGET_EXHAUSTED", "bounded read budget exceeded") }
        ticket.remaining -= bytes
    }
    @Synchronized fun disconnected(principal: DevicePrincipal) {
        tickets.entries.removeAll { it.value.subject == principal.id && (it.value.originSession == principal.sessionId || it.value.dataSession == principal.sessionId) }
    }
    companion object { const val TTL_MS = 30_000L; const val MAX_BYTES = 16L * 1024 * 1024 }
}
