package com.adh.core

import org.json.JSONObject

/** Shared wire names and bounded controller DTOs. This contains no credentials or policy. */
object AgentControl {
    const val PROTOCOL = "adh.controller/1"
    const val DEFAULT_LEASE_MS = 60_000
    const val MAX_LEASE_MS = 120_000
    val READ_METHODS = setOf("agent.controller.status", "agent.operations.get", "agent.request.controlledRead")
    val WRITE_METHODS = setOf("agent.controller.claim", "agent.controller.renew", "agent.controller.release", "agent.controller.recover", "agent.request.write")
    val METHODS = READ_METHODS + WRITE_METHODS
    fun handle(value: Any?): String = (value as? String)?.takeIf { Regex("[a-f0-9]{64}").matches(it) }
        ?: throw IllegalArgumentException("opaque controller handle required")
    fun lease(value: Any?): Int {
        require(value is Int || value is Long)
        val lease = (value as Number).toLong(); require(lease in 1000..MAX_LEASE_MS.toLong()); return lease.toInt()
    }
    fun sequence(value: Any?): String { AgentEvents.sequence(value); return value as String }
    fun manifest(value: JSONObject): Boolean = runCatching {
        require(value.getString("protocol") == PROTOCOL)
        val ops = value.getJSONArray("controlledOps"); require(ops.length() in 1..128)
        require((0 until ops.length()).all { ops.get(it) is String && Regex("[a-z][a-z0-9_]{0,63}").matches(ops.getString(it)) && !ops.getString(it).startsWith("controller_") })
        require(value.getInt("maxLeaseMs") == MAX_LEASE_MS)
        true
    }.getOrDefault(false)
}
