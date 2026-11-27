package com.adh.daemon.device

import com.adh.core.AgentEvents
import org.json.JSONObject
import java.math.BigInteger

/** Bounded wire-integrity checks only. Payloads stay opaque existing native/java record objects. */
internal object AgentEventReplies {
    fun validate(reply: JSONObject, afterSeq: String, limit: Int) {
        try {
            if (!reply.getBoolean("ok")) {
                return // D08: failures have no page schema; untrusted/missing error codes map to AGENT_REJECTED.
            }
            require(reply.opt("schema") == AgentEvents.PROTOCOL && reply.opt("afterSeq") == afterSeq && reply.opt("more") is Boolean)
            val after = AgentEvents.sequence(reply.get("afterSeq"))
            val next = AgentEvents.sequence(reply.get("nextSeq"))
            val head = AgentEvents.sequence(reply.get("headSeq"))
            val oldest = AgentEvents.sequence(reply.get("oldestSeq"))
            require(after <= next && next <= head && (oldest == BigInteger.ZERO || oldest <= head))
            val records = reply.getJSONArray("records"); val gaps = reply.getJSONArray("gaps")
            require(records.length() <= limit && gaps.length() <= limit + 1)
            val intervals = mutableListOf<Pair<BigInteger, BigInteger>>()
            var previous = after
            for (n in 0 until records.length()) {
                val row = records.getJSONObject(n)
                require(row.keys().asSequence().toSet() == setOf("seq", "kind", "payload"))
                val seq = AgentEvents.sequence(row.get("seq"))
                require(seq > previous && seq <= next && oldest > BigInteger.ZERO && seq >= oldest)
                require(row.opt("kind") in setOf("native", "java") && row.opt("payload") is JSONObject)
                intervals.add(seq to seq); previous = seq
            }
            val more = reply.getBoolean("more")
            if (more) require(records.length() > 0 && next == previous && next < head) else require(next == head)
            for (n in 0 until gaps.length()) {
                val gap = gaps.getJSONObject(n)
                require(gap.keys().asSequence().toSet() == setOf("fromSeq", "toSeq", "reason") && gap.opt("reason") == "not-retained")
                val from = AgentEvents.sequence(gap.get("fromSeq")); val to = AgentEvents.sequence(gap.get("toSeq"))
                require(from > after && from <= to && to <= next)
                intervals.add(from to to)
            }
            // Records + declared gaps must exactly partition this page's cursor interval.
            // At most eight records and nine gaps; never enumerate a numeric gap range.
            var expected = after + BigInteger.ONE
            for ((from, to) in intervals.sortedBy { it.first }) { require(from == expected); expected = to + BigInteger.ONE }
            require(expected == next + BigInteger.ONE)
            val dropped = reply.getJSONObject("dropped")
            require(dropped.keys().asSequence().toSet() == setOf("busy", "overwritten"))
            val busy = AgentEvents.sequence(dropped.get("busy")); val overwritten = AgentEvents.sequence(dropped.get("overwritten"))
            require(busy + overwritten <= head)
        } catch (_: Exception) { throw DeviceFault("AGENT_INVALID_REPLY", "Agent event reply violates the negotiated cursor schema") }
    }
}
