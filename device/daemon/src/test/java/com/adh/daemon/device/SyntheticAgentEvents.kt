package com.adh.daemon.device

import com.adh.core.AgentEvents
import org.json.JSONArray
import org.json.JSONObject

/** Stateless synthetic journal for wire tests only; NOT evidence of Android capture production. */
internal object SyntheticAgentEvents {
    fun reply(command: JSONObject): JSONObject {
        val value = JSONObject().put("t", "cmdResult").put("id", command.getString("id")).put("op", AgentEvents.OP).put("synthetic", true)
        val after = AgentEvents.sequence(command.get("afterSeq"))
        if (after > java.math.BigInteger.valueOf(2)) return value.put("ok", false).put("error", "FUTURE_CURSOR")
        val native = JSONObject().put("func", "push_text").put("inl", 16).put("tid", 42001).put("tsNs", 1000)
            .put("hex", "73796e746865746963206e6174697665").put("synthetic", true)
        val java = JSONObject().put("recordSchema", "java-rich/2").put("algo", "FIXTURE").put("op", "observe").put("tid", 42001).put("tsNs", 2000)
            .put("key", "").put("iv", "").put("in", "73796e746865746963").put("out", "6a617661")
            .put("inl", 9).put("outl", 4).put("keyl", 0).put("ivl", 0).put("synthetic", true)
        val records = listOf(JSONObject().put("seq", "1").put("kind", "native").put("payload", native),
            JSONObject().put("seq", "2").put("kind", "java").put("payload", java)).filter { AgentEvents.sequence(it.get("seq")) > after }
        val selected = records.take(command.getInt("limit"))
        val more = selected.size < records.size
        return value.put("ok", true).put("schema", AgentEvents.PROTOCOL).put("afterSeq", command.getString("afterSeq"))
            .put("nextSeq", if (more) selected.last().getString("seq") else "2").put("headSeq", "2").put("oldestSeq", "1")
            .put("records", JSONArray(selected)).put("gaps", JSONArray()).put("more", more)
            .put("dropped", JSONObject().put("busy", "0").put("overwritten", "0"))
    }
}
