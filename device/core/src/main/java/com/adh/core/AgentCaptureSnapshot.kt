package com.adh.core

import org.json.JSONObject

/** Dedicated scalar observation; no controlledRead or data-plane delegation. */
object AgentCaptureSnapshot {
    const val METHOD = "agent.capture.snapshot"
    const val OP = "capture_snapshot"
    const val PROTOCOL = "adh.capture.snapshot/1"
    private fun exact(o: JSONObject, keys: Set<String>) = require(o.keys().asSequence().toSet() == keys)
    fun validate(s: JSONObject) {
        exact(s, setOf("schemaVersion", "sampledAtUptimeMs", "resourceVersion", "changing", "switches", "controller"))
        require(s.get("schemaVersion") == 1 && s.get("changing") is Boolean)
        AgentControl.sequence(s.get("sampledAtUptimeMs")); AgentControl.sequence(s.get("resourceVersion"))
        if (!s.isNull("switches")) {
            val switches = s.getJSONObject("switches"); exact(switches, setOf("native", "java"))
            for (backend in listOf("native", "java")) {
                val d = switches.getJSONObject(backend)
                exact(d, setOf("on", "authorized", "activeFamilies", "uncertainFamilies"))
                require(d.get("on") is Boolean && d.get("authorized") is Boolean)
                for (k in listOf("activeFamilies", "uncertainFamilies")) require(d.get(k) is Int && d.getInt(k) in 0..255)
                require(d.getBoolean("authorized") || d.getInt("activeFamilies") == 0)
            }
        } else require(s.getBoolean("changing"))
        val c = s.getJSONObject("controller"); exact(c, setOf("state", "epoch", "version"))
        require(c.getString("state") in setOf("held", "expired", "available", "unresolved"))
        AgentControl.sequence(c.get("epoch")); AgentControl.sequence(c.get("version"))
        require(s.toString().toByteArray(Charsets.UTF_8).size <= 2048)
    }
}
