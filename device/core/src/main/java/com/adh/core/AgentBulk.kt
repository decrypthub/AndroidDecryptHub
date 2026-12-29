package com.adh.core

/** Independent bounded data plane; consumer cursors never call a destructive POP. */
object AgentBulk {
    const val PROTOCOL = "adh.bulk/1"
    const val MAX_BYTES = 64 * 1024
    // Raw Agent wire bytes, NOT a cap on an Android org.json reserialization (which escapes '/').
    const val MAX_WIRE_BYTES = 96 * 1024
    const val MAX_PAGE = 8
    const val MAX_TRACE_JSON_LIMIT = 128
    const val MAX_TRACE_BIN_LIMIT = 4096
    const val CAPACITY = 128
    val DATA_METHODS = setOf("agent.bulk.events", "agent.bulk.read")
    val READ_METHODS = DATA_METHODS + "agent.bulk.authorize"
    fun socketName(pid: Int, starttimeTicks: String): String {
        require(pid > 0 && Regex("[0-9]{1,24}").matches(starttimeTicks))
        return "adh.bulk.$pid.$starttimeTicks"
    }
}
