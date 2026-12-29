package com.adh.core

/** M1 ordinary-read subset. Complex queries/effects require the negotiated controller path. */
object AgentRuntime {
    const val PROTOCOL = "adh.runtime/1"
    val READ_OPS = setOf("ping", "maps", "read", "list_dir", "read_file")
    const val MAX_ROUTES = 16
    const val REQUEST_BUDGET_MS = 10_000
    const val MAX_REQUEST_BUDGET_MS = DeviceRpc.MAX_BUDGET_MS.toInt()

    fun socketName(pid: Int, starttimeTicks: String): String {
        require(pid > 0 && Regex("[0-9]{1,24}").matches(starttimeTicks))
        return "adh.runtime.$pid.$starttimeTicks"
    }
}
