package com.adh.core

/** M1 D06 allows only bounded local reads; scans/JNI/ELF traversal stay on the existing PC path. */
object AgentRuntime {
    const val PROTOCOL = "adh.runtime/1"
    val READ_OPS = setOf("ping", "maps", "read", "list_dir", "read_file")
    const val MAX_ROUTES = 16
    const val REQUEST_BUDGET_MS = 10_000

    fun socketName(pid: Int, starttimeTicks: String): String {
        require(pid > 0 && Regex("[0-9]{1,24}").matches(starttimeTicks))
        return "adh.runtime.$pid.$starttimeTicks"
    }
}
