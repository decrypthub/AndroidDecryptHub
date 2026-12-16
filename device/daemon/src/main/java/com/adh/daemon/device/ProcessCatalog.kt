package com.adh.daemon.device

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.NoSuchFileException

/**
 * True only when the pid entry really left /proc. Android's FileInputStream throws the same
 * FileNotFoundException for EACCES/EMFILE too. Only positive missing-file/process
 * evidence means exit; every other I/O failure is inaccessible, never an empty view.
 */
internal fun processVanished(error: Exception): Boolean {
    if (error is NoSuchFileException) return true
    if (error !is FileNotFoundException) return false
    val message = error.message?.lowercase().orEmpty()
    return message.contains("no such file or directory") || message.contains("no such process") ||
        Regex("\\b(enoent|esrch)\\b").containsMatchIn(message)
}

internal class ProcessCatalog(private val proc: File = File("/proc")) {
    /** Exact, bounded generation check for a single Agent; never infer identity from a PID. */
    fun identity(pid: Int): JSONObject {
        require(pid > 0)
        val dir = File(proc, pid.toString())
        return try {
            val command = java.nio.file.Files.newInputStream(File(dir, "cmdline").toPath()).use { input ->
                val bytes = ByteArray(4096)
                val count = input.read(bytes)
                require(count in 1 until bytes.size) { "process command is missing or truncated" }
                String(bytes, 0, count, Charsets.UTF_8).substringBefore('\u0000')
            }
            require(command.isNotBlank())
            val stat = String(java.nio.file.Files.readAllBytes(File(dir, "stat").toPath()), Charsets.UTF_8)
            require(stat.length <= 64 * 1024 && stat.startsWith("$pid ("))
            val fields = stat.substring(stat.lastIndexOf(')') + 2).trim().split(Regex("\\s+"))
            val start = fields[19]
            require(Regex("[0-9]{1,24}").matches(start))
            val status = String(java.nio.file.Files.readAllBytes(File(dir, "status").toPath()), Charsets.UTF_8)
            require(status.length <= 64 * 1024)
            val uid = status.lineSequence().first { it.startsWith("Uid:") }.substringAfter(':').trim().split(Regex("\\s+"))[0].toInt()
            require(uid >= 0)
            JSONObject().put("pid", pid).put("uid", uid).put("userId", uid / 100000).put("starttimeTicks", start)
                .put("process", command).put("package", command.substringBefore(':'))
        } catch (error: Exception) {
            if (processVanished(error)) throw DeviceFault("TARGET_NOT_FOUND", "Agent process exited before dispatch")
            throw DeviceFault("IDENTITY_UNVERIFIED", "cannot verify exact Agent process generation")
        }
    }

    fun list(packageName: String, offset: Int = 0, limit: Int = 200, userId: Int = 0): JSONObject {
        require(userId >= 0)
        val rows = mutableListOf<JSONObject>()
        var inaccessible = 0
        val directories = proc.listFiles() ?: throw DeviceFault("PROC_UNAVAILABLE", "process directory unavailable")
        for (dir in directories.filter { it.name.toIntOrNull() != null }.take(8192)) {
            val command = try { java.nio.file.Files.newInputStream(File(dir, "cmdline").toPath()).use { val bytes = ByteArray(4096); val count = it.read(bytes); if (count < 0) "" else String(bytes, 0, count).substringBefore('\u0000') } }
                catch (error: Exception) { if (vanished(error)) continue; inaccessible++; continue }
            if (command.isBlank() || packageName.isNotEmpty() && command != packageName && !command.startsWith("$packageName:")) continue
            val row = try {
                val stat = String(java.nio.file.Files.readAllBytes(File(dir, "stat").toPath()), Charsets.UTF_8)
                val fields = stat.substring(stat.lastIndexOf(')') + 2).trim().split(Regex("\\s+"))
                val start = fields[19]; require(Regex("[0-9]+").matches(start))
                val uid = java.nio.file.Files.newBufferedReader(File(dir, "status").toPath()).useLines { lines -> lines.first { it.startsWith("Uid:") }.substringAfter(':').trim().split(Regex("\\s+"))[0].toInt() }
                require(uid >= 0)
                JSONObject().put("pid", dir.name.toInt()).put("uid", uid).put("userId", uid / 100000).put("starttimeTicks", start).put("process", command).put("package", command.substringBefore(':'))
            } catch (error: Exception) { if (vanished(error)) continue; inaccessible++; continue }
            if (row.getInt("userId") == userId) rows.add(row)
        }
        rows.sortBy { it.getInt("pid") }
        return JSONObject().put("processes", JSONArray(rows.drop(offset).take(limit))).put("total", rows.size).put("nextOffset", if (offset + limit < rows.size) offset + limit else JSONObject.NULL)
            .put("complete", inaccessible == 0 && directories.size <= 8192).put("inaccessible", inaccessible)
    }

    /**
     * A process exiting between listFiles() and the per-pid reads is normal, not an unknown:
     * counting it made `complete` flip at random and every write then failed its precondition
     * (IDENTITY_UNVERIFIED) even though nothing had changed for the target package.
     *
     * Android reports EACCES through the same FileNotFoundException type, so the type alone is
     * not enough: treating a denied read as "gone" would hide a process the fence never saw.
     */
    private fun vanished(error: Exception): Boolean = processVanished(error)

    fun verify(packageName: String, expected: JSONArray, userId: Int = 0) {
        require(expected.length() <= 128)
        for (n in 0 until expected.length()) {
            val row = expected.getJSONObject(n)
            require(row.getInt("uid") / 100000 == userId && (!row.has("userId") || row.getInt("userId") == userId))
        }
        // One rescan: an incomplete first pass is usually a process that just exited. A second
        // incomplete pass is reported as such instead of being retried forever.
        var actual = list(packageName, 0, 128, userId)
        if (!actual.getBoolean("complete") || actual.getInt("total") > 128) actual = list(packageName, 0, 128, userId)
        if (!actual.getBoolean("complete") || actual.getInt("total") > 128) throw DeviceFault("IDENTITY_UNVERIFIED", "cannot verify all current package processes")
        fun identities(array: JSONArray): String = (0 until array.length()).map { array.getJSONObject(it) }.map {
            "${it.getInt("pid")}:${it.getInt("uid")}:${it.getString("starttimeTicks")}" }.sorted().joinToString(",")
        if (identities(actual.getJSONArray("processes")) != identities(expected)) throw DeviceFault("TARGET_CHANGED", "package process generations changed before dispatch")
    }
}
