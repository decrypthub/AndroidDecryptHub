package com.adh.daemon.device

import com.adh.core.ScopeJson
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.CodingErrorAction

/** Bounded raw kernel observations only. Classification/symbolization stays on PC.
 * Fixed proc paths, no Agent command, shell, ptrace, signals or process restart. */
internal class DeviceRuntimeDiagnostics(
    private val scopes: ScopeDocuments,
    private val processes: ProcessCatalog,
    private val packages: AgentPackageVerifier,
    private val proc: File = File("/proc"),
    private val freezerRead: (String) -> String = { boundedText(File(it), 4096) },
) {
    val readMethods = setOf("runtime.diagnostics")
    val writeMethods = emptySet<String>()

    fun validate(method: String, params: JSONObject) {
        if (method !in readMethods) throw DeviceFault("UNSUPPORTED_METHOD", "unknown diagnostic capability")
        if (params.keys().asSequence().any { it !in setOf("target", "afterTid", "limit") }) throw DeviceFault("INVALID_ARGUMENT", "unknown diagnostic field")
        val target = params.optJSONObject("target") ?: throw DeviceFault("INVALID_ARGUMENT", "exact process target required")
        validateTarget(target)
        integer(params, "afterTid", 0, 0, Int.MAX_VALUE)
        integer(params, "limit", 64, 1, 256)
    }

    fun execute(method: String, params: JSONObject): JSONObject {
        validate(method, params)
        val target = params.getJSONObject("target")
        verify(target)
        val errors = JSONArray()
        val before = snapshot(target.getInt("pid"), errors)
        val cgroup = read(File(proc, "${target.getInt("pid")}/cgroup"), 8192, errors)
        val mounts = read(File(proc, "self/mountinfo"), 131072, errors)
        val afterTid = integer(params, "afterTid", 0, 0, Int.MAX_VALUE)
        val limit = integer(params, "limit", 64, 1, 256)
        val taskDir = File(proc, "${target.getInt("pid")}/task")
        val names = taskDir.list() ?: throw DeviceFault("PROC_UNAVAILABLE", "thread directory unavailable")
        if (names.size > 8192) throw DeviceFault("BYTE_LIMIT", "thread directory exceeds observation budget")
        val tids = names.mapNotNull { it.toIntOrNull()?.takeIf { n -> n > afterTid } }.sorted()
        val threads = JSONArray()
        var bytes = 0
        for (tid in tids.take(limit)) {
            val base = File(taskDir, tid.toString())
            val row = JSONObject().put("tid", tid)
            val status = read(File(base, "status"), 16384, errors)?.lineSequence()
                ?.filter { line -> STATUS_KEYS.any { line.startsWith("$it:") } }?.joinToString("\n")
            if (status != null) row.put("status", status.take(2048))
            read(File(base, "stat"), 2048, errors)?.let { row.put("stat", it) }
            read(File(base, "wchan"), 256, errors)?.let { row.put("wchan", it) }
            val size = row.toString().toByteArray(Charsets.UTF_8).size
            if (bytes + size > 512 * 1024) break
            bytes += size; threads.put(row)
        }
        val freezer = JSONArray()
        for ((path, kind) in freezerPaths(cgroup.orEmpty(), mounts.orEmpty())) {
            val row = JSONObject().put("path", path).put("kind", kind)
            try { row.put("text", freezerRead(path)) } catch (_: Exception) { errors.put("unreadable:$path") }
            freezer.put(row)
        }
        val after = snapshot(target.getInt("pid"), errors)
        verify(target) // no attribution to a reused PID or revoked APP permission
        val lastGroup = read(File(proc, "${target.getInt("pid")}/cgroup"), 8192, errors)
        val moved = cgroup != lastGroup
        if (moved) errors.put("cgroup changed during observation; freezer evidence discarded")
        val lastTid = if (threads.length() == 0) afterTid else threads.getJSONObject(threads.length() - 1).getInt("tid")
        return JSONObject().put("target", JSONObject(target.toString())).put("observedAtMs", System.currentTimeMillis())
            .put("before", before).put("after", after).put("threads", threads)
            .put("freezer", if (moved) JSONArray() else freezer).put("errors", errors)
            .put("page", JSONObject().put("afterTid", afterTid).put("nextTid", lastTid)
                .put("hasMore", tids.any { it > lastTid }).put("returned", threads.length()).put("observedEntries", names.size))
            .put("nonAtomic", true).put("agentContacted", false)
    }

    private fun verify(target: JSONObject) {
        val pkg = target.getString("package")
        if (!ScopeJson.decode(scopes.raw()).contains(pkg)) throw DeviceFault("TARGET_DENIED", "APP is not authorized")
        val actual = processes.identity(target.getInt("pid"))
        for (key in listOf("package", "process", "pid", "uid", "starttimeTicks")) if (actual.get(key).toString() != target.get(key).toString())
            throw DeviceFault("TARGET_CHANGED", "diagnostic process generation changed")
        packages.verify(pkg, actual.getInt("uid"))
    }

    private fun snapshot(pid: Int, errors: JSONArray): JSONObject {
        val dir = File(proc, pid.toString())
        val result = JSONObject().put("exists", if (dir.isDirectory) true else JSONObject.NULL)
        for ((name, cap) in listOf("status" to 16384, "stat" to 8192, "cmdline" to 4096, "wchan" to 256))
            read(File(dir, name), cap, errors)?.let { result.put(name, it) }
        return result
    }

    private fun read(file: File, cap: Int, errors: JSONArray): String? = try { boundedText(file, cap) }
        catch (_: Exception) { errors.put("unreadable:${file.path}"); null }

    companion object {
        private val STATUS_KEYS = setOf("Name", "State", "Tgid", "Pid", "TracerPid", "Uid", "Threads")
        fun boundedText(file: File, cap: Int): String = file.inputStream().use { stream ->
            val buffer = ByteArray(cap + 1); var count = 0
            while (count < buffer.size) { val n = stream.read(buffer, count, buffer.size - count); if (n < 0) break; if (n == 0) throw DeviceFault("PROC_UNAVAILABLE", "kernel read did not progress"); count += n }
            if (count > cap) throw DeviceFault("BYTE_LIMIT", "kernel observation exceeds byte budget")
            val bytes = buffer.copyOf(count)
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        }
        fun validateTarget(target: JSONObject) {
            if (!Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+").matches(target.optString("package")) ||
                target.opt("process") !is String || target.getString("process").length !in 1..511 || target.getString("process").any { it < ' ' } ||
                !Regex("[0-9]{1,24}").matches(target.optString("starttimeTicks"))) throw DeviceFault("INVALID_ARGUMENT", "exact package/process/starttime required")
            integer(target, "pid", -1, 1, Int.MAX_VALUE); integer(target, "uid", -1, 0, Int.MAX_VALUE)
        }
        fun integer(params: JSONObject, name: String, default: Int, low: Int, high: Int): Int {
            val value = params.opt(name) ?: return default.also { if (it !in low..high) throw DeviceFault("INVALID_ARGUMENT", "$name required") }
            if (value !is Int && value !is Long || (value as Number).toLong() !in low.toLong()..high.toLong()) throw DeviceFault("INVALID_ARGUMENT", "$name outside budget")
            return value.toInt()
        }
        fun freezerPaths(cgroup: String, mounts: String): List<Pair<String, String>> {
            fun decode(s: String) = Regex("\\\\([0-7]{3})").replace(s) { it.groupValues[1].toInt(8).toChar().toString() }
            fun safe(s: String) = s.startsWith('/') && s.length <= 1024 && s.split('/').none { it == ".." || it == "." } && s.none { it < ' ' || it == '\\' }
            val groups = cgroup.lineSequence().map { it.split(':', limit = 3) }.filter { it.size == 3 }.toList()
            val result = mutableListOf<Pair<String, String>>()
            for (line in mounts.lineSequence()) {
                val halves = line.split(" - ", limit = 2); if (halves.size != 2) continue
                val left = halves[0].split(' '); val right = halves[1].split(' ')
                if (left.size < 5 || right.size < 3) continue
                val v2 = right[0] == "cgroup2"
                if (!v2 && !(right[0] == "cgroup" && right[2].split(',').contains("freezer"))) continue
                val base = decode(left[3]); val mount = decode(left[4])
                if (!safe(base) || !safe(mount) || !(mount == "/sys/fs/cgroup" || mount.startsWith("/sys/fs/cgroup/") || mount == "/dev/freezer" || mount.startsWith("/dev/freezer/"))) continue
                for (group in groups) {
                    if (if (v2) group[1].isNotEmpty() else !group[1].split(',').contains("freezer")) continue
                    val path = decode(group[2]); if (!safe(path) || !(base == "/" || path == base || path.startsWith("$base/"))) continue
                    val suffix = if (base == "/") path else path.removePrefix(base)
                    val dir = mount.trimEnd('/') + "/" + suffix.trimStart('/')
                    if (v2) { result.add("${dir.trimEnd('/')}/cgroup.events" to "events"); result.add("${dir.trimEnd('/')}/cgroup.freeze" to "request") }
                    else result.add("${dir.trimEnd('/')}/freezer.state" to "v1")
                }
            }
            return result.distinct().take(16)
        }
    }
}
