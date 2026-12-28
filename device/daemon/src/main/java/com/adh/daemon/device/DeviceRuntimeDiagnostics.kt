package com.adh.daemon.device

import com.adh.core.ScopeJson
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.CodingErrorAction
import java.nio.file.StandardOpenOption
import java.util.Base64

/** Bounded raw kernel observations & Mode-0 Agentless procfs helpers. Classification/symbolization stays on PC.
 * Fixed proc/cgroup paths, no Agent command, shell, ptrace, signals or process restart. */
internal class DeviceRuntimeDiagnostics(
    private val scopes: ScopeDocuments,
    private val processes: ProcessCatalog,
    private val packages: AgentPackageVerifier,
    private val proc: File = File("/proc"),
    private val freezerRead: (String) -> String = { boundedText(File(it), 4096) },
) {
    internal var freezerWrite: (String, String) -> Unit = { path, text -> File(path).writeText(text, Charsets.UTF_8) }
    val readMethods = setOf("runtime.diagnostics", "runtime.oopMaps", "runtime.oopMemoryRead")
    val writeMethods = setOf("runtime.thaw")

    fun validate(method: String, params: JSONObject) {
        if (method !in readMethods + writeMethods) throw DeviceFault("UNSUPPORTED_METHOD", "unknown diagnostic capability")
        val target = params.optJSONObject("target") ?: throw DeviceFault("INVALID_ARGUMENT", "exact process target required")
        validateTarget(target)
        when (method) {
            "runtime.diagnostics" -> {
                if (params.keys().asSequence().any { it !in setOf("target", "afterTid", "limit") }) throw DeviceFault("INVALID_ARGUMENT", "unknown diagnostic field")
                integer(params, "afterTid", 0, 0, Int.MAX_VALUE)
                integer(params, "limit", 64, 1, 256)
            }
            "runtime.thaw" -> {
                if (params.keys().asSequence().any { it !in setOf("target") }) throw DeviceFault("INVALID_ARGUMENT", "unknown thaw field")
            }
            "runtime.oopMaps" -> {
                if (params.keys().asSequence().any { it !in setOf("target", "filter", "offset", "limit") }) throw DeviceFault("INVALID_ARGUMENT", "unknown oopMaps field")
                val filter = params.optString("filter", "")
                if (filter.length > 256 || filter.any { it < ' ' }) throw DeviceFault("INVALID_ARGUMENT", "invalid maps filter")
                integer(params, "offset", 0, 0, 65536)
                integer(params, "limit", 128, 1, 512)
            }
            "runtime.oopMemoryRead" -> {
                if (params.keys().asSequence().any { it !in setOf("target", "addr", "size") }) throw DeviceFault("INVALID_ARGUMENT", "unknown oopMemoryRead field")
                val addrStr = params.optString("addr", "")
                if (!Regex("0x[0-9a-fA-F]{1,16}").matches(addrStr)) throw DeviceFault("INVALID_ARGUMENT", "addr must be a hex address")
                memoryAddress(addrStr)
                integer(params, "size", -1, 1, 65536)
            }
        }
    }

    fun execute(method: String, params: JSONObject): JSONObject {
        validate(method, params)
        return when (method) {
            "runtime.thaw" -> executeThaw(params)
            "runtime.oopMaps" -> executeOopMaps(params)
            "runtime.oopMemoryRead" -> executeOopMemoryRead(params)
            else -> executeDiagnostics(params)
        }
    }

    private fun executeThaw(params: JSONObject): JSONObject {
        val target = params.getJSONObject("target")
        verify(target)
        val pid = target.getInt("pid")
        val errors = JSONArray()
        val cgroup = read(File(proc, "$pid/cgroup"), 8192, errors) ?: throw DeviceFault("PROC_UNAVAILABLE", "cgroup unreadable")
        val mounts = read(File(proc, "self/mountinfo"), 131072, errors) ?: throw DeviceFault("PROC_UNAVAILABLE", "mountinfo unreadable")
        val candidates = freezerPaths(cgroup, mounts).filter { it.second == "request" || it.second == "v1" }
        val results = JSONArray()
        var thawedCount = 0
        var writeErrors = 0
        var writeAttempts = 0
        for ((path, kind) in candidates) {
            val prev = runCatching { freezerRead(path).trim() }.getOrNull()
            val desired = if (kind == "request") "0\n" else "THAWED\n"
            val row = JSONObject().put("path", path).put("kind", kind).put("previous", prev ?: JSONObject.NULL)
            var written = false
            writeAttempts++
            try {
                freezerWrite(path, desired)
                written = true
            } catch (e: Exception) {
                row.put("ok", false).put("error", e.message ?: "write failed")
                errors.put("thaw_failed:$path")
                writeErrors++
            }
            if (written) {
                val after = runCatching { freezerRead(path).trim() }
                if (after.isFailure) {
                    throw DeviceFault("THAW_VERIFY_FAILED", "freezer write completed but verification failed at $path", true)
                }
                row.put("written", desired.trim()).put("current", after.getOrNull() ?: JSONObject.NULL).put("ok", true)
                thawedCount++
            }
            results.put(row)
        }
        // Once any cgroup write has been attempted, a target/scope verification failure
        // cannot be reported as a definite failure: the thaw may already have taken effect.
        try { verify(target) }
        catch (error: DeviceFault) {
            if (writeAttempts > 0 && !error.uncertain) throw DeviceFault(error.code, error.message, true)
            throw error
        } catch (error: Exception) {
            if (writeAttempts > 0) throw DeviceFault("TARGET_CHANGED", "target verification failed after cgroup writes", true)
            throw error
        }
        return JSONObject()
            .put("ok", writeErrors == 0)
            .put("partial", thawedCount > 0 && writeErrors > 0)
            .put("target", JSONObject(target.toString()))
            .put("thawedPaths", thawedCount)
            .put("candidates", candidates.size)
            .put("results", results)
            .put("errors", errors)
            .put("agentContacted", false)
    }

    private fun executeOopMaps(params: JSONObject): JSONObject {
        val target = params.getJSONObject("target")
        verify(target)
        val pid = target.getInt("pid")
        val filter = params.optString("filter", "").lowercase()
        val offset = integer(params, "offset", 0, 0, 65536)
        val limit = integer(params, "limit", 128, 1, 512)
        val mapsFile = File(proc, "$pid/maps")
        val matched = mutableListOf<JSONObject>()
        var total = 0
        var rowsBytes = 0
        var budgetExceeded = false
        val maxRowsBytes = MAX_MAPS_RESULT_BYTES - MAPS_RESULT_RESERVE_BYTES
        try {
            mapsFile.bufferedReader(Charsets.UTF_8).use { reader ->
                var lines = 0
                while (true) {
                    val line = reader.readLine() ?: break
                    if (++lines > 65536) break
                    if (filter.isNotEmpty() && !line.lowercase().contains(filter)) continue
                    val m = MAPS_LINE.matchEntire(line) ?: continue
                    val index = total
                    total++
                    if (index < offset) continue
                    if (matched.size >= limit || budgetExceeded) continue
                    val row = JSONObject()
                        .put("start", "0x" + m.groupValues[1])
                        .put("end", "0x" + m.groupValues[2])
                        .put("perms", m.groupValues[3])
                        .put("offset", "0x" + m.groupValues[4])
                        .put("path", m.groupValues[5].trim())
                    val size = row.toString().toByteArray(Charsets.UTF_8).size + if (matched.isEmpty()) 0 else 1
                    if (rowsBytes + size > maxRowsBytes) {
                        if (matched.isEmpty()) throw DeviceFault("BYTE_LIMIT", "runtime.oopMaps row exceeds response budget")
                        budgetExceeded = true
                        continue
                    }
                    matched.add(row)
                    rowsBytes += size
                }
            }
        } catch (error: DeviceFault) { throw error }
        catch (e: Exception) {
            throw DeviceFault("PROC_UNAVAILABLE", "unable to read /proc/$pid/maps: ${e.message ?: "error"}")
        }
        verify(target)
        fun buildResult(): JSONObject {
            val hasMore = total > offset + matched.size
            return JSONObject()
                .put("ok", true)
                .put("target", JSONObject(target.toString()))
                .put("total", total)
                .put("offset", offset)
                .put("count", matched.size)
                .put("hasMore", hasMore)
                .put("nextOffset", if (hasMore) offset + matched.size else JSONObject.NULL)
                .put("maps", JSONArray(matched))
                .put("agentContacted", false)
        }
        // Reserve for the response envelope/metadata, then enforce the exact result bound.
        var result = buildResult()
        while (matched.isNotEmpty() && result.toString().toByteArray(Charsets.UTF_8).size > MAX_MAPS_RESULT_BYTES) {
            matched.removeAt(matched.size - 1)
            result = buildResult()
        }
        if (result.toString().toByteArray(Charsets.UTF_8).size > MAX_MAPS_RESULT_BYTES) {
            throw DeviceFault("BYTE_LIMIT", "runtime.oopMaps response metadata exceeds budget")
        }
        return result
    }

    private fun executeOopMemoryRead(params: JSONObject): JSONObject {
        val target = params.getJSONObject("target")
        verify(target)
        val pid = target.getInt("pid")
        val addrStr = params.getString("addr")
        // Never mask high bits: Android arm64 user VAs are below 2^48; tagged/kernel addresses
        // are rejected instead of silently reading a different address.
        val va = memoryAddress(addrStr)
        val size = integer(params, "size", -1, 1, 65536)
        val memFile = File(proc, "$pid/mem")
        val buf = ByteBuffer.allocate(size)
        var got = 0
        try {
            FileChannel.open(memFile.toPath(), StandardOpenOption.READ).use { ch ->
                while (got < size) {
                    val n = ch.read(buf, va + got)
                    if (n <= 0) break
                    got += n
                }
            }
        } catch (e: Exception) {
            if (got == 0) throw DeviceFault("MEMORY_UNREADABLE", "out-of-process /proc/$pid/mem read failed at $addrStr: ${e.message ?: "unreadable"}")
        }
        verify(target)
        val outBytes = buf.array().copyOf(got)
        return JSONObject()
            .put("ok", true)
            .put("target", JSONObject(target.toString()))
            .put("addr", "0x" + java.lang.Long.toHexString(va))
            .put("requested", size)
            .put("got", got)
            .put("short", got < size)
            .put("base64", Base64.getEncoder().encodeToString(outBytes))
            .put("agentContacted", false)
    }

    private fun executeDiagnostics(params: JSONObject): JSONObject {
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
        private const val MAX_MAPS_RESULT_BYTES = 512 * 1024
        private const val MAPS_RESULT_RESERVE_BYTES = 8 * 1024
        private val STATUS_KEYS = setOf("Name", "State", "Tgid", "Pid", "TracerPid", "Uid", "Threads")
        private val MAPS_LINE = Regex("^([0-9a-fA-F]+)-([0-9a-fA-F]+)\\s+(\\S+)\\s+([0-9a-fA-F]+)\\s+\\S+\\s+\\d+\\s*(.*)$")
        /** Parses a full 0x-prefixed user VA; rejects anything above 48 bits instead of masking. */
        fun memoryAddress(addrStr: String): Long {
            val value = try { java.math.BigInteger(addrStr.substring(2), 16) }
            catch (_: Exception) { throw DeviceFault("INVALID_ARGUMENT", "addr must be a hex address") }
            if (value.signum() == 0) throw DeviceFault("INVALID_ARGUMENT", "addr must be nonzero")
            if (value.bitLength() > 48) throw DeviceFault("INVALID_ARGUMENT", "addr outside supported 48-bit user virtual address range")
            return value.toLong()
        }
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
                    if (v2) {
                        val trimmed = dir.trimEnd('/')
                        result.add("$trimmed/cgroup.events" to "events")
                        result.add("$trimmed/cgroup.freeze" to "request")
                        // Android 15 CachedAppOptimizer freezes the parent uid_<uid>/cgroup.freeze while
                        // leaving pid_<pid>/cgroup.freeze == 0; walk up intermediate sub-cgroups (never root mount).
                        var parent = trimmed.substringBeforeLast('/', "")
                        val rootMount = mount.trimEnd('/')
                        var depth = 0
                        while (parent.length > rootMount.length && parent.startsWith("$rootMount/") && depth < 4) {
                            result.add("$parent/cgroup.freeze" to "request")
                            parent = parent.substringBeforeLast('/', "")
                            depth++
                        }
                    } else result.add("${dir.trimEnd('/')}/freezer.state" to "v1")
                }
            }
            return result.distinct().take(16)
        }
    }
}
