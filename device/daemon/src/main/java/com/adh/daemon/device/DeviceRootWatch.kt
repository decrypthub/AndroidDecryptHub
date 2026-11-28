package com.adh.daemon.device

import com.adh.core.DeviceRpc
import com.adh.core.ScopeJson
import org.json.JSONArray
import org.json.JSONObject
import java.io.*
import java.security.MessageDigest
import java.nio.charset.CodingErrorAction
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Fixed, SHA-pinned kernel collector. No arbitrary executable or shell API.
 * Bounded raw transfer scratch only; interpretation and durable history are PC work. */
internal class DeviceRootWatch(
    private val files: DeviceFiles,
    private val scopes: ScopeDocuments,
    private val processes: ProcessCatalog,
    private val packages: AgentPackageVerifier,
    private val expectedSha256: String,
    private val requireOwner: (DevicePrincipal, JSONObject) -> String,
    private val helper: File = File("/data/adb/modules/adh/bin/adh-root-watch"),
    private val launch: (List<String>) -> Process = { ProcessBuilder(it).start() },
) {
    val readMethods = setOf("rootWatch.status", "rootWatch.authorize", "rootWatch.read")
    val writeMethods = setOf("rootWatch.prepare", "rootWatch.start", "rootWatch.stop")
    val enabled: Boolean get() = Regex("[a-f0-9]{64}").matches(expectedSha256)
    private data class Entry(val seq: Int, val offset: Long, val bytes: Int)
    private class Run(val id: String, val principal: String, val session: String, val owner: String, val target: JSONObject, val tid: Int,
                      val file: File, val stop: File, val process: Process) {
        val ready = CountDownLatch(1)
        val index = mutableListOf<Entry>()
        @Volatile var running = true
        @Volatile var readyRecord: JSONObject? = null
        @Volatile var summary: JSONObject? = null
        @Volatile var error: String? = null
        @Volatile var exitCode: Int? = null
        @Volatile var stderr = ""
    }
    private val runs = ConcurrentHashMap<String, Run>()
    private val dataTickets = DeviceDataTickets<Run>()
    private val directory = File(files.directory, "root-watch")

    fun validate(method: String, params: JSONObject) {
        if (method !in readMethods + writeMethods || !enabled) throw DeviceFault("UNSUPPORTED_METHOD", "pinned collector is not available in this build")
        when (method) {
            "rootWatch.prepare" -> if (params.length() != 0) throw DeviceFault("INVALID_ARGUMENT", "prepare has no shell or path arguments")
            "rootWatch.start" -> {
                if (params.keys().asSequence().any { it !in setOf("target", "handle", "spec") }) throw DeviceFault("INVALID_ARGUMENT", "unknown collector field")
                DeviceRuntimeDiagnostics.validateTarget(params.getJSONObject("target")); specification(params.getJSONObject("spec"))
                if (!Regex("[a-f0-9]{64}").matches(params.optString("handle"))) throw DeviceFault("INVALID_ARGUMENT", "controller handle required")
            }
            else -> {
                if (method == "rootWatch.status" && !params.has("id")) return
                if (!Regex("[a-f0-9-]{36}").matches(params.optString("id"))) throw DeviceFault("INVALID_ARGUMENT", "exact collector run id required")
                if (method == "rootWatch.read") {
                    if (!Regex("[a-f0-9]{64}").matches(params.optString("ticket"))) throw DeviceFault("DATA_TICKET_INVALID", "base owner must authorize an independent data session")
                    if (params.keys().asSequence().any { it !in setOf("id", "ticket", "afterSeq", "limit") }) throw DeviceFault("INVALID_ARGUMENT", "unknown collector data field")
                    integer(params, "afterSeq", 0, 0, 2048); integer(params, "limit", 8, 1, 32)
                }
            }
        }
    }

    fun execute(method: String, params: JSONObject, principal: DevicePrincipal): JSONObject {
        validate(method, params); principal.authorize(method)
        return when (method) {
            "rootWatch.prepare" -> prepare()
            "rootWatch.start" -> start(params, principal)
            "rootWatch.status" -> if (params.has("id")) status(owned(params, principal)) else {
                if (params.optBoolean("inspect")) principal.authorize("operations.resolve")
                JSONObject().put("runs", JSONArray(runs.values.filter { params.optBoolean("inspect") || it.principal == principal.id && it.session == principal.sessionId }.map { status(it) }))
                    .put("notFoundDoesNotProveUnsent", true)
            }
            "rootWatch.authorize" -> owned(params, principal).let { run ->
                readable(run, principal)
                dataTickets.issue(principal, run.id, run).put("id", run.id)
            }
            "rootWatch.read" -> {
                val access = dataTickets.acquire(params.getString("ticket"), principal, params.getString("id"))
                val run = access.value; readable(run, principal)
                val result = read(run, params)
                readable(run, principal); dataTickets.consume(access, principal, run.id, result.toString().toByteArray(Charsets.UTF_8).size)
                result
            }
            "rootWatch.stop" -> owned(params, principal).let { run ->
                // Reducing this exact run is allowed even after its Agent lease expired.
                // Never signal a reusable target/collector PID. Only the private run nonce.
                if (run.running) run.stop.createNewFile()
                status(run).put("stopRequested", true)
            }
            else -> throw DeviceFault("UNSUPPORTED_METHOD", "unknown collector capability")
        }
    }

    fun disconnected(principal: DevicePrincipal) = dataTickets.disconnected(principal)
    private fun readable(run: Run, principal: DevicePrincipal) {
        principal.authorize("rootWatch.read")
        if (runs[run.id] !== run) throw DeviceFault("TRANSFER_EXPIRED", "collector source is no longer retained")
        if (!ScopeJson.decode(scopes.raw()).contains(run.target.getString("package"))) throw DeviceFault("TARGET_DENIED", "collector APP permission was revoked")
        packages.verify(run.target.getString("package"), run.target.getInt("uid"))
        // Completed evidence retains its original process generation. Requiring the old
        // PID to still exist would incorrectly turn process exit into lost history.
    }

    fun assertNoActive(target: JSONObject) {
        if (runs.values.any { it.running && sameTarget(it.target, target) }) throw DeviceFault("EXTERNAL_RESOURCES_ACTIVE", "owned root collector is still active; stop or wait before controller release/recovery")
    }

    private fun prepare(): JSONObject {
        checkHelper()
        val version = command(listOf("--version"), 2000).trim()
        if (version != VERSION) throw DeviceFault("HELPER_VERSION_MISMATCH", "collector protocol differs")
        val output = command(listOf("--self-test"), 10000)
        val result = try { JSONObject(output.lineSequence().filter { it.isNotBlank() }.last()) } catch (_: Exception) { throw DeviceFault("HELPER_INVALID_REPLY", "collector self-test did not return bounded JSON") }
        if (!result.optBoolean("selfTest") || !result.optBoolean("complete") || result.optInt("samples") < 2) throw DeviceFault("HELPER_SELFTEST_FAILED", "kernel collector self-test failed")
        checkHelper()
        return JSONObject().put("ok", true).put("version", VERSION).put("sha256", expectedSha256).put("selfTest", result)
    }

    private fun start(params: JSONObject, principal: DevicePrincipal): JSONObject = synchronized(runs) {
        val target = params.getJSONObject("target"); verify(target)
        val owner = requireOwner(principal, params)
        checkHelper()
        if (runs.values.count { it.running } >= 4) throw DeviceFault("RESOURCE_LIMIT", "at most four bounded collectors")
        if (runs.size >= 64) {
            val old = runs.values.firstOrNull { !it.running } ?: throw DeviceFault("RESOURCE_LIMIT", "collector scratch full")
            runs.remove(old.id); old.file.delete(); old.stop.delete()
        }
        check(directory.mkdirs() || directory.isDirectory)
        if (directory.canonicalFile != directory.absoluteFile || java.nio.file.Files.isSymbolicLink(directory.toPath())) throw DeviceFault("PATH_DENIED", "collector scratch is not a private ordinary directory")
        val id = UUID.randomUUID().toString(); val output = File(directory, "$id.jsonl"); val stop = File(directory, "$id.stop")
        check(output.createNewFile())
        val spec = params.getJSONObject("spec")
        val args = mutableListOf(helper.absolutePath, target.getInt("pid").toString(), spec.getInt("tid").toString(), spec.getString("addr"),
            spec.getInt("width").toString(), spec.getString("mode"), spec.getInt("durationMs").toString(), spec.getInt("maxEvents").toString(), spec.getInt("stackBytes").toString(), stop.absolutePath)
        for (i in 0 until spec.optJSONArray("breakpoints").let { it?.length() ?: 0 }) args.add(spec.getJSONArray("breakpoints").getString(i))
        for (i in 0 until spec.optJSONArray("mem").let { it?.length() ?: 0 }) args.add("mem=" + spec.getJSONArray("mem").getString(i))
        // Recheck immediately before fixed executable dispatch.
        verify(target); requireOwner(principal, params); checkHelper()
        val process = try { launch(args) } catch (_: Exception) { output.delete(); throw DeviceFault("HELPER_START_FAILED", "fixed collector could not be started") }
        val run = Run(id, principal.id, principal.sessionId, owner, JSONObject(target.toString()), spec.getInt("tid"), output, stop, process)
        runs[id] = run
        Thread({ consume(run) }, "adh-root-watch-$id").apply { isDaemon = true; start() }
        Thread({
            val bytes = ByteArray(1024)
            try { process.errorStream.use { input -> while (true) { val n = input.read(bytes); if (n < 0) break; run.stderr = (run.stderr + String(bytes, 0, n, Charsets.UTF_8)).takeLast(4096) } } } catch (_: Exception) { }
        }, "adh-root-watch-stderr").apply { isDaemon = true; start() }
        Thread({
            try { if (!process.waitFor(spec.getInt("durationMs").toLong() + 5000, TimeUnit.MILLISECONDS)) { run.error = "collector exceeded its bounded lifetime"; stop.createNewFile() }
                else { run.exitCode = process.exitValue(); if (run.error != null) run.running = false } }
            catch (_: Exception) { run.error = "collector lifetime could not be confirmed" }
        }, "adh-root-watch-deadline").apply { isDaemon = true; start() }
        if (!run.ready.await(5000, TimeUnit.MILLISECONDS) || run.readyRecord == null) throw DeviceFault("HELPER_START_UNKNOWN", "collector may be running; inspect run $id, no replay", true)
        try { verify(target) } catch (e: Exception) { stop.createNewFile(); throw DeviceFault("TARGET_CHANGED", "target changed during collector startup; exact run stop requested", true) }
        status(run).put("ok", true).put("scope", "one-existing-thread").put("controllerOwner", owner)
    }

    private fun consume(run: Run) {
        try {
            val decoder = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            InputStreamReader(run.process.inputStream, decoder).buffered().use { input ->
                RandomAccessFile(run.file, "rw").use { output ->
                    while (true) {
                        val line = boundedLine(input) ?: break
                        if (line.isBlank()) continue
                        val event = JSONObject(line)
                        val encoded = (event.toString() + "\n").toByteArray(Charsets.UTF_8)
                        if (output.length() + encoded.size > MAX_SCRATCH_BYTES) throw DeviceFault("TRANSFER_LIMIT", "collector raw scratch budget reached")
                        val offset = output.length(); output.seek(offset); output.write(encoded)
                        if (event.has("seq")) synchronized(run) {
                            val seq = event.getInt("seq")
                            if (seq !in 1..2048 || run.index.isNotEmpty() && seq <= run.index.last().seq) throw DeviceFault("HELPER_INVALID_REPLY", "collector sequence is not increasing")
                            run.index.add(Entry(seq, offset, encoded.size))
                        }
                        if (event.optBoolean("ready")) {
                            if (event.optString("version") != VERSION || event.optInt("pid") != run.target.getInt("pid") || event.optInt("tid") != run.tid || event.optInt("collectorPid") <= 0 || event.getInt("collectorPid") == run.target.getInt("pid")) throw DeviceFault("HELPER_INVALID_REPLY", "collector readiness identity mismatch")
                            run.readyRecord = event; run.ready.countDown()
                        } else if (event.has("ready")) { run.error = "collector refused: " + event.optString("stage"); run.ready.countDown() }
                        if (event.optBoolean("done")) run.summary = event
                    }
                    output.fd.sync()
                }
            }
            run.exitCode = run.process.waitFor()
            if (run.summary == null || run.exitCode != 0) run.error = run.error ?: "collector exited without confirmed final accounting"
        } catch (e: Exception) {
            run.error = if (e is DeviceFault) e.code else "collector raw stream failed"
            try { run.stop.createNewFile() } catch (_: Exception) { }
        } finally { run.running = run.process.isAlive; run.ready.countDown() }
    }

    private fun owned(params: JSONObject, principal: DevicePrincipal): Run {
        val run = runs[params.getString("id")] ?: throw DeviceFault("TRANSFER_EXPIRED", "collector result is not retained; absence does not prove it was not executed")
        if (run.principal != principal.id || run.session != principal.sessionId) {
            if (!params.optBoolean("inspect")) throw DeviceFault("PERMISSION_DENIED", "collector belongs to another authenticated session")
            principal.authorize("operations.resolve")
        }
        return run
    }
    private fun status(run: Run): JSONObject = JSONObject().put("id", run.id).put("running", run.running)
        .put("samples", synchronized(run) { run.index.size }).put("target", JSONObject(run.target.toString()))
        .put("complete", !run.running && run.error == null && run.exitCode == 0 && run.summary?.optBoolean("complete") == true)
        .put("summary", run.summary ?: JSONObject.NULL).put("error", run.error ?: JSONObject.NULL).put("exitCode", run.exitCode ?: JSONObject.NULL)
        .put("ready", run.readyRecord ?: JSONObject.NULL).put("controllerOwner", run.owner).put("retention", "bounded-transfer-scratch")
    private fun read(run: Run, params: JSONObject): JSONObject {
        val after = integer(params, "afterSeq", 0, 0, 2048); val limit = integer(params, "limit", 8, 1, 32)
        val entries = synchronized(run) { run.index.filter { it.seq > after }.take(limit) }; val events = JSONArray(); var bytes = 0
        RandomAccessFile(run.file, "r").use { input -> for (entry in entries) {
            if (bytes + entry.bytes > 512 * 1024) break
            val raw = ByteArray(entry.bytes); input.seek(entry.offset); input.readFully(raw); events.put(JSONObject(String(raw, Charsets.UTF_8))); bytes += entry.bytes
        } }
        val next = if (events.length() == 0) after else events.getJSONObject(events.length() - 1).getInt("seq")
        return status(run).put("events", events).put("nextSeq", next).put("hasMore", synchronized(run) { run.index.any { it.seq > next } })
    }
    private fun verify(target: JSONObject) {
        if (!ScopeJson.decode(scopes.raw()).contains(target.getString("package"))) throw DeviceFault("TARGET_DENIED", "collector APP is not authorized")
        val current = processes.identity(target.getInt("pid"))
        for (key in listOf("package", "process", "pid", "uid", "starttimeTicks")) if (current.get(key).toString() != target.get(key).toString()) throw DeviceFault("TARGET_CHANGED", "collector process generation differs")
        packages.verify(target.getString("package"), target.getInt("uid"))
    }
    private fun checkHelper() {
        if (!enabled || !helper.isFile || !helper.canExecute() || java.nio.file.Files.isSymbolicLink(helper.toPath()) || sha(helper) != expectedSha256) throw DeviceFault("HELPER_IDENTITY_MISMATCH", "fixed installed collector does not match this Device build")
    }
    private fun command(args: List<String>, timeout: Long): String {
        checkHelper(); val process = launch(listOf(helper.absolutePath) + args)
        val output = ByteArrayOutputStream(); val done = CountDownLatch(1); var failure: Exception? = null
        Thread({ try { process.inputStream.use { input -> val data = ByteArray(4096); while (true) { val n = input.read(data); if (n < 0) break; if (output.size() + n > 65536) throw DeviceFault("BYTE_LIMIT", "helper response exceeds budget"); output.write(data, 0, n) } } } catch (e: Exception) { failure = e } finally { done.countDown() } }, "adh-root-watch-probe").apply { isDaemon = true; start() }
        if (!process.waitFor(timeout, TimeUnit.MILLISECONDS) || !done.await(1000, TimeUnit.MILLISECONDS)) throw DeviceFault("HELPER_PROBE_UNKNOWN", "fixed helper did not finish; not replayed", true)
        failure?.let { throw it }; if (process.exitValue() != 0) throw DeviceFault("HELPER_PROBE_FAILED", "fixed helper rejected probe")
        return output.toString("UTF-8")
    }
    companion object {
        const val VERSION = "ADH_ROOT_WATCH_V1"
        const val MAX_SCRATCH_BYTES = 64L * 1024 * 1024
        private fun integer(o: JSONObject, name: String, default: Int, low: Int, high: Int) = DeviceRuntimeDiagnostics.integer(o, name, default, low, high)
        private fun sha(file: File): String { val digest = MessageDigest.getInstance("SHA-256"); file.inputStream().use { input -> val data = ByteArray(65536); while (true) { val n = input.read(data); if (n < 0) break; digest.update(data, 0, n) } }; return digest.digest().joinToString("") { "%02x".format(it) } }
        private fun sameTarget(a: JSONObject, b: JSONObject) = listOf("package", "process", "pid", "uid", "starttimeTicks").all { a.opt(it)?.toString() == b.opt(it)?.toString() }
        private fun boundedLine(reader: Reader): String? { val out = StringBuilder(); while (true) { val c = reader.read(); if (c < 0) return if (out.isEmpty()) null else throw DeviceFault("HELPER_INVALID_REPLY", "partial collector record"); if (c == 10) return out.toString(); if (out.length >= 131072) throw DeviceFault("BYTE_LIMIT", "collector record exceeds budget"); out.append(c.toChar()) } }
        fun specification(spec: JSONObject) {
            if (spec.keys().asSequence().any { it !in setOf("tid", "addr", "width", "mode", "durationMs", "maxEvents", "stackBytes", "breakpoints", "mem") }) throw DeviceFault("INVALID_ARGUMENT", "unknown collector specification field")
            integer(spec, "tid", -1, 1, Int.MAX_VALUE); integer(spec, "durationMs", -1, 1, 30000); integer(spec, "maxEvents", -1, 1, 2048)
            val width = integer(spec, "width", -1, 1, 8); val stack = integer(spec, "stackBytes", -1, 0, 16384)
            val addr = spec.optString("addr"); val mode = spec.optString("mode")
            if (!Regex("0x[0-9a-fA-F]{1,16}").matches(addr) || mode !in setOf("r", "w", "rw", "x") || width !in setOf(1, 2, 4, 8) || stack % 8 != 0 || (mode == "x" && width != 4)) throw DeviceFault("INVALID_ARGUMENT", "collector address/mode/alignment outside contract")
            val value = java.math.BigInteger(addr.substring(2), 16)
            if (value.signum() == 0 || value.mod(java.math.BigInteger.valueOf(width.toLong())).signum() != 0) throw DeviceFault("INVALID_ARGUMENT", "collector address is not aligned")
            val bps = spec.optJSONArray("breakpoints") ?: JSONArray(); val mem = spec.optJSONArray("mem") ?: JSONArray()
            if (bps.length() > 3 || mem.length() > 4) throw DeviceFault("INVALID_ARGUMENT", "collector slots exceed budget")
            for (i in 0 until bps.length()) if (!Regex("bp=0x[0-9a-fA-F]{1,16}:[1248]:(r|w|rw|x)").matches(bps.optString(i))) throw DeviceFault("INVALID_ARGUMENT", "invalid fixed breakpoint argument")
            for (i in 0 until mem.length()) if (mem.opt(i) !is String || mem.getString(i).length !in 1..60 || !Regex("@{0,3}(x([0-9]|[12][0-9]|30)|sp|lr|pc)([+-](0x[0-9a-fA-F]+|[0-9]+))?(@(0x[0-9a-fA-F]+|[0-9]+))*(:([1-9][0-9]*|0x[1-9a-fA-F][0-9a-fA-F]{0,2}))?").matches(mem.getString(i))) throw DeviceFault("INVALID_ARGUMENT", "invalid bounded memory argument")
            for (i in 0 until mem.length()) if (mem.getString(i).contains(':')) {
                val length = mem.getString(i).substringAfterLast(':')
                val size = try { if (length.startsWith("0x")) length.substring(2).toLong(16) else length.toLong() } catch (_: Exception) { 0 }
                if (size !in 1..256) throw DeviceFault("INVALID_ARGUMENT", "memory window exceeds 256 bytes")
            }
        }
    }
}
