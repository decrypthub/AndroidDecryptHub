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
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.BasicFileAttributes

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
    private val nowMillis: () -> Long = System::currentTimeMillis,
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
        @Volatile var outputClosed = false
    }
    private val runs = ConcurrentHashMap<String, Run>()
    private val dataTickets = DeviceDataTickets<Run>()
    private val directory = File(files.directory, "root-watch")
    private val scratchLock = Any()
    private val currentGeneration = HashSet<String>()
    private data class Scratch(val bytes: Long = 0, val runCount: Int = 0, val previous: Int = 0, val graceUntil: Long = 0, val error: String? = null)
    private data class ScratchFile(val file: File, val attributes: BasicFileAttributes)
    @Volatile private var scratch = Scratch()
    // A corrupt/foreign path disables this optional capability, never Device Daemon startup.
    init { refreshScratch() }

    private fun scratchInfo(): JSONObject = scratch.let {
        JSONObject().put("budgetedBytes", it.bytes).put("maxBytes", MAX_TOTAL_SCRATCH_BYTES).put("retainedRuns", it.runCount).put("maxRuns", MAX_RETAINED_RUNS)
            .put("previousGenerationRuns", it.previous).put("graceRemainingMs", maxOf(0L, it.graceUntil - nowMillis())).put("error", it.error ?: JSONObject.NULL)
            .put("orphanRisk", "old collectors may outlive their declared bound; no PID is inferred or killed, and ephemeral cleanup does not prove process exit")
    }
    private fun refreshScratch(): Scratch = synchronized(scratchLock) {
        scratch = try { scanScratch() } catch (error: Exception) { Scratch(error = (error as? DeviceFault)?.code ?: "SCRATCH_UNAVAILABLE") }
        scratch
    }
    private fun scanScratch(): Scratch {
        val path = directory.toPath()
        if (!java.nio.file.Files.exists(path, NOFOLLOW_LINKS)) return Scratch()
        if (directory.canonicalFile != directory.absoluteFile || java.nio.file.Files.isSymbolicLink(path) || !java.nio.file.Files.isDirectory(path, NOFOLLOW_LINKS))
            throw DeviceFault("PATH_DENIED", "collector scratch must be the fixed private ordinary directory")
        val groups = LinkedHashMap<String, MutableList<ScratchFile>>()
        var error: String? = null; var seen = 0
        java.nio.file.Files.newDirectoryStream(path).use { entries ->
            for (entry in entries) {
                if (++seen > MAX_SWEEP_FILES) { error = error ?: "SCRATCH_DIRECTORY_LIMIT"; break }
                val name = entry.fileName.toString()
                val id = GENERATED_FILE.matchEntire(name)?.groupValues?.get(1)
                val attributes = runCatching { java.nio.file.Files.readAttributes(entry, BasicFileAttributes::class.java, NOFOLLOW_LINKS) }.getOrNull()
                if (id == null || attributes == null || !attributes.isRegularFile || attributes.isSymbolicLink) { error = error ?: "SCRATCH_UNSAFE_ENTRY"; continue }
                groups.getOrPut(id) { mutableListOf() }.add(ScratchFile(entry.toFile(), attributes))
            }
        }
        var bytes = 0L; var count = 0; var previous = 0; var graceUntil = 0L
        val now = nowMillis()
        for ((id, group) in groups) {
            val current = id in currentGeneration || runs.containsKey(id)
            val latest = group.maxOf { it.attributes.lastModifiedTime().toMillis() }
            if (!current && latest < now - ORPHAN_GRACE_MS) {
                for (item in group) deleteOrdinaryGenerated(item)
                continue
            }
            count++
            for (item in group) bytes = if (item.attributes.size() > MAX_TOTAL_SCRATCH_BYTES - minOf(bytes, MAX_TOTAL_SCRATCH_BYTES)) MAX_TOTAL_SCRATCH_BYTES + 1 else bytes + item.attributes.size()
            if (!current) {
                previous++
                graceUntil = maxOf(graceUntil, if (latest > Long.MAX_VALUE - ORPHAN_GRACE_MS) Long.MAX_VALUE else latest + ORPHAN_GRACE_MS)
            }
        }
        if (bytes > MAX_TOTAL_SCRATCH_BYTES || count > MAX_RETAINED_RUNS) error = error ?: "SCRATCH_LIMIT"
        if (previous > 0) error = error ?: "SCRATCH_RECOVERY_PENDING"
        return Scratch(bytes, count, previous, graceUntil, error)
    }
    private fun deleteOrdinaryGenerated(item: ScratchFile) {
        // No recursion, no link following, no caller paths. Recheck the exact inode before unlink.
        if (item.file.parentFile != directory || GENERATED_FILE.matchEntire(item.file.name) == null) throw DeviceFault("PATH_DENIED", "not a generated collector scratch entry")
        val actual = java.nio.file.Files.readAttributes(item.file.toPath(), BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        if (!actual.isRegularFile || actual.isSymbolicLink || actual.fileKey() != item.attributes.fileKey() || actual.size() != item.attributes.size() || actual.lastModifiedTime() != item.attributes.lastModifiedTime())
            throw DeviceFault("SCRATCH_UNSAFE_ENTRY", "collector scratch entry changed during maintenance")
        java.nio.file.Files.delete(item.file.toPath())
    }
    private fun scratchReady(): Scratch = refreshScratch().also { state ->
        state.error?.let { throw DeviceFault(it, "collector scratch is blocked; inspect its bounded status, no unknown paths are deleted") }
    }
    private fun runFiles(id: String, jsonl: File, stop: File): List<File> =
        listOf(jsonl, stop, File(directory, "$id.bin"), File(directory, "$id.bin.schema.json"))
    private fun deleteRunFiles(files: List<File>) {
        for (file in files) {
            if (!java.nio.file.Files.exists(file.toPath(), NOFOLLOW_LINKS)) continue
            deleteOrdinaryGenerated(ScratchFile(file, java.nio.file.Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, NOFOLLOW_LINKS)))
        }
    }
    private fun removeSidecars(id: String) {
        for (name in listOf("$id.bin", "$id.bin.schema.json")) {
            val file = File(directory, name)
            try {
                if (!java.nio.file.Files.exists(file.toPath(), NOFOLLOW_LINKS)) continue
                deleteOrdinaryGenerated(ScratchFile(file, java.nio.file.Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, NOFOLLOW_LINKS)))
            } catch (_: Exception) { /* unsafe entries stay visible to scratch scanning, never silently ignored */ }
        }
    }
    private fun reserveOutput(id: String): File = synchronized(scratchLock) {
        val state = scratchReady()
        val reserved = runs.values.filter { it.running || !it.outputClosed }.sumOf { maxOf(0L, MAX_SCRATCH_BYTES - it.file.length()) }
        if (state.runCount >= MAX_RETAINED_RUNS || state.bytes + reserved + MAX_SCRATCH_BYTES > MAX_TOTAL_SCRATCH_BYTES)
            throw DeviceFault("SCRATCH_LIMIT", "collector total disk/reservation budget is full; active/current sources are retained")
        check(directory.mkdirs() || directory.isDirectory)
        if (directory.canonicalFile != directory.absoluteFile || java.nio.file.Files.isSymbolicLink(directory.toPath())) throw DeviceFault("PATH_DENIED", "collector scratch directory changed")
        val file = File(directory, "$id.jsonl")
        check(file.createNewFile()); currentGeneration.add(id)
        scratch = state.copy(runCount = state.runCount + 1)
        file
    }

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
                    integer(params, "afterSeq", 0, 0, 8192); integer(params, "limit", 8, 1, 32)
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
                    .put("notFoundDoesNotProveUnsent", true).put("scratch", scratchInfo())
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
        if (scratch.previous > 0 && scratch.graceUntil >= nowMillis()) throw DeviceFault("EXTERNAL_RESOURCES_UNKNOWN", "previous-generation collector lifetime is not yet past its grace period; no PID cleanup is inferred")
    }

    private fun selfTest(label: String, args: List<String>, timeout: Long): JSONObject {
        val output = try {
            command(args, timeout)
        } catch (error: DeviceFault) {
            throw DeviceFault("HELPER_SELFTEST_FAILED", "kernel collector $label failed: ${error.code}", false)
        }
        val result = try {
            JSONObject(output.lineSequence().filter { it.isNotBlank() }.last())
        } catch (_: Exception) {
            throw DeviceFault("HELPER_SELFTEST_FAILED", "kernel collector $label did not return bounded JSON")
        }
        if (!result.optBoolean("selfTest") || !result.optBoolean("complete") || result.optInt("samples") < 1) {
            throw DeviceFault("HELPER_SELFTEST_FAILED", "kernel collector $label self-test failed")
        }
        return result
    }

    private fun prepare(): JSONObject {
        scratchReady()
        checkHelper()
        val version = command(listOf("--version"), 2000).trim()
        if (version != VERSION) throw DeviceFault("HELPER_VERSION_MISMATCH", "collector protocol differs")
        val result = selfTest("perf/breakpoint self-test", listOf("--self-test"), 8000)
        if (result.optInt("samples") < 2) throw DeviceFault("HELPER_SELFTEST_FAILED", "kernel collector perf/breakpoint self-test failed")
        val uprobe = selfTest("uprobe self-test", listOf("--self-test-uprobe"), 8000)
        val ebpfV2 = selfTest("ebpf-v2 self-test", listOf("--self-test-ebpf-v2"), 8000)
        checkHelper()
        return JSONObject().put("ok", true).put("version", VERSION).put("sha256", expectedSha256)
            .put("selfTest", result).put("selfTestUprobe", uprobe).put("selfTestEbpfV2", ebpfV2).put("scratch", scratchInfo())
    }

    private fun start(params: JSONObject, principal: DevicePrincipal): JSONObject = synchronized(runs) {
        val target = params.getJSONObject("target"); verify(target)
        val owner = requireOwner(principal, params)
        checkHelper()
        if (runs.values.count { it.running } >= 4) throw DeviceFault("RESOURCE_LIMIT", "at most four bounded collectors")
        if (runs.size >= MAX_RETAINED_RUNS) {
            val old = runs.values.firstOrNull { !it.running && it.outputClosed } ?: throw DeviceFault("RESOURCE_LIMIT", "collector scratch full")
            synchronized(scratchLock) {
                deleteRunFiles(runFiles(old.id, old.file, old.stop))
                runs.remove(old.id); currentGeneration.remove(old.id)
            }
        }
        val id = UUID.randomUUID().toString(); val output = reserveOutput(id); val stop = File(directory, "$id.stop")
        val spec = params.getJSONObject("spec")
        val backend = spec.optString("backend", "perf")
        val tidValue = if (spec.has("tid") && !spec.isNull("tid")) spec.getInt("tid")
            else if (backend == "ebpf_uprobe" || spec.optBoolean("allThreads", false) || spec.optBoolean("perCpu", false)) 0
            else throw DeviceFault("INVALID_ARGUMENT", "tid required")
        val args = mutableListOf(helper.absolutePath, target.getInt("pid").toString(), tidValue.toString(), spec.getString("addr"),
            spec.getInt("width").toString(), spec.getString("mode"), spec.getInt("durationMs").toString(), spec.getInt("maxEvents").toString(), spec.getInt("stackBytes").toString(), stop.absolutePath)
        for (i in 0 until spec.optJSONArray("breakpoints").let { it?.length() ?: 0 }) args.add(spec.getJSONArray("breakpoints").getString(i))
        for (i in 0 until spec.optJSONArray("mem").let { it?.length() ?: 0 }) args.add("mem=" + spec.getJSONArray("mem").getString(i))
        if (spec.has("periodUs") && !spec.isNull("periodUs")) args.add("period=" + spec.getInt("periodUs"))
        val dyn = spec.optString("dynamicWatch", "")
        if (dyn.isNotEmpty()) args.add(dyn)
        val regFilter = spec.optString("regFilter", "")
        if (regFilter.isNotEmpty()) args.add(regFilter)
        if (backend == "ebpf_uprobe") args.add("backend=ebpf_uprobe")
        val gate = spec.optString("gate", "")
        if (gate.isNotEmpty()) args.add(gate)
        val postFilter = spec.optString("postFilter", "")
        if (postFilter.isNotEmpty()) args.add("post_filter=$postFilter")
        if (spec.optBoolean("fallbackPerf", false)) args.add("fallback_perf=1")
        if (spec.optBoolean("perCpu", false)) args.add("scope=per-cpu")
        if (spec.optBoolean("excludeMainThread", false)) args.add("exclude_main=1")
        if (spec.optBoolean("newThreadsOnly", false)) args.add("new_threads_only=1")
        if (spec.optBoolean("stopOnHit", false)) args.add("stop_on_hit=1")
        // Recheck immediately before fixed executable dispatch.
        val process = try { verify(target); requireOwner(principal, params); checkHelper(); launch(args) } catch (error: Exception) {
            synchronized(scratchLock) {
                runCatching { deleteRunFiles(runFiles(id, output, stop)) }
                currentGeneration.remove(id)
            }
            if (error is DeviceFault) throw error
            throw DeviceFault("HELPER_START_FAILED", "fixed collector could not be started")
        }
        val run = Run(id, principal.id, principal.sessionId, owner, JSONObject(target.toString()), tidValue, output, stop, process)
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
        val readyReached = run.ready.await(5000, TimeUnit.MILLISECONDS)
        if (!readyReached || run.readyRecord == null) {
            if (readyReached && run.error != null) {
                val exited = try { run.process.waitFor(500, TimeUnit.MILLISECONDS) } catch (_: Exception) { !run.process.isAlive }
                if (exited) {
                    run.running = false
                    throw DeviceFault("HELPER_START_FAILED", run.error!!, false)
                }
            }
            throw DeviceFault("HELPER_START_UNKNOWN", "collector may be running; inspect run $id, no replay", true)
        }
        try { verify(target) } catch (e: Exception) { stop.createNewFile(); throw DeviceFault("TARGET_CHANGED", "target changed during collector startup; exact run stop requested", true) }
        val reportedScope = run.readyRecord?.optString("scope")?.takeIf { it.isNotEmpty() }
        val reportedBackend = run.readyRecord?.optString("backend")?.takeIf { it.isNotEmpty() }
        val scopeLabel = reportedScope ?: if (backend == "ebpf_uprobe") {
            if (tidValue > 0) "uprobe-one-thread" else "uprobe-process"
        } else if (spec.optBoolean("perCpu", false)) "per-cpu" else if (spec.optBoolean("allThreads", false)) "process-all-threads" else "one-existing-thread"
        status(run).put("ok", true).put("scope", scopeLabel).put("backend", reportedBackend ?: backend).put("controllerOwner", owner)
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
                        val offset = synchronized(scratchLock) {
                            if (output.length() > MAX_SCRATCH_BYTES - encoded.size || scratch.bytes > MAX_TOTAL_SCRATCH_BYTES - encoded.size) throw DeviceFault("TRANSFER_LIMIT", "collector raw/total scratch budget reached")
                            // Reserve first: an interrupted write overcounts until the next scan,
                            // rather than allowing another writer to exceed the global budget.
                            scratch = scratch.copy(bytes = scratch.bytes + encoded.size)
                            output.length().also { output.seek(it); output.write(encoded) }
                        }
                        if (event.has("seq")) synchronized(run) {
                            val seq = event.getInt("seq")
                            if (seq !in 1..8192 || run.index.isNotEmpty() && seq <= run.index.last().seq) throw DeviceFault("HELPER_INVALID_REPLY", "collector sequence is not increasing")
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
        } finally {
            // Legacy binary sidecars are never retained with a finished/failed run.
            synchronized(scratchLock) { removeSidecars(run.id) }
            run.running = run.process.isAlive; run.outputClosed = true; run.ready.countDown()
        }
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
        .put("ready", run.readyRecord ?: JSONObject.NULL).put("scope", run.readyRecord?.optString("scope")?.takeIf { it.isNotEmpty() } ?: JSONObject.NULL)
        .put("backend", run.readyRecord?.optString("backend")?.takeIf { it.isNotEmpty() } ?: JSONObject.NULL)
        .put("controllerOwner", run.owner).put("retention", "bounded-transfer-scratch").put("scratch", scratchInfo())
    private fun read(run: Run, params: JSONObject): JSONObject {
        val after = integer(params, "afterSeq", 0, 0, 8192); val limit = integer(params, "limit", 8, 1, 32)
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
        checkHelper()
        val process = launch(listOf(helper.absolutePath) + args)
        val output = ByteArrayOutputStream()
        val done = CountDownLatch(1)
        val failure = arrayOfNulls<Exception>(1)
        val reader = Thread({
            try {
                process.inputStream.use { input ->
                    val data = ByteArray(4096)
                    while (true) {
                        val n = input.read(data)
                        if (n < 0) break
                        if (output.size() + n > 65536) throw DeviceFault("BYTE_LIMIT", "helper response exceeds budget")
                        output.write(data, 0, n)
                    }
                }
            } catch (e: Exception) { failure[0] = e } finally { done.countDown() }
        }, "adh-root-watch-probe").apply { isDaemon = true; start() }
        var completed = false
        try {
            if (!process.waitFor(timeout, TimeUnit.MILLISECONDS)) throw DeviceFault("HELPER_PROBE_UNKNOWN", "fixed helper did not finish; not replayed", true)
            if (!done.await(1000, TimeUnit.MILLISECONDS)) throw DeviceFault("HELPER_PROBE_UNKNOWN", "fixed helper output did not finish; not replayed", true)
            failure[0]?.let { throw it }
            if (process.exitValue() != 0) throw DeviceFault("HELPER_PROBE_FAILED", "fixed helper rejected probe")
            completed = true
            return output.toString("UTF-8")
        } finally {
            if (!completed || process.isAlive) {
                try { process.destroyForcibly() } catch (_: Exception) { }
                try { process.waitFor(500, TimeUnit.MILLISECONDS) } catch (_: Exception) { }
            }
            try { process.inputStream.close() } catch (_: Exception) { }
            try { process.errorStream.close() } catch (_: Exception) { }
            try { process.outputStream.close() } catch (_: Exception) { }
            reader.interrupt()
            try { reader.join(1000) } catch (_: Exception) { }
        }
    }
    companion object {
        const val VERSION = "ADH_ROOT_WATCH_V1"
        const val MAX_SCRATCH_BYTES = 64L * 1024 * 1024
        const val MAX_TOTAL_SCRATCH_BYTES = 256L * 1024 * 1024
        const val MAX_RETAINED_RUNS = 64
        const val ORPHAN_GRACE_MS = 35_000L
        const val MAX_SWEEP_FILES = 512
        private val GENERATED_FILE = Regex("([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\\.(?:jsonl|stop|bin|bin\\.schema\\.json)")
        private fun integer(o: JSONObject, name: String, default: Int, low: Int, high: Int) = DeviceRuntimeDiagnostics.integer(o, name, default, low, high)
        private fun sha(file: File): String { val digest = MessageDigest.getInstance("SHA-256"); file.inputStream().use { input -> val data = ByteArray(65536); while (true) { val n = input.read(data); if (n < 0) break; digest.update(data, 0, n) } }; return digest.digest().joinToString("") { "%02x".format(it) } }
        private fun sameTarget(a: JSONObject, b: JSONObject) = listOf("package", "process", "pid", "uid", "starttimeTicks").all { a.opt(it)?.toString() == b.opt(it)?.toString() }
        private fun boundedLine(reader: Reader): String? { val out = StringBuilder(); while (true) { val c = reader.read(); if (c < 0) return if (out.isEmpty()) null else throw DeviceFault("HELPER_INVALID_REPLY", "partial collector record"); if (c == 10) return out.toString(); if (out.length >= 262144) throw DeviceFault("BYTE_LIMIT", "collector record exceeds budget"); out.append(c.toChar()) } }
        fun specification(spec: JSONObject) {
            if (spec.keys().asSequence().any { it !in setOf("tid", "addr", "width", "mode", "durationMs", "maxEvents", "stackBytes", "breakpoints", "mem", "backend", "allThreads", "perCpu", "excludeMainThread", "newThreadsOnly", "stopOnHit", "periodUs", "dynamicWatch", "regFilter", "gate", "postFilter", "fallbackPerf", "outputFormat") }) throw DeviceFault("INVALID_ARGUMENT", "unknown collector specification field")
            val backend = if (spec.has("backend")) {
                val v = spec.get("backend")
                if (v !is String || v !in setOf("perf", "ebpf_uprobe")) throw DeviceFault("INVALID_ARGUMENT", "backend must be perf or ebpf_uprobe")
                v
            } else "perf"
            val isEbpfUprobe = backend == "ebpf_uprobe"
            val allThreads = if (spec.has("allThreads")) {
                val v = spec.get("allThreads")
                if (v !is Boolean) throw DeviceFault("INVALID_ARGUMENT", "allThreads must be boolean")
                v
            } else false
            val perCpu = if (spec.has("perCpu")) {
                val v = spec.get("perCpu")
                if (v !is Boolean) throw DeviceFault("INVALID_ARGUMENT", "perCpu must be boolean")
                v
            } else false
            val excludeMainThread = if (spec.has("excludeMainThread")) {
                val v = spec.get("excludeMainThread")
                if (v !is Boolean) throw DeviceFault("INVALID_ARGUMENT", "excludeMainThread must be boolean")
                v
            } else false
            val newThreadsOnly = if (spec.has("newThreadsOnly")) {
                val v = spec.get("newThreadsOnly")
                if (v !is Boolean) throw DeviceFault("INVALID_ARGUMENT", "newThreadsOnly must be boolean")
                v
            } else false
            val stopOnHit = if (spec.has("stopOnHit")) {
                val v = spec.get("stopOnHit")
                if (v !is Boolean) throw DeviceFault("INVALID_ARGUMENT", "stopOnHit must be boolean")
                v
            } else false
            if (isEbpfUprobe && (allThreads || perCpu || stopOnHit)) throw DeviceFault("INVALID_ARGUMENT", "allThreads/perCpu/stopOnHit cannot be combined with ebpf_uprobe")
            if (allThreads && perCpu) throw DeviceFault("INVALID_ARGUMENT", "perCpu cannot be combined with allThreads")
            val tid = if (isEbpfUprobe) integer(spec, "tid", 0, 0, Int.MAX_VALUE)
                else if (allThreads || perCpu) integer(spec, "tid", 0, 0, Int.MAX_VALUE)
                else integer(spec, "tid", -1, 1, Int.MAX_VALUE)
            if ((allThreads || perCpu) && tid != 0) throw DeviceFault("INVALID_ARGUMENT", "allThreads/perCpu requires tid=0")
            if (newThreadsOnly && (tid != 0 || (!isEbpfUprobe && !allThreads && !perCpu))) throw DeviceFault("INVALID_ARGUMENT", "newThreadsOnly requires process-wide scope with tid=0")
            val mode = spec.optString("mode")
            val isProfile = mode == "profile"
            if (isEbpfUprobe) {
                if (mode !in setOf("x", "ret")) throw DeviceFault("INVALID_ARGUMENT", "ebpf_uprobe mode must be x or ret")
            } else if (mode !in setOf("r", "w", "rw", "x", "profile")) {
                throw DeviceFault("INVALID_ARGUMENT", "collector mode outside contract")
            }
            if (isProfile && perCpu) throw DeviceFault("INVALID_ARGUMENT", "perCpu cannot be used in profile mode")
            if (isProfile && stopOnHit) throw DeviceFault("INVALID_ARGUMENT", "stopOnHit cannot be used in profile mode")
            integer(spec, "durationMs", -1, 1, 30000)
            val maxEvents = integer(spec, "maxEvents", -1, 1, if (isProfile || isEbpfUprobe) 8192 else 2048)
            val stack = integer(spec, "stackBytes", -1, 0, 16384)
            if (stack % 8 != 0) throw DeviceFault("INVALID_ARGUMENT", "stackBytes must be multiple of 8")
            val addr = spec.optString("addr")
            val width = integer(spec, "width", -1, if (isProfile) 0 else 1, 8)
            if (isProfile) {
                if (addr != "0x0" || width != 0) throw DeviceFault("INVALID_ARGUMENT", "profile mode requires addr=0x0 and width=0")
                if (spec.has("periodUs") && !spec.isNull("periodUs")) integer(spec, "periodUs", 500, 100, 100000)
            } else {
                if (spec.has("periodUs") && !spec.isNull("periodUs")) throw DeviceFault("INVALID_ARGUMENT", "periodUs applies only to profile mode")
                if (!Regex("0x[0-9a-fA-F]{1,16}").matches(addr) || width !in setOf(1, 2, 4, 8) || ((mode == "x" || mode == "ret") && width != 4)) throw DeviceFault("INVALID_ARGUMENT", "collector address/mode/alignment outside contract")
                val value = java.math.BigInteger(addr.substring(2), 16)
                if (value.signum() == 0 || value.mod(java.math.BigInteger.valueOf(width.toLong())).signum() != 0) throw DeviceFault("INVALID_ARGUMENT", "collector address is not aligned")
            }
            val bps = spec.optJSONArray("breakpoints") ?: JSONArray(); val mem = spec.optJSONArray("mem") ?: JSONArray()
            if (isProfile && bps.length() > 0) throw DeviceFault("INVALID_ARGUMENT", "breakpoints cannot be used in profile mode")
            val maxExtraBps = if (isEbpfUprobe) 15 else 3
            if (bps.length() > maxExtraBps || mem.length() > 6) throw DeviceFault("INVALID_ARGUMENT", "collector slots exceed budget")
            val bpRegex = if (isEbpfUprobe) Regex("bp=0x([0-9a-fA-F]{1,16}):(4):(x|ret)")
                else Regex("bp=0x([0-9a-fA-F]{1,16}):([1248]):(r|w|rw|x)")
            for (i in 0 until bps.length()) {
                val match = bpRegex.matchEntire(bps.optString(i)) ?: throw DeviceFault("INVALID_ARGUMENT", "invalid fixed breakpoint argument")
                val width = match.groupValues[2].toInt()
                val modeText = match.groupValues[3]
                if ((modeText == "x" && width != 4)) throw DeviceFault("INVALID_ARGUMENT", "execution breakpoints require width 4")
                val address = java.math.BigInteger(match.groupValues[1], 16)
                if (address.signum() == 0 || address.mod(java.math.BigInteger.valueOf(width.toLong())).signum() != 0) {
                    throw DeviceFault("INVALID_ARGUMENT", "fixed breakpoint address is not aligned")
                }
            }
            val dyn = spec.optString("dynamicWatch", "")
            if (dyn.isNotEmpty()) {
                val dynMatch = Regex("dyn=(@?)(x(?:[0-9]|[12][0-9]|30)|sp|lr)([+-](?:0x[0-9a-fA-F]+|0|[1-9][0-9]*))?(@[+-]?(?:0x[0-9a-fA-F]+|0|[1-9][0-9]*))?:[1248]:(r|w|rw)").matchEntire(dyn)
                if (isEbpfUprobe || mode != "x" || dynMatch == null || (dynMatch.groupValues[1].isEmpty() && dynMatch.groupValues[4].isNotEmpty())) {
                    throw DeviceFault("INVALID_ARGUMENT", "invalid dynamicWatch specification (requires perf backend with mode=x)")
                }
            }
            val regFilter = spec.optString("regFilter", "")
            if (regFilter.isNotEmpty()) {
                val exactOk = Regex("filter=(x(?:[0-9]|[12][0-9]|30)|sp|lr|pc)=0x[0-9a-fA-F]{1,16}(,0x[0-9a-fA-F]{1,16}){0,15}").matches(regFilter)
                val rangeMatch = Regex("filter=(?:x(?:[0-9]|[12][0-9]|30)|sp|lr|pc)=0x([0-9a-fA-F]{1,16})\\.\\.0x([0-9a-fA-F]{1,16})").matchEntire(regFilter)
                if (regFilter.length > 320 || (!exactOk && rangeMatch == null)) {
                    throw DeviceFault("INVALID_ARGUMENT", "invalid regFilter specification")
                }
                if (rangeMatch != null) {
                    val lo = java.math.BigInteger(rangeMatch.groupValues[1], 16)
                    val hi = java.math.BigInteger(rangeMatch.groupValues[2], 16)
                    if (lo > hi) throw DeviceFault("INVALID_ARGUMENT", "regFilter range requires min <= max")
                }
            }
            val gate = spec.optString("gate", "")
            if (gate.isNotEmpty()) {
                val gateMatch = Regex("gate=0x([0-9a-fA-F]{1,16}):([1-9][0-9]{0,4})").matchEntire(gate)
                if (!isEbpfUprobe || gateMatch == null) {
                    throw DeviceFault("INVALID_ARGUMENT", "invalid gate specification (requires ebpf_uprobe and gate=0xADDR:TTL_MS)")
                }
                val arm = java.math.BigInteger(gateMatch.groupValues[1], 16)
                val ttl = gateMatch.groupValues[2].toIntOrNull()
                if (arm.signum() == 0 || arm.mod(java.math.BigInteger.valueOf(4)).signum() != 0 || ttl == null || ttl !in 1..10000) {
                    throw DeviceFault("INVALID_ARGUMENT", "gate requires a nonzero 4-byte aligned armAddr and ttlMs 1..10000")
                }
            }
            val postFilter = spec.optString("postFilter", "")
            if (postFilter.isNotEmpty()) {
                if (!isEbpfUprobe || postFilter !in setOf("aes128_sched", "aes256_sched", "aes_sched", "zlib_magic", "min_entropy", "ascii_prefix")) {
                    throw DeviceFault("INVALID_ARGUMENT", "invalid postFilter specification (requires ebpf_uprobe)")
                }
            }
            val fallbackPerf = if (spec.has("fallbackPerf")) {
                val fb = spec.get("fallbackPerf")
                if (fb !is Boolean || (fb && !isEbpfUprobe)) throw DeviceFault("INVALID_ARGUMENT", "fallbackPerf must be boolean and requires ebpf_uprobe")
                fb as Boolean
            } else false
            if (spec.has("outputFormat")) {
                val outputFormat = spec.get("outputFormat")
                if (outputFormat !is String || outputFormat != "json") {
                    if (outputFormat == "bin") throw DeviceFault("INVALID_ARGUMENT", "outputFormat=\"bin\" is rejected: the binary sidecar has no bounded authenticated transfer; outputFormat must be json")
                    throw DeviceFault("INVALID_ARGUMENT", "outputFormat must be json")
                }
            }
            @Suppress("UNUSED_VARIABLE") val ignoredExcludeMain = excludeMainThread
            val maxWinBytes = if (isEbpfUprobe) 32768L else 1024L
            val maxTotalBytes = if (isEbpfUprobe) 65536L else 4096L
            val memRegex = Regex("^(@{0,3})(x(?:[0-9]|[12][0-9]|30)|sp|lr|pc)([+-](?:0[xX][0-9a-fA-F]+|0|[1-9][0-9]*))?((?:@[+-]?(?:0[xX][0-9a-fA-F]+|0|[1-9][0-9]*))*)(?::([1-9][0-9]*|0[xX][1-9a-fA-F][0-9a-fA-F]{0,4}))?$")
            val memSizes = mutableListOf<Long>()
            var totalMemBytes = 0L
            for (i in 0 until mem.length()) {
                val text = mem.opt(i)
                if (text !is String || text.length !in 1..60) throw DeviceFault("INVALID_ARGUMENT", "invalid bounded memory argument")
                val match = memRegex.matchEntire(text) ?: throw DeviceFault("INVALID_ARGUMENT", "invalid bounded memory argument")
                val depth = match.groupValues[1].length
                val hops = if (match.groupValues[4].isEmpty()) 0 else match.groupValues[4].split('@').size - 1
                if (hops > depth) throw DeviceFault("INVALID_ARGUMENT", "memory hop count exceeds leading dereference depth")
                val size = if (match.groupValues[5].isEmpty()) 16L else {
                    val length = match.groupValues[5]
                    try { if (length.startsWith("0x", ignoreCase = true)) length.substring(2).toLong(16) else length.toLong() } catch (_: Exception) { 0L }
                }
                if (size !in 1..maxWinBytes) throw DeviceFault("INVALID_ARGUMENT", "memory window exceeds $maxWinBytes bytes")
                totalMemBytes += size
                if (totalMemBytes > maxTotalBytes) throw DeviceFault("INVALID_ARGUMENT", "total memory windows exceed $maxTotalBytes bytes")
                memSizes.add(size)
            }
            if (postFilter.isNotEmpty()) {
                val need = when (postFilter) {
                    "aes128_sched" -> 176L
                    "aes256_sched" -> 240L
                    "aes_sched" -> 176L
                    "zlib_magic" -> 2L
                    "min_entropy" -> 64L
                    "ascii_prefix" -> 8L
                    else -> 0L
                }
                if (need > 0 && memSizes.none { it >= need }) {
                    throw DeviceFault("INVALID_ARGUMENT", "postFilter=\"$postFilter\" requires at least one mem window of >= $need bytes")
                }
            }
            if (fallbackPerf) {
                if (postFilter.isNotEmpty()) throw DeviceFault("INVALID_ARGUMENT", "fallbackPerf cannot be combined with postFilter")
                if (gate.isNotEmpty()) throw DeviceFault("INVALID_ARGUMENT", "fallbackPerf cannot be combined with gate")
                if (tid != 0) throw DeviceFault("INVALID_ARGUMENT", "fallbackPerf requires tid=0")
                if (mode == "ret" || (0 until bps.length()).any { bps.optString(it).endsWith(":ret") }) {
                    throw DeviceFault("INVALID_ARGUMENT", "fallbackPerf requires entry/x breakpoints")
                }
                if (maxEvents > 2048) throw DeviceFault("INVALID_ARGUMENT", "fallbackPerf requires maxEvents <= 2048")
                if (memSizes.any { it > 1024L } || totalMemBytes > 4096L) {
                    throw DeviceFault("INVALID_ARGUMENT", "fallbackPerf requires each mem window <= 1024 bytes and total <= 4096 bytes")
                }
            }
        }
    }
}
