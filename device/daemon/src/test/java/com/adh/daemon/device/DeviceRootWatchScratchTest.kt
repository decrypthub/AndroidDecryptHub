package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume
import org.junit.Test
import java.io.*
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.FileVisitResult
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Real temporary-directory lifecycle checks; only the kernel collector process is synthetic. */
class DeviceRootWatchScratchTest {
    private class Fixture : AutoCloseable {
        val dir = Files.createTempDirectory("adh-root-watch-scratch-").toFile()
        val scratch = File(dir, "root-watch")
        val files = DeviceFiles(dir)
        val proc = File(dir, "proc").apply { mkdirs() }
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        val helper = File(dir, "helper").apply { writeText("fixture executable"); setExecutable(true) }
        val sha = MessageDigest.getInstance("SHA-256").digest(helper.readBytes()).joinToString("") { "%02x".format(it) }
        var now = System.currentTimeMillis() + 100_000
        var launches = 0
        var hold = false
        val processes = mutableListOf<FixtureProcess>()
        init {
            val p = File(proc, "42").apply { mkdirs() }
            File(p, "cmdline").writeText("com.adh.fixture\u0000"); File(p, "status").writeText("Uid:\t10001 10001 10001 10001\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            scopes.replace("""{"version":2,"packages":["com.adh.fixture"]}""")
        }
        fun service() = DeviceRootWatch(files, scopes, ProcessCatalog(proc), AgentPackageVerifier { _, _ -> }, sha, { _, _ -> "controller:1" }, helper,
            nowMillis = { now }, launch = { args ->
                launches++
                val text = when (args.getOrNull(1)) {
                    "--version" -> "ADH_ROOT_WATCH_V1\n"
                    "--self-test" -> """{"selfTest":true,"complete":true,"samples":2}
"""
                    "--self-test-uprobe" -> """{"selfTest":true,"complete":true,"samples":2}
"""
                    "--self-test-ebpf-v2" -> """{"selfTest":true,"complete":true,"samples":1}
"""
                    else -> """{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":42,"collectorPid":99}
{"done":true,"complete":true}
"""
                }
                FixtureProcess(text, hold && args.getOrNull(1)?.startsWith("--") == false).also { processes.add(it) }
            })
        fun generated(age: Long = 0): Pair<File, File> {
            scratch.mkdirs(); val id = UUID.randomUUID().toString()
            val jsonl = File(scratch, "$id.jsonl").apply { writeText("bounded-ephemeral\n") }
            val stop = File(scratch, "$id.stop").apply { writeText("") }
            for (file in listOf(jsonl, stop)) Files.setLastModifiedTime(file.toPath(), FileTime.fromMillis(now - age))
            return jsonl to stop
        }
        fun state(service: DeviceRootWatch) = service.execute("rootWatch.status", JSONObject(), TEST_OPERATOR).getJSONObject("scratch")
        fun start(service: DeviceRootWatch): JSONObject {
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val spec = JSONObject().put("tid", 42).put("addr", "0x1000").put("width", 8).put("mode", "w").put("durationMs", 1000).put("maxEvents", 8).put("stackBytes", 0)
            return service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", spec), TEST_OPERATOR)
        }
        fun settled(service: DeviceRootWatch, id: String) {
            repeat(100) { if (!service.execute("rootWatch.status", JSONObject().put("id", id), TEST_OPERATOR).getBoolean("running")) return; Thread.sleep(5) }
            fail("fixture collector did not settle")
        }
        override fun close() {
            processes.forEach { it.finish() }; Thread.sleep(20)
            // The named test root is verified; walkFileTree never follows child symlinks.
            val root = dir.canonicalFile
            check(root == dir.absoluteFile && root.name.startsWith("adh-root-watch-scratch-") && root.parentFile?.canonicalFile == File(requireNotNull(System.getProperty("java.io.tmpdir"))).canonicalFile)
            Files.walkFileTree(root.toPath(), object : SimpleFileVisitor<Path>() {
                override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult { Files.delete(file); return FileVisitResult.CONTINUE }
                override fun postVisitDirectory(path: Path, error: IOException?): FileVisitResult { if (error != null) throw error; Files.delete(path); return FileVisitResult.CONTINUE }
            })
        }
    }
    private class FixtureProcess(text: String, held: Boolean) : Process() {
        private val done = CountDownLatch(if (held) 1 else 0)
        private val pipe = if (held) PipedInputStream(4096) else null
        private val writer = pipe?.let { PipedOutputStream(it).also { output -> output.write(text.toByteArray(Charsets.UTF_8)); output.flush() } }
        private val input = pipe ?: ByteArrayInputStream(text.toByteArray(Charsets.UTF_8))
        fun finish() { runCatching { writer?.close() }; done.countDown() }
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = input
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun waitFor(): Int { done.await(); return 0 }
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = done.await(timeout, unit)
        override fun exitValue(): Int { check(!isAlive); return 0 }
        override fun destroy() = finish()
        override fun isAlive(): Boolean = done.count > 0
    }
    private fun fault(code: String, action: () -> Unit) { assertEquals(code, (runCatching(action).exceptionOrNull() as DeviceFault).code) }

    @Test fun twoReconstructionsKeepTheGraceAndNeverDeleteUnknownHistory() = Fixture().use { f ->
        val expired = f.generated(DeviceRootWatch.ORPHAN_GRACE_MS + 1); val recent = f.generated()
        val history = File(f.scratch, "host-history.sqlite").apply { writeText("must-not-delete") }
        val one = f.service() // No constructor failure even with the unknown entry.
        assertFalse(expired.first.exists()); assertFalse(expired.second.exists()); assertTrue(recent.first.exists()); assertTrue(recent.second.exists())
        assertEquals("must-not-delete", history.readText()); assertEquals("SCRATCH_UNSAFE_ENTRY", f.state(one).getString("error"))
        fault("SCRATCH_UNSAFE_ENTRY") { f.start(one) }; assertEquals(0, f.launches)
        history.delete() // Explicit fixture owner action, never the production janitor.
        val grace = f.service()
        fault("SCRATCH_RECOVERY_PENDING") { f.start(grace) }; assertTrue(recent.first.exists())
        fault("EXTERNAL_RESOURCES_UNKNOWN") { grace.assertNoActive(JSONObject()) }
        f.now += DeviceRootWatch.ORPHAN_GRACE_MS
        val boundary = f.service()
        fault("SCRATCH_RECOVERY_PENDING") { f.start(boundary) }; assertTrue(recent.first.exists())
        fault("EXTERNAL_RESOURCES_UNKNOWN") { boundary.assertNoActive(JSONObject()) }
        f.now++
        val two = f.service()
        assertFalse(recent.first.exists()); assertFalse(recent.second.exists()); assertEquals(0L, f.state(two).getLong("budgetedBytes")); assertTrue(f.state(two).isNull("error"))
        assertTrue(two.execute("rootWatch.prepare", JSONObject(), TEST_OPERATOR).getBoolean("ok"))
    }

    @Test fun sweepIsWorkBoundedAndFreshRunCountFailsClosedWithoutDaemonStartupFailure() = Fixture().use { f ->
        repeat(DeviceRootWatch.MAX_SWEEP_FILES / 2 + 4) { f.generated(DeviceRootWatch.ORPHAN_GRACE_MS + 1) }
        val one = f.service(); assertEquals("SCRATCH_DIRECTORY_LIMIT", f.state(one).getString("error")); assertTrue(f.scratch.listFiles()!!.size <= 8)
        val two = f.service(); assertTrue(f.state(two).isNull("error")); assertEquals(0, f.scratch.listFiles()!!.size)
        repeat(DeviceRootWatch.MAX_RETAINED_RUNS + 1) { f.generated() }
        val full = f.service(); assertEquals("SCRATCH_LIMIT", f.state(full).getString("error"))
        fault("SCRATCH_LIMIT") { f.start(full) }; assertEquals(0, f.launches)
        assertEquals((DeviceRootWatch.MAX_RETAINED_RUNS + 1) * 2, f.scratch.listFiles()!!.size)
    }

    @Test fun currentAndActiveFilesAreNotPurgedAndTotalBudgetBlocksBeforeAnotherLaunch() = Fixture().use { f ->
        val service = f.service(); val outputs = mutableListOf<File>()
        repeat(4) {
            val id = f.start(service).getString("id"); f.settled(service, id)
            val output = File(f.scratch, "$id.jsonl"); RandomAccessFile(output, "rw").use { it.setLength(DeviceRootWatch.MAX_SCRATCH_BYTES) }
            Files.setLastModifiedTime(output.toPath(), FileTime.fromMillis(f.now - DeviceRootWatch.ORPHAN_GRACE_MS - 1)); outputs.add(output)
        }
        val before = f.launches
        fault("SCRATCH_LIMIT") { f.start(service) }; assertEquals(before, f.launches)
        assertTrue(outputs.all { it.exists() && it.length() == DeviceRootWatch.MAX_SCRATCH_BYTES })
        assertEquals(DeviceRootWatch.MAX_TOTAL_SCRATCH_BYTES, f.state(service).getLong("budgetedBytes"))
    }

    @Test fun activeCurrentSourceSurvivesWriteMaintenanceEvenWithAnOldMtime() = Fixture().use { f ->
        f.hold = true; val service = f.service(); val id = f.start(service).getString("id")
        val file = File(f.scratch, "$id.jsonl"); Files.setLastModifiedTime(file.toPath(), FileTime.fromMillis(f.now - DeviceRootWatch.ORPHAN_GRACE_MS - 1))
        assertTrue(service.execute("rootWatch.prepare", JSONObject(), TEST_OPERATOR).getBoolean("ok")); assertTrue(file.exists())
        assertTrue(service.execute("rootWatch.status", JSONObject().put("id", id), TEST_OPERATOR).getBoolean("running"))
        assertEquals(0, f.state(service).getInt("previousGenerationRuns"))
        f.processes.forEach { it.finish() }; f.settled(service, id)
    }

    @Test fun legacySidecarFilesAreBudgetedAndDeletedWithTheirRun() = Fixture().use { f ->
        f.scratch.mkdirs()
        val id = UUID.randomUUID().toString()
        val files = listOf("$id.jsonl", "$id.stop", "$id.bin", "$id.bin.schema.json").map { name ->
            File(f.scratch, name).apply { writeText("0123456789") }
        }
        for (file in files) Files.setLastModifiedTime(file.toPath(), FileTime.fromMillis(f.now))
        val expectedBytes = files.sumOf { it.length() }
        val counted = f.service()
        assertEquals(expectedBytes, f.state(counted).getLong("budgetedBytes"))
        assertEquals("SCRATCH_RECOVERY_PENDING", f.state(counted).getString("error"))
        f.now += DeviceRootWatch.ORPHAN_GRACE_MS + 1
        val swept = f.service()
        assertTrue(files.none { it.exists() })
        assertEquals(0L, f.state(swept).getLong("budgetedBytes"))
        assertTrue(f.state(swept).isNull("error"))

        val expiredId = UUID.randomUUID().toString()
        val expired = listOf("$expiredId.jsonl", "$expiredId.bin", "$expiredId.bin.schema.json").map { name ->
            File(f.scratch, name).apply { writeText("0123456789") }
        }
        for (file in expired) Files.setLastModifiedTime(file.toPath(), FileTime.fromMillis(f.now - DeviceRootWatch.ORPHAN_GRACE_MS - 1))
        val cleaned = f.service()
        assertTrue(expired.none { it.exists() })
        assertEquals(0L, f.state(cleaned).getLong("budgetedBytes"))
        assertTrue(f.state(cleaned).isNull("error"))
    }

    @Test fun symlinkEntriesAndDirectoryAreRejectedWithoutFollowingOrDeletingTargets() = Fixture().use { f ->
        val outside = File(f.dir, "outside-history").apply { mkdirs() }
        val protected = File(outside, UUID.randomUUID().toString() + ".jsonl").apply { writeText("protected") }
        f.scratch.mkdirs()
        val link = File(f.scratch, UUID.randomUUID().toString() + ".jsonl").toPath()
        try { Files.createSymbolicLink(link, protected.toPath()) } catch (error: Exception) {
            println("SKIP real symlink fixture: ${error.javaClass.simpleName}: ${error.message}")
            Assume.assumeNoException("symbolic links unavailable on this host", error)
        }
        val one = f.service(); assertEquals("SCRATCH_UNSAFE_ENTRY", f.state(one).getString("error"))
        fault("SCRATCH_UNSAFE_ENTRY") { f.start(one) }; assertTrue(Files.isSymbolicLink(link)); assertEquals("protected", protected.readText())
        Files.delete(link); Files.delete(f.scratch.toPath()); Files.createSymbolicLink(f.scratch.toPath(), outside.toPath())
        val two = f.service(); assertEquals("PATH_DENIED", f.state(two).getString("error"))
        fault("PATH_DENIED") { f.start(two) }; assertTrue(Files.isSymbolicLink(f.scratch.toPath())); assertEquals("protected", protected.readText()); assertEquals(0, f.launches)
    }
}
