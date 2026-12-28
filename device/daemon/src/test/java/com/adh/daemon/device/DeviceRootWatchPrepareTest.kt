package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.*
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

class DeviceRootWatchPrepareTest {
    private class DoneProcess(text: String, private val exit: Int = 0) : Process() {
        private val input = ByteArrayInputStream(text.toByteArray(Charsets.UTF_8))
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = input
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun waitFor(): Int = exit
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = true
        override fun exitValue(): Int = exit
        override fun destroy() { }
        override fun destroyForcibly(): Process { destroy(); return this }
        override fun isAlive(): Boolean = false
    }

    private class HangingProcess : Process() {
        private val pipeIn = PipedInputStream(64)
        private val pipeOut = PipedOutputStream(pipeIn)
        var forciblyDestroyed = false
        var closed = false
        private val trackedInput = object : InputStream() {
            override fun read(): Int = pipeIn.read()
            override fun close() { closed = true; pipeIn.close() }
        }
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = trackedInput
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun waitFor(): Int = 1
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = false
        override fun exitValue(): Int = 1
        override fun destroy() { }
        override fun destroyForcibly(): Process { forciblyDestroyed = true; pipeOut.close(); return this }
        override fun isAlive(): Boolean = !forciblyDestroyed
    }

    private class Fixture {
        val dir: File = Files.createTempDirectory("adh-root-watch-prepare-").toFile()
        val files = DeviceFiles(dir)
        val proc = File(dir, "proc").apply { mkdirs() }
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        val helper = File(dir, "helper").apply { writeText("fixture executable"); setExecutable(true) }
        val sha = MessageDigest.getInstance("SHA-256").digest(helper.readBytes()).joinToString("") { "%02x".format(it) }
        val launched = mutableListOf<List<String>>()

        init {
            val p = File(proc, "42").apply { mkdirs() }
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Uid:\t10001 10001 10001 10001\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            scopes.replace("""{"version":2,"packages":["com.adh.fixture"]}""")
        }

        fun service(launch: (List<String>) -> Process) = DeviceRootWatch(
            files, scopes, ProcessCatalog(proc), AgentPackageVerifier { _, _ -> }, sha,
            { _, _ -> "controller:1" }, helper, launch = { args -> launched.add(args); launch(args) }
        )

        fun close() { dir.deleteRecursively() }
    }

    @Test fun prepareExercisesPerfUprobeAndEbpfV2SelfTests() {
        val f = Fixture()
        try {
            val outputs = mapOf(
                "--version" to "ADH_ROOT_WATCH_V1\n",
                "--self-test" to "{\"selfTest\":true,\"complete\":true,\"samples\":2}\n",
                "--self-test-uprobe" to "{\"selfTest\":true,\"complete\":true,\"samples\":2}\n",
                "--self-test-ebpf-v2" to "{\"selfTest\":true,\"complete\":true,\"samples\":1}\n"
            )
            val result = f.service { args -> DoneProcess(outputs.getValue(args[1])) }
                .execute("rootWatch.prepare", JSONObject(), TEST_OPERATOR)
            assertTrue(result.getBoolean("ok"))
            assertTrue(result.getJSONObject("selfTest").getBoolean("selfTest"))
            assertTrue(result.getJSONObject("selfTestUprobe").getBoolean("selfTest"))
            assertTrue(result.getJSONObject("selfTestEbpfV2").getBoolean("selfTest"))
            assertEquals(
                listOf("--version", "--self-test", "--self-test-uprobe", "--self-test-ebpf-v2"),
                f.launched.map { it[1] }
            )
        } finally { f.close() }
    }

    @Test fun failedEbpfV2SelfTestSurfacesHelperSelftestFailed() {
        val f = Fixture()
        try {
            val outputs = mapOf(
                "--version" to "ADH_ROOT_WATCH_V1\n",
                "--self-test" to "{\"selfTest\":true,\"complete\":true,\"samples\":2}\n",
                "--self-test-uprobe" to "{\"selfTest\":true,\"complete\":true,\"samples\":2}\n",
                "--self-test-ebpf-v2" to "{\"selfTest\":false,\"complete\":false,\"samples\":0}\n"
            )
            try {
                f.service { args -> DoneProcess(outputs.getValue(args[1])) }
                    .execute("rootWatch.prepare", JSONObject(), TEST_OPERATOR)
                fail("expected HELPER_SELFTEST_FAILED")
            } catch (e: DeviceFault) {
                assertEquals("HELPER_SELFTEST_FAILED", e.code)
            }
            assertTrue(f.launched.any { it[1] == "--self-test-ebpf-v2" })
        } finally { f.close() }
    }

    @Test fun prepareNonzeroSelfTestExitIsReportedAsHelperSelftestFailed() {
        val f = Fixture()
        try {
            val outputs = mapOf(
                "--version" to "ADH_ROOT_WATCH_V1\n",
                "--self-test" to "{\"selfTest\":true,\"complete\":true,\"samples\":2}\n"
            )
            try {
                f.service { args ->
                    if (args[1] == "--self-test-uprobe") DoneProcess("{\"selfTest\":false,\"complete\":false,\"samples\":0}\n", 1)
                    else DoneProcess(outputs.getValue(args[1]))
                }.execute("rootWatch.prepare", JSONObject(), TEST_OPERATOR)
                fail("expected HELPER_SELFTEST_FAILED")
            } catch (e: DeviceFault) {
                assertEquals("HELPER_SELFTEST_FAILED", e.code)
            }
        } finally { f.close() }
    }

    @Test fun timedOutProbeIsForceKilledAndStreamsClosed() {
        val f = Fixture()
        try {
            lateinit var hanging: HangingProcess
            try {
                f.service { args ->
                    if (args[1] == "--version") HangingProcess().also { hanging = it }
                    else DoneProcess("ADH_ROOT_WATCH_V1\n")
                }.execute("rootWatch.prepare", JSONObject(), TEST_OPERATOR)
                fail("expected timeout fault")
            } catch (e: DeviceFault) {
                assertTrue(e.code == "HELPER_PROBE_UNKNOWN" || e.code == "HELPER_SELFTEST_FAILED")
            }
            assertTrue(hanging.forciblyDestroyed)
            assertTrue(hanging.closed)
        } finally { f.close() }
    }
}
