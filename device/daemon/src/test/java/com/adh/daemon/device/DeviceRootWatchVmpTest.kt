package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.*
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

class DeviceRootWatchVmpTest {
    private class DoneProcess(text: String) : Process() {
        private val input = ByteArrayInputStream(text.toByteArray(Charsets.UTF_8))
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = input
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun waitFor(): Int = 0
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = true
        override fun exitValue(): Int = 0
        override fun destroy() { }
        override fun isAlive(): Boolean = false
    }

    @Test fun validatesProfileAllThreadsAndDynamicWatchSpecs() {
        val prof = JSONObject().put("tid", 0).put("allThreads", true).put("addr", "0x0").put("width", 0)
            .put("mode", "profile").put("periodUs", 250).put("durationMs", 5000).put("maxEvents", 4096).put("stackBytes", 0)
        DeviceRootWatch.specification(prof)

        val dyn = JSONObject().put("tid", 0).put("allThreads", true).put("addr", "0x70001000").put("width", 4)
            .put("mode", "x").put("dynamicWatch", "dyn=x27+8:8:w").put("durationMs", 5000).put("maxEvents", 512).put("stackBytes", 0)
        DeviceRootWatch.specification(dyn)

        val badSpecs = listOf(
            JSONObject().put("tid", 0).put("addr", "0x1000").put("width", 8).put("mode", "w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 42).put("allThreads", true).put("addr", "0x1000").put("width", 8).put("mode", "w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 42).put("addr", "0x1000").put("width", 8).put("mode", "w").put("dynamicWatch", "dyn=x27+8:8:w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 42).put("addr", "0x1000").put("width", 8).put("mode", "w").put("periodUs", 500).put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 42).put("addr", "0x1000").put("width", 8).put("mode", "w").put("durationMs", 10).put("maxEvents", 2049).put("stackBytes", 0),
        )
        for (bad in badSpecs) {
            try {
                DeviceRootWatch.specification(bad)
                fail("expected INVALID_ARGUMENT for $bad")
            } catch (e: DeviceFault) {
                assertEquals("INVALID_ARGUMENT", e.code)
            }
        }
    }

    @Test fun passesPeriodAndDynamicWatchArgsToHelper() {
        val dir = Files.createTempDirectory("adh-root-watch-vmp-").toFile()
        try {
            val proc = File(dir, "proc").apply { mkdirs() }; val p = File(proc, "42").apply { mkdirs() }
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Uid:\t10001 10001 10001 10001\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            val files = DeviceFiles(dir); val scopes = ScopeDocuments(File(dir, "scope.json"), files)
            scopes.replace("""{"version":2,"mode":"allowlist","packages":["com.adh.fixture"]}""")
            val helper = File(dir, "helper").apply { writeText("fixture executable bytes"); setExecutable(true) }
            val sha = MessageDigest.getInstance("SHA-256").digest(helper.readBytes()).joinToString("") { "%02x".format(it) }
            val capturedArgs = mutableListOf<List<String>>()
            val service = DeviceRootWatch(files, scopes, ProcessCatalog(proc), AgentPackageVerifier { _, _ -> }, sha,
                { _, _ -> "controller:1" }, helper) { args ->
                capturedArgs.add(args)
                DoneProcess("""{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":0,"allThreads":true,"collectorPid":99}
{"seq":1,"bp":0,"profile":true,"ip":"0x1234","tid":43}
{"done":true,"complete":true}
""")
            }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val spec = JSONObject().put("tid", 0).put("allThreads", true).put("addr", "0x0").put("width", 0)
                .put("mode", "profile").put("periodUs", 300).put("durationMs", 10).put("maxEvents", 2500).put("stackBytes", 0)
            val result = service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", spec), TEST_OPERATOR)
            assertEquals("process-all-threads", result.getString("scope"))
            assertTrue(capturedArgs.single().contains("period=300"))
        } finally {
            dir.deleteRecursively()
        }
    }
}
