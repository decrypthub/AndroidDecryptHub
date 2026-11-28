package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.*
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

class DeviceRootWatchTest {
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
    @Test fun pinnedCollectorUsesOwnerGenerationAndBoundedNonDestructivePages() {
        val dir = Files.createTempDirectory("adh-root-watch-").toFile()
        try {
            val proc = File(dir, "proc").apply { mkdirs() }; val p = File(proc, "42").apply { mkdirs() }
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Uid:\t10001 10001 10001 10001\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            val files = DeviceFiles(dir); val scopes = ScopeDocuments(File(dir, "scope.json"), files)
            scopes.replace("""{"version":2,"mode":"allowlist","packages":["com.adh.fixture"]}""")
            val helper = File(dir, "helper").apply { writeText("fixture executable bytes"); setExecutable(true) }
            val sha = MessageDigest.getInstance("SHA-256").digest(helper.readBytes()).joinToString("") { "%02x".format(it) }
            var launches = 0
            val service = DeviceRootWatch(files, scopes, ProcessCatalog(proc), AgentPackageVerifier { _, _ -> }, sha,
                { principal, params -> assertEquals(TEST_OPERATOR.sessionId, principal.sessionId); assertEquals("a".repeat(64), params.getString("handle")); "controller:1" }, helper) { args ->
                launches++; assertEquals(helper.absolutePath, args[0]); assertEquals("42", args[1]); assertEquals("42", args[2]); assertFalse(args.contains("sh"))
                DoneProcess("""{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":42,"collectorPid":99}
{"seq":1,"pc":"0x1234"}
{"done":true,"complete":true}
""")
            }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val spec = JSONObject().put("tid", 42).put("addr", "0x1000").put("width", 8).put("mode", "w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0)
            val result = service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", spec), TEST_OPERATOR)
            val id = result.getString("id")
            var status = service.execute("rootWatch.status", JSONObject().put("id", id), TEST_OPERATOR)
            repeat(20) { if (status.getBoolean("running")) { Thread.sleep(5); status = service.execute("rootWatch.status", JSONObject().put("id", id), TEST_OPERATOR) } }
            assertTrue(status.getBoolean("complete")); assertEquals(1, launches)
            val ticket = service.execute("rootWatch.authorize", JSONObject().put("id", id), TEST_OPERATOR).getString("dataTicket")
            val data = DevicePrincipal(TEST_OPERATOR.id, "fixture-data", "independent-data-session") { }
            val first = service.execute("rootWatch.read", JSONObject().put("id", id).put("ticket", ticket).put("afterSeq", 0), data)
            val again = service.execute("rootWatch.read", JSONObject().put("id", id).put("ticket", ticket).put("afterSeq", 0), data)
            assertEquals(1, first.getJSONArray("events").length()); assertEquals(first.getJSONArray("events").toString(), again.getJSONArray("events").toString())
            try { service.execute("rootWatch.read", JSONObject().put("id", id).put("ticket", ticket), TEST_WRITER); fail("cross owner read") } catch (e: DeviceFault) { assertEquals("PERMISSION_DENIED", e.code) }
            helper.appendText("tamper")
            try { service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", spec), TEST_OPERATOR); fail("changed helper") } catch (e: DeviceFault) { assertEquals("HELPER_IDENTITY_MISMATCH", e.code) }
            assertEquals(1, launches)
        } finally { dir.deleteRecursively() }
    }
    @Test fun specificationsRejectShellAndUnboundedWindowsBeforeExecution() {
        fun spec() = JSONObject().put("tid", 42).put("addr", "0x1000").put("width", 8).put("mode", "w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0)
        for (bad in listOf(spec().put("addr", "0x1000;touch /tmp/x"), spec().put("durationMs", 30001), spec().put("mem", org.json.JSONArray().put("x0:999999")), spec().put("executable", "/tmp/evil"))) {
            try { DeviceRootWatch.specification(bad); fail("bad spec") } catch (e: DeviceFault) { assertEquals("INVALID_ARGUMENT", e.code) }
        }
    }
}
