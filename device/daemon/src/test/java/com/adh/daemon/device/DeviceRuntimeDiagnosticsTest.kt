package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

class DeviceRuntimeDiagnosticsTest {
    @Test fun exactGenerationReadsRawFactsWithoutAgentOrShell() {
        val dir = Files.createTempDirectory("adh-diagnostic-").toFile()
        try {
            val proc = File(dir, "proc").apply { mkdirs() }; val p = File(proc, "42").apply { mkdirs() }
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Name:\tfixture\nState:\tS\nPid:\t42\nTgid:\t42\nUid:\t10001 10001 10001 10001\nTracerPid:\t0\nThreads:\t1\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            File(p, "wchan").writeText("do_epoll_wait"); File(p, "cgroup").writeText("0::/uid_10001/pid_42\n")
            File(proc, "self").mkdirs(); File(proc, "self/mountinfo").writeText("1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
            File(p, "task/42").mkdirs()
            for (name in listOf("status", "stat", "wchan")) File(p, "task/42/$name").writeText(File(p, name).readText())
            val files = DeviceFiles(dir); val scopes = ScopeDocuments(File(dir, "scope.json"), files)
            scopes.replace("""{"version":2,"mode":"allowlist","packages":["com.adh.fixture"]}""")
            val service = DeviceRuntimeDiagnostics(scopes, ProcessCatalog(proc), AgentPackageVerifier { pkg, uid -> assertEquals("com.adh.fixture", pkg); assertEquals(10001, uid) }, proc) { if (it.endsWith("cgroup.events")) "frozen 0\n" else "0\n" }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val result = service.execute("runtime.diagnostics", JSONObject().put("target", target).put("limit", 1))
            assertFalse(result.getBoolean("agentContacted")); assertEquals(1, result.getJSONArray("threads").length())
            assertEquals(3, result.getJSONArray("freezer").length()); assertTrue(result.getJSONObject("before").getString("cmdline").endsWith('\u0000'))
            target.put("starttimeTicks", "124")
            try { service.execute("runtime.diagnostics", JSONObject().put("target", target)); fail("stale target") } catch (e: DeviceFault) { assertEquals("TARGET_CHANGED", e.code) }
        } finally { dir.deleteRecursively() }
    }
    @Test fun freezerRoutingNeverLeavesFixedKernelMounts() {
        val group = "0::/uid_10001/pid_42\n"
        assertTrue(DeviceRuntimeDiagnostics.freezerPaths(group, "1 0 0:1 / /tmp rw - cgroup2 cgroup rw").isEmpty())
        assertTrue(DeviceRuntimeDiagnostics.freezerPaths("0::/../../data\n", "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw").isEmpty())
        val paths = DeviceRuntimeDiagnostics.freezerPaths(group, "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw")
        assertEquals(3, paths.size)
        assertTrue(paths.any { it.first == "/sys/fs/cgroup/uid_10001/cgroup.freeze" && it.second == "request" })
    }

    @Test fun mode0OopMapsMemoryReadAndCgroupThawWorkWithoutAgent() {
        val dir = Files.createTempDirectory("adh-mode0-").toFile()
        try {
            val proc = File(dir, "proc").apply { mkdirs() }; val p = File(proc, "42").apply { mkdirs() }
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Name:\tfixture\nState:\tS\nPid:\t42\nTgid:\t42\nUid:\t10001 10001 10001 10001\nTracerPid:\t0\nThreads:\t1\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            File(p, "cgroup").writeText("0::/uid_10001/pid_42\n")
            File(p, "maps").writeText("70000000-70010000 r-xp 00000000 fe:00 123 /data/app/libvmp.so\n70010000-70020000 rw-p 00000000 00:00 0 [anon:vmp_heap]\n")
            val memBytes = ByteArray(4096) { 0 }; "MODE0_OK".toByteArray().copyInto(memBytes, 0x100)
            File(p, "mem").writeBytes(memBytes)
            File(proc, "self").mkdirs(); File(proc, "self/mountinfo").writeText("1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
            val files = DeviceFiles(dir); val scopes = ScopeDocuments(File(dir, "scope.json"), files)
            scopes.replace("""{"version":2,"mode":"allowlist","packages":["com.adh.fixture"]}""")
            val writes = mutableListOf<Pair<String, String>>()
            val service = DeviceRuntimeDiagnostics(scopes, ProcessCatalog(proc), AgentPackageVerifier { _, _ -> }, proc) { "1\n" }
            service.freezerWrite = { path, text -> writes.add(path to text) }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")

            val maps = service.execute("runtime.oopMaps", JSONObject().put("target", target).put("filter", "libvmp"))
            assertFalse(maps.getBoolean("agentContacted"))
            assertEquals(1, maps.getInt("count"))
            assertEquals("0x70000000", maps.getJSONArray("maps").getJSONObject(0).getString("start"))

            val mem = service.execute("runtime.oopMemoryRead", JSONObject().put("target", target).put("addr", "0x100").put("size", 8))
            assertFalse(mem.getBoolean("agentContacted"))
            assertEquals("MODE0_OK", String(java.util.Base64.getDecoder().decode(mem.getString("base64"))))

            val thaw = service.execute("runtime.thaw", JSONObject().put("target", target))
            assertTrue(thaw.getBoolean("ok"))
            assertEquals(2, thaw.getInt("thawedPaths"))
            assertEquals(
                listOf(
                    "/sys/fs/cgroup/uid_10001/pid_42/cgroup.freeze" to "0\n",
                    "/sys/fs/cgroup/uid_10001/cgroup.freeze" to "0\n",
                ),
                writes,
            )
        } finally { dir.deleteRecursively() }
    }

    private class DiagFixture {
        val dir: File = Files.createTempDirectory("adh-diag-extra-").toFile()
        val files = DeviceFiles(dir)
        val proc: File = File(dir, "proc").apply { mkdirs() }
        val p: File = File(proc, "42").apply { mkdirs() }
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")

        init {
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Name:\tfixture\nState:\tS\nPid:\t42\nTgid:\t42\nUid:\t10001 10001 10001 10001\nTracerPid:\t0\nThreads:\t1\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            File(p, "cgroup").writeText("0::/uid_10001/pid_42\n")
            File(proc, "self").mkdirs()
            File(proc, "self/mountinfo").writeText("1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
            val memBytes = ByteArray(4096) { 0 }
            "MODE0_OK".toByteArray().copyInto(memBytes, 0x100)
            File(p, "mem").writeBytes(memBytes)
            File(p, "maps").writeText("70000000-70010000 r-xp 00000000 fe:00 123 /data/app/libvmp.so\n")
            scopes.replace("""{"version":2,"mode":"allowlist","packages":["com.adh.fixture"]}""")
        }

        fun service(
            freezerRead: (String) -> String = { "1\n" },
            verifier: AgentPackageVerifier = AgentPackageVerifier { _, _ -> },
        ) = DeviceRuntimeDiagnostics(scopes, ProcessCatalog(proc), verifier, proc, freezerRead)

        fun close() { dir.deleteRecursively() }
    }

    @Test fun thawPartialWriteIsReportedNotOk() {
        val f = DiagFixture()
        try {
            val service = f.service()
            val writes = mutableListOf<String>()
            service.freezerWrite = { path, _ ->
                if (path.contains("/pid_42/")) throw java.io.IOException("synthetic write denied")
                writes.add(path)
            }
            val result = service.execute("runtime.thaw", JSONObject().put("target", f.target))
            assertFalse(result.getBoolean("ok"))
            assertTrue(result.getBoolean("partial"))
            assertEquals(1, result.getInt("thawedPaths"))
            assertEquals(2, result.getInt("candidates"))
            assertEquals(1, result.getJSONArray("errors").length())
            assertEquals(1, writes.size)
            val rows = result.getJSONArray("results")
            assertFalse(rows.getJSONObject(0).getBoolean("ok"))
            assertTrue(rows.getJSONObject(1).getBoolean("ok"))
        } finally { f.close() }
    }

    @Test fun thawPostWriteTargetVerificationFailureIsUncertain() {
        val f = DiagFixture()
        try {
            var checks = 0
            val verifier = AgentPackageVerifier { _, _ ->
                checks++
                if (checks >= 2) throw DeviceFault("TARGET_CHANGED", "target changed after write")
            }
            val service = f.service(verifier = verifier)
            var writes = 0
            service.freezerWrite = { _, _ -> writes++ }
            val error = runCatching { service.execute("runtime.thaw", JSONObject().put("target", f.target)) }.exceptionOrNull()
            assertTrue(error is DeviceFault)
            error as DeviceFault
            assertEquals("TARGET_CHANGED", error.code)
            assertTrue(error.uncertain)
            assertEquals(2, writes)
        } finally { f.close() }
    }

    @Test fun thawWithoutAnyWriteKeepsPostVerificationFailureDefinite() {
        val f = DiagFixture()
        try {
            File(f.p, "cgroup").writeText("not-a-cgroup-line\n")
            var checks = 0
            val verifier = AgentPackageVerifier { _, _ ->
                checks++
                if (checks >= 2) throw DeviceFault("TARGET_CHANGED", "target changed")
            }
            val service = f.service(verifier = verifier)
            service.freezerWrite = { _, _ -> fail("no freezer candidate should be written") }
            val error = runCatching { service.execute("runtime.thaw", JSONObject().put("target", f.target)) }.exceptionOrNull()
            assertTrue(error is DeviceFault)
            assertFalse((error as DeviceFault).uncertain)
            assertEquals("TARGET_CHANGED", error.code)
        } finally { f.close() }
    }

    @Test fun thawPostWriteReadBackFailureIsUncertain() {
        val f = DiagFixture()
        try {
            var writes = 0
            val service = f.service(freezerRead = { path ->
                if (writes > 0) throw java.io.IOException("synthetic readback failure")
                "0\n"
            })
            service.freezerWrite = { _, _ -> writes++ }
            val error = runCatching { service.execute("runtime.thaw", JSONObject().put("target", f.target)) }.exceptionOrNull()
            assertTrue(error is DeviceFault)
            error as DeviceFault
            assertEquals("THAW_VERIFY_FAILED", error.code)
            assertTrue(error.uncertain)
        } finally { f.close() }
    }

    @Test fun oopMemoryReadRejectsHighBitAddressesInsteadOfMasking() {
        val f = DiagFixture()
        try {
            val service = f.service()
            for (addr in listOf("0xffff000000000100", "0xffffffffffffffff", "0x0001000000000000", "0x0100000000000100")) {
                val error = runCatching {
                    service.execute("runtime.oopMemoryRead", JSONObject().put("target", f.target).put("addr", addr).put("size", 8))
                }.exceptionOrNull()
                assertTrue("$addr should be rejected, got $error", error is DeviceFault)
                assertEquals("INVALID_ARGUMENT", (error as DeviceFault).code)
            }
            // 48-bit boundary is accepted but never aliases the low 0x100 mapping.
            val high = service.execute("runtime.oopMemoryRead", JSONObject().put("target", f.target).put("addr", "0x0000fffffffff000").put("size", 8))
            assertEquals(0, high.getInt("got"))
            assertEquals("0xfffffffff000", high.getString("addr"))
            val low = service.execute("runtime.oopMemoryRead", JSONObject().put("target", f.target).put("addr", "0x100").put("size", 8))
            assertEquals("MODE0_OK", String(java.util.Base64.getDecoder().decode(low.getString("base64"))))
        } finally { f.close() }
    }

    @Test fun oopMapsByteBudgetStopsWithinFrameAndPaginatesConsistently() {
        val f = DiagFixture()
        try {
            val sb = StringBuilder()
            repeat(400) { index ->
                val start = 0x70000000L + index * 0x1000L
                val end = start + 0x1000L
                val path = "/data/app/" + index.toString().padStart(4, '0') + "/" + "x".repeat(1800) + ".so"
                sb.append("%x-%x r-xp 00000000 fe:00 %d %s\n".format(start, end, index + 1, path))
            }
            File(f.p, "maps").writeText(sb.toString())
            val service = f.service()
            val result = service.execute("runtime.oopMaps", JSONObject().put("target", f.target).put("limit", 512))
            val encoded = result.toString().toByteArray(Charsets.UTF_8)
            assertTrue("oopMaps result ${encoded.size} bytes exceeds 512 KiB budget", encoded.size <= 512 * 1024)
            assertTrue(result.getBoolean("hasMore"))
            assertEquals(400, result.getInt("total"))
            val count = result.getInt("count")
            assertTrue(count in 1..511)
            assertTrue(count < 400)
            assertEquals(count, result.getJSONArray("maps").length())
            assertEquals(count, result.getInt("nextOffset"))
        } finally { f.close() }
    }

    @Test fun oopMapsOffsetAndTotalCountOnlyMatchedRows() {
        val f = DiagFixture()
        try {
            val lines = listOf(
                "not-a-map keep-invalid",
                "70000000-70001000 r-xp 00000000 fe:00 1 /data/app/keep0.so",
                "junk keep-not-a-map",
                "badline",
                "70001000-70002000 rw-p 00000000 00:00 0 [anon:keep1]",
                "70002000-70003000 r-xp 00000000 fe:00 2 /data/app/keep2.so",
                "70003000-70004000 rw-p 00000000 00:00 0 [anon:keep3]",
            )
            File(f.p, "maps").writeText(lines.joinToString("\n") + "\n")
            val service = f.service()
            val page = service.execute("runtime.oopMaps", JSONObject().put("target", f.target).put("filter", "keep").put("offset", 1).put("limit", 2))
            assertEquals(4, page.getInt("total"))
            assertEquals(1, page.getInt("offset"))
            assertEquals(2, page.getInt("count"))
            assertTrue(page.getBoolean("hasMore"))
            assertEquals(3, page.getInt("nextOffset"))
            val maps = page.getJSONArray("maps")
            assertEquals("0x70001000", maps.getJSONObject(0).getString("start"))
            assertEquals("0x70002000", maps.getJSONObject(1).getString("start"))
            val next = service.execute("runtime.oopMaps", JSONObject().put("target", f.target).put("filter", "keep").put("offset", 3).put("limit", 2))
            assertEquals(4, next.getInt("total"))
            assertEquals(1, next.getInt("count"))
            assertFalse(next.getBoolean("hasMore"))
            assertTrue(next.isNull("nextOffset"))
            assertEquals("0x70003000", next.getJSONArray("maps").getJSONObject(0).getString("start"))
        } finally { f.close() }
    }
}
