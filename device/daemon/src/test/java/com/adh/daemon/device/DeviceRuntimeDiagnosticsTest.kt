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
}
