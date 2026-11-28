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
            assertEquals(2, result.getJSONArray("freezer").length()); assertTrue(result.getJSONObject("before").getString("cmdline").endsWith('\u0000'))
            target.put("starttimeTicks", "124")
            try { service.execute("runtime.diagnostics", JSONObject().put("target", target)); fail("stale target") } catch (e: DeviceFault) { assertEquals("TARGET_CHANGED", e.code) }
        } finally { dir.deleteRecursively() }
    }
    @Test fun freezerRoutingNeverLeavesFixedKernelMounts() {
        val group = "0::/uid_10001/pid_42\n"
        assertTrue(DeviceRuntimeDiagnostics.freezerPaths(group, "1 0 0:1 / /tmp rw - cgroup2 cgroup rw").isEmpty())
        assertTrue(DeviceRuntimeDiagnostics.freezerPaths("0::/../../data\n", "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw").isEmpty())
        assertEquals(2, DeviceRuntimeDiagnostics.freezerPaths(group, "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw").size)
    }
}
