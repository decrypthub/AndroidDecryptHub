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

    @Test fun validatesPerCpuExcludeMainStopOnHitAndDerefDynamicWatch() {
        val perCpu = JSONObject().put("tid", 0).put("perCpu", true).put("excludeMainThread", true).put("stopOnHit", true)
            .put("addr", "0x7891d3da90").put("width", 4).put("mode", "x")
            .put("dynamicWatch", "dyn=@x0+24@8:8:w").put("durationMs", 5000).put("maxEvents", 128).put("stackBytes", 256)
        DeviceRootWatch.specification(perCpu)

        val badSpecs = listOf(
            JSONObject().put("tid", 0).put("perCpu", true).put("allThreads", true).put("addr", "0x1000").put("width", 4).put("mode", "x").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 42).put("perCpu", true).put("addr", "0x1000").put("width", 4).put("mode", "x").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 0).put("perCpu", true).put("addr", "0x0").put("width", 0).put("mode", "profile").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 0).put("allThreads", true).put("stopOnHit", true).put("addr", "0x0").put("width", 0).put("mode", "profile").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
            JSONObject().put("tid", 0).put("perCpu", true).put("addr", "0x1000").put("width", 4).put("mode", "x").put("dynamicWatch", "dyn=x0@8:8:w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0),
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

    @Test fun passesPerCpuExcludeMainAndStopOnHitArgsToHelper() {
        val dir = Files.createTempDirectory("adh-root-watch-percpu-").toFile()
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
                DoneProcess("""{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":0,"scope":"per-cpu","perCpu":true,"openedCpus":8,"collectorPid":99}
{"seq":1,"bp":0,"ip":"0x70001000","pid":42,"tid":99,"cpu":2,"pausedTarget":true}
{"done":true,"complete":true}
""")
            }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val spec = JSONObject().put("tid", 0).put("perCpu", true).put("excludeMainThread", true).put("stopOnHit", true)
                .put("addr", "0x70001000").put("width", 4).put("mode", "x").put("dynamicWatch", "dyn=@x0:8:w")
                .put("durationMs", 10).put("maxEvents", 64).put("stackBytes", 0)
            val result = service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", spec), TEST_OPERATOR)
            assertEquals("per-cpu", result.getString("scope"))
            val argv = capturedArgs.single()
            assertTrue(argv.contains("scope=per-cpu"))
            assertTrue(argv.contains("exclude_main=1"))
            assertTrue(argv.contains("stop_on_hit=1"))
            assertTrue(argv.contains("dyn=@x0:8:w"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun validatesAndForwardsRegFilterAndRaisedMemLimits() {
        val valid = JSONObject().put("tid", 0).put("perCpu", true).put("addr", "0x70001000").put("width", 4).put("mode", "x")
            .put("regFilter", "filter=x21=0x1000,0x2000")
            .put("mem", org.json.JSONArray(listOf("x0:1024", "x1:512", "x2:512", "x3:512", "x4:512", "x5:512")))
            .put("durationMs", 10).put("maxEvents", 16).put("stackBytes", 0)
        DeviceRootWatch.specification(valid)

        val badSpecs = listOf(
            JSONObject(valid.toString()).put("regFilter", "filter=x99=0x1"),
            JSONObject(valid.toString()).put("regFilter", "filter=x0=nothex"),
            JSONObject(valid.toString()).put("mem", org.json.JSONArray(listOf("x0:1025"))),
            JSONObject(valid.toString()).put("mem", org.json.JSONArray(listOf("x0:1024", "x1:1024", "x2:1024", "x3:1024", "x4:1"))),
            JSONObject(valid.toString()).put("mem", org.json.JSONArray(listOf("x0", "x1", "x2", "x3", "x4", "x5", "x6"))),
        )
        for (bad in badSpecs) {
            try {
                DeviceRootWatch.specification(bad)
                fail("expected INVALID_ARGUMENT for $bad")
            } catch (e: DeviceFault) {
                assertEquals("INVALID_ARGUMENT", e.code)
            }
        }

        val dir = Files.createTempDirectory("adh-root-watch-filter-").toFile()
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
                DoneProcess("""{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":0,"regFilter":true,"collectorPid":99}
{"seq":1,"bp":0,"ip":"0x70001000","pid":42,"tid":99}
{"done":true,"complete":true,"regFiltered":5}
""")
            }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", valid), TEST_OPERATOR)
            val argv = capturedArgs.single()
            assertTrue(argv.contains("filter=x21=0x1000,0x2000"))
            assertTrue(argv.contains("mem=x0:1024"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun validatesAndForwardsEbpfUprobeAndNewThreadsOnly() {
        val bps = org.json.JSONArray((0 until 15).map { i -> "bp=0x${(0x70002000 + i * 4).toString(16)}:4:${if (i % 2 == 0) "x" else "ret"}" })
        val valid = JSONObject().put("backend", "ebpf_uprobe").put("tid", 0).put("newThreadsOnly", true)
            .put("excludeMainThread", true).put("addr", "0x70001000").put("width", 4).put("mode", "x")
            .put("breakpoints", bps).put("regFilter", "filter=x21=0x1000")
            .put("mem", org.json.JSONArray(listOf("@x0:256")))
            .put("durationMs", 10).put("maxEvents", 8192).put("stackBytes", 0)
        DeviceRootWatch.specification(valid)

        val badSpecs = listOf(
            JSONObject(valid.toString()).put("backend", "other"),
            JSONObject(valid.toString()).put("mode", "w"),
            JSONObject(valid.toString()).put("perCpu", true),
            JSONObject(valid.toString()).put("allThreads", true),
            JSONObject(valid.toString()).put("stopOnHit", true),
            JSONObject(valid.toString()).put("tid", 42), // conflicts with newThreadsOnly
            JSONObject(valid.toString()).put("breakpoints", org.json.JSONArray((0 until 16).map { i -> "bp=0x${(0x70002000 + i * 4).toString(16)}:4:x" })),
            JSONObject(valid.toString()).put("breakpoints", org.json.JSONArray(listOf("bp=0x70002000:8:w"))),
        )
        for (bad in badSpecs) {
            try {
                DeviceRootWatch.specification(bad)
                fail("expected INVALID_ARGUMENT for $bad")
            } catch (e: DeviceFault) {
                assertEquals("INVALID_ARGUMENT", e.code)
            }
        }

        val dir = Files.createTempDirectory("adh-root-watch-uprobe-").toFile()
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
                DoneProcess("""{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":0,"backend":"ebpf_uprobe","uprobes":16,"collectorPid":99}
{"seq":1,"bp":0,"backend":"ebpf_uprobe","ip":"0x70001000","pid":42,"tid":99}
{"done":true,"backend":"ebpf_uprobe","complete":true}
""")
            }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val result = service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", valid), TEST_OPERATOR)
            assertEquals("uprobe-process", result.getString("scope"))
            val argv = capturedArgs.single()
            assertTrue(argv.contains("backend=ebpf_uprobe"))
            assertTrue(argv.contains("new_threads_only=1"))
            assertTrue(argv.contains("bp=0x70002004:4:ret"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun validatesAndForwardsEbpfUprobeV2GatePostFilterAnd32kMem() {
        val v2 = JSONObject().put("backend", "ebpf_uprobe").put("tid", 0)
            .put("addr", "0x70001000").put("width", 4).put("mode", "x")
            .put("durationMs", 5000).put("maxEvents", 4096).put("stackBytes", 0)
            .put("regFilter", "filter=x21=0x6c80000000..0x6c80200000")
            .put("gate", "gate=0x70000800:250")
            .put("postFilter", "aes128_sched")
            .put("mem", org.json.JSONArray(listOf("@@x25+0xc0@-0x28:16384", "x0:32768")))
        DeviceRootWatch.specification(v2)
        DeviceRootWatch.specification(JSONObject(v2.toString()).put("tid", 7)) // ebpf_uprobe accepts an explicit tid

        val fallback = JSONObject().put("backend", "ebpf_uprobe").put("addr", "0x70001000").put("width", 4).put("mode", "x")
            .put("durationMs", 5000).put("maxEvents", 2048).put("stackBytes", 0)
            .put("fallbackPerf", true).put("mem", org.json.JSONArray(listOf("x0:1024")))
        DeviceRootWatch.specification(fallback)

        val badSpecs = listOf(
            JSONObject(v2.toString()).put("outputFormat", "bin"),
            JSONObject(v2.toString()).put("fallbackPerf", true), // postFilter is unsupported by perf fallback
            JSONObject(v2.toString()).put("gate", "gate=0x70000800:10001"),
            JSONObject(v2.toString()).put("gate", "gate=0x70000802:250"),
            JSONObject(v2.toString()).put("gate", "gate=0x0:250"),
            JSONObject(v2.toString()).put("regFilter", "filter=x21=0x6c80200000..0x6c80000000"),
            JSONObject(v2.toString()).put("mem", org.json.JSONArray(listOf("x0:128"))), // too short for aes128_sched
            JSONObject(v2.toString()).put("postFilter", "aes128_sched").put("mem", org.json.JSONArray()),
            JSONObject(fallback.toString()).put("mem", org.json.JSONArray(listOf("x0:2048"))),
            JSONObject(fallback.toString()).put("tid", 9),
            JSONObject(fallback.toString()).put("maxEvents", 4096),
            JSONObject(fallback.toString()).put("gate", "gate=0x70000800:250"),
            JSONObject(fallback.toString()).put("outputFormat", "bin"),
            JSONObject(v2.toString()).put("mem", org.json.JSONArray(listOf("x0+010:8"))),
            JSONObject(v2.toString()).put("mem", org.json.JSONArray(listOf("x0@0x10:8"))),
            JSONObject(v2.toString()).put("mem", org.json.JSONArray(listOf("@x0@8@16:8"))),
        )
        for (bad in badSpecs) {
            try {
                DeviceRootWatch.specification(bad)
                fail("expected INVALID_ARGUMENT for $bad")
            } catch (e: DeviceFault) {
                assertEquals("INVALID_ARGUMENT", e.code)
            }
        }

        // Omitted tid defaults to 0 for process-wide scopes (allThreads/perCpu/ebpf_uprobe).
        DeviceRootWatch.specification(JSONObject().put("tid", 0).put("allThreads", true).put("addr", "0x1000").put("width", 8)
            .put("mode", "w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0))
        DeviceRootWatch.specification(JSONObject().put("allThreads", true).put("addr", "0x1000").put("width", 8)
            .put("mode", "w").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0))
        DeviceRootWatch.specification(JSONObject().put("perCpu", true).put("addr", "0x1000").put("width", 4)
            .put("mode", "x").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0))
        DeviceRootWatch.specification(JSONObject().put("backend", "ebpf_uprobe").put("addr", "0x70001000").put("width", 4)
            .put("mode", "x").put("durationMs", 10).put("maxEvents", 8).put("stackBytes", 0))

        val dir = Files.createTempDirectory("adh-root-watch-v2-").toFile()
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
                DoneProcess("""{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":0,"backend":"ebpf_uprobe","collectorPid":99}
{"seq":1,"bp":0,"backend":"ebpf_uprobe","ip":"0x70001000","pid":42,"tid":99,"aesKeyHex":"00112233445566778899aabbccddeeff"}
{"done":true,"backend":"ebpf_uprobe","complete":true}
""")
            }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val started = service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", v2), TEST_OPERATOR)
            assertEquals("uprobe-process", started.getString("scope"))
            assertEquals("ebpf_uprobe", started.getString("backend"))
            val argv = capturedArgs.single()
            assertTrue(argv.contains("gate=0x70000800:250"))
            assertTrue(argv.contains("post_filter=aes128_sched"))
            assertTrue(argv.none { it.startsWith("bin_out=") })
            assertTrue(argv.contains("mem=@@x25+0xc0@-0x28:16384"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun reportsCollectorFallbackBackendAndScopeHonestly() {
        val dir = Files.createTempDirectory("adh-root-watch-fallback-").toFile()
        try {
            val proc = File(dir, "proc").apply { mkdirs() }; val p = File(proc, "42").apply { mkdirs() }
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Uid:\t10001 10001 10001 10001\n")
            File(p, "stat").writeText("42 (fixture) S " + (1..18).joinToString(" ") { "0" } + " 123 0")
            val files = DeviceFiles(dir); val scopes = ScopeDocuments(File(dir, "scope.json"), files)
            scopes.replace("""{"version":2,"mode":"allowlist","packages":["com.adh.fixture"]}""")
            val helper = File(dir, "helper").apply { writeText("fixture executable bytes"); setExecutable(true) }
            val sha = MessageDigest.getInstance("SHA-256").digest(helper.readBytes()).joinToString("") { "%02x".format(it) }
            val service = DeviceRootWatch(files, scopes, ProcessCatalog(proc), AgentPackageVerifier { _, _ -> }, sha,
                { _, _ -> "controller:1" }, helper) { _ ->
                DoneProcess("""{"ready":true,"version":"ADH_ROOT_WATCH_V1","pid":42,"tid":0,"scope":"per-cpu","backend":"perf","fallbackFrom":"ebpf_uprobe","collectorPid":99}
{"done":true,"backend":"perf","complete":true}
""")
            }
            val target = JSONObject().put("package", "com.adh.fixture").put("process", "com.adh.fixture").put("pid", 42).put("uid", 10001).put("starttimeTicks", "123")
            val spec = JSONObject().put("backend", "ebpf_uprobe").put("addr", "0x70001000").put("width", 4).put("mode", "x")
                .put("durationMs", 10).put("maxEvents", 16).put("stackBytes", 0).put("fallbackPerf", true)
            val started = service.execute("rootWatch.start", JSONObject().put("target", target).put("handle", "a".repeat(64)).put("spec", spec), TEST_OPERATOR)
            assertEquals("per-cpu", started.getString("scope"))
            assertEquals("perf", started.getString("backend"))
        } finally {
            dir.deleteRecursively()
        }
    }
}
