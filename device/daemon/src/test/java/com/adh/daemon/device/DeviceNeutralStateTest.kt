package com.adh.daemon.device

import com.adh.core.AgentFrame
import com.adh.core.AgentRuntime
import com.adh.core.DeviceRpc
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Real framed JVM sockets and production Session/Operations/Agent routing. Only
 * Android peer credentials and the target/OS I/O are explicit fixture boundaries. */
class DeviceNeutralStateTest {
    private class Domain : AutoCloseable {
        val dir = File(System.getProperty("adh.probe.root", "build/tmp/neutral-state"), UUID.randomUUID().toString()).apply { mkdirs() }
        val failReservation = AtomicBoolean(false)
        val files = DeviceFiles(dir, secure = { file, _ -> if (failReservation.get() && file.name.startsWith(".operations.json.")) throw IOException("fixture reserve unavailable") })
        val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val slowRead = AtomicBoolean(false)
        val slowConnect = AtomicBoolean(false)
        val calls = AtomicInteger()
        var unknown = false
        val operations = DeviceOperations(identity, files, DeviceBackend { method, _ ->
            when (method) {
                "device.info" -> JSONObject().put("synthetic", true)
                "applications.list" -> JSONObject().put("applications", JSONArray()).put("total", 0)
                "process.control" -> { calls.incrementAndGet(); entered.countDown(); check(release.await(12, TimeUnit.SECONDS)); if (unknown) throw DeviceFault("FIXTURE_ACK_LOST", "fixture effect unconfirmed", true); JSONObject().put("ok", true) }
                else -> JSONObject().put("ok", true)
            }
        })
        val proc = File(dir, "proc").apply { mkdirs() }
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        val target: JSONObject
        init {
            File(dir, "scope.json").writeText("""{"version":2,"packages":["com.adh.fixture"]}""")
            val process = File(proc, "42001").apply { mkdirs() }
            File(process, "cmdline").writeText("com.adh.fixture\u0000")
            File(process, "status").writeText("Uid:\t10101\t10101\t10101\t10101\n")
            File(process, "stat").writeText("42001 (fixture) S 1 42001 42001 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n")
            AgentCapabilities(operations, scopes, ProcessCatalog(proc), AgentConnector { actual, _ ->
                if (slowConnect.get()) { entered.countDown(); check(release.await(12, TimeUnit.SECONDS)) }
                object : AgentConnection {
                    override val hello = JSONObject(actual.toString()).put("t", "runtimeHello").put("protocol", AgentRuntime.PROTOCOL).put("agentInstanceId", "a".repeat(32))
                        .put("readOps", JSONArray(AgentRuntime.READ_OPS.toList())).put("limits", JSONObject().put("maxRequestBytes", AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES))
                    override fun request(command: JSONObject): JSONObject {
                        if (slowRead.get()) { entered.countDown(); check(release.await(12, TimeUnit.SECONDS)) }
                        return JSONObject().put("t", "cmdResult").put("id", command.getString("id")).put("op", command.getString("op")).put("ok", true)
                    }
                    override fun close() {}
                }
            }, AgentPackageVerifier { _, _ -> })
            target = operations.read("agent.routes", JSONObject().put("package", "com.adh.fixture"), principal = TEST_OPERATOR).getJSONArray("routes").getJSONObject(0).getJSONObject("target")
        }
        override fun close() { release.countDown(); val parent = File(checkNotNull(System.getProperty("adh.probe.root", "build/tmp/neutral-state"))).canonicalFile; check(dir.canonicalFile.parentFile == parent); dir.deleteRecursively() }
    }
    private class Stream(private val ops: DeviceOperations) : AutoCloseable {
        private val listener = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        private val worker = Executors.newSingleThreadExecutor()
        private val task = worker.submit { listener.accept().use { DeviceRpcSession(ops, TEST_LOCAL_PEER).serve(it.getInputStream(), it.getOutputStream()) } }
        private val socket = Socket(InetAddress.getLoopbackAddress(), listener.localPort).apply { soTimeout = 4000 }
        init {
            val auth = JSONObject().put("type", "usb-token").put("credential", ops.identity.token)
            DeviceRpc.write(socket.getOutputStream(), JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", "hello").put("method", "device.hello").put("params", JSONObject().put("clientNonce", "a".repeat(64)).put("authentication", auth)))
            assertTrue(DeviceRpc.read(socket.getInputStream())!!.getBoolean("ok"))
        }
        fun request(method: String, params: JSONObject = JSONObject(), meta: JSONObject? = null): JSONObject {
            val frame = JSONObject().put("protocol", DeviceRpc.PROTOCOL).put("id", "request").put("target", ops.identity.descriptor()).put("method", method).put("params", params)
            if (meta != null) frame.put("meta", meta)
            DeviceRpc.write(socket.getOutputStream(), frame)
            return checkNotNull(DeviceRpc.read(socket.getInputStream()))
        }
        override fun close() { socket.close(); listener.close(); runCatching { task.get(3, TimeUnit.SECONDS) }; worker.shutdownNow() }
    }
    private fun meta(id: String, revision: Long) = JSONObject().put("operationId", id).put("expectedRevision", revision).put("budgetMs", 10000)
    private fun code(reply: JSONObject) = reply.getJSONObject("error").getString("code")

    @Test fun slowAgentReadDoesNotBlockIndependentNeutralState() {
        Domain().use { d -> Stream(d.operations).use { slow -> Stream(d.operations).use { heartbeat ->
            val jobs = Executors.newSingleThreadExecutor()
            d.slowRead.set(true)
            val pending = jobs.submit<JSONObject> { slow.request("agent.request.read", JSONObject().put("target", d.target).put("op", "ping").put("args", JSONObject())) }
            try {
                assertTrue(d.entered.await(2, TimeUnit.SECONDS))
                val began = System.nanoTime()
                val state = heartbeat.request("device.state")
                val elapsed = (System.nanoTime() - began) / 1_000_000
                assertTrue(state.getBoolean("ok")); assertEquals(0, state.getJSONObject("result").getLong("stateRevision")); assertTrue("neutral state delayed $elapsed ms", elapsed < 2000)
                println("PASS production framed slow Agent read / independent neutral heartbeat ${elapsed}ms / revision 0")
            } finally { d.release.countDown(); runCatching { pending.get(3, TimeUnit.SECONDS) }; jobs.shutdownNow() }
        } } }
    }

    @Test fun stalledStatelessAgentConnectDoesNotHoldManagerOrLedgerLock() {
        for (method in listOf("agent.routes", "agent.request.read", "agent.events.read")) Domain().use { d ->
            Stream(d.operations).use { slow ->
                val jobs = Executors.newFixedThreadPool(2)
                d.slowConnect.set(true)
                val params = when (method) {
                    "agent.routes" -> JSONObject().put("package", "com.adh.fixture")
                    "agent.events.read" -> JSONObject().put("target", d.target).put("afterSeq", "0").put("limit", 1)
                    else -> JSONObject().put("target", d.target).put("op", "ping").put("args", JSONObject())
                }
                val pending = jobs.submit<JSONObject> { slow.request(method, params) }
                try {
                    assertTrue(d.entered.await(2, TimeUnit.SECONDS))
                    // Same production entry as Binder, not the special neutral heartbeat.
                    val manager = jobs.submit<JSONObject> { d.operations.managerRead("module.status", principal = TEST_OPERATOR) }
                    assertTrue(manager.get(1, TimeUnit.SECONDS).getBoolean("ok"))
                    assertFalse("Agent fixture must still be blocked", pending.isDone)
                    assertEquals(0, d.operations.revision())
                    println("PASS stalled " + method + " / independent Manager module.status / no ledger change")
                } finally { d.release.countDown(); runCatching { pending.get(3, TimeUnit.SECONDS) }; jobs.shutdownNow() }
            }
        }
    }

    @Test fun statelessAgentReadChecksAuthorizationAgainBeforeReturning() {
        Domain().use { d ->
            val checks = AtomicInteger()
            val principal = DevicePrincipal("fixture", "fixture-auth", "session") {
                if (checks.incrementAndGet() == 2) throw DeviceFault("PERMISSION_DENIED", "revoked during route discovery")
            }
            val error = runCatching { d.operations.read("agent.routes", JSONObject().put("package", "com.adh.fixture"), principal = principal) }.exceptionOrNull()
            assertTrue(error is DeviceFault); assertEquals("PERMISSION_DENIED", (error as DeviceFault).code)
            assertEquals(2, checks.get()); assertEquals(0, d.operations.revision())
        }
    }

    @Test fun slowWritePublishesOnlyDurableRevisionAndDoesNotBlockHeartbeatOrData() {
        Domain().use { d -> Stream(d.operations).use { writer -> Stream(d.operations).use { heartbeat -> Stream(d.operations).use { data ->
            val jobs = Executors.newFixedThreadPool(3)
            val pending = jobs.submit<JSONObject> { writer.request("process.control", JSONObject(), meta("slow-write", 0)) }
            try {
                assertTrue(d.entered.await(2, TimeUnit.SECONDS))
                val hb = jobs.submit<JSONObject> { heartbeat.request("device.state") }
                val page = jobs.submit<JSONObject> { data.request("applications.list") }
                val state = hb.get(5, TimeUnit.SECONDS); val batch = page.get(5, TimeUnit.SECONDS)
                assertTrue(state.getBoolean("ok")); assertTrue(batch.getBoolean("ok"))
                assertEquals(1, state.getJSONObject("result").getLong("stateRevision")); assertEquals(1, batch.getJSONObject("result").getLong("stateRevision"))
                assertEquals(1, d.calls.get())
                data.close()
                assertEquals(1, heartbeat.request("device.state").getJSONObject("result").getLong("stateRevision"))
                val stale = jobs.submit<JSONObject> { heartbeat.request("process.control", JSONObject(), meta("stale-concurrent", 0)) }
                Thread.sleep(50); assertFalse(stale.isDone); assertEquals(1, d.calls.get())
                d.release.countDown(); assertEquals("succeeded", pending.get(3, TimeUnit.SECONDS).getJSONObject("result").getString("state"))
                assertEquals("STALE_DEVICE_STATE", code(stale.get(3, TimeUnit.SECONDS))); assertEquals(1, d.calls.get())
                println("PASS production framed slow write / neutral+DATA durable revision 1 / serialized stale CAS / one dispatch")
            } finally { d.release.countDown(); runCatching { pending.get(3, TimeUnit.SECONDS) }; jobs.shutdownNow() }
        } } } }
    }

    @Test fun neutralReadDoesNotResolveOrReplayAnUnknownEffect() {
        Domain().use { d -> d.unknown = true; d.release.countDown()
            val result = d.operations.write("process.control", JSONObject(), "unknown", 0, TEST_OPERATOR, 10000)
            assertEquals("unknown", result.getString("state")); assertEquals(1, d.operations.read("device.state", principal = TEST_OPERATOR).getLong("stateRevision"))
            val error = runCatching { d.operations.write("process.control", JSONObject(), "next", 1, TEST_OPERATOR, 10000) }.exceptionOrNull() as DeviceFault
            assertEquals("UNKNOWN_EXECUTION", error.code); assertEquals(1, d.calls.get())
        }
    }
    @Test fun neutralStateReauthorizesAndHonorsMethodAvailability() {
        Domain().use { d ->
            val checks = AtomicInteger()
            val principal = DevicePrincipal("fixture", "fixture-auth", "session") { if (checks.incrementAndGet() == 2) throw DeviceFault("PERMISSION_DENIED", "revoked during read") }
            val error = runCatching { d.operations.read("device.state", principal = principal) }.exceptionOrNull()
            assertTrue(error is DeviceFault); assertEquals("PERMISSION_DENIED", (error as DeviceFault).code); assertEquals(2, checks.get())
            val disabled = DeviceOperations(d.identity, d.files, DeviceBackend { _, _ -> JSONObject() }, setOf("device.info"))
            assertEquals("UNSUPPORTED_METHOD", (runCatching { disabled.read("device.state", principal = TEST_OPERATOR) }.exceptionOrNull() as DeviceFault).code)
        }
    }
    @Test fun failedReservationNeverPublishesANewRevisionOrDispatches() {
        Domain().use { d -> d.failReservation.set(true)
            val error = runCatching { d.operations.write("process.control", JSONObject(), "not-reserved", 0, TEST_OPERATOR, 10000) }.exceptionOrNull() as DeviceFault
            assertEquals("DEVICE_LEDGER_UNAVAILABLE", error.code); assertEquals(0, d.operations.revision()); assertEquals(0, d.calls.get())
            assertEquals(0, d.operations.read("device.state", principal = TEST_OPERATOR).getLong("stateRevision"))
        }
    }
    @Test fun persistedRevisionAndBulkNegotiationMetadataRemainAccurate() {
        Domain().use { d ->
            File(d.dir, "operations.json").writeText(JSONObject().put("schemaVersion", 1).put("revision", 7).put("operations", JSONObject()).toString())
            val restored = DeviceOperations(d.identity, d.files, DeviceBackend { _, _ -> JSONObject() })
            assertEquals(7, restored.revision()); assertEquals(7, restored.read("device.state", principal = TEST_OPERATOR).getLong("stateRevision"))
            val note = restored.capabilities().getJSONObject("unsupported").getString("bulk.sources")
            assertTrue(note.contains("file/trace")); assertTrue(note.contains("per-Runtime")); assertTrue(note.contains("without fallback")); assertFalse(note.contains("unimplemented"))
        }
    }

}
