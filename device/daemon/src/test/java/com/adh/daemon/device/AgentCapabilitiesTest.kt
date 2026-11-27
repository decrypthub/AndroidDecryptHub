package com.adh.daemon.device

import com.adh.core.AgentFrame
import com.adh.core.AgentRuntime
import com.adh.core.DeviceClient
import com.adh.core.DeviceClientFault
import com.adh.core.DeviceRpc
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AgentCapabilitiesTest {
    private val pkg = "com.adh.runtime.fixture"
    private val instance = "a".repeat(32)
    private val boot = "00000000-0000-4000-8000-000000000001"
    private inner class Fixture {
        val dir = Files.createTempDirectory("adh-runtime-unit-").toFile()
        val proc = File(dir, "proc").apply { mkdirs() }
        val processDir = File(proc, "42001").apply { mkdirs() }
        val files = DeviceFiles(dir)
        val identity = DeviceIdentity(files, boot)
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        val operations = DeviceOperations(identity, files, DeviceBackend { method, _ ->
            if (method == "device.info") JSONObject().put("synthetic", true) else throw DeviceFault("UNSUPPORTED_METHOD", "fixture")
        })
        var connects = 0
        var dispatches = 0
        var mutateHello: (JSONObject) -> Unit = {}
        var beforeReply: () -> Unit = {}
        var afterConnect: () -> Unit = {}
        var packageAllowed = true
        val service: AgentCapabilities
        init {
            generation()
            allow()
            service = AgentCapabilities(operations, scopes, ProcessCatalog(proc), AgentConnector { process, _ ->
                connects++
                val hello = JSONObject(process.toString()).put("t", "runtimeHello").put("protocol", AgentRuntime.PROTOCOL)
                    .put("agentInstanceId", instance).put("readOps", JSONArray(AgentRuntime.READ_OPS.sorted()))
                    .put("limits", JSONObject().put("maxRequestBytes", AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES))
                mutateHello(hello)
                afterConnect()
                object : AgentConnection {
                    override val hello = hello
                    override fun request(command: JSONObject): JSONObject {
                        dispatches++
                        assertEquals("cmd", command.getString("t"))
                        assertEquals(6, command.getJSONObject("target").length())
                        assertEquals(instance, command.getJSONObject("target").getString("agentInstanceId"))
                        beforeReply()
                        return JSONObject().put("t", "cmdResult").put("id", command.getString("id")).put("op", command.getString("op")).put("ok", true).put("synthetic", true)
                    }
                    override fun close() {}
                }
            }, AgentPackageVerifier { name, uid -> if (!packageAllowed || name != pkg || uid != 10101) throw DeviceFault("TARGET_DENIED", "fixture UID is not attributed") })
        }
        fun generation(start: Long = 123456789, uid: Int = 10101) {
            File(processDir, "cmdline").writeText("$pkg:worker\u0000")
            File(processDir, "stat").writeText("42001 (worker with spaces) S 1 42001 42001 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 $start 0 0\n")
            File(processDir, "status").writeText("Uid:\t$uid\t$uid\t$uid\t$uid\n")
        }
        fun allow(yes: Boolean = true) { File(dir, "scope.json").writeText(JSONObject().put("version", 2).put("mode", "allowlist").put("packages", JSONArray(if (yes) listOf(pkg) else emptyList<String>())).toString()) }
        fun routes() = operations.read("agent.routes", JSONObject().put("package", pkg))
        fun params() = JSONObject().put("target", routes().getJSONArray("routes").getJSONObject(0).getJSONObject("target")).put("op", "ping").put("args", JSONObject())
        fun fault(code: String, action: () -> Unit) {
            val error = runCatching(action).exceptionOrNull()
            assertTrue("expected $code, got $error", error is DeviceFault)
            assertEquals(code, (error as DeviceFault).code)
        }
    }

    @Test fun sharedDeviceOperationsRoutesAndRequestsReachLocalConnectorWithoutHostAndDoNotChangeLedger() {
        val f = Fixture()
        val methods = f.operations.capabilities().getJSONObject("methods")
        assertEquals("read", methods.getString("agent.routes")); assertEquals("read", methods.getString("agent.request.read"))
        assertFalse(methods.has("agent.request.write"))
        val routes = f.routes(); assertEquals(1, routes.getJSONArray("routes").length()); assertTrue(routes.getBoolean("complete")); assertFalse(routes.getBoolean("writeSupported"))
        val advertised = routes.getJSONArray("routes").getJSONObject(0).getJSONArray("readOps")
        assertEquals(setOf("ping", "maps", "read", "list_dir", "read_file"), (0 until advertised.length()).map { advertised.getString(it) }.toSet())
        val response = f.operations.read("agent.request.read", f.params())
        assertTrue(response.getJSONObject("response").getBoolean("ok")); assertEquals(1, f.dispatches)
        assertEquals(0L, f.operations.revision())
        assertEquals(0, JSONObject(File(f.dir, "operations.json").readText()).getJSONObject("operations").length())
    }

    @Test fun explicitAllowedPackageAndAuthorizationAreRequiredBeforeAnyConnection() {
        val f = Fixture(); f.allow(false)
        f.fault("TARGET_DENIED") { f.routes() }
        f.fault("INVALID_ARGUMENT") { f.operations.read("agent.routes", JSONObject()) }
        f.fault("PERMISSION_DENIED") { f.operations.read("agent.routes", JSONObject().put("package", pkg), authorize = { throw DeviceFault("PERMISSION_DENIED", "denied grant") }) }
        assertEquals(0, f.connects); assertEquals(0, f.dispatches)
    }

    @Test fun aProcessNameCannotSpoofInstalledPackageUidOwnership() {
        val f = Fixture(); val params = f.params(); f.connects = 0; f.packageAllowed = false
        f.fault("TARGET_DENIED") { f.operations.read("agent.request.read", params) }
        assertEquals(0, f.connects); assertEquals(0, f.dispatches)
        val routes = f.routes()
        assertEquals(0, routes.getJSONArray("routes").length())
        assertEquals("TARGET_DENIED", routes.getJSONArray("unavailable").getJSONObject(0).getString("code"))
    }

    @Test fun everyTargetFieldAndEveryReservedOrNestedArgumentIsCheckedBeforeConnection() {
        val f = Fixture(); val original = f.params(); f.connects = 0
        for (field in AgentRequests.targetFields) {
            val changed = JSONObject(original.toString()); changed.getJSONObject("target").remove(field)
            f.fault("INVALID_ARGUMENT") { f.operations.read("agent.request.read", changed) }
        }
        for (field in listOf("t", "id", "op", "target", "package", "process", "pid", "uid", "starttimeTicks", "agentInstanceId")) {
            val changed = JSONObject(original.toString()); changed.getJSONObject("args").put(field, "not-allowed")
            f.fault("INVALID_ARGUMENT") { f.operations.read("agent.request.read", changed) }
        }
        val nested = JSONObject(original.toString()).put("op", "read_file").put("args", JSONObject().put("path", JSONObject().put("op", "write")))
        f.fault("INVALID_ARGUMENT") { f.operations.read("agent.request.read", nested) }
        assertEquals(0, f.connects); assertEquals(0, f.dispatches)
    }

    @Test fun mutationsActionOperationsAndPopQueuesAreNotReadsAndAreNotAdvertisedAsWrites() {
        val f = Fixture(); val params = f.params(); f.connects = 0
        for (op in listOf("write", "native_hook", "qbdi_trace", "capture_start", "capture_stop", "capture_drain", "qbdi_read", "mem_backend", "compat_probe", "java_call")) {
            f.fault("UNSUPPORTED_AGENT_OPERATION") { f.operations.read("agent.request.read", JSONObject(params.toString()).put("op", op)) }
        }
        f.fault("UNSUPPORTED_METHOD") { f.operations.write("agent.request.write", params, "never-reserved", 0, "ai", 1000) }
        assertEquals(0, f.connects); assertEquals(0, f.dispatches); assertEquals(0L, f.operations.revision())
    }

    @Test fun d06RemovedUnboundedOperationsAreFilteredAndRejectedBeforeAnyAgentConnectionOrRequest() {
        val f = Fixture(); val params = f.params()
        val removed = listOf("got_enum", "search", "scan_magic", "art_dexfiles")
        // Even a stale Agent advertising the old manifest cannot expand Device permissions.
        f.mutateHello = { it.put("readOps", JSONArray(AgentRuntime.READ_OPS.sorted() + removed)) }
        val advertised = f.routes().getJSONArray("routes").getJSONObject(0).getJSONArray("readOps")
        assertEquals(5, advertised.length())
        assertTrue((0 until advertised.length()).none { advertised.getString(it) in removed })
        f.connects = 0
        for (op in removed) {
            f.fault("UNSUPPORTED_AGENT_OPERATION") { f.operations.read("agent.request.read", JSONObject(params.toString()).put("op", op)) }
        }
        assertEquals(0, f.connects); assertEquals(0, f.dispatches); assertEquals(0L, f.operations.revision())
    }

    @Test fun exactProcessAndAgentGenerationAreFencedBeforeAndAfterConnectionAndReply() {
        val f = Fixture(); val params = f.params(); f.connects = 0
        for ((field, value) in listOf("deviceId" to "00000000-0000-4000-8000-000000000002", "bootId" to "00000000-0000-4000-8000-000000000002", "uid" to 10102, "starttimeTicks" to "123456790", "process" to pkg)) {
            val changed = JSONObject(params.toString()); changed.getJSONObject("target").put(field, value)
            f.fault("TARGET_CHANGED") { f.operations.read("agent.request.read", changed) }
        }
        assertEquals(0, f.connects)
        f.mutateHello = { it.put("agentInstanceId", "b".repeat(32)) }
        f.fault("TARGET_CHANGED") { f.operations.read("agent.request.read", params) }; assertEquals(0, f.dispatches)
        f.mutateHello = {}; f.afterConnect = { f.generation(uid = 10102) }
        f.fault("TARGET_CHANGED") { f.operations.read("agent.request.read", params) }; assertEquals(0, f.dispatches)
        f.afterConnect = {}; f.generation(); f.beforeReply = { f.generation(start = 123456790) }
        f.fault("TARGET_CHANGED") { f.operations.read("agent.request.read", params) }; assertEquals(1, f.dispatches)
    }

    @Test fun capabilitiesAreNegotiatedAndMalformedLocalHelloDoesNotReachDispatcher() {
        val f = Fixture(); val params = f.params()
        f.mutateHello = { it.put("readOps", JSONArray().put("maps")) }
        f.fault("UNSUPPORTED_AGENT_OPERATION") { f.operations.read("agent.request.read", params) }
        f.mutateHello = { it.getJSONObject("limits").put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES + 1) }
        f.fault("UNSUPPORTED_AGENT_PROTOCOL") { f.operations.read("agent.request.read", params) }
        assertEquals(0, f.dispatches)
        f.mutateHello = { it.put("protocol", "adh.runtime/999") }
        val routes = f.routes(); assertEquals(0, routes.getJSONArray("routes").length()); assertFalse(routes.getBoolean("complete"))
    }

    @Test fun trustedSdkUsesProductionAuthenticationDispatcherAndSameAgentChecks() {
        val f = Fixture()
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val worker = Executors.newSingleThreadExecutor()
            val done = worker.submit { server.accept().use { DeviceRpcSession(f.operations).serve(it.getInputStream(), it.getOutputStream()) } }
            Socket("127.0.0.1", server.localPort).use { socket ->
                DeviceClient.open(socket.getInputStream(), socket.getOutputStream(), socket, f.identity.token, f.identity.fingerprint).use { client ->
                    val target = client.read("agent.routes", JSONObject().put("package", pkg)).getJSONArray("routes").getJSONObject(0).getJSONObject("target")
                    val result = client.read("agent.request.read", JSONObject().put("target", target).put("op", "ping").put("args", JSONObject()))
                    assertTrue(result.getJSONObject("response").getBoolean("ok"))
                    val error = runCatching { client.read("agent.request.read", JSONObject().put("target", target).put("op", "capture_drain").put("args", JSONObject())) }.exceptionOrNull() as DeviceClientFault
                    assertEquals("UNSUPPORTED_AGENT_OPERATION", error.code); assertFalse(error.uncertain)
                    assertFalse(client.capabilities.getJSONObject("methods").has("agent.request.write"))
                }
            }
            done.get(2, TimeUnit.SECONDS); worker.shutdownNow()
        }
        assertEquals(1, f.dispatches); assertEquals(0L, f.operations.revision())
    }

    @Test fun sdkRejectsWrongInstallationPinAndNeverDispatchesAnAgentRequest() {
        val f = Fixture()
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val worker = Executors.newSingleThreadExecutor()
            val done = worker.submit { server.accept().use { DeviceRpcSession(f.operations).serve(it.getInputStream(), it.getOutputStream()) } }
            Socket("127.0.0.1", server.localPort).use { socket ->
                val error = runCatching { DeviceClient.open(socket.getInputStream(), socket.getOutputStream(), socket, f.identity.token, "0".repeat(64)) }.exceptionOrNull() as DeviceClientFault
                assertEquals("AUTH_FAILED", error.code)
            }
            done.get(2, TimeUnit.SECONDS); worker.shutdownNow()
        }
        assertEquals(0, f.connects); assertEquals(0, f.dispatches)
    }

    @Test fun sdkWriteTimeoutKeepsOperationIdentityUnknownAndNeverReconnectsOrReplays() {
        val dir = Files.createTempDirectory("adh-runtime-sdk-timeout-").toFile()
        val identity = DeviceIdentity(DeviceFiles(dir), boot)
        val calls = java.util.concurrent.atomic.AtomicInteger()
        val operations = DeviceOperations(identity, DeviceFiles(dir), DeviceBackend { method, _ ->
            if (method == "host.set") { calls.incrementAndGet(); Thread.sleep(200) }
            JSONObject().put("ok", true)
        })
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val worker = Executors.newSingleThreadExecutor()
            val done = worker.submit { server.accept().use { runCatching { DeviceRpcSession(operations).serve(it.getInputStream(), it.getOutputStream()) } } }
            Socket("127.0.0.1", server.localPort).use { socket ->
                val client = DeviceClient.open(socket.getInputStream(), socket.getOutputStream(), socket, identity.token, identity.fingerprint)
                socket.soTimeout = 40
                val error = runCatching { client.write("host.set", JSONObject(), "sdk-timeout-1", 0, 1000) }.exceptionOrNull() as DeviceClientFault
                assertEquals("UNKNOWN_EXECUTION", error.code); assertTrue(error.uncertain); assertEquals("sdk-timeout-1", error.operationId)
                assertTrue(runCatching { client.read("device.state") }.isFailure)
                client.close()
            }
            done.get(2, TimeUnit.SECONDS); worker.shutdownNow()
        }
        assertEquals(1, calls.get())
        assertEquals("succeeded", operations.read("operations.get", JSONObject().put("operationId", "sdk-timeout-1")).getString("state"))
    }

    @Test fun isolatedMethodRestrictionRejectsReadsAndWritesBeforeBackendOrJournalReservation() {
        val dir = Files.createTempDirectory("adh-runtime-restricted-").toFile()
        val identity = DeviceIdentity(DeviceFiles(dir), boot)
        var calls = 0
        val operations = DeviceOperations(identity, DeviceFiles(dir), DeviceBackend { _, _ -> calls++; JSONObject() }, setOf("device.info", "device.capabilities", "device.state"))
        val methods = operations.capabilities().getJSONObject("methods")
        assertEquals(setOf("device.info", "device.capabilities", "device.state"), methods.keys().asSequence().toSet())
        val read = runCatching { operations.read("applications.list") }.exceptionOrNull() as DeviceFault
        val write = runCatching { operations.write("scope.patch", JSONObject(), "never-dispatched", 0, "operator", 1000) }.exceptionOrNull() as DeviceFault
        assertEquals("UNSUPPORTED_METHOD", read.code); assertEquals("UNSUPPORTED_METHOD", write.code)
        assertEquals(0, calls); assertEquals(0L, operations.revision())
    }
}
