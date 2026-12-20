package com.adh.daemon.device

import com.adh.core.AgentFrame
import com.adh.core.AgentRuntime
import com.adh.core.AgentEvents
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
    private inner class Fixture(private val withEvents: Boolean = false) {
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
        var mutateReply: (JSONObject) -> Unit = {}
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
                if (withEvents) hello.put("events", AgentEvents.descriptor())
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
                        val reply = if (command.getString("op") == AgentEvents.OP) SyntheticAgentEvents.reply(command) else
                            JSONObject().put("t", "cmdResult").put("id", command.getString("id")).put("op", command.getString("op")).put("ok", true).put("synthetic", true)
                        mutateReply(reply)
                        return reply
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
        fun eventParams(afterSeq: String = "0", limit: Int = 1) = JSONObject().put("target", params().getJSONObject("target")).put("afterSeq", afterSeq).put("limit", limit)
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
        assertEquals("write", methods.getString("agent.request.write")) // Device broker; each legacy Agent still negotiates safe reads only.
        val routes = f.routes(); assertEquals(1, routes.getJSONArray("routes").length()); assertTrue(routes.getBoolean("complete")); assertTrue(routes.getBoolean("processSnapshotComplete")); assertFalse(routes.getBoolean("writeSupported"))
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

    @Test fun routeReportsActualHelloAbiAndLegacyModeWithoutInventingDefaults() {
        val f = Fixture()
        var route = f.routes().getJSONArray("routes").getJSONObject(0)
        assertFalse(route.has("agentAbi")); assertFalse(route.has("legacyTcp"))
        f.mutateHello = { it.put("agentVer", "2.0.0-fixture").put("agentAbi", "x86_64").put("legacyTcp", false) }
        route = f.routes().getJSONArray("routes").getJSONObject(0)
        assertEquals("2.0.0-fixture", route.getString("agentVer")); assertEquals("x86_64", route.getString("agentAbi")); assertFalse(route.getBoolean("legacyTcp"))
        f.mutateHello = { it.put("agentAbi", 64).put("legacyTcp", "false") }
        route = f.routes().getJSONArray("routes").getJSONObject(0)
        assertFalse(route.has("agentAbi")); assertFalse(route.has("legacyTcp"))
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

    @Test fun mutationsAndPopQueuesStayOutsideSafeReadsAndWritesRequireExplicitControllerProof() {
        val f = Fixture(); val params = f.params(); f.connects = 0
        for (op in listOf("write", "native_hook", "qbdi_trace", "capture_start", "capture_stop", "capture_drain", "qbdi_read", "mem_backend", "compat_probe", "java_call")) {
            f.fault("UNSUPPORTED_AGENT_OPERATION") { f.operations.read("agent.request.read", JSONObject(params.toString()).put("op", op)) }
        }
        f.fault("INVALID_ARGUMENT") { f.operations.write("agent.request.write", params, "never-reserved", 0, TEST_WRITER, 1000) }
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
        val routes = f.routes(); assertEquals(0, routes.getJSONArray("routes").length()); assertFalse(routes.getBoolean("complete")); assertTrue(routes.getBoolean("processSnapshotComplete"))
    }

    @Test fun trustedSdkUsesProductionAuthenticationDispatcherAndSameAgentChecks() {
        val f = Fixture()
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val worker = Executors.newSingleThreadExecutor()
            val done = worker.submit { server.accept().use { DeviceRpcSession(f.operations, TEST_LOCAL_PEER).serve(it.getInputStream(), it.getOutputStream()) } }
            Socket("127.0.0.1", server.localPort).use { socket ->
                DeviceClient.open(socket.getInputStream(), socket.getOutputStream(), socket, f.identity.token, f.identity.fingerprint).use { client ->
                    val target = client.read("agent.routes", JSONObject().put("package", pkg)).getJSONArray("routes").getJSONObject(0).getJSONObject("target")
                    val result = client.read("agent.request.read", JSONObject().put("target", target).put("op", "ping").put("args", JSONObject()))
                    assertTrue(result.getJSONObject("response").getBoolean("ok"))
                    val error = runCatching { client.read("agent.request.read", JSONObject().put("target", target).put("op", "capture_drain").put("args", JSONObject())) }.exceptionOrNull() as DeviceClientFault
                    assertEquals("UNSUPPORTED_AGENT_OPERATION", error.code); assertFalse(error.uncertain)
                    assertEquals("write", client.capabilities.getJSONObject("methods").getString("agent.request.write"))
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
            val done = worker.submit { server.accept().use { DeviceRpcSession(f.operations, TEST_LOCAL_PEER).serve(it.getInputStream(), it.getOutputStream()) } }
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
            if (method == "certificates.put") { calls.incrementAndGet(); Thread.sleep(200) }
            JSONObject().put("ok", true)
        })
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val worker = Executors.newSingleThreadExecutor()
            val done = worker.submit { server.accept().use { runCatching { DeviceRpcSession(operations, TEST_LOCAL_PEER).serve(it.getInputStream(), it.getOutputStream()) } } }
            Socket("127.0.0.1", server.localPort).use { socket ->
                val client = DeviceClient.open(socket.getInputStream(), socket.getOutputStream(), socket, identity.token, identity.fingerprint)
                socket.soTimeout = 40
                val error = runCatching { client.write("certificates.put", JSONObject(), "sdk-timeout-1", 0, 1000) }.exceptionOrNull() as DeviceClientFault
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
        val write = runCatching { operations.write("scope.patch", JSONObject(), "never-dispatched", 0, TEST_OPERATOR, 1000) }.exceptionOrNull() as DeviceFault
        assertEquals("UNSUPPORTED_METHOD", read.code); assertEquals("UNSUPPORTED_METHOD", write.code)
        assertEquals(0, calls); assertEquals(0L, operations.revision())
    }

    @Test fun eventReadsAreRepeatableDedicatedAndDoNotConsumeOrChangeTheOperationLedger() {
        val f = Fixture(withEvents = true)
        val route = f.routes().getJSONArray("routes").getJSONObject(0)
        assertTrue(AgentEvents.negotiated(route.getJSONObject("events")))
        assertEquals("read", f.operations.capabilities().getJSONObject("methods").getString("agent.events.read"))
        val args = f.eventParams()
        val first = f.operations.read("agent.events.read", args)
        val again = f.operations.read("agent.events.read", args)
        assertTrue(first.getBoolean("ok")); assertTrue(first.getJSONObject("response").getBoolean("more"))
        assertEquals(first.getJSONObject("response").getJSONArray("records").toString(), again.getJSONObject("response").getJSONArray("records").toString())
        val next = f.operations.read("agent.events.read", f.eventParams("1"))
        assertEquals("2", next.getJSONObject("response").getString("nextSeq")); assertFalse(next.getJSONObject("response").getBoolean("more"))
        val empty = f.operations.read("agent.events.read", f.eventParams("2", 8))
        assertEquals(0, empty.getJSONObject("response").getJSONArray("records").length())
        assertEquals(4, f.dispatches); assertEquals(0L, f.operations.revision())
    }

    @Test fun invalidEventCursorsLimitsAndEnvelopeExtrasAreRejectedBeforeAnyConnection() {
        val f = Fixture(withEvents = true); val base = f.eventParams(); f.connects = 0
        for (after in listOf<Any>(0, 1.0, "00", "-1", "+1", "18446744073709551616", " 1"))
            f.fault("INVALID_ARGUMENT") { f.operations.read("agent.events.read", JSONObject(base.toString()).put("afterSeq", after)) }
        for (limit in listOf<Any>(0, 9, -1, 1.0, "1"))
            f.fault("INVALID_ARGUMENT") { f.operations.read("agent.events.read", JSONObject(base.toString()).put("limit", limit)) }
        for (key in listOf("target", "afterSeq", "limit")) {
            val changed = JSONObject(base.toString()); changed.remove(key)
            f.fault("INVALID_ARGUMENT") { f.operations.read("agent.events.read", changed) }
        }
        for (key in listOf("op", "args", "t", "id", "release"))
            f.fault("INVALID_ARGUMENT") { f.operations.read("agent.events.read", JSONObject(base.toString()).put(key, "forbidden")) }
        f.fault("UNSUPPORTED_AGENT_OPERATION") { f.operations.read("agent.request.read", JSONObject().put("target", base.getJSONObject("target")).put("op", AgentEvents.OP).put("args", JSONObject().put("afterSeq", "0").put("limit", 1))) }
        assertEquals(0, f.connects); assertEquals(0, f.dispatches)
    }

    @Test fun absentOrMalformedEventsExtensionCannotBeInferredFromGenericReadOps() {
        val old = Fixture(); val args = old.eventParams()
        old.fault("UNSUPPORTED_AGENT_OPERATION") { old.operations.read("agent.events.read", args) }
        assertEquals(0, old.dispatches)
        val f = Fixture(withEvents = true); val params = f.eventParams()
        for ((key, value) in listOf("protocol" to "adh.events/999", "mode" to "pop", "capacity" to 17, "maxPage" to 9, "op" to "capture_drain")) {
            f.mutateHello = { it.getJSONObject("events").put(key, value) }
            f.fault("UNSUPPORTED_AGENT_OPERATION") { f.operations.read("agent.events.read", params) }
        }
        assertEquals(0, f.dispatches)
    }

    @Test fun newRuntimeTargetProcessBoundaryIs511CharactersAcrossBothReadSurfaces() {
        val f = Fixture(withEvents = true)
        for ((method, params) in listOf("agent.request.read" to f.params(), "agent.events.read" to f.eventParams())) {
            val target = params.getJSONObject("target")
            target.put("process", "$pkg:" + "x".repeat(511 - pkg.length - 1))
            AgentRequests.validate(method, params)
            target.put("process", target.getString("process") + "x")
            f.fault("INVALID_ARGUMENT") { AgentRequests.validate(method, params) }
        }
    }

    @Test fun eventReadsKeepEveryTargetScopePackageAndGenerationFenceAndReplyCorrelation() {
        val f = Fixture(withEvents = true); val params = f.eventParams(); f.connects = 0
        val wrong = JSONObject(params.toString()); wrong.getJSONObject("target").put("uid", 10102)
        f.fault("TARGET_CHANGED") { f.operations.read("agent.events.read", wrong) }; assertEquals(0, f.connects)
        f.allow(false); f.fault("TARGET_DENIED") { f.operations.read("agent.events.read", params) }
        f.allow(); f.packageAllowed = false; f.fault("TARGET_DENIED") { f.operations.read("agent.events.read", params) }
        f.packageAllowed = true; f.mutateHello = { it.put("agentInstanceId", "b".repeat(32)) }
        f.fault("TARGET_CHANGED") { f.operations.read("agent.events.read", params) }; assertEquals(0, f.dispatches)
        f.mutateHello = {}
        for (key in listOf("t", "id", "op")) {
            f.mutateReply = { it.put(key, "impostor") }
            f.fault("AGENT_INVALID_REPLY") { f.operations.read("agent.events.read", params) }
        }
        f.mutateReply = {}; f.beforeReply = { f.generation(start = 123456790) }
        f.fault("TARGET_CHANGED") { f.operations.read("agent.events.read", params) }
    }

    @Test fun futureAndBusyEventFailuresAreTruthfulAtTheDedicatedDeviceWrapperOnly() {
        val f = Fixture(withEvents = true)
        val future = f.operations.read("agent.events.read", f.eventParams("18446744073709551615"))
        assertFalse(future.getBoolean("ok")); assertEquals("FUTURE_CURSOR", future.getString("code")); assertFalse(future.getJSONObject("response").has("schema"))
        f.mutateReply = { it.put("ok", false).put("error", "BUSY") }
        val busy = f.operations.read("agent.events.read", f.eventParams())
        assertFalse(busy.getBoolean("ok")); assertEquals("BUSY", busy.getString("code"))
        f.mutateReply = { it.put("ok", false).put("error", "unbounded or non-code " + "x".repeat(300)) }
        val unknown = f.operations.read("agent.events.read", f.eventParams())
        assertEquals("AGENT_REJECTED", unknown.getString("code")); assertTrue(unknown.getString("error").length < 100)
        f.mutateReply = { it.put("ok", false).put("error", JSONObject().put("untrusted", true)) }
        assertEquals("AGENT_REJECTED", f.operations.read("agent.events.read", f.eventParams()).getString("code"))
        f.mutateReply = { it.put("ok", false); it.remove("error") }
        assertEquals("AGENT_REJECTED", f.operations.read("agent.events.read", f.eventParams()).getString("code"))
        f.mutateReply = {}
        val oldShape = f.operations.read("agent.request.read", f.params())
        assertFalse(oldShape.has("ok")) // D08 must not change the existing five-op wrapper contract.
    }

    @Test fun trustedSdkReadsEventsThroughTheSameAuthenticationAndDedicatedDeviceDispatcher() {
        val f = Fixture(withEvents = true)
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val worker = Executors.newSingleThreadExecutor()
            val done = worker.submit { server.accept().use { DeviceRpcSession(f.operations, TEST_LOCAL_PEER).serve(it.getInputStream(), it.getOutputStream()) } }
            Socket("127.0.0.1", server.localPort).use { socket ->
                DeviceClient.open(socket.getInputStream(), socket.getOutputStream(), socket, f.identity.token, f.identity.fingerprint).use { client ->
                    val target = client.read("agent.routes", JSONObject().put("package", pkg)).getJSONArray("routes").getJSONObject(0).getJSONObject("target")
                    val params = JSONObject().put("target", target).put("afterSeq", "0").put("limit", 1)
                    val one = client.read("agent.events.read", params); val two = client.read("agent.events.read", params)
                    assertTrue(one.getBoolean("ok")); assertEquals(one.getJSONObject("response").getJSONArray("records").toString(), two.getJSONObject("response").getJSONArray("records").toString())
                    assertFalse(client.read("agent.events.read", JSONObject(params.toString()).put("afterSeq", "3")).getBoolean("ok"))
                }
            }
            done.get(2, TimeUnit.SECONDS); worker.shutdownNow()
        }
        assertEquals(3, f.dispatches); assertEquals(0L, f.operations.revision())
    }
    private fun snapshotReply(reply: JSONObject) {
        reply.put("snapshot", JSONObject("""{"schemaVersion":1,"sampledAtUptimeMs":"1000","resourceVersion":"7","changing":false,"switches":{"native":{"on":false,"authorized":false,"activeFamilies":0,"uncertainFamilies":0},"java":{"on":true,"authorized":true,"activeFamilies":1,"uncertainFamilies":0}},"controller":{"state":"held","epoch":"2","version":"3"}}"""))
    }
    private fun observerPrincipal(guard: (String) -> Unit = {}) = DevicePrincipal("observer-A", "fixture", "separate-A", guard = guard)
    @Test fun captureObservationIsDedicatedAndReadOnlyWithoutControllerOrDiscovery() {
        val f=Fixture();f.mutateHello={it.put("captureSnapshot",JSONObject().put("protocol","adh.capture.snapshot/1"))};f.mutateReply=::snapshotReply
        val p=JSONObject().put("target",f.params().getJSONObject("target"));val revision=f.operations.revision();val dispatches=f.dispatches
        repeat(3) { val r=f.operations.read("agent.capture.snapshot",p,principal=observerPrincipal());assertEquals("2",r.getJSONObject("response").getJSONObject("snapshot").getJSONObject("controller").getString("epoch")) }
        assertEquals(dispatches+3,f.dispatches);assertEquals(revision,f.operations.revision())
        f.fault("INVALID_ARGUMENT") { f.service.execute("agent.capture.snapshot",JSONObject(p.toString()).put("handle","a".repeat(64)),observerPrincipal()) }
        f.fault("INVALID_ARGUMENT") { f.service.execute("agent.capture.snapshot",JSONObject(p.toString()).put("op","java_capture"),observerPrincipal()) }
        f.fault("UNSUPPORTED_AGENT_OPERATION") { f.service.execute("agent.request.read",JSONObject(p.toString()).put("op","capture_snapshot").put("args",JSONObject()),observerPrincipal()) }
    }
    @Test fun captureObservationRechecksRevocationAndFullGenerationAfterAgentReply() {
        val f=Fixture();f.mutateHello={it.put("captureSnapshot",JSONObject().put("protocol","adh.capture.snapshot/1"))};f.mutateReply=::snapshotReply
        val p=JSONObject().put("target",f.params().getJSONObject("target"));var allowed=true
        val principal=observerPrincipal { if(!allowed)throw DeviceFault("PERMISSION_DENIED","revoked") }
        f.beforeReply={allowed=false};f.fault("PERMISSION_DENIED") { f.operations.read("agent.capture.snapshot",p,principal=principal) }
        allowed=true;f.beforeReply={f.generation(123456790)};f.fault("TARGET_CHANGED") { f.operations.read("agent.capture.snapshot",p,principal=principal) }
        f.generation();f.beforeReply={};f.mutateHello={it.put("agentInstanceId","b".repeat(32))};f.fault("TARGET_CHANGED") { f.operations.read("agent.capture.snapshot",p,principal=principal) }
        assertEquals(0L,f.operations.revision())
    }

}
