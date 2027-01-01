package com.adh.daemon.device

import com.adh.core.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

/** Production Device broker tests. The Agent peer is synthetic; C arbitration is a separate gate. */
class AgentControllersTest {
    @Test fun fullActiveTableIsBoundedButExpiredHandlesAreReclaimed() {
        var clock = 0L
        val broker = AgentControllers(call = { _, _, _, _, _ ->
            JSONObject().put("ok", true).put("controller", JSONObject().put("controllerId", "fixture").put("epoch", "1").put("controllerVersion", "1").put("leaseToken", "f".repeat(64)))
        }, now = { clock })
        fun params(index: Int) = JSONObject().put("target", JSONObject().put("deviceId", "device").put("bootId", "boot").put("package", "com.fixture.app").put("process", "com.fixture.app:$index").put("uid", 10101))
            .put("leaseMs", 60000).put("expectedControllerVersion", "0")
        repeat(128) { broker.prepare("agent.controller.claim", params(it), TEST_OPERATOR, "claim-$it").dispatch() }
        assertEquals("CONTROLLER_LIMIT", (runCatching { broker.prepare("agent.controller.claim", params(128), TEST_OPERATOR, "full") }.exceptionOrNull() as DeviceFault).code)
        clock = 60_000_000_001L
        assertTrue(broker.prepare("agent.controller.claim", params(128), TEST_OPERATOR, "after-expiry").dispatch().getBoolean("ok"))
    }
    @Test fun moreThan128RecoveryGenerationsRetireOldHandlesWithoutDeletingEvidence() {
        val f = Fixture(); val (target, first) = f.claim()
        var last = first
        repeat(140) { n ->
            f.controllerEpoch = (n + 2).toString()
            val receipt = f.write("agent.controller.recover", f.recover(target), "recover-$n", TEST_OPERATOR)
            assertEquals("succeeded", receipt.getString("state"))
            last = receipt.getJSONObject("result").getJSONObject("response").getJSONObject("controller").getString("handle")
        }
        f.fault("CONTROLLER_HANDLE_INVALID") { f.operations.read("agent.request.controlledRead", f.request(target, first, "capture_policy"), principal = f.principal) }
        assertEquals(141, f.ledger().getJSONObject("operations").length())
        f.operations.read("agent.request.controlledRead", f.request(target, last, "capture_policy"), principal = TEST_OPERATOR)
    }
    private class Fixture {
        val dir = Files.createTempDirectory("adh-controller-broker-").toFile()
        val files = DeviceFiles(dir)
        val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
        val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject() })
        val principal = DevicePrincipal.usb(identity.fingerprint, TEST_LOCAL_PEER)
        val other = DevicePrincipal.usb(identity.fingerprint, TEST_LOCAL_PEER)
        val token = "f".repeat(64)
        val proc = File(dir, "proc"); val p = File(proc, "42001").apply { mkdirs() }
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        val calls = mutableListOf<JSONObject>()
        var lostAck = false
        var rejectRenew: String? = null
        var rejectRenewUncertain = false
        var controllerEpoch = "1"
        var resourceVersion: Any? = "7"
        var afterStatus: () -> Unit = {}
        var beforeDispatch: () -> Unit = {}
        val service: AgentCapabilities
        init {
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Uid:\t10101\t10101\t10101\t10101\n")
            File(p, "stat").writeText("42001 (fixture) S 1 42001 42001 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n")
            File(dir, "scope.json").writeText("""{"version":2,"packages":["com.adh.fixture"]}""")
            service = AgentCapabilities(operations, scopes, ProcessCatalog(proc), AgentConnector { process, _ ->
                object : AgentConnection {
                    override val hello = JSONObject(process.toString()).put("t", "runtimeHello").put("protocol", AgentRuntime.PROTOCOL).put("agentInstanceId", "a".repeat(32))
                        .put("readOps", JSONArray(AgentRuntime.READ_OPS.toList())).put("limits", JSONObject().put("maxRequestBytes", AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES))
                        .put("controller", JSONObject().put("protocol", AgentControl.PROTOCOL).put("controlledOps", JSONArray(listOf("write", "capture_policy"))).put("maxLeaseMs", AgentControl.MAX_LEASE_MS))
                    override fun close() {}
                    override fun request(command: JSONObject): JSONObject {
                        calls.add(JSONObject(command.toString()))
                        val op = command.getString("op")
                        val reply = JSONObject().put("t", "cmdResult").put("id", command.getString("id")).put("op", op).put("ok", true)
                        if (op == "controller_renew" && rejectRenew != null) {
                            reply.put("ok", false).put("error", rejectRenew)
                            if (rejectRenewUncertain) reply.put("uncertain", true)
                            return reply
                        }
                        when (op) {
                            "controller_acquire", "controller_recover", "controller_renew", "controller_revoke", "controller_status" -> {
                                val controller = JSONObject().put("controllerId", "controller-one").put("epoch", controllerEpoch).put("controllerVersion", "1").put("state", "active")
                                if (resourceVersion != null) controller.put("resourceVersion", resourceVersion)
                                if (op == "controller_recover" && command.optString("expectedResourceVersion") != resourceVersion) return reply.put("ok", false).put("error", "STALE_RESOURCE_VERSION")
                                if (op in setOf("controller_acquire", "controller_recover")) controller.put("leaseToken", token)
                                reply.put("controller", controller)
                                if (op == "controller_status") afterStatus()
                            }
                            "controller_dispatch" -> {
                                beforeDispatch()
                                assertEquals(token, command.getString("leaseToken"))
                                if (command.has("operationId")) {
                                    if (lostAck) throw java.net.SocketTimeoutException("synthetic ACK loss")
                                    val result = JSONObject().put("ok", true).put("op", command.getJSONObject("command").getString("op"))
                                    reply.put("operation", JSONObject().put("operationId", command.getString("operationId")).put("operationSeq", command.getString("operationSeq")).put("epoch", command.getString("epoch"))
                                        .put("intentFingerprint", command.getString("intentFingerprint")).put("state", "succeeded").put("mayHaveExecuted", true).put("response", result))
                                } else if (command.getJSONObject("command").getString("op") == "write") reply.put("ok", false).put("error", "CONTROLLER_EFFECT_REQUIRED")
                                else reply.put("response", JSONObject().put("ok", true))
                            }
                            "operation_get" -> reply.put("operation", JSONObject().put("state", "succeeded").put("operationId", command.getString("operationId")))
                        }
                        return reply
                    }
                }
            }, AgentPackageVerifier { _, _ -> })
        }
        fun target() = operations.read("agent.routes", JSONObject().put("package", "com.adh.fixture"), principal = principal).getJSONArray("routes").getJSONObject(0).getJSONObject("target")
        fun write(method: String, params: JSONObject, id: String, who: DevicePrincipal = principal) = operations.write(method, params, id, operations.revision(), who, 10000)
        fun claim(): Pair<JSONObject, String> {
            val target = target()
            val claim = write("agent.controller.claim", JSONObject().put("target", target).put("leaseMs", 60000).put("expectedControllerVersion", "0"), "claim")
            return target to claim.getJSONObject("result").getJSONObject("response").getJSONObject("controller").getString("handle")
        }
        fun request(target: JSONObject, handle: String, op: String) = JSONObject().put("target", target).put("handle", handle).put("op", op).put("args", JSONObject())
        fun recover(target: JSONObject, disposition: String = "retain") = JSONObject().put("target", target).put("observedControllerVersion", "1").put("observedResourceVersion", "7")
            .put("acknowledge", true).put("disposition", disposition).put("leaseMs", 60000)
        fun ledger() = JSONObject(File(dir, "operations.json").readText())
        fun fault(code: String, action: () -> Unit) { assertEquals(code, (runCatching(action).exceptionOrNull() as DeviceFault).code) }
    }

    @Test fun opaqueHandleIsSessionAndTargetBoundAndRawTokenNeverReachesLedgerOrClient() {
        val f = Fixture(); val (target, handle) = f.claim()
        assertTrue(Regex("[a-f0-9]{64}").matches(handle)); assertFalse(f.ledger().toString().contains(f.token))
        f.fault("PERMISSION_DENIED") { f.write("agent.request.write", f.request(target, handle, "write"), "other", f.other) }
        assertEquals(1, f.calls.size)
        val result = f.write("agent.request.write", f.request(target, handle, "write"), "effect")
        assertEquals("succeeded", result.getString("state")); assertFalse(result.toString().contains(f.token)); assertFalse(f.ledger().toString().contains(f.token))
        val sent = f.calls.last(); assertEquals("1", sent.getString("operationSeq"))
        assertEquals(DeviceRpc.sha256(sent.getJSONObject("command").toString().toByteArray(Charsets.UTF_8)), sent.getString("intentFingerprint"))
        assertTrue(f.ledger().getJSONObject("operations").getJSONObject("effect").getJSONObject("runtime").has("epoch"))
    }
    @Test fun leaseRenewalDoesNotWaitForASlowEffectOrBlockUnrelatedReads() {
        val f = Fixture(); val (target, handle) = f.claim()
        val started = java.util.concurrent.CountDownLatch(1); val release = java.util.concurrent.CountDownLatch(1)
        f.beforeDispatch = { started.countDown(); check(release.await(3, java.util.concurrent.TimeUnit.SECONDS)) }
        var effect: JSONObject? = null
        val thread = Thread { effect = f.write("agent.request.write", f.request(target, handle, "write"), "slow-effect") }.apply { start() }
        try {
            assertTrue(started.await(1, java.util.concurrent.TimeUnit.SECONDS))
            val start = System.nanoTime()
            val receipt = f.write("agent.controller.renew", JSONObject().put("target", target).put("handle", handle).put("leaseMs", 60000).put("expectedRenewalVersion", "0"), "renew-during-effect")
            assertEquals("succeeded", receipt.getString("state")); f.operations.read("scope.get")
            assertTrue(java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-start) < 500)
        } finally { release.countDown(); thread.join(2000) }
        assertEquals("succeeded", effect!!.getString("state"))
    }

    @Test fun definiteRenewalRejectionRestoresCasAndAllowsANewAttempt() {
        val f = Fixture(); val (target, handle) = f.claim()
        val params = JSONObject().put("target", target).put("handle", handle).put("leaseMs", 60000).put("expectedRenewalVersion", "0")
        f.rejectRenew = "LEASE_REJECTED"
        val rejected = runCatching { f.write("agent.controller.renew", params, "renew-rejected") }.exceptionOrNull()
        assertTrue(rejected is DeviceFault)
        assertEquals("LEASE_REJECTED", (rejected as DeviceFault).code)
        assertFalse(rejected.uncertain)
        val callsAfterReject = f.calls.count { it.getString("op") == "controller_renew" }
        assertEquals(1, callsAfterReject)
        // Replaying the same operationId returns the recorded definite rejection without re-dispatch.
        val replay = runCatching { f.write("agent.controller.renew", params, "renew-rejected") }.exceptionOrNull()
        assertTrue(replay is DeviceFault)
        assertEquals("LEASE_REJECTED", (replay as DeviceFault).code)
        assertFalse(replay.uncertain)
        assertEquals(callsAfterReject, f.calls.count { it.getString("op") == "controller_renew" })
        // A fresh intent may still use expectedRenewalVersion 0 (the rejected CAS was not committed).
        f.rejectRenew = null
        val accepted = f.write("agent.controller.renew", params, "renew-accepted")
        assertEquals("succeeded", accepted.getString("state"))
        assertEquals("1", f.calls.last().getString("operationSeq"))
        assertEquals("1", accepted.getJSONObject("result").getJSONObject("response").getJSONObject("controller").getString("renewalVersion"))
    }

    @Test fun uncertainRenewalReplyRemainsUnknownAndDoesNotReuseSequence() {
        val f = Fixture(); val (target, handle) = f.claim()
        val params = JSONObject().put("target", target).put("handle", handle).put("leaseMs", 60000).put("expectedRenewalVersion", "0")
        f.rejectRenew = "LEASE_UNCERTAIN"; f.rejectRenewUncertain = true
        val first = runCatching { f.write("agent.controller.renew", params, "renew-uncertain") }.exceptionOrNull()
        assertTrue(first is DeviceFault)
        first as DeviceFault
        assertEquals("LEASE_UNCERTAIN", first.code)
        assertTrue(first.uncertain)
        val callsAfterFirst = f.calls.count { it.getString("op") == "controller_renew" }
        val retry = runCatching { f.write("agent.controller.renew", params, "renew-uncertain") }.exceptionOrNull()
        assertTrue(retry is DeviceFault)
        assertEquals("UNKNOWN_EXECUTION", (retry as DeviceFault).code)
        assertTrue(retry.uncertain)
        assertEquals(callsAfterFirst, f.calls.count { it.getString("op") == "controller_renew" })
        f.rejectRenew = null; f.rejectRenewUncertain = false
        val stale = runCatching { f.write("agent.controller.renew", params, "renew-new-id") }.exceptionOrNull()
        assertTrue(stale is DeviceFault)
        assertEquals("STALE_RENEWAL", (stale as DeviceFault).code)
    }

    @Test fun controlledPurePollingNeverConsumesEffectLedgerAndDisguisedWriteIsRejectedByRuntime() {
        val f = Fixture(); val (target, handle) = f.claim(); val before = f.ledger().toString()
        repeat(10) { f.operations.read("agent.request.controlledRead", f.request(target, handle, "capture_policy"), principal = f.principal) }
        f.fault("CONTROLLER_EFFECT_REQUIRED") { f.operations.read("agent.request.controlledRead", f.request(target, handle, "write"), principal = f.principal) }
        assertEquals(before, f.ledger().toString()); assertFalse(f.calls.last().has("operationId"))
    }

    @Test fun moreThan1024RenewalsUseBoundedCasMetadataAndNeverRepeatAnOldVersion() {
        val f = Fixture(); val (target, handle) = f.claim()
        val params = JSONObject().put("target", target).put("handle", handle).put("leaseMs", 60000).put("expectedRenewalVersion", "0")
        val once = f.write("agent.controller.renew", params, "renew-0"); val count = f.calls.size
        assertEquals(once.toString(), f.write("agent.controller.renew", params, "renew-0").toString()); assertEquals(count, f.calls.size)
        for (i in 1..1030) f.write("agent.controller.renew", JSONObject(params.toString()).put("expectedRenewalVersion", i.toString()), "renew-$i")
        f.fault("STALE_RENEWAL") { f.write("agent.controller.renew", params, "renew-0") }
        assertEquals(1, f.ledger().getJSONObject("operations").length()); assertEquals(1L, f.operations.revision())
    }

    @Test fun lostAckRemainsUnknownAndReadbackQueriesOriginalProofWithoutRedispatch() {
        val f = Fixture(); val (target, handle) = f.claim(); f.lostAck = true
        val request = f.request(target, handle, "write")
        val result = f.write("agent.request.write", request, "lost")
        assertEquals("unknown", result.getString("state")); assertTrue(result.getBoolean("uncertain"))
        val readback = f.operations.read("agent.operations.get", JSONObject().put("target", target).put("operationId", "lost"), principal = f.principal)
        assertEquals("unknown", readback.getString("originalState")); assertFalse(readback.getBoolean("replayed"))
        assertEquals("operation_get", f.calls.last().getString("op")); assertEquals(1, f.calls.count { it.getString("op") == "controller_dispatch" })
        assertEquals("unknown", f.ledger().getJSONObject("operations").getJSONObject("lost").getString("state"))
        f.service.disconnected(f.principal)
        f.fault("CONTROLLER_HANDLE_INVALID") { f.operations.read("agent.request.controlledRead", f.request(target, handle, "capture_policy"), principal = f.principal) }
    }

    @Test fun recoverRequiresCanonicalObservedResourceVersionBeforeAnyAgentOrLedgerEffect() {
        val f = Fixture(); val target = f.target()
        val missing = f.recover(target).apply { remove("observedResourceVersion") }
        f.fault("INVALID_ARGUMENT") { f.write("agent.controller.recover", missing, "missing") }
        for (value in listOf<Any>(0, "01", "-1", "18446744073709551616")) {
            f.fault("INVALID_ARGUMENT") { f.write("agent.controller.recover", f.recover(target).put("observedResourceVersion", value), "malformed") }
        }
        assertEquals(0, f.calls.size); assertEquals(0L, f.operations.revision()); assertEquals(0, f.ledger().getJSONObject("operations").length())
    }

    @Test fun oldAgentWithoutAResourceCasVersionIsUnsupportedRatherThanAssumingZero() {
        val f = Fixture(); val target = f.target()
        for (unsupported in listOf<Any?>(null, 0, "00")) {
            f.resourceVersion = unsupported
            f.fault("UNSUPPORTED_AGENT_OPERATION") { f.write("agent.controller.recover", f.recover(target).put("observedResourceVersion", "0"), "old-agent") }
        }
        assertTrue(f.calls.all { it.getString("op") == "controller_status" }); assertEquals(0L, f.operations.revision())
        assertEquals(0, f.ledger().getJSONObject("operations").length())
    }

    @Test fun retainAndCleanupForwardBothCasVersionsAndAnInFlightResourceChangeDoesNotGrantAnOwner() {
        for (disposition in listOf("retain", "cleanup")) {
            val f = Fixture(); val target = f.target()
            val record = f.write("agent.controller.recover", f.recover(target, disposition), "recover-$disposition")
            assertEquals("succeeded", record.getString("state"))
            val command = f.calls.last(); assertEquals("controller_recover", command.getString("op"))
            assertEquals("1", command.getString("expectedControllerVersion")); assertEquals("7", command.getString("expectedResourceVersion")); assertEquals(disposition, command.getString("disposition"))
            assertFalse(record.toString().contains(f.token)); assertEquals("7", f.ledger().getJSONObject("operations").getJSONObject("recover-$disposition").getJSONObject("runtime").getString("expectedResourceVersion"))
        }
        val f = Fixture(); val target = f.target()
        f.fault("STALE_RESOURCE_VERSION") { f.write("agent.controller.recover", f.recover(target).put("observedResourceVersion", "6"), "already-stale") }
        assertEquals(0L, f.operations.revision())
        f.afterStatus = { f.resourceVersion = "8" }
        val record = f.write("agent.controller.recover", f.recover(target, "cleanup"), "raced")
        assertEquals("failed", record.getString("state")); assertEquals("STALE_RESOURCE_VERSION", record.getString("code")); assertFalse(record.has("result"))
        assertEquals(1, f.calls.count { it.getString("op") == "controller_recover" })
    }

    @Test fun sdkRecoverUsesTheProductionAuthenticatedSessionAndKeepsExplicitVersionsAndAcknowledgement() {
        val f = Fixture(); val target = f.target()
        java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress()).use { server ->
            val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
            val serving = worker.submit { server.accept().use { DeviceRpcSession(f.operations, TEST_LOCAL_PEER).serve(it.getInputStream(), it.getOutputStream()) } }
            java.net.Socket(java.net.InetAddress.getLoopbackAddress(), server.localPort).use { socket ->
                DeviceClient.open(socket.getInputStream(), socket.getOutputStream(), socket, f.identity.token, f.identity.fingerprint).use { client ->
                    assertTrue(runCatching { RuntimeController.recover(client, target, "no-ack", 0, "1", "7", "retain", false) }.isFailure)
                    assertTrue(runCatching { RuntimeController.recover(client, target, "bad-version", 0, "1", "00", "cleanup", true) }.isFailure)
                    assertEquals(0, f.calls.size)
                    val controller = RuntimeController.recover(client, target, "sdk-recover", 0, "1", "7", "cleanup", true)
                    assertEquals("7", f.calls.last().getString("expectedResourceVersion"))
                    assertTrue(controller.read("capture_policy").getJSONObject("response").getBoolean("ok"))
                }
            }
            serving.get(3, java.util.concurrent.TimeUnit.SECONDS); worker.shutdownNow()
        }
    }
}
