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
                        when (op) {
                            "controller_acquire", "controller_recover", "controller_renew", "controller_revoke", "controller_status" -> {
                                val controller = JSONObject().put("controllerId", "controller-one").put("epoch", "1").put("controllerVersion", "1").put("state", "active")
                                if (op in setOf("controller_acquire", "controller_recover")) controller.put("leaseToken", token)
                                reply.put("controller", controller)
                            }
                            "controller_dispatch" -> {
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
}
