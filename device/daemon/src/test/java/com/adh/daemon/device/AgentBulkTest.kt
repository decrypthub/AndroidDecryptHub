package com.adh.daemon.device

import com.adh.core.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Device production routing/validation; source is deliberately synthetic, not Android evidence. */
class AgentBulkTest {
    private class Fixture {
        val dir = Files.createTempDirectory("adh-bulk-device-").toFile()
        val files = DeviceFiles(dir); val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
        val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject().put("ok", true) })
        val principal = DevicePrincipal.usb(identity.fingerprint, TEST_LOCAL_PEER)
        val proc = File(dir, "proc"); val p = File(proc, "42001").apply { mkdirs() }
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        var controlCalls = 0; var bulkCalls = 0
        var beforeBulk: () -> Unit = {}
        var mutate: (JSONObject) -> Unit = {}
        var aosp = false
        init {
            File(p, "cmdline").writeText("com.adh.fixture\u0000")
            File(p, "status").writeText("Uid:\t10101\t10101\t10101\t10101\n")
            File(p, "stat").writeText("42001 (fixture) S 1 42001 42001 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n")
            File(dir, "scope.json").writeText("""{"version":2,"packages":["com.adh.fixture"]}""")
            AgentCapabilities(operations, scopes, ProcessCatalog(proc), object : AgentConnector {
                override fun connect(process: JSONObject, timeoutMs: Int): AgentConnection = connection(process, false)
                override fun connectBulk(process: JSONObject, timeoutMs: Int): AgentConnection = connection(process, true)
                private fun connection(process: JSONObject, bulk: Boolean) = object : AgentConnection {
                    override val hello = JSONObject(process.toString()).put("t", if (bulk) "bulkHello" else "runtimeHello").put("protocol", if (bulk) AgentBulk.PROTOCOL else AgentRuntime.PROTOCOL)
                        .put("agentInstanceId", "a".repeat(32)).put("readOps", JSONArray(AgentRuntime.READ_OPS.toList()))
                        .put("limits", JSONObject().put("maxRequestBytes", AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES))
                    override fun close() {}
                    override fun request(command: JSONObject): JSONObject {
                        if (bulk) {
                            bulkCalls++; beforeBulk()
                            if (command.getString("op") == "bulk_read") {
                                val bytes = ByteArray(command.getInt("size")) { if (aosp) 0xff.toByte() else 0x5a }
                                return JSONObject().put("t", "cmdResult").put("id", command.getString("id")).put("op", "bulk_read").put("ok", true).put("source", "memory")
                                    .put("b64", java.util.Base64.getEncoder().encodeToString(bytes)).put("read", bytes.size).put("complete", true).put("consistency", "live-nonatomic").also { mutate(it) }.let { reply ->
                                        if (!aosp) reply else object : JSONObject(reply.toString()) {
                                            override fun toString(): String = super.toString().replace("/", "\\/")
                                        }
                                    }
                            }
                            assertEquals("events_read", command.getString("op"))
                            val reply = SyntheticAgentEvents.reply(command).also { mutate(it) }
                            val wire = java.io.ByteArrayOutputStream().apply { AgentFrame.write(this, reply, AgentFrame.MAX_RESPONSE_BYTES) }
                            return readAgentReply(java.io.ByteArrayInputStream(wire.toByteArray()), AgentBulk.MAX_BYTES)
                        }
                        controlCalls++; throw AssertionError("bulk must not enter control")
                    }
                }
            }, AgentPackageVerifier { _, _ -> })
        }
        fun target() = operations.read("agent.routes", JSONObject().put("package", "com.adh.fixture"), principal = principal).getJSONArray("routes").getJSONObject(0).getJSONObject("target")
        fun read(target: JSONObject, after: String = "0") = operations.read("agent.bulk.events", JSONObject().put("target", target).put("afterSeq", after).put("limit", 8), principal = principal)
    }

    @Test fun independentConsumersCanRereadWithoutPopAndGenerationOrCorruptionIsRejected() {
        val f = Fixture(); val target = f.target()
        val one = f.read(target); val two = f.read(target)
        assertEquals(one.getJSONObject("response").getJSONArray("records").toString(), two.getJSONObject("response").getJSONArray("records").toString())
        assertEquals(2, f.bulkCalls); assertEquals(0, f.controlCalls); assertEquals(0L, f.operations.revision())
        f.mutate = { it.put("nextSeq", "9007199254740993") }
        assertEquals("AGENT_INVALID_REPLY", (runCatching { f.read(target) }.exceptionOrNull() as DeviceFault).code)
        val changed = JSONObject(target.toString()).put("agentInstanceId", "b".repeat(32))
        assertEquals("TARGET_CHANGED", (runCatching { f.read(changed) }.exceptionOrNull() as DeviceFault).code)
    }

    @Test fun bulkPageDoesNotHoldDeviceWriterLockAndScopeIsRecheckedAfterIo() {
        val f = Fixture(); val target = f.target(); val started = CountDownLatch(1); val release = CountDownLatch(1); val written = CountDownLatch(1)
        f.beforeBulk = { started.countDown(); assertTrue(release.await(3, TimeUnit.SECONDS)) }
        var error: Throwable? = null
        val bulk = Thread { try { f.read(target) } catch (caught: Throwable) { error = caught } }
        bulk.start(); assertTrue(started.await(1, TimeUnit.SECONDS))
        val writer = Thread { f.operations.write("certificates.put", JSONObject(), "while-bulk", 0, f.principal, 1000); written.countDown() }
        writer.start(); assertTrue("bulk must leave writer/control capacity", written.await(500, TimeUnit.MILLISECONDS))
        File(f.dir, "scope.json").writeText("""{"version":2,"packages":[]}""")
        release.countDown(); bulk.join(2000); writer.join(2000)
        assertEquals("TARGET_DENIED", (error as DeviceFault).code)
    }

    @Test fun byteCapAndGrantRevocationAreNotSuccessfulPages() {
        val f = Fixture(); val target = f.target()
        f.mutate = { it.put("unbounded", "x".repeat(AgentBulk.MAX_BYTES)) }
        assertEquals("AGENT_INVALID_REPLY", (runCatching { f.read(target) }.exceptionOrNull() as DeviceFault).code)
        var denied = false
        val principal = DevicePrincipal("fixture-key", "lan-client-key", "fixture-session") { if (denied) throw DeviceFault("AUTH_REVOKED", "test grant revoked") }
        f.mutate = {}; f.beforeBulk = { denied = true }
        assertEquals("AUTH_REVOKED", (runCatching { f.operations.read("agent.bulk.events", JSONObject().put("target", target).put("afterSeq", "0").put("limit", 8), principal = principal) }.exceptionOrNull() as DeviceFault).code)
    }

    @Test fun raw64KiBMemoryIsBoundedButNotConfusedWithItsLargerBase64WireSize() {
        val f = Fixture(); val target = f.target()
        val params = JSONObject().put("target", target).put("source", "memory").put("addr", "0x1234").put("size", 65536)
        val result = f.operations.read("agent.bulk.read", params, principal = f.principal)
        assertEquals(65536, java.util.Base64.getDecoder().decode(result.getJSONObject("response").getString("b64")).size)
        assertEquals(1, f.bulkCalls); assertEquals(0, f.controlCalls)
        f.mutate = { it.put("read", 1) }
        assertEquals("AGENT_INVALID_REPLY", (runCatching { f.operations.read("agent.bulk.read", params, principal = f.principal) }.exceptionOrNull() as DeviceFault).code)
        assertEquals("UNSUPPORTED_SOURCE", (runCatching { f.operations.read("agent.bulk.read", JSONObject(params.toString()).put("source", "shell"), principal = f.principal) }.exceptionOrNull() as DeviceFault).code)
    }
    @Test fun aospSlashEscapingDoesNotReject64KiBOfFF() {
        val f = Fixture(); f.aosp = true
        val result = f.operations.read("agent.bulk.read", JSONObject().put("target", f.target()).put("source", "memory").put("addr", "0x1234").put("size", AgentBulk.MAX_BYTES), principal = f.principal)
        val response = result.getJSONObject("response")
        assertTrue(response.toString().toByteArray().size > AgentBulk.MAX_WIRE_BYTES)
        assertArrayEquals(ByteArray(65536) { 0xff.toByte() }, java.util.Base64.getDecoder().decode(response.getString("b64")))
        val escapedDevice = DeviceRpc.response("aosp", result).toString().replace("/", "\\/").toByteArray()
        assertTrue(escapedDevice.size < DeviceRpc.MAX_FRAME)
    }

    @Test fun binaryTraceBulkSupportsCompactAndEdgePagesWithStrictValidation() {
        val dir = Files.createTempDirectory("adh-bulk-trace-bin-").toFile()
        val files = DeviceFiles(dir); val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
        val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject().put("ok", true) })
        val principal = DevicePrincipal.usb(identity.fingerprint, TEST_LOCAL_PEER)
        val proc = File(dir, "proc"); val p = File(proc, "42002").apply { mkdirs() }
        val scopes = ScopeDocuments(File(dir, "scope.json"), files)
        val token = "e".repeat(64)
        var traceMode = "edge"
        var mutateTrace: (JSONObject) -> Unit = {}
        File(p, "cmdline").writeText("com.adh.fixture\u0000")
        File(p, "status").writeText("Uid:\t10101\t10101\t10101\t10101\n")
        File(p, "stat").writeText("42002 (fixture) S 1 42002 42002 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n")
        File(dir, "scope.json").writeText("""{"version":2,"packages":["com.adh.fixture"]}""")
        AgentCapabilities(operations, scopes, ProcessCatalog(proc), object : AgentConnector {
            override fun connect(process: JSONObject, timeoutMs: Int): AgentConnection = conn(process, false)
            override fun connectBulk(process: JSONObject, timeoutMs: Int): AgentConnection = conn(process, true)
            private fun conn(process: JSONObject, bulk: Boolean) = object : AgentConnection {
                override val hello = JSONObject(process.toString()).put("t", if (bulk) "bulkHello" else "runtimeHello").put("protocol", if (bulk) AgentBulk.PROTOCOL else AgentRuntime.PROTOCOL)
                    .put("agentInstanceId", "a".repeat(32)).put("readOps", JSONArray(AgentRuntime.READ_OPS.toList()))
                    .put("limits", JSONObject().put("maxRequestBytes", AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES))
                    .put("controller", JSONObject().put("protocol", AgentControl.PROTOCOL).put("controlledOps", JSONArray(listOf("qbdi_trace", "qbdi_read"))).put("maxLeaseMs", AgentControl.MAX_LEASE_MS))
                override fun close() {}
                override fun request(command: JSONObject): JSONObject {
                    val op = command.getString("op")
                    val id = command.getString("id")
                    if (!bulk) {
                        val c = JSONObject().put("controllerId", "ctrl-1").put("epoch", "1").put("controllerVersion", "1").put("state", "active").put("expiresInMs", 60000)
                        if (op == "controller_acquire") c.put("leaseToken", token)
                        return JSONObject().put("t", "cmdResult").put("id", id).put("op", op).put("ok", true).put("controller", c)
                    }
                    assertEquals("bulk_read", op); assertEquals("trace", command.getString("source"))
                    val off = command.getString("offset").toInt()
                    val lim = command.getInt("limit")
                    val total = 5000
                    val cnt = minOf(lim, total - off)
                    if (command.optString("format") == "bin") {
                        val recBytes = when (traceMode) {
                            "compact" -> 8
                            "heatmap" -> 40
                            else -> 24
                        }
                        val raw = ByteArray(cnt * recBytes) { (it and 0xff).toByte() }
                        return JSONObject().put("t", "cmdResult").put("id", id).put("op", "bulk_read").put("ok", true)
                            .put("source", "trace").put("traceId", 7).put("mode", traceMode).put("format", "bin")
                            .put("recordBytes", recBytes).put("offset", off).put("nextOffset", off + cnt)
                            .put("total", total).put("count", cnt)
                            .put("dataB64", java.util.Base64.getEncoder().encodeToString(raw)).also { mutateTrace(it) }
                    }
                    val arr = JSONArray()
                    for (i in 0 until cnt) arr.put(JSONObject().put("seq", off + i).put("addr", "0x1000").put("text", ""))
                    return JSONObject().put("t", "cmdResult").put("id", id).put("op", "bulk_read").put("ok", true)
                        .put("source", "trace").put("traceId", 7).put("offset", off).put("nextOffset", off + cnt)
                        .put("total", total).put("insns", arr).also { mutateTrace(it) }
                }
            }
        }, AgentPackageVerifier { _, _ -> })

        val target = operations.read("agent.routes", JSONObject().put("package", "com.adh.fixture"), principal = principal)
            .getJSONArray("routes").getJSONObject(0).getJSONObject("target")
        val claim = operations.write("agent.controller.claim", JSONObject().put("target", target).put("leaseMs", 60000).put("expectedControllerVersion", "0"), "claim-trace", 0, principal, 2000)
        val handle = claim.getJSONObject("result").getJSONObject("response").getJSONObject("controller").getString("handle")
        val auth = operations.read("agent.bulk.authorize", JSONObject().put("target", target).put("handle", handle).put("source", "trace").put("traceId", "7"), principal = principal)
        val ticket = auth.getString("dataTicket")

        // 1. Binary edge page (limit=1536, 24B/rec = 36864 raw bytes)
        val edgeRes = operations.read("agent.bulk.read", JSONObject().put("target", target).put("source", "trace").put("dataTicket", ticket).put("traceId", "7").put("offset", "0").put("limit", 1536).put("format", "bin"), principal = principal)
        val edgeBody = edgeRes.getJSONObject("response")
        assertEquals("bin", edgeBody.getString("format"))
        assertEquals(24, edgeBody.getInt("recordBytes"))
        assertEquals(1536, edgeBody.getInt("count"))
        assertEquals(1536 * 24, java.util.Base64.getDecoder().decode(edgeBody.getString("dataB64")).size)

        // 2. Binary compact page (limit=4096, 8B/rec = 32768 raw bytes)
        traceMode = "compact"
        val cmpRes = operations.read("agent.bulk.read", JSONObject().put("target", target).put("source", "trace").put("dataTicket", ticket).put("traceId", "7").put("offset", "0").put("limit", 4096).put("format", "bin"), principal = principal)
        val cmpBody = cmpRes.getJSONObject("response")
        assertEquals(8, cmpBody.getInt("recordBytes"))
        assertEquals(4096 * 8, java.util.Base64.getDecoder().decode(cmpBody.getString("dataB64")).size)

        // 2b. Binary heatmap page (limit=1024, 40B/rec = 40960 raw bytes)
        traceMode = "heatmap"
        val hmRes = operations.read("agent.bulk.read", JSONObject().put("target", target).put("source", "trace").put("dataTicket", ticket).put("traceId", "7").put("offset", "0").put("limit", 1024).put("format", "bin"), principal = principal)
        val hmBody = hmRes.getJSONObject("response")
        assertEquals("heatmap", hmBody.getString("mode"))
        assertEquals(40, hmBody.getInt("recordBytes"))
        assertEquals(1024, hmBody.getInt("count"))
        assertEquals(1024 * 40, java.util.Base64.getDecoder().decode(hmBody.getString("dataB64")).size)

        // 3. Reject limit>128 without format="bin", invalid format, or tampered recordBytes/length
        assertEquals("INVALID_ARGUMENT", (runCatching { operations.read("agent.bulk.read", JSONObject().put("target", target).put("source", "trace").put("dataTicket", ticket).put("traceId", "7").put("offset", "0").put("limit", 129), principal = principal) }.exceptionOrNull() as DeviceFault).code)
        assertEquals("INVALID_ARGUMENT", (runCatching { operations.read("agent.bulk.read", JSONObject().put("target", target).put("source", "trace").put("dataTicket", ticket).put("traceId", "7").put("offset", "0").put("limit", 64).put("format", "xml"), principal = principal) }.exceptionOrNull() as DeviceFault).code)
        mutateTrace = { it.put("recordBytes", 24) }
        assertEquals("AGENT_INVALID_REPLY", (runCatching { operations.read("agent.bulk.read", JSONObject().put("target", target).put("source", "trace").put("dataTicket", ticket).put("traceId", "7").put("offset", "0").put("limit", 64).put("format", "bin"), principal = principal) }.exceptionOrNull() as DeviceFault).code)
        traceMode = "compact"
        mutateTrace = { it.put("recordBytes", 16) }
        assertEquals("AGENT_INVALID_REPLY", (runCatching { operations.read("agent.bulk.read", JSONObject().put("target", target).put("source", "trace").put("dataTicket", ticket).put("traceId", "7").put("offset", "0").put("limit", 64).put("format", "bin"), principal = principal) }.exceptionOrNull() as DeviceFault).code)
    }
}
