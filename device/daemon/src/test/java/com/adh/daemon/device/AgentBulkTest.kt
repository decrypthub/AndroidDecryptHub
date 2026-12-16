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
}
