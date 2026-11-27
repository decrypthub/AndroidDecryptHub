package com.adh.daemon.device

import com.adh.core.AgentEvents
import com.adh.core.AgentFrame
import com.adh.core.AgentFrameFault
import com.adh.core.AgentRuntime
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class AgentReplyReaderTest {
    private fun badFrame(id: String = "bad", op: String = AgentEvents.OP): ByteArray {
        val raw = "{\"t\":\"cmdResult\",\"id\":\"$id\",\"op\":\"$op\",\"ok\":true,\"text\":\"".toByteArray() +
            byteArrayOf(0xe4.toByte()) + "\"}".toByteArray()
        return ByteArrayOutputStream().apply { DataOutputStream(this).apply { writeInt(raw.size); writeByte(AgentFrame.JSON); write(raw) } }.toByteArray()
    }

    @Test fun protocolFaultIsMappedToInvalidReplyWithoutLosingTheStrictDecoderCause() {
        val error = runCatching { readAgentReply(ByteArrayInputStream(badFrame())) }.exceptionOrNull()
        assertTrue(error is DeviceFault)
        assertEquals("AGENT_INVALID_REPLY", (error as DeviceFault).code)
        assertFalse(error.uncertain)
        assertTrue(error.cause is AgentFrameFault)
        assertTrue(error.cause!!.cause is java.nio.charset.CharacterCodingException)
    }

    @Test fun invalidUtf8OnARealJvmSocketClosesTheOnlyConnectionWithoutReplay() {
        val root = Files.createTempDirectory("adh-invalid-frame-").toFile()
        val files = DeviceFiles(root); val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
        val pkg = "com.adh.runtime.fixture"; val instance = "a".repeat(32)
        val proc = File(root, "proc"); val pid = File(proc, "42001").apply { mkdirs() }
        File(pid, "cmdline").writeText("$pkg\u0000")
        File(pid, "status").writeText("Uid:\t10101\t10101\t10101\t10101\n")
        File(pid, "stat").writeText("42001 (fixture) S 1 42001 42001 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 123456789 0 0\n")
        val scopeFile = File(root, "scope.json").apply { writeText(JSONObject().put("version", 2).put("packages", JSONArray().put(pkg)).toString()) }
        val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject() })
        val target = JSONObject().put("deviceId", identity.deviceId).put("bootId", identity.bootId).put("package", pkg).put("process", pkg)
            .put("pid", 42001).put("uid", 10101).put("starttimeTicks", "123456789").put("agentInstanceId", instance)
        val connects = AtomicInteger(); val requests = AtomicInteger(); val closes = AtomicInteger()
        ServerSocket(0, 2, InetAddress.getByName("127.0.0.1")).use { server ->
            val worker = Executors.newSingleThreadExecutor()
            val done = worker.submit {
                server.accept().use { socket ->
                    socket.soTimeout = 2000
                    val hello = JSONObject(target.toString()).put("t", "runtimeHello").put("protocol", AgentRuntime.PROTOCOL)
                        .put("readOps", JSONArray(AgentRuntime.READ_OPS.sorted())).put("events", AgentEvents.descriptor())
                        .put("limits", JSONObject().put("maxRequestBytes", AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", AgentFrame.MAX_RESPONSE_BYTES))
                    AgentFrame.write(socket.getOutputStream(), hello)
                    val command = AgentFrame.read(socket.getInputStream(), AgentFrame.MAX_REQUEST_BYTES); requests.incrementAndGet()
                    assertEquals(AgentEvents.OP, command.getString("op"))
                    socket.getOutputStream().write(badFrame(command.getString("id"), command.getString("op")))
                    socket.getOutputStream().flush()
                    assertEquals("fault must close rather than replay on the same socket", -1, socket.getInputStream().read())
                }
            }
            AgentCapabilities(operations, ScopeDocuments(scopeFile, files), ProcessCatalog(proc), AgentConnector { _, timeout ->
                connects.incrementAndGet()
                val socket = Socket("127.0.0.1", server.localPort).apply { soTimeout = timeout }
                val hello = try { readAgentReply(socket.getInputStream(), AgentFrame.MAX_REQUEST_BYTES) }
                    catch (error: Exception) { socket.close(); throw error }
                object : AgentConnection {
                    override val hello = hello
                    override fun request(command: JSONObject): JSONObject {
                        AgentFrame.write(socket.getOutputStream(), command)
                        return readAgentReply(socket.getInputStream())
                    }
                    override fun close() { closes.incrementAndGet(); socket.close() }
                }
            }, AgentPackageVerifier { name, uid -> check(name == pkg && uid == 10101) })
            val error = runCatching { operations.read("agent.events.read", JSONObject().put("target", target).put("afterSeq", "0").put("limit", 8)) }.exceptionOrNull() as DeviceFault
            assertEquals("AGENT_INVALID_REPLY", error.code)
            done.get(3, TimeUnit.SECONDS); worker.shutdownNow()
            server.soTimeout = 100
            assertTrue("no second connection may be opened automatically", runCatching { server.accept().close() }.exceptionOrNull() is SocketTimeoutException)
        }
        assertEquals(1, connects.get()); assertEquals(1, requests.get()); assertEquals(1, closes.get()); assertEquals(0L, operations.revision())
    }
}
