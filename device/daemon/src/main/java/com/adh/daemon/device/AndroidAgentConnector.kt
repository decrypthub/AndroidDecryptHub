package com.adh.daemon.device

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Process
import com.adh.core.AgentFrame
import com.adh.core.AgentRuntime
import com.adh.core.AgentBulk
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Direct phone-local Agent transport. Never opens a Host connection or runs a shell. */
internal class AndroidAgentConnector : AgentConnector {
    override fun connect(process: JSONObject, timeoutMs: Int): AgentConnection {
        return connection(process, timeoutMs, false)
    }
    override fun connectBulk(process: JSONObject, timeoutMs: Int): AgentConnection = connection(process, timeoutMs, true)
    private fun connection(process: JSONObject, timeoutMs: Int, bulk: Boolean): AgentConnection {
        check(Process.myUid() == Process.ROOT_UID) { "Agent local transport requires root" }
        require(timeoutMs in 1..AgentRuntime.REQUEST_BUDGET_MS)
        val socket = LocalSocket()
        var deadline: java.util.concurrent.ScheduledFuture<*>? = null
        try {
            // Allocate the FD first: LocalSocket.setSoTimeout itself does not create it.
            // Android sets SO_RCVTIMEO and SO_SNDTIMEO, so a full/frozen AF_UNIX
            // accept queue is bounded BEFORE connect, not just after its hello.
            val input = socket.inputStream
            socket.soTimeout = timeoutMs
            // The wall deadline additionally bounds a complete multi-read/write request.
            // Kernel timeouts are still necessary: closing another thread's FD alone
            // does not reliably cancel a native connect already waiting in the kernel.
            deadline = deadlines.schedule({ runCatching { socket.close() } }, timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            val name = if (bulk) AgentBulk.socketName(process.getInt("pid"), process.getString("starttimeTicks")) else AgentRuntime.socketName(process.getInt("pid"), process.getString("starttimeTicks"))
            socket.connect(LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT))
            val peer = socket.peerCredentials
            if (peer.pid != process.getInt("pid") || peer.uid != process.getInt("uid")) throw DeviceFault("TARGET_CHANGED", "Agent socket kernel peer identity differs")
            val hello = readAgentReply(input, AgentFrame.MAX_REQUEST_BYTES)
            return object : AgentConnection {
                override val hello = hello
                override fun request(command: JSONObject): JSONObject {
                    val limit = hello.getJSONObject("limits").getInt("maxRequestBytes")
                    AgentFrame.write(socket.outputStream, command, minOf(limit, AgentFrame.MAX_REQUEST_BYTES))
                    return readAgentReply(socket.inputStream, minOf(hello.getJSONObject("limits").getInt("maxResponseBytes"), if (bulk) AgentBulk.MAX_WIRE_BYTES else AgentFrame.MAX_RESPONSE_BYTES))
                }
                override fun close() { deadline?.cancel(false); socket.close() }
            }
        } catch (error: Exception) {
            deadline?.cancel(false); runCatching { socket.close() }; throw error
        }
    }

    companion object {
        private val deadlines = Executors.newSingleThreadScheduledExecutor { task -> Thread(task, "adh-agent-deadlines").apply { isDaemon = true } }
    }
}
