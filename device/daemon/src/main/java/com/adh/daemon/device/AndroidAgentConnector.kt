package com.adh.daemon.device

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.adh.core.AgentFrame
import com.adh.core.AgentRuntime
import com.adh.core.AgentBulk
import com.adh.core.DeviceRpc
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Direct phone-local Agent transport. Never opens a Host connection or runs a shell. */
internal class AndroidAgentConnector : AgentConnector {
    private data class Key(val pid: Int, val uid: Int, val start: String, val bulk: Boolean)
    private class Idle(val key: Key, val socket: LocalSocket, val hello: JSONObject, var at: Long = System.nanoTime())
    private val idle = ArrayList<Idle>()
    private val active = java.util.concurrent.Semaphore(16)
    init { deadlines.scheduleWithFixedDelay({ synchronized(idle) { evict() } }, 2, 2, TimeUnit.SECONDS) }
    private fun healthy(value: Idle): Boolean = runCatching {
        val peer = value.socket.peerCredentials
        if (peer.pid != value.key.pid || peer.uid != value.key.uid || value.socket.isClosed) return false
        // Idle peers must have neither EOF/HUP nor unsolicited unread bytes.
        val poll = StructPollfd().apply { fd = value.socket.fileDescriptor; events = OsConstants.POLLIN.toShort() }
        Os.poll(arrayOf(poll), 0) == 0
    }.getOrDefault(false)
    private fun evict() {
        val now = System.nanoTime()
        val iterator = idle.iterator()
        while (iterator.hasNext()) {
            val value = iterator.next()
            if (now - value.at >= TimeUnit.SECONDS.toNanos(2) || !healthy(value)) {
                iterator.remove(); runCatching { value.socket.close() }
            }
        }
    }
    override fun connect(process: JSONObject, timeoutMs: Int): AgentConnection {
        return connection(process, timeoutMs, false)
    }
    override fun connectBulk(process: JSONObject, timeoutMs: Int): AgentConnection = connection(process, timeoutMs, true)
    private fun connection(process: JSONObject, timeoutMs: Int, bulk: Boolean): AgentConnection {
        check(Process.myUid() == Process.ROOT_UID) { "Agent local transport requires root" }
        require(timeoutMs in 1..AgentRuntime.MAX_REQUEST_BUDGET_MS)
        val key = Key(process.getInt("pid"), process.getInt("uid"), process.getString("starttimeTicks"), bulk)
        if (!active.tryAcquire()) throw DeviceFault("AGENT_BUSY", "bounded Agent connection leases are busy")
        var socket: LocalSocket? = null
        var deadline: java.util.concurrent.ScheduledFuture<*>? = null
        val expires = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
        fun remaining(): Int {
            val left = expires - System.nanoTime()
            if (left <= 0) throw java.net.SocketTimeoutException("Agent connection lease deadline exceeded")
            return TimeUnit.NANOSECONDS.toMillis(left).coerceAtLeast(1).toInt()
        }
        fun fresh(): Idle {
            val budget = remaining()
            val value = LocalSocket(); socket = value
            val input = value.inputStream
            value.soTimeout = budget
            val name = if (bulk) AgentBulk.socketName(key.pid, key.start) else AgentRuntime.socketName(key.pid, key.start)
            value.connect(LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT))
            val peer = value.peerCredentials
            if (peer.pid != key.pid || peer.uid != key.uid) throw DeviceFault("TARGET_CHANGED", "Agent socket kernel peer identity differs")
            return Idle(key, value, readAgentReply(input, AgentFrame.MAX_REQUEST_BYTES))
        }
        try {
            // One absolute wall deadline across checkout, connect, hello and the request.
            deadline = deadlines.schedule({ runCatching { socket?.close() } }, timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            val cached = synchronized(idle) {
                evict()
                idle.removeAll { value ->
                    (value.key.pid == key.pid && (value.key.uid != key.uid || value.key.start != key.start)).also { if (it) runCatching { value.socket.close() } }
                }
                idle.firstOrNull { it.key == key }?.also { idle.remove(it) }
            }
            // Replace a dead idle connection only BEFORE sending a command. Never replay.
            var entry = cached?.takeIf { healthy(it) } ?: run {
                cached?.socket?.close()
                fresh()
            }
            socket = entry.socket
            var connected = entry.socket
            connected.soTimeout = remaining()
            return object : AgentConnection {
                private var reusable = true
                private var closed = false
                private var firstRequest = true
                override val hello = JSONObject(entry.hello.toString())
                override fun invalidate() { reusable = false }
                override fun request(command: JSONObject): JSONObject {
                    check(!closed)
                    try {
                        if (firstRequest && entry === cached && !healthy(entry)) {
                            // The caller may have spent time checking scope/generation after
                            // checkout. Reconnect only while definitely unsent, with identical
                            // authenticated hello; a send/read failure below is NEVER retried.
                            connected.close(); entry = fresh(); connected = entry.socket
                            if (DeviceRpc.canonical(entry.hello) != DeviceRpc.canonical(hello)) throw DeviceFault("TARGET_CHANGED", "replacement Agent hello differs")
                        }
                        firstRequest = false
                        connected.soTimeout = remaining()
                        val limits = hello.getJSONObject("limits")
                        AgentFrame.write(connected.outputStream, command, minOf(limits.getInt("maxRequestBytes"), AgentFrame.MAX_REQUEST_BYTES))
                        val wireCap = if (!bulk) AgentFrame.MAX_RESPONSE_BYTES else if (command.optString("op") == "events_read") AgentBulk.MAX_BYTES else AgentBulk.MAX_WIRE_BYTES
                        val reply = readAgentReply(connected.inputStream, minOf(limits.getInt("maxResponseBytes"), wireCap))
                        if (reply.optString("t") != "cmdResult" || reply.optString("id") != command.optString("id") || reply.optString("op") != command.optString("op") || reply.opt("ok") !is Boolean)
                            throw DeviceFault("AGENT_INVALID_REPLY", "Agent reply envelope differs; socket discarded")
                        return reply
                    } catch (error: Throwable) { reusable = false; runCatching { socket?.close() }; throw error }
                }
                override fun close() {
                    if (closed) return
                    closed = true; deadline?.cancel(false)
                    try { synchronized(idle) {
                        evict()
                        if (reusable && idle.size < 8 && idle.count { it.key == key } < 2 && healthy(entry)) {
                            entry.at = System.nanoTime(); idle.add(entry)
                        } else runCatching { connected.close() }
                    } } finally { active.release() }
                }
            }
        } catch (error: Throwable) {
            deadline?.cancel(false); runCatching { socket?.close() }; active.release(); throw error
        }
    }

    companion object {
        private val deadlines = Executors.newSingleThreadScheduledExecutor { task -> Thread(task, "adh-agent-deadlines").apply { isDaemon = true } }
    }
}
