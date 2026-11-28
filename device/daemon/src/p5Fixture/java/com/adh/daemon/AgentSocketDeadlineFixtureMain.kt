package com.adh.daemon

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Process
import com.adh.core.AgentRuntime
import com.adh.daemon.device.AndroidAgentConnector
import org.json.JSONObject
import java.util.UUID

/** Explicit P5-only root app_process fixture. Uses its own UDS, never a target App. */
object AgentSocketDeadlineFixtureMain {
    @JvmStatic fun main(args: Array<String>) {
        check(Process.myUid() == Process.ROOT_UID)
        val start = (UUID.randomUUID().mostSignificantBits and Long.MAX_VALUE).toString()
        val target = JSONObject().put("pid", Process.myPid()).put("uid", Process.myUid()).put("starttimeTicks", start)
        val name = AgentRuntime.socketName(Process.myPid(), start)
        val clients = mutableListOf<LocalSocket>()
        LocalServerSocket(name).use {
            try {
                // Fill the unaccepted queue; each setup connect is kernel-time-bounded too.
                var full = false
                for (n in 0 until 128) {
                    val socket = LocalSocket()
                    try {
                        socket.inputStream // allocate FD before setSoTimeout
                        socket.soTimeout = 80
                        socket.connect(LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT))
                        clients.add(socket)
                    } catch (_: Exception) { socket.close(); full = true; break }
                }
                check(full && clients.isNotEmpty()) { "fixture did not saturate its own UDS backlog" }
                for (attempt in 1..3) {
                    val began = System.nanoTime()
                    val error = runCatching { AndroidAgentConnector().connect(target, 250).close() }.exceptionOrNull()
                    val elapsed = (System.nanoTime() - began) / 1_000_000
                    check(error != null && elapsed in 1..1500) { "Agent connect deadline failed: " + elapsed + "ms" }
                    println("PASS production AndroidAgentConnector saturated backlog attempt=" + attempt + " elapsedMs=" + elapsed + " queued=" + clients.size)
                }
            } finally { clients.forEach { runCatching { it.close() } } }
        }
        println("PASS Android Agent connect deadline; no target socket or Device ledger touched")
    }
}
