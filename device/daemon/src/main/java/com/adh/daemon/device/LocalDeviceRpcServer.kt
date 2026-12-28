package com.adh.daemon.device

import android.net.LocalServerSocket
import android.net.LocalSocket
import com.adh.core.DeviceRpc
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** USB ADB forwards to this abstract UDS. No TCP/LAN listener is opened on the phone. */
internal class LocalDeviceRpcServer(private val operations: DeviceOperations,socketName:String=DeviceRpc.SOCKET_NAME,private val onError:(Throwable)->Unit={}) : AutoCloseable {
    private val socket = LocalServerSocket(socketName)
    private val clients = java.util.concurrent.ConcurrentHashMap.newKeySet<LocalSocket>()
    private val workers = deviceSessionWorkers()
    private val accept = Thread({
        while (!Thread.currentThread().isInterrupted) {
            val client = try { socket.accept() } catch (_: Throwable) { break }
            // adbd may run as root or shell. An app UID cannot use this root RPC endpoint.
            val peer = runCatching {
                val kernel = client.peerCredentials
                val actual = ProcessCatalog().identity(kernel.pid)
                check(actual.getInt("uid") == kernel.uid)
                DeviceLocalPeer(kernel.uid, kernel.pid, actual.getString("starttimeTicks"))
            }.getOrNull()
            if (peer == null) { runCatching { onError(IllegalStateException("local RPC kernel peer identity denied")) }; client.close(); continue }
            clients.add(client)
            try { workers.execute {
                try { client.soTimeout = 5000; client.use { DeviceRpcSession(operations, peer).serve(it.inputStream, it.outputStream, connected = { client.soTimeout = 30_000 }) } }
                catch (error: Throwable) { runCatching { onError(error) } /* close incomplete/authenticated streams; never replay */ }
                finally { clients.remove(client); runCatching { client.close() } }
            } } catch (_: Throwable) { clients.remove(client); runCatching { client.close() } }
        }
    }, "adh-device-rpc").apply { isDaemon = true; start() }
    override fun close() { accept.interrupt(); socket.close(); clients.forEach { runCatching { it.close() } }; workers.shutdownNow() }
}
