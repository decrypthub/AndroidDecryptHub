package com.adh.core

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Process
import org.json.JSONObject
import java.io.File

/**
 * Root-local SDK entry, independent of a computer Host. The root credential is not a
 * replacement for authorization: every call still enters the shared DeviceOperations.
 * Ordinary applications must use a separately authenticated privileged broker.
 */
object TrustedLocalDeviceClient {
    fun connect(): DeviceClient = endpoint(File(AdhPaths.DEVICE_RPC_DIR, "usb-access.json"), DeviceRpc.SOCKET_NAME)

    /** Explicit isolated acceptance only; cannot select production state or an arbitrary socket. */
    fun connectIsolated(directory: File, socketName: String): DeviceClient {
        val root = directory.canonicalFile
        require(root.path.matches(Regex("/data/local/tmp/adh-runtime-[a-f0-9]{12}")))
        require(socketName == "adh_p5_" + root.name.removePrefix("adh-runtime-"))
        return endpoint(File(root, "domain/usb-access.json"), socketName)
    }

    private fun endpoint(access: File, socketName: String): DeviceClient {
        check(Process.myUid() == Process.ROOT_UID) { "trusted local device client requires uid=0" }
        require(access.isFile && access.length() in 1..8192)
        val bootstrap = JSONObject(access.readText())
        require(bootstrap.getInt("schemaVersion") == 1)
        val socket = LocalSocket()
        try {
            socket.connect(LocalSocketAddress(socketName, LocalSocketAddress.Namespace.ABSTRACT))
            check(socket.peerCredentials.uid == Process.ROOT_UID) { "device daemon peer is not root" }
            socket.soTimeout = 60_000
            return DeviceClient.open(socket.inputStream, socket.outputStream, socket, bootstrap.getString("token"), bootstrap.getString("identityFingerprint"))
        } catch (error: Exception) {
            socket.close()
            throw error
        }
    }
}
