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
    fun connect(): DeviceClient {
        check(Process.myUid() == Process.ROOT_UID) { "trusted local device client requires uid=0" }
        val access = File(AdhPaths.DEVICE_RPC_DIR, "usb-access.json")
        require(access.isFile && access.length() in 1..8192)
        val bootstrap = JSONObject(access.readText())
        require(bootstrap.getInt("schemaVersion") == 1)
        val socket = LocalSocket()
        try {
            socket.connect(LocalSocketAddress(DeviceRpc.SOCKET_NAME, LocalSocketAddress.Namespace.ABSTRACT))
            check(socket.peerCredentials.uid == Process.ROOT_UID) { "device daemon peer is not root" }
            socket.soTimeout = 60_000
            return DeviceClient.open(socket.inputStream, socket.outputStream, socket, bootstrap.getString("token"), bootstrap.getString("identityFingerprint"))
        } catch (error: Exception) {
            socket.close()
            throw error
        }
    }
}
