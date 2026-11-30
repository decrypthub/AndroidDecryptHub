package com.adh.daemon.device

import org.json.JSONObject
import java.util.UUID

/** Kernel-observed transport peer. Never decoded from an RPC request. */
internal data class DeviceLocalPeer(val uid: Int, val pid: Int, val starttimeTicks: String) {
    init { require(uid in setOf(0, 2000) && pid > 0 && Regex("[0-9]{1,24}").matches(starttimeTicks)) }
}

/**
 * Server transport context, not a caller-selected operator role. LAN is explicitly open;
 * per-stream ownership and write fencing still prevent accidental cross-target effects.
 * USB is a shared installation credential; sessionId separates owners, not OS users.
 */
internal class DevicePrincipal internal constructor(
    val id: String,
    val source: String,
    val sessionId: String,
    private val guard: (String) -> Unit,
) {
    fun authorize(method: String) = guard(method)
    fun audit(): JSONObject = JSONObject().put("principalId", id).put("principalSource", source).put("principalSessionId", sessionId)

    companion object {
        fun usb(installationFingerprint: String, peer: DeviceLocalPeer, sessionId: String = UUID.randomUUID().toString()): DevicePrincipal {
            require(Regex("[a-f0-9]{64}").matches(installationFingerprint))
            return DevicePrincipal("usb:$installationFingerprint", if (peer.uid == 0) "root-local-or-relay" else "usb-adbd", sessionId) {
                // Authentication already proved the installation token and kernel UID. This
                // is a trusted root bootstrap, NOT a client-selected actor/operator role.
            }
        }

        /** Open LAN trust: clientId is a public correlation label, never an authorization key. */
        fun lan(clientId: String, sessionId: String = UUID.randomUUID().toString(), guard: () -> Unit = {}): DevicePrincipal {
            require(UUID.fromString(clientId).toString() == clientId)
            return DevicePrincipal("lan:$clientId", "open-lan", sessionId) { guard() }
        }

        /** Caller must first verify Binder UID, package attribution and the pinned signer. */
        fun manager(uid: Int, signer: String, sessionId: String): DevicePrincipal {
            require(uid >= 10_000 && signer.isNotBlank())
            return DevicePrincipal("binder:$uid:${signer.uppercase()}", "manager-binder", sessionId) { method ->
                if (method.startsWith("agent.")) throw DeviceFault("PERMISSION_DENIED", "Manager has no Runtime analysis capability")
            }
        }
    }
}
