package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONObject
import java.util.UUID

/** Kernel-observed transport peer. Never decoded from an RPC request. */
internal data class DeviceLocalPeer(val uid: Int, val pid: Int, val starttimeTicks: String) {
    init { require(uid in setOf(0, 2000) && pid > 0 && Regex("[0-9]{1,24}").matches(starttimeTicks)) }
}

/**
 * Authenticated server context, not a wire DTO. The authorization closure is evaluated
 * for every dispatch, including repeated operation IDs, so a revoked grant stays revoked.
 * USB is a shared installation credential; sessionId separates owners, not OS users.
 */
internal class DevicePrincipal internal constructor(
    val id: String,
    val source: String,
    val sessionId: String,
    val grantId: String? = null,
    private val guard: (String) -> Unit,
) {
    fun authorize(method: String) = guard(method)
    fun audit(): JSONObject = JSONObject().put("principalId", id).put("principalSource", source).put("principalSessionId", sessionId)
        .also { if (grantId != null) it.put("sourceGrant", grantId) }

    companion object {
        private val management = setOf("early.stage", "early.revoke", "hooks.migration.apply", "hooks.migration.rollback", "lan.configure", "pairings.list", "pairings.grant", "pairings.revoke", "operations.resolve", "agent.controller.recover")
        fun permission(method: String): String = when {
            method in management -> "manage"
            method in DeviceRpc.WRITE_METHODS -> "write"
            else -> "read"
        }

        fun usb(installationFingerprint: String, peer: DeviceLocalPeer, sessionId: String = UUID.randomUUID().toString()): DevicePrincipal {
            require(Regex("[a-f0-9]{64}").matches(installationFingerprint))
            return DevicePrincipal("usb:$installationFingerprint", if (peer.uid == 0) "root-local-or-relay" else "usb-adbd", sessionId) {
                // Authentication already proved the installation token and kernel UID. This
                // is a trusted root bootstrap, NOT a client-selected actor/operator role.
            }
        }

        fun lan(pairings: DevicePairings, grantId: String, clientId: String, sessionId: String = UUID.randomUUID().toString()): DevicePrincipal =
            DevicePrincipal("lan:$clientId:$grantId", "lan-client-key", sessionId, grantId) { pairings.authorize(grantId, it) }

        /** Caller must first verify Binder UID, package attribution and the pinned signer. */
        fun manager(uid: Int, signer: String, sessionId: String): DevicePrincipal {
            require(uid >= 10_000 && signer.isNotBlank())
            return DevicePrincipal("binder:$uid:${signer.uppercase()}", "manager-binder", sessionId) { method ->
                if (method.startsWith("agent.")) throw DeviceFault("PERMISSION_DENIED", "Manager has no Runtime analysis capability")
            }
        }
    }
}
