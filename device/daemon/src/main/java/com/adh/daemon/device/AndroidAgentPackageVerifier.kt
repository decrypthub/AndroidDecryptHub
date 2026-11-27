package com.adh.daemon.device

import android.content.Context

/** Do not accept an argv[0] package label as proof that this UID owns an installed app. */
internal class AndroidAgentPackageVerifier(private val context: Context) : AgentPackageVerifier {
    override fun verify(packageName: String, uid: Int) {
        val packages = try { context.packageManager.getPackagesForUid(uid) }
        catch (_: Exception) { throw DeviceFault("IDENTITY_UNVERIFIED", "cannot attribute Agent UID to an installed package") }
        if (packages == null || packageName !in packages) throw DeviceFault("TARGET_DENIED", "Agent process UID does not own the selected package")
    }
}
