package com.adh.manager.data

import com.adh.core.CaCert
import com.adh.core.InstalledApp
import com.adh.core.PackageControl
import com.adh.core.ScopeConfig

data class ModuleStatus(
    val daemonAvailable: Boolean? = null,
    val installed: Boolean = false,
    val loaderActive: Boolean = false,
    val version: String? = null,
)

/**
 * Scope access boundary for the Compose UI.
 * Manager never reads `/data/adb` or invokes `su`; all privileged operations go
 * through [DaemonScopeRepository]. The installed-app catalog also comes from
 * the root Device Daemon — not from this process's PackageManager.
 */
interface ScopeRepository {
    fun load(): ScopeConfig
    fun save(config: ScopeConfig): Result<Unit>
    /** Current Manager edits packages only, never a full legacy policy replacement. */
    fun savePackages(packages: Set<String>): Result<Unit> = Result.failure(UnsupportedOperationException("package-only scope CAS requires an updated Device Daemon"))
    fun listApplications(): List<InstalledApp>
    fun applicationIcon(packageName: String): ByteArray? = null
    fun supportsPackageControl(): Boolean = false
    fun controlPackage(packageName: String, restart: Boolean): String =
        PackageControl.RESULT_FAILED
    fun isModulePresent(): Boolean
    fun moduleStatus(): ModuleStatus = ModuleStatus(installed = isModulePresent())
    fun connectionState(): String? = null
    fun configureLan(enabled: Boolean, address: String, port: Int, stateRevision: Long): Result<Unit> = Result.failure(UnsupportedOperationException("connection authorization unsupported"))
    fun revokePairing(grantId: String, stateRevision: Long): Result<Unit> = Result.failure(UnsupportedOperationException("connection authorization unsupported"))

    /**
     * Remember the computer an injected process should dial when USB reverse is absent.
     * The address was already learned from Host `/health`; this only asks the root daemon to store it.
     */
    fun rememberHostEndpoint(host: String, port: Int): HostRemember = HostRemember.Unavailable

    /** Protocol v18. False when the connected daemon predates certificate import. */
    fun supportsCaCerts(): Boolean = false
    fun listCaCerts(): List<CaCert> = emptyList()
    /** How many CAs were stored, 0 when none qualify, -1 on reject. */
    fun putCaCert(encoded: ByteArray): Int = -1
    fun deleteCaCert(fileName: String): Boolean = false
    fun rebootDevice(): Boolean = false
    fun hookPlanState(packageName:String):String? = null
    fun revokeHookPlan(packageName:String,deploymentId:String,cacheRevision:Long,stateRevision:Long):Result<Unit> = Result.failure(UnsupportedOperationException("Host plans unavailable"))
}

enum class HostRemember { Saved, Unsupported, Unavailable }
