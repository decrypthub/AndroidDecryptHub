package com.adh.manager.data

import com.adh.core.AdhProtocol
import com.adh.core.CaCert
import com.adh.core.CaCertStore
import com.adh.core.InstalledApp
import com.adh.core.InstalledAppsJson
import com.adh.core.PackageControl
import com.adh.core.ScopeConfig
import com.adh.core.ScopeJson
import com.adh.manager.ipc.DaemonBinderProvider

interface DaemonClient {
    val protocolVersion: Int
    val listApplicationsJson: String
    fun applicationIconPng(packageName: String): ByteArray
    fun controlPackage(packageName: String, action: String): String
    fun listCaCertsJson(): String
    fun putCaCert(encoded: ByteArray): Int
    fun deleteCaCert(fileName: String): Boolean
    fun rebootDevice(): Boolean
    val connectionStateJson: String get() = ""
    fun configureLan(enabled: Boolean, address: String, port: Int, stateRevision: Long): String = ""
    val scopeSnapshotJson:String get()=""
    fun patchScopePackages(packagesJson:String,scopeRevision:String,stateRevision:Long):String = ""
    fun hookPlanState(packageName:String):String = ""
    fun revokeHookPlan(packageName:String,deploymentId:String,cacheRevision:Long,stateRevision:Long):String = ""
    val modulePresent: Boolean
    val loaderActive: Boolean
    val moduleVersion: String
}

class DaemonScopeRepository(
    private val clientProvider: (Long) -> DaemonClient? = DaemonBinderProvider::awaitClient,
) : ScopeRepository {
    private var observed:org.json.JSONObject?=null
    private val scopeLock = Any()
    private var editing = false
    private var scopeEpoch = 0L
    override fun beginEdit() { synchronized(scopeLock) { editing = true; scopeEpoch++ } }
    override fun finishEdit() { synchronized(scopeLock) { editing = false; scopeEpoch++ } }
    override fun discardDraft() { synchronized(scopeLock) { editing = false; observed = null; scopeEpoch++ } }
    private fun validated(snapshot: org.json.JSONObject): org.json.JSONObject {
        check(snapshot.opt("scopeRevision") is String && Regex("[a-f0-9]{64}").matches(snapshot.getString("scopeRevision"))) { "invalid scopeRevision; baseline unchanged" }
        val state = snapshot.opt("stateRevision")
        check((state is Long || state is Int) && (state as Number).toLong() >= 0) { "invalid stateRevision; baseline unchanged" }
        return snapshot
    }
    override fun load(): ScopeConfig {
        val epoch = synchronized(scopeLock) { scopeEpoch }
        val snapshot = validated(org.json.JSONObject(requireClient().scopeSnapshotJson))
        val config = ScopeJson.decode(snapshot.getJSONObject("document").toString())
        synchronized(scopeLock) { if (!editing && epoch == scopeEpoch) observed = snapshot }
        return config
    }

    override fun savePackages(packages: Set<String>): Result<Unit> = runCatching {
        val client = requireClient()
        val snapshot = synchronized(scopeLock) {
            val baseline = checkNotNull(observed) { "load scope before editing" }
            editing = true; scopeEpoch++; baseline
        }
        val reply = org.json.JSONObject(client.patchScopePackages(
            org.json.JSONArray(packages.sorted()).toString(),
            snapshot.getString("scopeRevision"), snapshot.getLong("stateRevision"),
        ))
        check(reply.getString("state") == "succeeded") { "scope changed or write unconfirmed; reload before editing" }
        val next = validated(reply.getJSONObject("result").put("stateRevision", reply.getLong("stateRevision")))
        synchronized(scopeLock) { observed = next; scopeEpoch++ }
    }

    override fun connectionState(): String? {
        val client = currentClient() ?: return null
        return runCatching { client.connectionStateJson }.getOrNull()
    }
    override fun configureLan(enabled: Boolean, address: String, port: Int, stateRevision: Long): Result<Unit> = runCatching {
        val client = requireClient()
        check(org.json.JSONObject(client.configureLan(enabled, address, port, stateRevision)).getString("state") == "succeeded") { "connection write unconfirmed; refresh actual state, do not retry old intent" }
    }

    override fun listApplications(): List<InstalledApp> {
        val client = currentClient() ?: return emptyList()
        return runCatching { InstalledAppsJson.decode(client.listApplicationsJson) }
            .getOrDefault(emptyList())
    }
    override fun hookPlanState(packageName:String):String?{val client=currentClient()?:return null;return runCatching{client.hookPlanState(packageName)}.getOrNull()}
    override fun revokeHookPlan(packageName:String,deploymentId:String,cacheRevision:Long,stateRevision:Long):Result<Unit> = runCatching {
        val client=requireClient()
        check(org.json.JSONObject(client.revokeHookPlan(packageName,deploymentId,cacheRevision,stateRevision)).getString("state")=="succeeded"){"revocation not confirmed; refresh actual state"}
    }

    override fun applicationIcon(packageName: String): ByteArray? {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return null
        iconCache[pkg]?.let { return it.takeIf { bytes -> bytes.isNotEmpty() } }
        val client = currentClient() ?: return null
        val bytes = runCatching { client.applicationIconPng(pkg) }.getOrNull() ?: return null
        iconCache[pkg] = bytes
        return bytes.takeIf { it.isNotEmpty() }
    }

    override fun supportsPackageControl(): Boolean {
        val client = currentClient() ?: return false
        return true
    }

    override fun controlPackage(packageName: String, restart: Boolean): String {
        val pkg = packageName.trim()
        if (!PackageControl.mayControl(pkg)) return PackageControl.RESULT_DENIED
        val client = currentClient() ?: return PackageControl.RESULT_FAILED
        val action = if (restart) PackageControl.ACTION_RESTART else PackageControl.ACTION_STOP
        return runCatching { client.controlPackage(pkg, action) }
            .getOrDefault(PackageControl.RESULT_FAILED)
            .ifBlank { PackageControl.RESULT_FAILED }
    }

    override fun supportsCaCerts(): Boolean {
        val client = currentClient() ?: return false
        return true
    }

    override fun listCaCerts(): List<CaCert> {
        val client = currentClient() ?: return emptyList()
        return runCatching { CaCertStore.decode(client.listCaCertsJson()) }.getOrDefault(emptyList())
    }

    override fun putCaCert(encoded: ByteArray): Int {
        if (encoded.size > CaCertStore.MAX_BUNDLE_BYTES) return -1
        val client = currentClient() ?: return -1
        return runCatching { client.putCaCert(encoded) }.getOrDefault(-1)
    }

    override fun deleteCaCert(fileName: String): Boolean {
        val client = currentClient() ?: return false
        return runCatching { client.deleteCaCert(fileName) }.getOrDefault(false)
    }

    override fun rebootDevice(): Boolean {
        val client = currentClient() ?: return false
        return runCatching { client.rebootDevice() }.getOrDefault(false)
    }

    override fun isModulePresent(): Boolean =
        runCatching { requireClient().modulePresent }.getOrDefault(false)

    override fun moduleStatus(): ModuleStatus {
        val client = currentClient()
            ?: return ModuleStatus(daemonAvailable = false)
        return runCatching {
            val installed = client.modulePresent
            ModuleStatus(
                daemonAvailable = true,
                installed = installed,
                loaderActive = installed && client.loaderActive,
                version = client.moduleVersion.takeIf { it.isNotBlank() },
            )
        }.getOrElse { ModuleStatus(daemonAvailable = false) }
    }

    private fun currentClient(): DaemonClient? {
        val client = runCatching { clientProvider(CONNECT_TIMEOUT_MS) }.getOrNull() ?: return null
        // A dead/stale Binder proxy throws DeadObjectException from the live version probe;
        // treat it as unavailable rather than leaking a binder failure into UI/coroutines.
        val version = runCatching { client.protocolVersion }.getOrNull() ?: return null
        return client.takeIf { version == AdhProtocol.VERSION }
    }

    private fun requireClient(): DaemonClient = checkNotNull(currentClient()) {
        "ADH Device Daemon is unavailable or has a mismatched Binder protocol; update both components"
    }

    private val iconCache = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()

    companion object {
        private const val CONNECT_TIMEOUT_MS = 3_000L
    }
}
