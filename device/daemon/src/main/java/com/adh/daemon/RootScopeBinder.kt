package com.adh.daemon

import com.adh.core.AdhProtocol
import com.adh.daemon.device.DeviceOperations
import com.adh.daemon.device.ManagerDeviceRequests
import org.json.JSONObject
import java.util.Base64

/** Binder authentication stays here; business operations are shared with device RPC. */
internal class RootScopeBinder(private val verifier: ManagerCallerVerifier, private val operations: DeviceOperations) : IAdhScopeService.Stub() {
    private fun read(method: String, params: JSONObject = JSONObject()): JSONObject = operations.managerRead(method, params, verifier.enforce())
    private fun write(method: String, params: JSONObject): JSONObject {
        val record = operations.managerWrite(method, params, verifier.enforce())
        check(record.getString("state") == "succeeded") { "device operation ${record.optString("code", "failed")}" }
        return record.getJSONObject("result")
    }
    override fun getProtocolVersion(): Int { verifier.enforce(); return AdhProtocol.VERSION }
    override fun isModulePresent(): Boolean = read("module.status").getBoolean("present")
    override fun isLoaderActive(): Boolean = read("module.status").getBoolean("loaderActive")
    override fun getModuleVersion(): String = read("module.status").getString("version")
    override fun listApplications(): String = ManagerDeviceRequests.applications(operations, verifier.enforce())
    override fun getApplicationIconPng(packageName: String?): ByteArray = Base64.getDecoder().decode(read("applications.icon", JSONObject().put("package", packageName ?: "").put("size", 96).put("format", "png")).optString("base64"))
    override fun controlPackage(packageName: String?, action: String?): String = ManagerDeviceRequests.control(operations, verifier.enforce(), packageName, action)
    override fun listCaCerts(): String = read("certificates.list").getJSONArray("certificates").toString()
    override fun putCaCert(encoded: ByteArray?): Int { verifier.enforce(); return runCatching { write("certificates.put", JSONObject().put("base64", Base64.getEncoder().encodeToString(encoded ?: byteArrayOf()))).getInt("stored") }.getOrDefault(-1) }
    override fun deleteCaCert(fileName: String?): Boolean { verifier.enforce(); return runCatching { write("certificates.delete", JSONObject().put("fileName", fileName ?: "")).getBoolean("ok") }.getOrDefault(false) }
    override fun rebootDevice(): Boolean { verifier.enforce(); return runCatching { write("device.reboot", JSONObject()).getBoolean("ok") }.getOrDefault(false) }
    override fun getScopeSnapshotJson(): String = read("scope.get").toString()
    override fun getHookPlanStateJson(packageName:String?):String = read("early.status",JSONObject().put("package",packageName?:"")).toString()
    override fun revokeHookPlanJson(packageName:String?,deploymentId:String?,cacheRevision:Long,stateRevision:Long):String {
        return operations.write("early.revoke",JSONObject().put("package",packageName?:"").put("deploymentId",deploymentId?:"").put("expectedCacheRevision",cacheRevision),java.util.UUID.randomUUID().toString(),stateRevision,verifier.enforce(),60000).toString()
    }
    override fun patchScopePackagesJson(packagesJson:String?,scopeRevision:String?,stateRevision:Long):String {
        return operations.write("scope.patch",JSONObject().put("set",org.json.JSONArray(packagesJson?:"[]")).put("scopeRevision",scopeRevision?:""),java.util.UUID.randomUUID().toString(),stateRevision,verifier.enforce(),60000).toString()
    }
    override fun getConnectionStateJson(): String = operations.managerConnections(verifier.enforce()).toString()
    override fun configureLanJson(enabled: Boolean, address: String?, port: Int, stateRevision: Long): String = operations.write("lan.configure",
        JSONObject().put("enabled", enabled).put("address", address ?: "").put("port", port), java.util.UUID.randomUUID().toString(), stateRevision, verifier.enforce(), 60000).toString()
    override fun revokePairingJson(grantId: String?, stateRevision: Long): String = operations.write("pairings.revoke", JSONObject().put("grantId", grantId ?: ""),
        java.util.UUID.randomUUID().toString(), stateRevision, verifier.enforce(), 60000).toString()
}
