package com.adh.manager.data

import com.adh.core.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class DaemonScopeRepositoryTest {
    @Test fun unavailableAndMismatchedDaemonsNeverDispatchBusinessCalls() {
        val absent = DaemonScopeRepository { null }
        assertFalse(absent.moduleStatus().daemonAvailable ?: true)
        assertTrue(absent.savePackages(setOf("com.example.target")).isFailure)
        for (version in listOf(1, 19, 20, 21, AdhProtocol.VERSION + 1)) {
            val client = FakeClient(version)
            val repository = DaemonScopeRepository { client }
            assertTrue(runCatching { repository.load() }.isFailure)
            assertTrue(repository.savePackages(setOf("com.example.target")).isFailure)
            assertTrue(repository.listApplications().isEmpty())
            assertNull(repository.applicationIcon("com.example.target"))
            assertFalse(repository.supportsPackageControl())
            assertEquals(PackageControl.RESULT_FAILED, repository.controlPackage("com.example.target", false))
            assertFalse(repository.supportsCaCerts())
            assertEquals(-1, repository.putCaCert(byteArrayOf(1)))
            assertFalse(repository.deleteCaCert("01234567.0"))
            assertFalse(repository.rebootDevice())
            assertTrue(repository.configureLan(true, "0.0.0.0", 8762, 1).isFailure)
            assertEquals(0, client.calls)
        }
    }

    @Test fun currentClientReadsScopeCatalogIconsAndModuleState() {
        val client = FakeClient()
        val repository = DaemonScopeRepository { client }
        assertEquals(setOf("com.example.target"), repository.load().packages)
        assertEquals(listOf(InstalledApp("com.example.target", "Target", false)), repository.listApplications())
        assertArrayEquals(byteArrayOf(1, 2, 3), repository.applicationIcon("com.example.target"))
        assertNull(repository.applicationIcon("com.missing.app"))
        val status = repository.moduleStatus()
        assertEquals(true, status.daemonAvailable)
        assertTrue(status.installed && status.loaderActive)
        assertEquals("current", status.version)
    }

    @Test fun packageOnlyCasRequiresObservedSnapshotAndPreservesHostPolicy() {
        val client = FakeClient()
        val repository = DaemonScopeRepository { client }
        assertTrue(repository.savePackages(setOf("com.example.other")).isFailure)
        assertEquals(0, client.writes)
        repository.load()
        val policy = client.document.getJSONObject("policy").toString()
        assertTrue(repository.savePackages(setOf("com.example.target", "com.example.other")).isSuccess)
        assertEquals(policy, client.document.getJSONObject("policy").toString())
        assertEquals(1, client.writes)
        client.revision++
        assertTrue(repository.savePackages(setOf("com.example.target")).isFailure)
        assertEquals(2, client.writes)
        assertEquals(2, client.document.getJSONArray("packages").length())
        assertTrue(DaemonClient::class.java.methods.none { it.name in setOf("setScopeJson", "getScopeJson", "getHostEndpoint", "setHostEndpoint") })
    }

    @Test fun unknownScopeResultIsNotRetried() {
        val client = FakeClient().apply { unknown = true }
        val repository = DaemonScopeRepository { client }
        repository.load()
        assertTrue(repository.savePackages(setOf("com.example.other")).isFailure)
        assertEquals(1, client.writes)
    }

    @Test fun processControlUsesCurrentClientAndRejectsReservedPackages() {
        val client = FakeClient()
        val repository = DaemonScopeRepository { client }
        assertTrue(repository.supportsPackageControl())
        assertEquals(PackageControl.RESULT_DENIED, repository.controlPackage(AdhPaths.MANAGER_PKG, true))
        assertNull(client.control)
        assertEquals(PackageControl.RESULT_OK, repository.controlPackage("com.example.target", true))
        assertEquals("com.example.target" to PackageControl.ACTION_RESTART, client.control)
    }

    @Test fun currentCertificateOperationsKeepSizeBoundAndExplicitReboot() {
        val client = FakeClient()
        val repository = DaemonScopeRepository { client }
        assertTrue(repository.supportsCaCerts())
        assertEquals("b4b34236.0", repository.listCaCerts().single().fileName)
        assertEquals(-1, repository.putCaCert(ByteArray(CaCertStore.MAX_BUNDLE_BYTES + 1)))
        assertNull(client.lastPut)
        assertEquals(1, repository.putCaCert(byteArrayOf(9)))
        assertArrayEquals(byteArrayOf(9), client.lastPut)
        assertTrue(repository.deleteCaCert("b4b34236.0"))
        assertEquals("b4b34236.0", client.deletedCa)
        assertFalse(client.rebooted)
        assertTrue(repository.rebootDevice())
        assertTrue(client.rebooted)
    }

    @Test fun connectionAndHookRevocationsKeepObservedVersionsAndNeverReplayUnknown() {
        var configurations = 0
        var revocations = 0
        val client = object : DaemonClient by FakeClient() {
            override val connectionStateJson = """{"stateRevision":7,"lan":{},"grants":[]}"""
            override fun configureLan(enabled: Boolean, address: String, port: Int, stateRevision: Long): String {
                configurations++; assertEquals(7L, stateRevision)
                return """{"state":"unknown"}"""
            }
            override fun revokePairing(grantId: String, stateRevision: Long): String {
                revocations++; assertEquals("explicit-grant", grantId); assertEquals(7L, stateRevision)
                return """{"state":"succeeded"}"""
            }
            override fun hookPlanState(packageName: String) = """{"cacheRevision":2,"stateRevision":7}"""
            override fun revokeHookPlan(packageName: String, deploymentId: String, cacheRevision: Long, stateRevision: Long): String {
                assertEquals(2L, cacheRevision); assertEquals(7L, stateRevision)
                return """{"state":"succeeded"}"""
            }
        }
        val repository = DaemonScopeRepository { client }
        assertTrue(repository.connectionState()!!.contains("stateRevision"))
        assertTrue(repository.configureLan(true, "0.0.0.0", 8762, 7).isFailure)
        assertEquals(1, configurations)
        assertTrue(repository.revokePairing("explicit-grant", 7).isSuccess)
        assertEquals(1, revocations)
        assertTrue(repository.hookPlanState("com.example.target")!!.contains("cacheRevision"))
        assertTrue(repository.revokeHookPlan("com.example.target", "fixture", 2, 7).isSuccess)
    }

    private class FakeClient(override val protocolVersion: Int = AdhProtocol.VERSION) : DaemonClient {
        var calls = 0
        var writes = 0
        var revision = 1L
        var unknown = false
        val document = JSONObject("""{"version":2,"mode":"allowlist","packages":["com.example.target"],"policy":{"com.example.target":{"c":{"d":false}}}}""")
        private fun snapshot() = JSONObject().put("document", JSONObject(document.toString())).put("scopeRevision", "scope-$revision").put("stateRevision", revision)
        override val scopeSnapshotJson: String get() { calls++; return snapshot().toString() }
        override fun patchScopePackages(packagesJson: String, scopeRevision: String, stateRevision: Long): String {
            calls++; writes++
            if (unknown) return """{"state":"unknown"}"""
            if (stateRevision != revision || scopeRevision != "scope-$revision") return """{"state":"failed","code":"STALE_SCOPE"}"""
            document.put("packages", JSONArray(packagesJson)); revision++
            return JSONObject().put("state", "succeeded").put("stateRevision", revision).put("result", snapshot()).toString()
        }
        override val listApplicationsJson: String get() { calls++; return InstalledAppsJson.encode(listOf(InstalledApp("com.example.target", "Target", false))) }
        override fun applicationIconPng(packageName: String): ByteArray { calls++; return if (packageName == "com.example.target") byteArrayOf(1, 2, 3) else byteArrayOf() }
        var control: Pair<String, String>? = null
        override fun controlPackage(packageName: String, action: String): String { calls++; control = packageName to action; return PackageControl.RESULT_OK }
        override val modulePresent: Boolean get() { calls++; return true }
        override val loaderActive = true
        override val moduleVersion = "current"
        override fun listCaCertsJson(): String { calls++; return """[{"f":"b4b34236.0","s":"CN=ADH Test CA","b":1,"e":2,"a":false}]""" }
        var lastPut: ByteArray? = null
        override fun putCaCert(encoded: ByteArray): Int { calls++; lastPut = encoded; return 1 }
        var deletedCa: String? = null
        override fun deleteCaCert(fileName: String): Boolean { calls++; deletedCa = fileName; return true }
        var rebooted = false
        override fun rebootDevice(): Boolean { calls++; rebooted = true; return true }
    }
}
