package com.adh.manager.data

import com.adh.core.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class DaemonScopeRepositoryTest {
    @Test fun omittedScopeReceiptStillAdvancesOnlyTheConfirmedCasMetadata() {
        val base = FakeClient()
        val client = object : DaemonClient by base {
            override fun patchScopePackages(packagesJson: String, scopeRevision: String, stateRevision: Long): String {
                val reply = JSONObject(base.patchScopePackages(packagesJson, scopeRevision, stateRevision))
                reply.getJSONObject("result").apply { remove("document"); put("omitted", true); put("bytes", 40000); put("sha256", "a".repeat(64)) }
                return reply.toString()
            }
        }
        val repository = DaemonScopeRepository { client }; repository.load()
        assertTrue(repository.savePackages(setOf("com.phone.first")).isSuccess)
        assertTrue(repository.savePackages(setOf("com.phone.second")).isSuccess)
        assertEquals("com.phone.second", base.document.getJSONArray("packages").getString(0))
    }
    @Test fun dirtyDraftRetainsOriginalCasAfterBackgroundConflictRefreshUntilDiscarded() {
        val client = FakeClient(); val repository = DaemonScopeRepository { client }
        repository.load(); repository.beginEdit()
        client.document.put("packages", JSONArray().put("com.host.edit")); client.revision++
        assertEquals(setOf("com.host.edit"), repository.load().packages)
        assertTrue(repository.savePackages(setOf("com.phone.draft")).isFailure)
        repository.load()
        assertTrue(repository.savePackages(setOf("com.phone.draft")).isFailure)
        assertEquals("com.host.edit", client.document.getJSONArray("packages").getString(0))
        repository.discardDraft(); repository.load()
        assertTrue(repository.savePackages(setOf("com.phone.draft")).isSuccess)
    }
    @Test fun invalidSnapshotOrReceiptNeverOverwritesObservedBaseline() {
        val base = FakeClient(); var invalid = false
        val client = object : DaemonClient by base {
            override val scopeSnapshotJson: String get() = if (invalid) JSONObject(base.scopeSnapshotJson).put("scopeRevision", "invalid").toString() else base.scopeSnapshotJson
            override fun patchScopePackages(packagesJson: String, scopeRevision: String, stateRevision: Long): String =
                if (invalid) """{"state":"succeeded","stateRevision":7,"result":{"omitted":true}}""" else base.patchScopePackages(packagesJson, scopeRevision, stateRevision)
        }
        val repository = DaemonScopeRepository { client }; repository.load()
        invalid = true
        assertTrue(runCatching { repository.load() }.isFailure)
        assertTrue(repository.savePackages(setOf("com.phone.draft")).isFailure)
        invalid = false
        assertTrue(repository.savePackages(setOf("com.phone.draft")).isSuccess)
    }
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

    @Test fun deadBinderProtocolProbeDegradesToUnavailableWithoutThrowing() {
        val base = FakeClient()
        val dead = object : DaemonClient by base {
            override val protocolVersion: Int get() = throw android.os.DeadObjectException()
        }
        val repository = DaemonScopeRepository { dead }
        assertFalse(repository.moduleStatus().daemonAvailable ?: true)
        assertFalse(repository.isModulePresent())
        assertTrue(repository.listApplications().isEmpty())
        assertNull(repository.applicationIcon("com.example.target"))
        assertFalse(repository.supportsPackageControl())
        assertEquals(PackageControl.RESULT_FAILED, repository.controlPackage("com.example.target", true))
        assertFalse(repository.supportsCaCerts())
        assertTrue(repository.listCaCerts().isEmpty())
        assertEquals(-1, repository.putCaCert(byteArrayOf(1)))
        assertFalse(repository.deleteCaCert("01234567.0"))
        assertFalse(repository.rebootDevice())
        assertTrue(repository.configureLan(true, "0.0.0.0", 8762, 1).isFailure)
        assertNull(repository.connectionState())
        assertNull(repository.hookPlanState("com.example.target"))
        assertTrue(repository.revokeHookPlan("com.example.target", "fixture", 1, 1).isFailure)
        assertTrue(runCatching { repository.load() }.isFailure)
        assertTrue(repository.savePackages(setOf("com.example.target")).isFailure)
        assertEquals(0, base.calls)
    }

    @Test fun deadBinderCallsReturnEmptyRepositoryValuesInsteadOfEscaping() {
        val base = FakeClient()
        val dead = object : DaemonClient by base {
            override val connectionStateJson: String get() = throw android.os.DeadObjectException()
            override val listApplicationsJson: String get() = throw android.os.DeadObjectException()
            override val scopeSnapshotJson: String get() = throw android.os.DeadObjectException()
            override val modulePresent: Boolean get() = throw android.os.DeadObjectException()
            override fun hookPlanState(packageName: String): String = throw android.os.DeadObjectException()
            override fun revokeHookPlan(packageName: String, deploymentId: String, cacheRevision: Long, stateRevision: Long): String =
                throw android.os.DeadObjectException()
            override fun listCaCertsJson(): String = throw android.os.DeadObjectException()
            override fun putCaCert(encoded: ByteArray): Int = throw android.os.DeadObjectException()
            override fun deleteCaCert(fileName: String): Boolean = throw android.os.DeadObjectException()
            override fun rebootDevice(): Boolean = throw android.os.DeadObjectException()
        }
        val repository = DaemonScopeRepository { dead }
        assertNull(repository.connectionState())
        assertNull(repository.hookPlanState("com.example.target"))
        assertTrue(repository.listApplications().isEmpty())
        assertFalse(repository.isModulePresent())
        assertEquals(false, repository.moduleStatus().daemonAvailable)
        assertTrue(repository.listCaCerts().isEmpty())
        assertEquals(-1, repository.putCaCert(byteArrayOf(1)))
        assertFalse(repository.deleteCaCert("01234567.0"))
        assertFalse(repository.rebootDevice())
        assertTrue(repository.revokeHookPlan("com.example.target", "fixture", 1, 1).isFailure)
        assertTrue(runCatching { repository.load() }.isFailure)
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
        val client = object : DaemonClient by FakeClient() {
            override val connectionStateJson = """{"stateRevision":7,"lan":{}}"""
            override fun configureLan(enabled: Boolean, address: String, port: Int, stateRevision: Long): String {
                configurations++; assertEquals(7L, stateRevision)
                return """{"state":"unknown"}"""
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
        assertTrue(repository.hookPlanState("com.example.target")!!.contains("cacheRevision"))
        assertTrue(repository.revokeHookPlan("com.example.target", "fixture", 2, 7).isSuccess)
    }

    private class FakeClient(override val protocolVersion: Int = AdhProtocol.VERSION) : DaemonClient {
        var calls = 0
        var writes = 0
        var revision = 1L
        var unknown = false
        val document = JSONObject("""{"version":2,"mode":"allowlist","packages":["com.example.target"],"policy":{"com.example.target":{"c":{"d":false}}}}""")
        private fun snapshot() = JSONObject().put("document", JSONObject(document.toString())).put("scopeRevision", "%064x".format(revision)).put("stateRevision", revision)
        override val scopeSnapshotJson: String get() { calls++; return snapshot().toString() }
        override fun patchScopePackages(packagesJson: String, scopeRevision: String, stateRevision: Long): String {
            calls++; writes++
            if (unknown) return """{"state":"unknown"}"""
            if (stateRevision != revision || scopeRevision != "%064x".format(revision)) return """{"state":"failed","code":"STALE_SCOPE"}"""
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
