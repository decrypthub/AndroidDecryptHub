package com.adh.daemon.device

import com.adh.core.DeviceRpc
import com.adh.core.EarlyPlanWire
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

class HookPlanValidationTest {
    private class Fixture {
        val dir = Files.createTempDirectory("adh-hook-validation-").toFile()
        val files = DeviceFiles(dir)
        val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
        val operations: DeviceOperations
        val cache: HookPlanCache
        val binding = JSONObject()
            .put("package", "com.fixture.app")
            .put("uid", 10101)
            .put("versionCode", "1")
            .put("signers", JSONArray().put("b".repeat(64)))
            .put("agentSha256", "a".repeat(64))
            .put("earlySupported", true)
        val plan = JSONObject()
            .put("schemaVersion", 1)
            .put("package", "com.fixture.app")
            .put("families", JSONObject().also { families ->
                for (key in EarlyPlanWire.FAMILIES) families.put(key, key == "digest")
            })
            .put("steps", JSONArray().put(JSONObject()
                .put("id", "got")
                .put("tool", "native_hook")
                .put("arguments", JSONObject()
                    .put("action", "hook")
                    .put("mode", "got")
                    .put("module", "libfixture.so")
                    .put("symbol", "read"))))
        val canonicalPlan = plan.toString()
        val digest = DeviceRpc.sha256(canonicalPlan.toByteArray(Charsets.UTF_8))

        init {
            val scopeFile = File(dir, "scope.json").apply {
                writeText("""{"version":2,"packages":["com.fixture.app"],"hookPlans":{"com.fixture.app":{"authority":"host-plans/1"}}}""")
            }
            operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject().put("ok", true) })
            cache = HookPlanCache(operations, files, ScopeDocuments(scopeFile, files), HookBindingProbe { name ->
                JSONObject(binding.toString()).put("package", name)
            })
        }

        fun stageParams(): JSONObject = JSONObject()
            .put("plan", JSONObject(plan.toString()))
            .put("canonicalPlan", canonicalPlan)
            .put("digest", digest)
            .put("binding", JSONObject(binding.toString()))
            .put("expiresAt", System.currentTimeMillis() / 1000 + 3600)
            .put("offline", "keep-until-expiry")
            .put("expectedCacheRevision", 0)

        fun ledgerOperations(): JSONObject = JSONObject(File(dir, "operations.json").readText()).getJSONObject("operations")
    }

    private fun invalid(fixture: Fixture, method: String, params: JSONObject, id: String) {
        val error = runCatching {
            fixture.operations.write(method, params, id, fixture.operations.revision(), TEST_OPERATOR, 10_000)
        }.exceptionOrNull()
        assertTrue("expected DeviceFault for $method/$id, got $error", error is DeviceFault)
        assertEquals("invalid $method/$id must be INVALID_ARGUMENT", "INVALID_ARGUMENT", (error as DeviceFault).code)
        assertEquals("invalid $method/$id must not reserve state", 0L, fixture.operations.revision())
        assertEquals("invalid $method/$id must not write ledger", 0, fixture.ledgerOperations().length())
    }

    @Test fun malformedEarlyStageAndMigrationRequestsFailBeforeReservation() {
        val f = Fixture()
        try {
            invalid(f, "early.stage", f.stageParams().apply { remove("binding") }, "missing-binding")
            invalid(f, "early.stage", f.stageParams().put("binding", JSONObject().put("uid", "not-a-number")), "bad-binding")
            invalid(f, "early.stage", f.stageParams().put("binding", "not-an-object"), "binding-type")
            invalid(f, "early.stage", f.stageParams().apply { remove("expectedCacheRevision") }, "missing-revision")
            invalid(f, "early.stage", f.stageParams().put("canonicalPlan", "not-json"), "bad-canonical")
            invalid(f, "early.revoke", JSONObject().put("package", "com.fixture.app").put("expectedCacheRevision", 0), "missing-deployment")
            invalid(f, "hooks.migration.apply", JSONObject().put("package", "com.fixture.app").put("planDigest", "a".repeat(64)), "missing-scope-revision")
            invalid(f, "hooks.migration.rollback", JSONObject().put("migrationId", "00000000-0000-4000-8000-000000000001"), "rollback-scope-revision")

            val receipt = f.operations.write("early.stage", f.stageParams(), "valid-stage", 0, TEST_OPERATOR, 10_000)
            assertEquals("succeeded", receipt.getString("state"))
            assertTrue(receipt.getJSONObject("result").getBoolean("ok"))
            assertEquals(1L, f.operations.revision())
        } finally {
            f.dir.deleteRecursively()
        }
    }

    @Test fun bindingShapeValidationStillAllowsDefiniteTargetChangedForMismatchedValues() {
        val f = Fixture()
        try {
            val params = f.stageParams().apply {
                getJSONObject("binding").put("uid", 99)
            }
            val receipt = f.operations.write("early.stage", params, "target-changed", 0, TEST_OPERATOR, 10_000)
            assertEquals("failed", receipt.getString("state"))
            assertEquals("TARGET_CHANGED", receipt.getString("code"))
            assertFalse(receipt.getBoolean("uncertain"))
        } finally {
            f.dir.deleteRecursively()
        }
    }
}
