package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

class DeviceLedgerCapacityTest {
    @Test fun retainsExistingReceiptsBeyondTwoMiBWithoutReplayingEffects() {
        val dir = Files.createTempDirectory("adh-ledger-capacity-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            var effects = 0
            val backend = DeviceBackend { _, _ -> effects++; JSONObject().put("ok", true).put("payload", "测".repeat(10_000)) }
            val operations = DeviceOperations(identity, files, backend)
            for (n in 0 until 90) {
                assertEquals("succeeded", operations.write("certificates.put", JSONObject(), "receipt-$n", operations.revision(), TEST_WRITER, 10_000).getString("state"))
            }
            assertEquals(90, effects)
            assertTrue(File(dir, "operations.json").length() > 2 * 1024 * 1024)
            val reopened = DeviceOperations(identity, files, backend)
            for (n in 0 until 90) {
                val record = reopened.read("operations.get", JSONObject().put("operationId", "receipt-$n"), principal = TEST_WRITER)
                assertEquals("succeeded", record.getString("state"))
                assertEquals("测".repeat(10_000), record.getJSONObject("result").getString("payload"))
            }
            assertEquals(90, effects)
            println("LEDGER_INPUT=90x30000_UTF8_BYTES; ALL_90_RECEIPTS_DURABLE; EFFECTS=90; REOPEN_NO_REPLAY")
        } finally { dir.deleteRecursively() }
    }

    @Test fun refusesBeforeEffectsWhenTheFinalReceiptCannotFit() {
        val dir = Files.createTempDirectory("adh-ledger-reserve-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            val historical = JSONObject().put("state", "succeeded").put("payload", "x".repeat(8 * 1024 * 1024 - 2048))
            val state = JSONObject().put("schemaVersion", 1).put("revision", 7).put("operations", JSONObject().put("historical", historical))
            val file = File(dir, "operations.json"); files.write(file, state.toString())
            var effects = 0
            val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> effects++; JSONObject().put("ok", true) })
            val before = file.readBytes()
            val error = runCatching { operations.write("certificates.put", JSONObject(), "no-room", 7, TEST_WRITER, 10_000) }.exceptionOrNull() as DeviceFault
            assertEquals("LEDGER_FULL", error.code); assertFalse(error.uncertain)
            assertEquals(0, effects); assertEquals(7L, operations.revision()); assertArrayEquals(before, file.readBytes())
            println("LEDGER_FULL_BEFORE_DISPATCH; EFFECTS=0; REVISION=7; ORIGINAL_BYTES_UNCHANGED")
        } finally { dir.deleteRecursively() }
    }

    @Test fun autoArchivesOldestTerminalEntriesAt1024WhileRetainingRecentAndUnresolved() {
        val dir = Files.createTempDirectory("adh-ledger-archive-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            // Pre-seed 1024 settled entries so the next write triggers automatic archival.
            val opsJson = JSONObject()
            for (i in 0 until 1024) {
                opsJson.put("old-$i", JSONObject()
                    .put("operationId", "old-$i")
                    .put("method", "certificates.put")
                    .put("state", "succeeded")
                    .put("principalId", TEST_WRITER.id)
                    .put("startedAt", 1000L + i)
                    .put("finishedAt", 2000L + i))
            }
            files.write(File(dir, "operations.json"), JSONObject().put("schemaVersion", 1).put("revision", 1024L).put("operations", opsJson).toString())
            var effects = 0
            val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> effects++; JSONObject().put("ok", true) })
            for (n in 0 until 10) {
                val res = operations.write("certificates.put", JSONObject(), "fresh-$n", operations.revision(), TEST_WRITER, 10_000)
                assertEquals("succeeded", res.getString("state"))
            }
            assertEquals(10, effects)
            assertEquals(1034L, operations.revision())
            val archiveFiles = File(dir, "archive").listFiles()?.filter { it.name.startsWith("operations-auto-") } ?: emptyList()
            assertEquals(1, archiveFiles.size)
            val archived = JSONObject(archiveFiles.first().readText())
            assertEquals(512, archived.getInt("count"))
            // Oldest entry archived, newest pre-seeded & fresh entries still retained in active ledger
            assertTrue(archived.getJSONObject("operations").has("old-0"))
            assertEquals("succeeded", operations.read("operations.get", JSONObject().put("operationId", "old-1023"), principal = TEST_WRITER).getString("state"))
            assertEquals("succeeded", operations.read("operations.get", JSONObject().put("operationId", "fresh-9"), principal = TEST_WRITER).getString("state"))
        } finally { dir.deleteRecursively() }
    }

    @Test fun refusesLedgerFullWhenAll1024EntriesAreUnresolvedUnknown() {
        val dir = Files.createTempDirectory("adh-ledger-unresolved-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            val opsJson = JSONObject()
            for (i in 0 until 1024) {
                opsJson.put("unk-$i", JSONObject()
                    .put("operationId", "unk-$i")
                    .put("method", "certificates.put")
                    .put("state", "unknown")
                    .put("principalId", TEST_OPERATOR.id)
                    .put("startedAt", 1000L + i))
            }
            files.write(File(dir, "operations.json"), JSONObject().put("schemaVersion", 1).put("revision", 1024L).put("operations", opsJson).toString())
            val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject().put("ok", true) })
            // Resolving an existing unknown when all 1024 entries are unresolved cannot archive any terminal entries -> LEDGER_FULL
            val error = runCatching {
                operations.write("operations.resolve", JSONObject().put("operationId", "unk-0").put("acknowledge", true), "res-0", 1024L, TEST_OPERATOR, 10_000)
            }.exceptionOrNull() as DeviceFault
            assertEquals("LEDGER_FULL", error.code)
        } finally { dir.deleteRecursively() }
    }

    @Test fun archivesTerminalEntriesEvenWhenUnresolvedCountExceeds512() {
        val dir = Files.createTempDirectory("adh-ledger-mixed-").toFile()
        try {
            val files = DeviceFiles(dir)
            val identity = DeviceIdentity(files, "00000000-0000-4000-8000-000000000001")
            val opsJson = JSONObject()
            for (i in 0 until 600) {
                opsJson.put("unk-$i", JSONObject()
                    .put("operationId", "unk-$i")
                    .put("method", "certificates.put")
                    .put("state", "unknown")
                    .put("principalId", TEST_OPERATOR.id)
                    .put("startedAt", 1000L + i))
            }
            for (i in 0 until 424) {
                opsJson.put("done-$i", JSONObject()
                    .put("operationId", "done-$i")
                    .put("method", "certificates.put")
                    .put("state", "succeeded")
                    .put("principalId", TEST_WRITER.id)
                    .put("startedAt", 2000L + i)
                    .put("finishedAt", 3000L + i))
            }
            files.write(File(dir, "operations.json"), JSONObject().put("schemaVersion", 1).put("revision", 1024L).put("operations", opsJson).toString())
            val operations = DeviceOperations(identity, files, DeviceBackend { _, _ -> JSONObject().put("ok", true) })
            // Resolving an unknown under quarantine must still succeed by archiving settled terminal entries.
            val res = operations.write(
                "operations.resolve",
                JSONObject().put("operationId", "unk-0").put("acknowledge", true),
                "resolve-mixed-0",
                1024L,
                TEST_OPERATOR,
                10_000,
            )
            assertEquals("succeeded", res.getString("state"))
            // Remaining unresolved records must stay intact in the active ledger.
            assertEquals("unknown", operations.read("operations.get", JSONObject().put("operationId", "unk-599"), principal = TEST_OPERATOR).getString("state"))
            val archiveFiles = File(dir, "archive").listFiles()?.filter { it.name.startsWith("operations-auto-") } ?: emptyList()
            assertEquals(1, archiveFiles.size)
            assertTrue(JSONObject(archiveFiles.first().readText()).getInt("count") >= 64)
        } finally { dir.deleteRecursively() }
    }
}
