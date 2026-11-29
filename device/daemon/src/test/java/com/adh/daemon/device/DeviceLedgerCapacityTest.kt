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
}
