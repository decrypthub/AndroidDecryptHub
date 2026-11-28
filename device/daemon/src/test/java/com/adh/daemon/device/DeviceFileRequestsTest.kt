package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class DeviceFileRequestsTest {
    private fun read(path: String = "/data/user/0/com.adh.fixture/files/settings.json") = JSONObject().put("package", "com.adh.fixture").put("path", path).put("offset", 0).put("maxBytes", 65536)
    private fun invalid(method: String, params: JSONObject) { assertEquals("INVALID_ARGUMENT", (runCatching { DeviceFileRequests.validate(method, params) }.exceptionOrNull() as DeviceFault).code) }

    @Test fun typedFileInputsRejectTraversalCommandsUnboundedReadsAndNonCanonicalRevisions() {
        DeviceFileRequests.validate("files.read", read())
        for (path in listOf("relative", "/", "/data//file", "/data/../other", "/data/./file", "/data/\u0000file", "/data/\\escape", "/data/\uD800file")) invalid("files.read", read(path))
        invalid("files.read", read().put("maxBytes", 65537)); invalid("files.read", read().put("offset", -1)); invalid("files.read", read().put("offset", 0.5))
        invalid("files.read", read().put("command", "su -c arbitrary")); invalid("files.read", read().put("revision", "forged"))
        invalid("files.read", read().put("package", "com.adh.manager"))
    }

    @Test fun packageNameSubstringIsNotAFileGrantAndInstalledApkGrantIsExactReadOnly() {
        val app = DeviceFileGrant("/data/user/0/com.adh.fixture", setOf("/data/user/0/com.adh.fixture", "/data/data/com.adh.fixture"), true)
        assertEquals(listOf("files", "settings.json"), app.relative("/data/data/com.adh.fixture/files/settings.json"))
        assertNull(app.relative("/data/user/0/com.adh.fixture.lookalike/settings.json")); assertNull(app.relative("/tmp/com.adh.fixture/settings.json"))
        val apk = DeviceFileGrant("/data/app/fixed", setOf("/data/app/fixed"), false, "base.apk")
        assertEquals(listOf("base.apk"), apk.relative("/data/app/fixed/base.apk")); assertNull(apk.relative("/data/app/fixed/other.apk")); assertNull(apk.relative("/data/app/fixed")); assertFalse(apk.writable)
    }

    @Test fun editsRequireExistingTextContractLfUtf8AndContentShaCas() {
        val valid = JSONObject().put("package", "com.adh.fixture").put("path", "/data/user/0/com.adh.fixture/files/config.json").put("text", "{\"ok\":true}\n").put("revision", "a".repeat(64))
        DeviceFileRequests.validate("files.writeText", valid)
        invalid("files.writeText", JSONObject(valid.toString()).put("text", "line\r\n"))
        invalid("files.writeText", JSONObject(valid.toString()).put("text", "\u0000"))
        invalid("files.writeText", JSONObject(valid.toString()).put("text", "\uD800"))
        invalid("files.writeText", JSONObject(valid.toString()).put("text", "a".repeat(32769)))
        invalid("files.writeText", JSONObject(valid.toString()).put("path", "/data/user/0/com.adh.fixture/files/database.db"))
        invalid("files.writeText", JSONObject(valid.toString()).apply { remove("revision") })
        val list = JSONObject().put("package", "com.adh.fixture").put("path", "/data/user/0/com.adh.fixture/files").put("offset", 0).put("limit", 200).put("revision", "b".repeat(64))
        DeviceFileRequests.validate("files.list", list); invalid("files.list", JSONObject(list.toString()).put("limit", 201))
    }
}
