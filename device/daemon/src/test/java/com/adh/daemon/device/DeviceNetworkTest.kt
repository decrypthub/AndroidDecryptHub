package com.adh.daemon.device

import com.adh.core.DeviceRpc
import org.json.JSONObject
import org.json.JSONArray
import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class DeviceNetworkTest {
    private fun root() = Files.createTempDirectory("adh-p4-unit-").toFile()
    @Test fun tlsIdentityPersistsAndListenerIsDisabledUntilAnExplicitConfiguration() {
        val dir=root();val files=DeviceFiles(dir);val identity=DeviceIdentity(files,"00000000-0000-4000-8000-000000000001")
        val ops=DeviceOperations(identity,files,DeviceBackend{_,_->JSONObject()});val network=DeviceNetwork(ops,files,true)
        try {
            assertFalse(network.execute("lan.status",JSONObject()).getBoolean("listening"));assertFalse(File(dir,"tls-certificate.der.b64").exists())
            val configured=network.execute("lan.configure",JSONObject().put("enabled",true).put("address","127.0.0.1").put("port",0));assertTrue(configured.getInt("port")>0)
            val cert=File(dir,"tls-certificate.der.b64").readText();DeviceTls.context(identity,files);assertEquals(cert,File(dir,"tls-certificate.der.b64").readText())
            val before=File(dir,"lan.json").readText()
            assertEquals("INVALID_ARGUMENT",(runCatching { network.execute("lan.configure",JSONObject().put("enabled",true).put("address","invalid.invalid").put("port",0)) }.exceptionOrNull() as DeviceFault).code)
            assertEquals(before,File(dir,"lan.json").readText())
            for (params in listOf(JSONObject().put("enabled",true).put("address","deadbeef").put("port",8762),JSONObject().put("enabled",true).put("address","127.0.0.1").put("port",1.5))) {
                assertEquals("INVALID_ARGUMENT",(runCatching { network.execute("lan.configure",params) }.exceptionOrNull() as DeviceFault).code)
            }
        } finally { network.close() }
    }
    @Test fun requestAuthorizationRunsInsideTheDomainBeforeIdempotencyOrEffects() {
        val dir=root();val files=DeviceFiles(dir);var hits=0;val ops=DeviceOperations(DeviceIdentity(files,"00000000-0000-4000-8000-000000000001"),files,DeviceBackend{_,_->hits++;JSONObject().put("ok",true)})
        val first=ops.write("certificates.put",JSONObject(),"same-id",0, TEST_WRITER, 1000);assertEquals("succeeded",first.getString("state"))
        val denied=runCatching { ops.write("certificates.put",JSONObject(),"same-id",0, TEST_WRITER, 1000,authorize={throw DeviceFault("AUTH_REVOKED","fixture")}) }.exceptionOrNull() as DeviceFault
        assertEquals("AUTH_REVOKED",denied.code);assertEquals(1,hits)
        val facts=ops.read("operations.reconcile",JSONObject().put("operationIds",JSONArray(listOf("same-id","not-present"))))
        assertFalse(facts.getBoolean("replayed"));assertTrue(facts.getBoolean("notFoundDoesNotProveUnsent"));assertFalse(facts.getJSONArray("operations").getJSONObject(1).getBoolean("found"))
    }
}
