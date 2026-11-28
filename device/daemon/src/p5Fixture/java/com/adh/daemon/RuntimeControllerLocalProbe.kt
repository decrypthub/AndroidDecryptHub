package com.adh.daemon

import android.os.Process
import com.adh.core.DeviceClientFault
import com.adh.core.RuntimeController
import com.adh.core.TrustedLocalDeviceClient
import org.json.JSONObject
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream

/** Opt-in Android acceptance only: one authenticated SDK session, no computer Host. */
object RuntimeControllerLocalProbe {
    @JvmStatic fun main(args: Array<String>) {
        check(Process.myUid() == 0)
        val (root, socket) = RuntimeDeviceFixture.root(args)
        val result = try {
            val input = File(root, "controller-request.json")
            require(input.isFile && input.length() in 1..60000)
            val request = JSONObject(input.readText())
            val ids = request.getJSONObject("operationIds")
            TrustedLocalDeviceClient.connectIsolated(root, socket).use { client ->
                val routes = client.read("agent.routes", JSONObject().put("package", "com.adh.p5sandbox")).getJSONArray("routes")
                val selected = (0 until routes.length()).map { routes.getJSONObject(it).getJSONObject("target") }
                    .filter { !request.has("pid") || it.getInt("pid") == request.getInt("pid") }
                require(selected.size == 1) { "select exactly one explicit fixture process" }
                val target = selected.single()
                val before = client.read("agent.controller.status", JSONObject().put("target", target))
                require(before.getJSONObject("response").getJSONObject("controller").getString("controllerVersion") == request.getString("expectedControllerVersion"))
                val controller = RuntimeController.claim(client, target, ids.getString("claim"), client.stateRevision, request.getString("expectedControllerVersion"))
                val written = controller.write(request.getString("op"), request.getJSONObject("args"), ids.getString("write"), client.stateRevision)
                check(written.getString("state") == "succeeded") { "fixture effect not confirmed: ${written.optString("code")}" }
                val read = request.optJSONObject("read")?.let { controller.read(it.getString("op"), it.getJSONObject("args")) }
                fun confirmedRead(value: JSONObject?) {
                    if (value == null) return
                    val outer = value.getJSONObject("response")
                    check(outer.getBoolean("ok") && outer.getJSONObject("response").getBoolean("ok")) { "held-controller readback was not confirmed" }
                }
                confirmedRead(read)
                val renewed = controller.renew(ids.getString("renew"), client.stateRevision)
                val restored = request.optJSONObject("restore")?.let {
                    controller.write(it.getString("op"), it.getJSONObject("args"), ids.getString("restore"), client.stateRevision).also { record ->
                        check(record.getString("state") == "succeeded") { "fixture restoration was not confirmed: ${record.optString("code")}" }
                    }
                }
                val restoreRead = if (restored != null) request.optJSONObject("read")?.let { controller.read(it.getString("op"), it.getJSONObject("args")) } else null
                confirmedRead(restoreRead)
                val current = client.read("agent.controller.status", JSONObject().put("target", target))
                val version = current.getJSONObject("response").getJSONObject("controller").getString("controllerVersion")
                val released = controller.release(ids.getString("release"), client.stateRevision, version)
                JSONObject().put("ok", released.optString("state") == "succeeded").put("computerHostUsed", false).put("sdk", "RuntimeController/TrustedLocalDeviceClient")
                    .put("target", target).put("before", before).put("write", written).put("read", read ?: JSONObject.NULL).put("renew", renewed)
                    .put("restore", restored ?: JSONObject.NULL).put("restoreRead", restoreRead ?: JSONObject.NULL).put("release", released)
            }
        } catch (error: Exception) {
            JSONObject().put("ok", false).put("computerHostUsed", false).put("code", (error as? DeviceClientFault)?.code ?: error.javaClass.simpleName).put("message", error.message.orEmpty())
        }
        check(!result.toString().contains("leaseToken")) { "raw Runtime token must never reach a probe result" }
        File(root, "sdk-controller-result.json").writeText(result.toString())
        FileOutputStream(FileDescriptor.out).apply { write((result.toString() + "\n").toByteArray(Charsets.UTF_8)); flush() }
        kotlin.system.exitProcess(if (result.getBoolean("ok")) 0 else 1)
    }
}
