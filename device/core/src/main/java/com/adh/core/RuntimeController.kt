package com.adh.core

import org.json.JSONObject

/** Explicit local/USB SDK over the SAME DeviceClient used remotely; never opens Agent sockets. */
class RuntimeController private constructor(private val client: DeviceClient, target: JSONObject, private val handle: String, private var renewalVersion: String) {
    private val runtimeTarget = JSONObject(target.toString())
    private fun request() = JSONObject().put("target", JSONObject(runtimeTarget.toString())).put("handle", handle)

    fun read(op: String, args: JSONObject = JSONObject()): JSONObject = client.read("agent.request.controlledRead", request().put("op", op).put("args", args))
    fun write(op: String, args: JSONObject, operationId: String, expectedRevision: Long, budgetMs: Long = 10_000): JSONObject =
        client.write("agent.request.write", request().put("op", op).put("args", args), operationId, expectedRevision, budgetMs)

    fun renew(operationId: String, expectedRevision: Long, leaseMs: Int = AgentControl.DEFAULT_LEASE_MS): JSONObject {
        AgentControl.lease(leaseMs)
        val record = client.write("agent.controller.renew", request().put("leaseMs", leaseMs).put("expectedRenewalVersion", renewalVersion), operationId, expectedRevision, 10_000)
        val controller = successful(record).getJSONObject("response").getJSONObject("controller")
        renewalVersion = AgentControl.sequence(controller.get("renewalVersion"))
        return record
    }
    fun release(operationId: String, expectedRevision: Long, expectedControllerVersion: String): JSONObject = client.write("agent.controller.release",
        request().put("expectedControllerVersion", AgentControl.sequence(expectedControllerVersion)).put("cleanup", "owned-only"), operationId, expectedRevision, 10_000)
    fun authorizeFile(transferId: String): RuntimeBulkGrant = authorize("file", AgentControl.handle(transferId))
    fun authorizeTrace(traceId: String): RuntimeBulkGrant = authorize("trace", AgentControl.sequence(traceId))
    private fun authorize(source: String, id: String): RuntimeBulkGrant {
        val params = request().put("source", source).put(if (source == "file") "transferId" else "traceId", id)
        val result = client.read("agent.bulk.authorize", params)
        return RuntimeBulkGrant(JSONObject(runtimeTarget.toString()), source, id, AgentControl.handle(result.get("dataTicket")))
    }

    companion object {
        private fun successful(record: JSONObject): JSONObject {
            if (record.optString("state") != "succeeded") throw DeviceClientFault(record.optString("code", "UNKNOWN_EXECUTION"), "controller transition not confirmed; inspect original operation", record.optString("state") == "unknown", record.optString("operationId"))
            return record.getJSONObject("result")
        }
        private fun controller(client: DeviceClient, target: JSONObject, record: JSONObject): RuntimeController {
            val descriptor = successful(record).getJSONObject("response").getJSONObject("controller")
            check(!descriptor.has("leaseToken")) { "raw Agent token must not enter a client" }
            return RuntimeController(client, target, AgentControl.handle(descriptor.get("handle")), AgentControl.sequence(descriptor.get("renewalVersion")))
        }
        fun claim(client: DeviceClient, target: JSONObject, operationId: String, expectedRevision: Long, expectedControllerVersion: String, leaseMs: Int = AgentControl.DEFAULT_LEASE_MS): RuntimeController {
            AgentControl.lease(leaseMs)
            val record = client.write("agent.controller.claim", JSONObject().put("target", target).put("leaseMs", leaseMs).put("expectedControllerVersion", AgentControl.sequence(expectedControllerVersion)), operationId, expectedRevision, 10_000)
            return controller(client, target, record)
        }
        /** Explicit manage recovery. No resource-version default and no automatic takeover/replay. */
        fun recover(client: DeviceClient, target: JSONObject, operationId: String, expectedRevision: Long,
                    observedControllerVersion: String, observedResourceVersion: String, disposition: String,
                    acknowledge: Boolean, leaseMs: Int = AgentControl.DEFAULT_LEASE_MS): RuntimeController {
            require(acknowledge && disposition in setOf("retain", "cleanup"))
            AgentControl.lease(leaseMs)
            val params = JSONObject().put("target", target).put("observedControllerVersion", AgentControl.sequence(observedControllerVersion))
                .put("observedResourceVersion", AgentControl.sequence(observedResourceVersion)).put("disposition", disposition).put("acknowledge", true).put("leaseMs", leaseMs)
            val record = client.write("agent.controller.recover", params, operationId, expectedRevision, 10_000)
            return controller(client, target, record)
        }
    }
}
