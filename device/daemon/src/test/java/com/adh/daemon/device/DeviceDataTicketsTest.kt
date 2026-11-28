package com.adh.daemon.device

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class DeviceDataTicketsTest {
    private fun principal(subject: String, session: String) = DevicePrincipal(subject, "fixture-auth", session) { }
    private fun fault(code: String, action: () -> Unit) { assertEquals(code, (runCatching(action).exceptionOrNull() as DeviceFault).code) }

    @Test fun ticketIsNotAuthenticationAndBindsSourceSubjectAndFirstDataSession() {
        val tickets = DeviceDataTickets<String>(); val base = principal("key-a", "base"); val data = principal("key-a", "data")
        val token = tickets.issue(base, "source-a", "fixed-source-value").getString("dataTicket")
        assertTrue(Regex("[a-f0-9]{64}").matches(token))
        fault("PERMISSION_DENIED") { tickets.acquire(token, principal("key-b", "data"), "source-a") }
        fault("PERMISSION_DENIED") { tickets.acquire(token, data, "source-b") }
        val access = tickets.acquire(token, data, "source-a"); assertEquals("fixed-source-value", access.value)
        tickets.consume(access, data, "source-a", 10)
        fault("PERMISSION_DENIED") { tickets.acquire(token, principal("key-a", "other-data"), "source-a") }
        tickets.disconnected(base)
        fault("DATA_TICKET_INVALID") { tickets.acquire(token, data, "source-a") }
    }

    @Test fun expiryAndByteBudgetAreBoundedAndCannotTurnIntoAnEffectReplay() {
        var now = 1L; val tickets = DeviceDataTickets<String> { now }
        val base = principal("key-a", "base"); val data = principal("key-a", "data")
        val token = tickets.issue(base, "source", "bytes").getString("dataTicket"); val access = tickets.acquire(token, data, "source")
        tickets.consume(access, data, "source", DeviceDataTickets.MAX_BYTES.toInt())
        fault("DATA_BUDGET_EXHAUSTED") { tickets.acquire(token, data, "source") }
        val expiring = tickets.issue(base, "source", "bytes").getString("dataTicket")
        now += DeviceDataTickets.TTL_MS * 1_000_000
        fault("DATA_TICKET_EXPIRED") { tickets.acquire(expiring, data, "source") }
    }

    @Test fun productionControllerBrokerDelegatesProofOnlyAfterHeldOwnerAndDoesNotRelaxHandleSession() {
        val base = principal("key-a", "base"); val data = principal("key-a", "data"); val other = principal("key-a", "other")
        val target = JSONObject().put("deviceId", "fixture-device").put("pid", 42)
        val rawToken = "f".repeat(64)
        val broker = AgentControllers { _, op, _, _, _ -> JSONObject().put("ok", true).put("op", op)
            .put("controller", JSONObject().put("controllerId", "one").put("epoch", "1").put("controllerVersion", "1").put("expiresInMs", 60000)
                .also { if (op == "controller_acquire") it.put("leaseToken", rawToken) }) }
        val claimed = broker.prepare("agent.controller.claim", JSONObject().put("target", target).put("leaseMs", 60000).put("expectedControllerVersion", "0"), base, "claim").dispatch()
        assertFalse(claimed.toString().contains(rawToken))
        val handle = claimed.getJSONObject("response").getJSONObject("controller").getString("handle")
        val request = JSONObject().put("target", target).put("handle", handle).put("source", "file").put("transferId", "a".repeat(64))
        fault("PERMISSION_DENIED") { broker.authorizeData(request, other) }
        val ticket = broker.authorizeData(request, base).getString("dataTicket")
        val page = JSONObject(request.toString()).apply { remove("handle"); put("dataTicket", ticket); put("offset", "0"); put("size", 10) }
        val proof = broker.bulkProof(page, data); assertEquals(rawToken, proof.fields.getString("leaseToken")); proof.finish(10)
        fault("PERMISSION_DENIED") { broker.bulkProof(page, other) }
        broker.disconnected(base)
        fault("DATA_TICKET_INVALID") { broker.bulkProof(page, data) }
    }
}
