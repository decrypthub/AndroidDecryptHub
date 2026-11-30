package com.adh.daemon.device

/** Test-authenticated contexts; no request JSON is used to construct these. */
internal val TEST_OPERATOR = DevicePrincipal("fixture:operator", "fixture-auth", "operator-session") { }
internal val TEST_WRITER = DevicePrincipal("fixture:writer", "fixture-auth", "writer-session") { method ->
    if (method in setOf("early.stage", "early.revoke", "hooks.migration.apply", "hooks.migration.rollback", "lan.configure", "operations.resolve", "agent.controller.recover")) throw DeviceFault("OPERATOR_REQUIRED", "fixture caller has no management grant")
}
internal val TEST_LOCAL_PEER = DeviceLocalPeer(0, 1, "1")
