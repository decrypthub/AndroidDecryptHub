package com.adh.daemon.device

import com.adh.core.DeviceRpc

/** One generation token for read pagination, edit CAS, and successful edit readback. */
internal object DeviceFileRevision {
    fun of(statVersion: String): String = DeviceRpc.sha256(statVersion.toByteArray(Charsets.UTF_8))
    fun check(expected: String, statVersion: String) {
        if (expected != of(statVersion)) throw DeviceFault("SOURCE_CHANGED", "file generation revision differs")
    }
}
