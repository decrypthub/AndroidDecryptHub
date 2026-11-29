package com.adh.manager.data

/** CLI runs next to the computer Host, not in the phone browser. No LAN scan or callback. */
object CliConnectionInfo {
    const val ADDRESS = "127.0.0.1:8088"
    const val COMMAND = "adh connect $ADDRESS"
}
