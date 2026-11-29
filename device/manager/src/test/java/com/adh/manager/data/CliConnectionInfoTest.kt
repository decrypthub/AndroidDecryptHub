package com.adh.manager.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class CliConnectionInfoTest {
    @Test fun addressIsComputerHostLoopbackNotPhoneLan() {
        assertEquals("127.0.0.1:8088", CliConnectionInfo.ADDRESS)
    }
    @Test fun copiedCommandIsAcceptedByPublishedCli() {
        assertEquals("adh connect 127.0.0.1:8088", CliConnectionInfo.COMMAND)
    }
    @Test fun cliAddressIsNotABrowserUrlOrAnAgentEndpoint() {
        assertFalse(CliConnectionInfo.ADDRESS.contains("://"))
        assertFalse(CliConnectionInfo.ADDRESS.endsWith(":8761"))
    }
}
