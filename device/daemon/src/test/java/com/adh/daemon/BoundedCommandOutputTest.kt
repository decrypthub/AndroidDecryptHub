package com.adh.daemon

import org.junit.Assert.*
import org.junit.Test
import java.io.*
import java.util.concurrent.TimeUnit

class BoundedCommandOutputTest {
    private class Stub(private val input: InputStream, private val finishes: Boolean) : Process() {
        var destroyed = false
        override fun getInputStream() = input
        override fun getErrorStream() = ByteArrayInputStream(byteArrayOf())
        override fun getOutputStream() = ByteArrayOutputStream()
        override fun waitFor() = 0
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean { if (!finishes) Thread.sleep(unit.toMillis(timeout)); return finishes }
        override fun exitValue() = 0
        override fun destroy() { destroyed = true; input.close() }
        override fun destroyForcibly(): Process { destroy(); return this }
    }
    @Test fun boundedConcurrentDrainAndWallTimeoutAlwaysDestroyAndClose() {
        var closed = false
        val finite = object : ByteArrayInputStream("package:com.fixture.app\n".toByteArray()) { override fun close() { closed = true; super.close() } }
        val process = Stub(finite, true)
        assertEquals("package:com.fixture.app\n", boundedCommandOutput(process)); assertTrue(process.destroyed && closed)
        assertNull(boundedCommandOutput(Stub(ByteArrayInputStream(ByteArray(200)), true), maxBytes = 100))
        val waiting = Stub(ByteArrayInputStream(byteArrayOf()), false); val started = System.nanoTime()
        assertNull(boundedCommandOutput(waiting, 50)); assertTrue(waiting.destroyed)
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 1000)
    }
    @Test fun unchangedCatalogueContentsKeepThePaginationRevision() {
        val before = "[{\"p\":\"com.fixture.app\"}]"
        assertEquals(catalogContentRevision(before), catalogContentRevision(before))
        assertTrue(catalogContentRevision(before) in 1..9007199254740991L)
        assertNotEquals(catalogContentRevision(before), catalogContentRevision(before + " "))
    }
}
