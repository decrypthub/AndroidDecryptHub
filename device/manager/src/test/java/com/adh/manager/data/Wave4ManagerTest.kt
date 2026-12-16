package com.adh.manager.data

import com.adh.core.CaCertStore
import com.adh.core.ScopeConfig
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.io.InputStream

class Wave4ManagerTest {
    @Test fun certificateReadStopsAtSentinelAndClosesAnInfiniteInput() {
        var read = 0; var closed = false
        val stream = object : InputStream() {
            override fun read(): Int { read++; return 1 }
            override fun read(bytes: ByteArray, offset: Int, length: Int): Int { java.util.Arrays.fill(bytes, offset, offset + length, 1.toByte()); read += length; return length }
            override fun close() { closed = true }
        }
        val result = readCertificateInput(stream)
        assertTrue(closed); assertEquals(CaCertStore.MAX_BUNDLE_BYTES + 1, read); assertEquals(read, result.size)
    }
    @Test fun writerDoesBlockingWorkOffItsCallingThread() = runBlocking {
        val caller = Thread.currentThread()
        val writer = ScopeWriter { assertNotSame(caller, Thread.currentThread()); Result.success(Unit) }
        assertTrue(writer.submit(ScopeConfig.EMPTY)!!.isSuccess)
    }
}
