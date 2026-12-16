package com.adh.daemon.device

import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes

class DeviceFileRevisionTest {
    @Test fun readToWriteTextRoundTripUsesTheSameGenerationCasNotTheContentHash() {
        // JVM filesystem substitutes for Android fixed-FD stat/open; production token
        // generation and checks are shared with AndroidDeviceFiles.read/write.
        val dir = Files.createTempDirectory("adh-file-revision-")
        val path = dir.resolve("fixture.txt"); Files.write(path, "before\n".toByteArray())
        fun stat() = Files.readAttributes(path, BasicFileAttributes::class.java).let { "${it.fileKey()}:${it.size()}:${it.lastModifiedTime()}:${it.creationTime()}" }
        val readRevision = DeviceFileRevision.of(stat())
        DeviceFileRevision.check(readRevision, stat())
        val replacement = dir.resolve("staged.txt"); Files.write(replacement, "after\n".toByteArray())
        Files.move(replacement, path, StandardCopyOption.REPLACE_EXISTING)
        val writeRevision = DeviceFileRevision.of(stat())
        assertNotEquals(readRevision, writeRevision)
        DeviceFileRevision.check(writeRevision, stat())
        assertEquals("after\n", String(Files.readAllBytes(path)))
        assertEquals("SOURCE_CHANGED", (runCatching { DeviceFileRevision.check(readRevision, stat()) }.exceptionOrNull() as DeviceFault).code)
    }
}
