package com.adh.daemon

import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Concurrent bounded drain with one wall deadline, including EOF after process exit. */
internal fun boundedCommandOutput(process: Process, budgetMs: Long = 5000, maxBytes: Int = 2 * 1024 * 1024): String? {
    val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs)
    val output = ByteArrayOutputStream()
    val overflow = AtomicBoolean(false)
    val failed = AtomicBoolean(false)
    val reader = Thread({
        try { process.inputStream.use { input ->
            val chunk = ByteArray(8192)
            while (true) {
                val count = input.read(chunk); if (count < 0) break
                synchronized(output) {
                    val keep = minOf(count, maxBytes - output.size())
                    if (keep > 0) output.write(chunk, 0, keep)
                    if (keep != count) overflow.set(true)
                }
            }
        } } catch (_: Exception) { failed.set(true) }
    }, "adh-catalog-output").apply { isDaemon = true; start() }
    fun remaining() = (deadline - System.nanoTime()).coerceAtLeast(0)
    return try {
        if (!process.waitFor(remaining(), TimeUnit.NANOSECONDS)) null else {
            val millis = TimeUnit.NANOSECONDS.toMillis(remaining())
            if (millis > 0) reader.join(millis)
            if (reader.isAlive || overflow.get() || failed.get() || process.exitValue() != 0) null
            else synchronized(output) { output.toString("UTF-8") }
        }
    } finally {
        process.destroyForcibly()
        runCatching { process.inputStream.close() }; runCatching { process.errorStream.close() }; runCatching { process.outputStream.close() }
        reader.interrupt()
    }
}

internal fun catalogContentRevision(json: String): Long =
    // Pagination crosses JSON/JavaScript: remain an exactly representable integer.
    com.adh.core.DeviceRpc.sha256(json.toByteArray(Charsets.UTF_8)).take(13).toLong(16).coerceAtLeast(1)
