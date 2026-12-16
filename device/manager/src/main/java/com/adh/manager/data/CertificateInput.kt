package com.adh.manager.data

import com.adh.core.CaCertStore
import java.io.InputStream

/** Read only the limit plus an oversized sentinel byte, closing even on rejection. */
internal fun readCertificateInput(input: InputStream): ByteArray = input.use {
    val output = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    val limit = CaCertStore.MAX_BUNDLE_BYTES + 1
    while (output.size() < limit) {
        val count = it.read(buffer, 0, minOf(buffer.size, limit - output.size()))
        if (count < 0) break
        if (count == 0) { val b = it.read(); if (b < 0) break; output.write(b) }
        else output.write(buffer, 0, count)
    }
    output.toByteArray()
}
