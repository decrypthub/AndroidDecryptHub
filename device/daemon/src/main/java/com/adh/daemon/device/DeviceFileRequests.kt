package com.adh.daemon.device

import com.adh.core.PackageControl
import org.json.JSONObject

/** Pure input and grant containment shared by the Android implementation and unit tests. */
internal object DeviceFileRequests {
    val readMethods = setOf("files.list", "files.read")
    val writeMethods = setOf("files.writeText")
    private val textName = Regex(".*\\.(?:txt|log|md|json|jsonl|csv|tsv|xml|yaml|yml|ini|properties)$", RegexOption.IGNORE_CASE)
    fun path(value: String): String {
        Charsets.UTF_8.newEncoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT).onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT).encode(java.nio.CharBuffer.wrap(value))
        require(value.startsWith('/') && value.toByteArray(Charsets.UTF_8).size in 1..2048 && value.none { it.code < 32 || it == '\\' || it == '\u007f' })
        val parts = value.removePrefix("/").split('/')
        require(parts.size <= 64 && parts.all { it.isNotEmpty() && it != "." && it != ".." && it.toByteArray(Charsets.UTF_8).size <= 255 })
        return value
    }
    fun textFile(path: String): Boolean = textName.matches(path)
    fun validate(method: String, params: JSONObject) {
        try {
            require(PackageControl.mayControl(params.getString("package"))); path(params.getString("path"))
            val keys = params.keys().asSequence().toSet()
            fun number(key: String, min: Long, max: Long) { val v = params.get(key); require((v is Int || v is Long) && (v as Number).toLong() in min..max) }
            when (method) {
                "files.list" -> { require(keys - setOf("package", "path", "offset", "limit", "revision") == emptySet<String>()); number("offset", 0, 10_000); number("limit", 1, 200) }
                "files.read" -> { require(keys - setOf("package", "path", "offset", "maxBytes", "revision") == emptySet<String>()); number("offset", 0, 9_007_199_254_740_991); number("maxBytes", 1, 65536) }
                "files.writeText" -> {
                    require(keys == setOf("package", "path", "text", "revision") && textFile(params.getString("path")))
                    val text = params.getString("text"); require(params.get("text") is String && !text.contains('\r') && !text.contains('\u0000') && text.toByteArray(Charsets.UTF_8).size <= 32768)
                    // Reject unpaired UTF-16 rather than silently replacing the client's bytes.
                    val encoder = Charsets.UTF_8.newEncoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    encoder.encode(java.nio.CharBuffer.wrap(text))
                }
                else -> throw DeviceFault("UNSUPPORTED_METHOD", "typed file method is not implemented")
            }
            if (params.has("revision")) require(params.get("revision") is String && Regex("[a-f0-9]{64}").matches(params.getString("revision")))
        } catch (error: DeviceFault) { throw error }
        catch (_: Exception) { throw DeviceFault("INVALID_ARGUMENT", "explicit package, confined absolute path, bounded typed file arguments and revision required") }
    }
}

internal data class DeviceFileGrant(val anchor: String, val aliases: Set<String>, val writable: Boolean, val exactFile: String? = null) {
    fun relative(path: String): List<String>? {
        val alias = aliases.filter { path == it || path.startsWith("$it/") }.maxByOrNull { it.length } ?: return null
        val parts = path.removePrefix(alias).removePrefix("/").takeIf { it.isNotEmpty() }?.split('/') ?: emptyList()
        if (exactFile != null && parts != listOf(exactFile)) return null
        return parts
    }
}
