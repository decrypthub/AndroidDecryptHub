package com.adh.core

/** Controlled rejection before recursive org.json parsing can overflow the stack. */
class JsonDepthException(message: String) : IllegalArgumentException(message)

/** Bounded container nesting for untrusted UTF-8 JSON payloads. */
object JsonDepth {
    const val MAX_DEPTH = 64
    private const val QUOTE = '"'.code
    private const val BACKSLASH = '\\'.code
    private const val OPEN_OBJECT = '{'.code
    private const val CLOSE_OBJECT = '}'.code
    private const val OPEN_ARRAY = '['.code
    private const val CLOSE_ARRAY = ']'.code

    fun check(bytes: ByteArray, maxDepth: Int = MAX_DEPTH) {
        require(maxDepth >= 1)
        var depth = 0
        var inString = false
        var escaped = false
        for (raw in bytes) {
            val c = raw.toInt() and 0xff
            if (inString) {
                when {
                    escaped -> escaped = false
                    c == BACKSLASH -> escaped = true
                    c == QUOTE -> inString = false
                }
                continue
            }
            when (c) {
                QUOTE -> inString = true
                OPEN_OBJECT, OPEN_ARRAY -> {
                    depth++
                    if (depth > maxDepth) throw JsonDepthException("JSON nesting depth exceeds $maxDepth")
                }
                CLOSE_OBJECT, CLOSE_ARRAY -> if (depth > 0) depth--
            }
        }
    }
}
