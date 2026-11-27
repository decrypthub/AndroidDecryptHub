package com.adh.core

import org.json.JSONObject
import java.math.BigInteger

/** Wire contract only: bounded stateless observation, not a Hook controller or event database. */
object AgentEvents {
    const val PROTOCOL = "adh.events/1"
    const val MODE = "stateless-cursor"
    const val OP = "events_read"
    const val CAPACITY = 16
    const val MAX_PAGE = 8
    private val maximum = BigInteger("18446744073709551615")

    fun sequence(value: Any?): BigInteger {
        require(value is String && Regex("0|[1-9][0-9]{0,19}").matches(value)) { "canonical uint64 decimal string required" }
        return BigInteger(value).also { require(it <= maximum) { "uint64 sequence overflow" } }
    }

    fun descriptor(): JSONObject = JSONObject().put("protocol", PROTOCOL).put("mode", MODE)
        .put("capacity", CAPACITY).put("maxPage", MAX_PAGE).put("op", OP)

    fun negotiated(value: JSONObject): Boolean = value.keys().asSequence().toSet() == setOf("protocol", "mode", "capacity", "maxPage", "op") &&
        value.opt("protocol") == PROTOCOL && value.opt("mode") == MODE && value.opt("op") == OP &&
        (value.opt("capacity") is Int || value.opt("capacity") is Long) && value.optLong("capacity") == CAPACITY.toLong() &&
        (value.opt("maxPage") is Int || value.opt("maxPage") is Long) && value.optLong("maxPage") == MAX_PAGE.toLong()
}
