package com.adh.sandbox

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import org.json.JSONObject

class VmpBenchReceiver : BroadcastReceiver() {
    private fun ByteArray?.toHex(): String = this?.joinToString("") { "%02x".format(it) } ?: ""

    override fun onReceive(context: Context, intent: Intent) {
        val op = intent.getStringExtra("op") ?: "all"
        val payloadStr = intent.getStringExtra("payload") ?: "order_id=1000&sku=vmp_0&qty=1"
        val bigSize = intent.getIntExtra("bigSize", 0)
        val ts = intent.getLongExtra("ts", 1798300000L)
        val nonce = intent.getIntExtra("nonce", 0x1A2B3C4D)
        val dev = intent.getStringExtra("dev") ?: "DEV_BENCH_0000"
        val salt = intent.getStringExtra("salt") ?: "ANDROID_LIVE_SALT_V4"
        VmpBenchHost.runtimeSalt = salt

        val payload = if (bigSize > 0) ByteArray(bigSize) { ((it * 31 + 7) and 0xFF).toByte() } else payloadStr.toByteArray(Charsets.UTF_8)
        val res = JSONObject()
            .put("op", op)
            .put("pid", android.os.Process.myPid())
            .put("payloadLen", payload.size)

        if (op == "noise_on") {
            res.put("noiseRc", VmpBenchmark.setNoise(true))
        } else if (op == "noise_off") {
            res.put("noiseRc", VmpBenchmark.setNoise(false))
        } else {
            if (op == "all" || op == "l1") res.put("l1", VmpBenchmark.signNative(1, payload, ts, nonce, dev).toHex())
            if (op == "all" || op == "l2") res.put("l2", VmpBenchmark.signNative(2, payload, ts, nonce, dev).toHex())
            if (op == "all" || op == "l3") res.put("l3", VmpBenchmark.signNative(3, payload, ts, nonce, dev).toHex())
            if (op == "all" || op == "l3t") res.put("l3t", VmpBenchmark.signNative(4, payload, ts, nonce, dev).toHex())
            if (op == "all" || op == "l4") {
                val tok = VmpBenchmark.registerL4Dynamic("BENCH_SEED".toByteArray(Charsets.UTF_8))
                val s4 = VmpBenchmark.signL4Dynamic(payload, ts, nonce, dev, tok)
                res.put("l4Token", tok.toHex()).put("l4", s4.toHex())
            }
            res.put("tamper", VmpBenchmark.tamperStatus())
        }
        val line = res.toString()
        Log.i("VmpBenchReceiver", line)
        setResultData(line)
    }
}
