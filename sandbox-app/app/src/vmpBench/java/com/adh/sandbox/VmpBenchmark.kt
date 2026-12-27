package com.adh.sandbox

object VmpBenchHost {
    @JvmField
    @Volatile
    var runtimeSalt: String = "ANDROID_LIVE_SALT_V4"

    @JvmStatic
    fun getRuntimeSalt(): String = runtimeSalt
}

object VmpBenchmark {
    init {
        System.loadLibrary("adhvmp_bench")
    }

    @JvmStatic external fun signNative(level: Int, payload: ByteArray, tsSec: Long, nonce: Int, dev: String): ByteArray?
    @JvmStatic external fun tamperStatus(): Int
    @JvmStatic external fun setNoise(enable: Boolean): Int
    // Dynamically registered via JNI_OnLoad -> RegisterNatives (no Java_* export symbol!)
    @JvmStatic external fun registerL4Dynamic(seed: ByteArray): ByteArray?
    @JvmStatic external fun signL4Dynamic(payload: ByteArray, tsSec: Long, nonce: Int, dev: String, token: ByteArray?): ByteArray?
}
