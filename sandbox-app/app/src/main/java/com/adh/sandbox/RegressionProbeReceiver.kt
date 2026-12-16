package com.adh.sandbox

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Process
import android.os.Build
import android.os.SystemClock
import android.util.Log
import org.json.JSONObject

/** Explicit app-owned regression entry. All results are one JSON log line per fixture. */
open class RegressionProbeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pending = goAsync()
        val mode = intent.getStringExtra("mode") ?: "all"
        val runId = (intent.getStringExtra("runId") ?: "manual").take(128)
        val startAt = intent.getLongExtra("startAtElapsedMs", 0)
        Thread({
            try {
                synchronized(probeLock) {
                    val delay = startAt - SystemClock.elapsedRealtime()
                    require(delay <= 2000) { "startAtElapsedMs must be within 2 seconds" }
                    if (delay > 0) Thread.sleep(delay)
                    // No activity or automatic driver is needed to keep these processes alive.
                    System.loadLibrary("adhdetect")
                    val modes = if (mode == "all") allModes else listOf(mode)
                    for (fixture in modes) {
                        try { emit(fixture, runId, runFixture(fixture)) }
                        catch (t: Throwable) { emit(fixture, runId, failure(t)) }
                    }
                }
            } catch (t: Throwable) { emit(mode, runId, failure(t)) }
            finally { pending.finish() }
        }, "ADHRegressionReceiver").start()
    }

    private fun runFixture(mode: String): JSONObject = when (mode) {
        "stack_args" -> {
            val direct = Detection.stackArgsProbe()
            val directOut = Detection.stackArgsOutValue()
            val indirect = Detection.stackArgsVtableProbe()
            val indirectOut = Detection.stackArgsOutValue()
            JSONObject().put("ok", direct == 7150L && indirect == 7150L && directOut == 11758L && indirectOut == 11758L)
                .put("siteResult", direct).put("vtableResult", indirect)
                .put("siteOut", directOut).put("vtableOut", indirectOut)
                .put("outAddr", hexAddress(Detection.stackArgsOutAddr()))
                .put("vtableAddr", hexAddress(Detection.stackArgsVtableAddr()))
        }
        "jni_narrow_a" -> Detection.jniNarrowAFormProbe().let {
            JSONObject().put("ok", it == 9080).put("result", it).put("expected", 9080)
                .put("z", false).put("b", -1).put("s", -2).put("c", 0x1234)
        }
        "jni_nested_critical" -> Detection.jniNestedCriticalProbe().let {
            JSONObject().put("ok", it == 0x11223344).put("result", it)
                .put("expectedA", "11223344").put("expectedB", "55667788").put("commitThenRelease", true)
        }
        "efault_write" -> JSONObject(Detection.efaultWriteProbe())
        "all_ff_64k" -> {
            val addr = Detection.allFfBufferAddr()
            val checksum = Detection.allFfBufferChecksum()
            JSONObject().put("ok", addr != 0L && addr == Detection.allFfBufferAddr() && checksum == 16711680)
                .put("addr", hexAddress(addr)).put("size", 65536).put("byte", 255).put("checksum", checksum)
                .put("base64Length", 87384).put("bulkReadCheck", "external-read-and-decode")
        }
        "double_return" -> Detection.noargDoubleReturn().let {
            JSONObject().put("ok", it.toRawBits() == Math.PI.toRawBits()).put("result", it)
                .put("bitsHex", java.lang.Long.toHexString(it.toRawBits()))
        }
        "return_edges" -> JSONObject(RegressionTargets.returnEdgesProbe())
        "signature_reinit" -> JSONObject(RegressionTargets.signatureReinitProbe())
        "crypto_eviction" -> JSONObject(RegressionTargets.cryptoEvictionProbe())
        "reflection" -> JSONObject(RegressionTargets.reflectionProbe())
        "prepare", "bridge" -> {
            // The real controller must arm a hook in EACH pid. Loading the agent alone does
            // not assert that the hook DEX was created; never simulate its loader in the fixture.
            System.setProperty("adh.reporter.class", "com.adh.sandbox.AdhReport")
            Class.forName("com.adh.sandbox.AdhReport")
            System.loadLibrary("adh_agent")
            val result = RegressionTargets.bridgePing(23)
            JSONObject().put("ok", result == 720).put("agentLoaded", true).put("result", result)
                .put("hookClass", RegressionTargets::class.java.name).put("hookMethod", "bridgePing")
                .put("hookParams", "int").put("dexLoadCheck", "external-concurrent-java_hook-in-both-pids")
        }
        else -> error("unknown regression mode: $mode")
    }

    companion object {
        const val ACTION = "com.adh.sandbox.REGRESSION_PROBE"
        const val WORKER_ACTION = "com.adh.sandbox.REGRESSION_PROBE_WORKER"
        private val probeLock = Any()
        private val allModes = listOf("stack_args", "jni_narrow_a", "jni_nested_critical", "efault_write",
            "all_ff_64k", "double_return", "return_edges", "signature_reinit", "crypto_eviction", "reflection", "bridge")
        private fun hexAddress(value: Long) = "0x" + java.lang.Long.toHexString(value)
        private fun failure(t: Throwable) = JSONObject().put("ok", false).put("errorClass", t.javaClass.name)
            .put("error", t.message ?: "")
        private fun emit(mode: String, runId: String, result: JSONObject) {
            result.put("fixture", mode).put("runId", runId).put("pid", Process.myPid())
                .put("process", if (Build.VERSION.SDK_INT >= 28) Application.getProcessName()
                    else java.io.File("/proc/self/cmdline").readText().substringBefore('\u0000'))
                .put("elapsedMs", SystemClock.elapsedRealtime())
            // 384-byte input hex keeps each complete JSON record well below logcat's limit.
            Log.i("ADH_REPRO_RESULT", "ADH_REPRO_RESULT: $result")
        }
    }
}

/** Same exported deterministic entry, independent VM/native globals, shared app files dir. */
class RegressionWorker2Receiver : RegressionProbeReceiver()
