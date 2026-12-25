package com.adh.daemon

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.util.Log
import com.adh.core.PackageControl
import java.io.File
import java.util.concurrent.TimeUnit
import java.io.ByteArrayOutputStream
import com.adh.daemon.device.DeviceFault

/**
 * Privileged stop/restart of a target app. Runs as uid 0 via the Device Daemon.
 * Needed so Zygisk can re-inject after the user changes injection scope.
 */
internal object AppProcessControl {
    private const val TAG = "AdhAppControl"
    private const val SETTLE_MS = 300L

    fun run(context: Context, packageName: String?, action: String?): String {
        val pkg = packageName?.trim().orEmpty()
        if (!PackageControl.isAction(action) || !PackageControl.mayControl(pkg)) {
            return PackageControl.RESULT_DENIED
        }
        return when (action) {
            PackageControl.ACTION_OPEN ->
                if (open(context, pkg)) PackageControl.RESULT_OK else PackageControl.RESULT_NO_LAUNCHER
            PackageControl.ACTION_STOP ->
                if (stop(context, pkg)) PackageControl.RESULT_OK else PackageControl.RESULT_FAILED
            PackageControl.ACTION_RESTART -> restart(context, pkg)
            else -> PackageControl.RESULT_DENIED
        }
    }

    private fun open(context: Context, pkg: String): Boolean {
        val launch = launchIntent(context, pkg) ?: return false
        return start(context, launch, pkg)
    }

    private fun restart(context: Context, pkg: String): String {
        val launch = launchIntent(context, pkg)
        if (!stop(context, pkg)) return PackageControl.RESULT_FAILED
        if (launch == null) return PackageControl.RESULT_NO_LAUNCHER
        runCatching { Thread.sleep(SETTLE_MS) }
        return if (start(context, launch, pkg)) {
            PackageControl.RESULT_OK
        } else {
            PackageControl.RESULT_FAILED
        }
    }

    private fun stop(context: Context, pkg: String): Boolean {
        // Explicit owner-user addressing matches the process snapshot fence; never
        // let ActivityManager's implicit current user stop a work-profile process.
        val viaCmd = runCmd("/system/bin/cmd", "activity", "force-stop", "--user", "0", pkg)
        if (!viaCmd) Log.w(TAG, "force-stop failed for $pkg")
        return viaCmd
    }

    private fun start(context: Context, intent: Intent, pkg: String): Boolean {
        // Android 14/15 BAL silently drops context.startActivity() from background app_process
        // without throwing, leaving cold-started apps unlaunched. Prefer `cmd activity start` as
        // uid 0 first (matching force-stop --user 0), falling back to startActivity only when needed.
        val component = intent.component?.flattenToShortString()
        if (!component.isNullOrBlank()) {
            val viaCmd = runCmd(
                "/system/bin/cmd", "activity", "start",
                "--user", "0",
                "-a", Intent.ACTION_MAIN,
                "-c", Intent.CATEGORY_LAUNCHER,
                "-n", component,
            )
            if (viaCmd) return true
        }
        val started = runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
        if (!started && component.isNullOrBlank()) {
            Log.w(TAG, "no launch component for $pkg")
        }
        return started
    }

    private fun launchIntent(context: Context, pkg: String): Intent? {
        val pm = context.packageManager
        val intent = runCatching { pm.getLaunchIntentForPackage(pkg) }.getOrNull()
            ?: runCatching { pm.getLeanbackLaunchIntentForPackage(pkg) }.getOrNull()
        intent?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return intent
    }

    private fun forceStopViaActivityManager(context: Context, pkg: String): Boolean {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return false
        val method = ActivityManager::class.java.getMethod("forceStopPackage", String::class.java)
        method.invoke(am, pkg)
        return true
    }

    private fun runCmd(vararg args: String): Boolean {
        val proc = runCatching {
            ProcessBuilder(*args)
                .directory(File("/"))
                .redirectErrorStream(true)
                .start()
        }.getOrElse {
            Log.w(TAG, "cmd failed to start: ${args.joinToString(" ")}", it)
            return false
        }
        // Drain while waiting: readText() before waitFor() made the timeout ineffective.
        val captured = ByteArrayOutputStream()
        val collector = Thread {
            runCatching { proc.inputStream.use { input ->
                val chunk = ByteArray(4096)
                while (true) { val count = input.read(chunk); if (count < 0) break
                    synchronized(captured) { val keep = minOf(count, 4096 - captured.size()); if (keep > 0) captured.write(chunk, 0, keep) }
                }
            } }
        }.apply { isDaemon = true; name = "adh-process-output"; start() }
        val finished = runCatching { proc.waitFor(8, TimeUnit.SECONDS) }.getOrDefault(false)
        if (!finished) {
            proc.destroyForcibly()
            Log.w(TAG, "cmd timed out: ${args.joinToString(" ")}")
            throw DeviceFault("PROCESS_CONTROL_TIMEOUT", "process control timed out after dispatch; effects require inspection", true)
        }
        collector.join(100)
        val output = synchronized(captured) { captured.toString("UTF-8") }
        val code = runCatching { proc.exitValue() }.getOrDefault(-1)
        val hasActivityError = output.lineSequence().any {
            val trimmed = it.trimStart()
            trimmed.startsWith("Error:") || trimmed.startsWith("Error type ")
        }
        if (code != 0 || hasActivityError) {
            Log.w(TAG, "cmd exit $code: ${args.joinToString(" ")} ${output.take(200)}")
            return false
        }
        return true
    }
}
