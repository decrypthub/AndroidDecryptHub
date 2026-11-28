package com.adh.daemon

import android.os.Handler
import android.os.Looper
import android.os.Process
import android.system.Os
import android.system.OsConstants
import com.adh.core.AgentRuntime
import com.adh.core.AgentControl
import com.adh.core.AgentBulk
import com.adh.core.ScopeConfig
import com.adh.core.ScopeJson
import com.adh.core.TrustedLocalDeviceClient
import com.adh.daemon.device.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.RandomAccessFile

/**
 * Compiled ONLY by the existing -PadhP5Sandbox=true debug source set. Real production
 * backend, scope/proc/package checks, LocalSocket peer checks and DeviceOperations.
 * No Binder publisher, LAN server, module write, process control or default-state access.
 */
object RuntimeDeviceFixture {
    private const val PACKAGE = "com.adh.p5sandbox"
    private val methods = setOf("device.info", "device.metrics", "device.state", "device.capabilities", "scope.get", "operations.get", "operations.reconcile", "agent.routes", "agent.request.read", "agent.events.read", "applications.metadata", "files.list", "files.read", "files.writeText", "runtime.diagnostics") + AgentControl.METHODS + AgentBulk.READ_METHODS

    internal fun root(args: Array<String>): Pair<File, String> {
        require(args.size == 2)
        val root = File(args[0]).canonicalFile
        require(root.path.matches(Regex("/data/local/tmp/adh-runtime-[a-f0-9]{12}")))
        require(args[1] == "adh_p5_" + root.name.removePrefix("adh-runtime-"))
        return root to args[1]
    }

    @JvmStatic fun main(args: Array<String>) {
        check(Process.myUid() == 0)
        val (root, socketName) = root(args)
        check(root.isDirectory)
        Os.chmod(root.path, 448)
        Thread.setDefaultUncaughtExceptionHandler { _, error -> File(root, "crash.txt").writeText(error.stackTraceToString()); kotlin.system.exitProcess(1) }
        Looper.prepareMainLooper()
        val context = SystemContext.create()
        val installed = context.packageManager.getApplicationInfo(PACKAGE, 0)
        val domain = File(root, "domain")
        check(domain.canonicalFile == domain.absoluteFile) { "fixture domain cannot be a symlink" }
        val files = DeviceFiles(domain, { file, mode -> Os.chmod(file.path, mode) }, { directory ->
            val fd = Os.open(directory.path, OsConstants.O_RDONLY, 0)
            try { Os.fsync(fd) } finally { Os.close(fd) }
        })
        files.initialize()
        for (file in files.directory.listFiles().orEmpty()) check(file.canonicalFile == file.absoluteFile) { "fixture refuses symlinked state" }
        val channel = RandomAccessFile(File(files.directory, "fixture.lock"), "rw").channel
        val lock = checkNotNull(channel.tryLock()) { "isolated runtime fixture already active" }
        val scopeFile = File(files.directory, "scope.json")
        if (!scopeFile.exists()) files.write(scopeFile, ScopeJson.encode(ScopeConfig(packages = setOf(PACKAGE))))
        check(ScopeJson.decode(scopeFile.readText()).packages == setOf(PACKAGE)) { "fixture refuses broader or changed scope" }
        val scopes = ScopeDocuments(scopeFile, files)
        val identity = DeviceIdentity(files, File("/proc/sys/kernel/random/boot_id").readText().trim())
        val operations = DeviceOperations(identity, files, AndroidDeviceBackend(context, files, scopes), methods)
        AgentCapabilities(operations, scopes, ProcessCatalog(), AndroidAgentConnector(), AndroidAgentPackageVerifier(context))
        val rpc = LocalDeviceRpcServer(operations, socketName) { error -> File(root, "last-session-error.txt").writeText(error.javaClass.simpleName) }
        val ready = identity.descriptor().put("pid", Process.myPid()).put("package", PACKAGE).put("fixtureUid", installed.uid)
            .put("socketName", socketName).put("protocol", AgentRuntime.PROTOCOL).put("scopePath", scopeFile.path)
        files.write(File(root, "ready.json"), ready.toString())
        val deadline = System.nanoTime() + 900_000_000_000L
        val handler = Handler(Looper.getMainLooper())
        handler.post(object : Runnable {
            override fun run() {
                if (File(root, "stop").exists() || System.nanoTime() >= deadline) {
                    rpc.close(); lock.release(); channel.close(); kotlin.system.exitProcess(0)
                }
                handler.postDelayed(this, 250)
            }
        })
        Looper.loop()
    }
}

/** Root app_process SDK probe: completely phone-local, with no computer Host involvement. */
object RuntimeLocalProbe {
    @JvmStatic fun main(args: Array<String>) {
        check(Process.myUid() == 0)
        val (root, socketName) = RuntimeDeviceFixture.root(args)
        val output = FileOutputStream(FileDescriptor.out)
        val result = try {
            TrustedLocalDeviceClient.connectIsolated(root, socketName).use { client ->
                val routes = client.read("agent.routes", JSONObject().put("package", "com.adh.p5sandbox"))
                val rows = routes.getJSONArray("routes")
                check(rows.length() > 0) { "no real local runtime Agent route" }
                val target = rows.getJSONObject(0).getJSONObject("target")
                val calls = JSONArray()
                for (op in listOf("ping", "maps")) {
                    val response = client.read("agent.request.read", JSONObject().put("target", target).put("op", op).put("args", JSONObject()))
                    check(response.getJSONObject("response").getBoolean("ok")) { "Agent $op rejected: " + response.getJSONObject("response").toString() }
                    calls.put(response)
                }
                // Optional bounded read-only request supplied in this isolated root by the test.
                val requestFile = File(root, "probe-request.json")
                if (requestFile.exists()) {
                    require(requestFile.length() in 1..65536)
                    val request = JSONObject(requestFile.readText())
                    val params = request.getJSONObject("params")
                    if (request.getString("method") in setOf("agent.request.read", "agent.events.read") && !params.has("target")) params.put("target", target)
                    val response = client.read(request.getString("method"), params)
                    if (request.getString("method") == "agent.events.read" && !response.getBoolean("ok"))
                        throw com.adh.core.DeviceClientFault(response.optString("code", "AGENT_REJECTED"), response.optString("error", "Agent event read rejected"))
                    if (request.getString("method") in setOf("agent.request.read", "agent.events.read")) check(response.getJSONObject("response").getBoolean("ok")) { "Agent read rejected: " + response.getJSONObject("response").toString() }
                    calls.put(response)
                }
                JSONObject().put("ok", true).put("sdk", "TrustedLocalDeviceClient").put("routes", routes).put("calls", calls).put("computerHostUsed", false)
            }
        } catch (error: Exception) {
            JSONObject().put("ok", false).put("code", (error as? com.adh.core.DeviceClientFault)?.code ?: error.javaClass.simpleName).put("message", error.message ?: "probe failed").put("computerHostUsed", false)
        }
        File(root, "sdk-result.json").writeText(result.toString())
        output.write((result.toString() + "\n").toByteArray(Charsets.UTF_8)); output.flush()
        kotlin.system.exitProcess(if (result.getBoolean("ok")) 0 else 1)
    }
}
