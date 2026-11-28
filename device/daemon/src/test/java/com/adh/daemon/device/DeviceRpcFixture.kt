package com.adh.daemon.device

import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.util.UUID
import java.util.concurrent.Executors

/** Runs the production domain/codec on loopback JVM sockets, never Android/ADB or a real app. */
object DeviceRpcFixture {
    @JvmStatic fun main(args: Array<String>) {
        require(args.size == 1)
        val root = File(args[0]); check(root.isDirectory && root.name.startsWith("adh-p3-jvm-"))
        val bootFile = File(root, "boot.txt"); if (!bootFile.exists()) bootFile.writeText(UUID.randomUUID().toString())
        val files = DeviceFiles(root); val identity = DeviceIdentity(files, bootFile.readText().trim())
        val scopes = ScopeDocuments(File(root, "scope.json"), files)
        val countFile = File(root, "dispatch-count.txt")
        val counter = java.util.concurrent.atomic.AtomicInteger(if (countFile.exists()) countFile.readText().toInt() else 0)
        var endpoint = ""
        val certificates = org.json.JSONArray()
        var cache:HookPlanCache?=null
        val backend = DeviceBackend { method, params ->
            when (method) {
                "device.info" -> JSONObject().put("model", "JVM fixture").put("synthetic", true)
                "scope.get" -> scopes.snapshot()
                "scope.patch" -> scopes.patch(params)
                "scope.replace" -> scopes.replace(params.getJSONObject("document").toString(), params.getString("scopeRevision"))
                "module.status" -> JSONObject().put("synthetic", true).put("calls", counter.get()).put("earlyEligible",params.optString("package").takeIf{it.isNotEmpty()}?.let{cache?.forProcess(it,params.optInt("uid"))!=null}?:false)
                "applications.list" -> JSONObject().put("applications", org.json.JSONArray()).put("total", 0).put("revision", 1)
                "applications.icon" -> JSONObject().put("missing", true).put("missingReason", "NO_RENDERABLE_ICON").put("format", "png").put("width", 96).put("height", 96)
                "processes.list" -> JSONObject().put("processes", org.json.JSONArray()).put("complete", true).put("total", 0)
                "host.get" -> JSONObject().put("endpoint", endpoint)
                "host.set" -> { endpoint = params.getString("endpoint"); JSONObject().put("ok", true) }
                "certificates.list" -> JSONObject().put("certificates", org.json.JSONArray(certificates.toString()))
                "certificates.put" -> { certificates.put("fixture-ca"); JSONObject().put("ok", true).put("stored", 1).put("pendingReboot", true) }
                "certificates.delete" -> { if (certificates.length() > 0) certificates.remove(0); JSONObject().put("ok", true).put("pendingReboot", true) }
                "process.control" -> { countFile.writeText(counter.incrementAndGet().toString()); Thread.sleep(params.optLong("delayMs", 0).coerceIn(0, 5000)); JSONObject().put("ok", true).put("synthetic", true).put("calls", counter.get()) }
                else -> throw DeviceFault("UNSUPPORTED_METHOD", "fixture method not implemented")
            }
        }
        val operations = DeviceOperations(identity, files, backend)
        // Synthetic runtime endpoints only for Host/SDK contract tests. Android transport
        // and peer credentials remain a separate real-device gate.
        val runtimePackage = "com.adh.runtime.fixture"
        val runtimeProc = File(root, "runtime-proc").apply { mkdirs() }
        for (pid in listOf(42001, 42002)) {
            val directory = File(runtimeProc, pid.toString()).apply { mkdirs() }
            val name = if (pid == 42001) runtimePackage else "$runtimePackage:worker"
            File(directory, "cmdline").writeText("$name\u0000")
            File(directory, "stat").writeText("$pid (runtime fixture) S 1 $pid $pid 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 ${123456789L + pid - 42001} 0 0\n")
            File(directory, "status").writeText("Uid:\t10101\t10101\t10101\t10101\n")
        }
        AgentCapabilities(operations, scopes, ProcessCatalog(runtimeProc), AgentConnector { process, _ ->
            val hello = JSONObject(process.toString()).put("t", "runtimeHello").put("protocol", com.adh.core.AgentRuntime.PROTOCOL)
                .put("agentInstanceId", if (process.getInt("pid") == 42001) "a".repeat(32) else "b".repeat(32))
                .put("readOps", org.json.JSONArray(com.adh.core.AgentRuntime.READ_OPS.sorted()))
                .put("limits", JSONObject().put("maxRequestBytes", com.adh.core.AgentFrame.MAX_REQUEST_BYTES).put("maxResponseBytes", com.adh.core.AgentFrame.MAX_RESPONSE_BYTES))
            if (process.getInt("pid") == 42001) hello.put("events", com.adh.core.AgentEvents.descriptor())
            object : AgentConnection {
                override val hello = hello
                override fun request(command: JSONObject): JSONObject {
                    if (command.getString("op") == com.adh.core.AgentEvents.OP) return SyntheticAgentEvents.reply(command)
                    val reply = JSONObject().put("t", "cmdResult").put("id", command.getString("id")).put("op", command.getString("op")).put("ok", true).put("synthetic", true)
                    when (command.getString("op")) {
                        "maps" -> reply.put("maps", org.json.JSONArray().put(JSONObject().put("start", "0x1000").put("end", "0x2000").put("perms", "r--p").put("path", "synthetic-fixture")))
                        "read" -> reply.put("base64", java.util.Base64.getEncoder().encodeToString("synthetic runtime memory".toByteArray())).put("addr", command.getString("addr"))
                        "list_dir" -> reply.put("entries", org.json.JSONArray())
                        "read_file" -> reply.put("base64", java.util.Base64.getEncoder().encodeToString("synthetic fixture file".toByteArray()))
                    }
                    return reply
                }
                override fun close() {}
            }
        }, AgentPackageVerifier { name, uid -> if (name != runtimePackage || uid != 10101) throw DeviceFault("TARGET_DENIED", "synthetic UID is not attributed") })
        cache=HookPlanCache(operations,files,scopes,HookBindingProbe { name ->
            val bindingFile=File(root,"hook-binding.json")
            if(bindingFile.exists())JSONObject(bindingFile.readText()) else JSONObject().put("package",name).put("uid",10001).put("versionCode","1").put("signers",org.json.JSONArray().put("b".repeat(64))).put("source",org.json.JSONArray().put(JSONObject().put("path","fixture.apk").put("size",100).put("inode",1).put("mtime",1))).put("agentSha256","a".repeat(64)).put("earlySupported",true)
        })
        val network = DeviceNetwork(operations, files, allowEphemeral = true)
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")); val workers = Executors.newFixedThreadPool(4)
        File(root, "ready.json").writeText(JSONObject().put("port", server.localPort).put("deviceId", identity.deviceId).put("lanPort", network.execute("lan.status", JSONObject()).opt("port")).toString())
        Runtime.getRuntime().addShutdownHook(Thread { server.close(); network.close(); workers.shutdownNow() })
        while (!server.isClosed) { val client = server.accept(); workers.execute { client.use { try { DeviceRpcSession(operations, TEST_LOCAL_PEER).serve(it.getInputStream(), it.getOutputStream()) } catch (_: Exception) { } } } }
    }
}

/** Pure JVM stdio/2 peer. Uses the production armor codec, only connects to the owned loopback fixture. */
object DeviceStdioFixture {
    @JvmStatic fun main(args:Array<String>){
        require(args.size==1);val port=args[0].toInt();require(port in 1..65535)
        java.net.Socket("127.0.0.1",port).use{socket->
            Thread({try{val input=java.io.BufferedInputStream(System.`in`);while(true){val frame=com.adh.core.DeviceStdio.read(input)?:break;socket.getOutputStream().write(frame)};socket.shutdownOutput()}catch(_:Exception){socket.close()}},"stdio-fixture-input").apply{isDaemon=true;start()}
            val input=java.io.BufferedInputStream(socket.getInputStream());while(true){val frame=com.adh.core.DeviceStdio.frame(input)?:break;com.adh.core.DeviceStdio.write(System.out,frame)}
        }
    }
}
