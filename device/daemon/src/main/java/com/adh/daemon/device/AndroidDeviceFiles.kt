package com.adh.daemon.device

import android.content.Context
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import com.adh.core.DeviceRpc
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.util.Base64
import java.util.UUID

/**
 * Fixed-FD Android file primitives, never a shell interpreter. Each untrusted component
 * is opened NOFOLLOW relative to a still-open directory FD via /proc/self/fd. These
 * proc paths address only our descriptors; callers cannot choose a proc/sys/device path.
 */
internal class AndroidDeviceFiles(private val context: Context, private val scopes: ScopeDocuments) {
    val readMethods = DeviceFileRequests.readMethods
    val writeMethods = DeviceFileRequests.writeMethods
    private data class Selection(val grant: DeviceFileGrant, val parts: List<String>, val uid: Int)
    private val openFlags = OsConstants.O_RDONLY or OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK
    private fun statVersion(s: StructStat) = "${s.st_dev}:${s.st_ino}:${s.st_size}:${s.st_mtim.tv_sec}:${s.st_mtim.tv_nsec}:${s.st_ctim.tv_sec}:${s.st_ctim.tv_nsec}"
    private fun revision(s: StructStat) = DeviceFileRevision.of(statVersion(s))
    private fun fdPath(fd: ParcelFileDescriptor) = "/proc/self/fd/${fd.fd}"
    private fun open(path: String, directory: Boolean): ParcelFileDescriptor {
        val fd = Os.open(path, openFlags, 0)
        try {
            val s = Os.fstat(fd)
            if (if (directory) !OsConstants.S_ISDIR(s.st_mode) else !OsConstants.S_ISREG(s.st_mode)) throw DeviceFault("FILE_TYPE_DENIED", "ordinary file or directory required; no symlink, FIFO, socket or device")
            return ParcelFileDescriptor.dup(fd)
        } finally { Os.close(fd) }
    }
    private fun directory(selection: Selection, parts: List<String> = selection.parts): ParcelFileDescriptor {
        var current = open(selection.grant.anchor, true)
        try {
            for (name in parts) {
                val next = open(fdPath(current) + "/" + name, true)
                current.close(); current = next
            }
            return current
        } catch (error: Exception) { current.close(); throw error }
    }
    private fun select(pkg: String, path: String, write: Boolean): Selection {
        if (!com.adh.core.ScopeJson.decode(scopes.raw()).contains(pkg)) throw DeviceFault("TARGET_DENIED", "file access requires the current APP permission")
        val app = try { context.packageManager.getApplicationInfo(pkg, 0) } catch (_: Exception) { throw DeviceFault("TARGET_NOT_FOUND", "authorized package is no longer installed") }
        val grants = mutableListOf<DeviceFileGrant>()
        fun root(raw: String?, writable: Boolean) {
            if (raw.isNullOrBlank()) return
            val file = File(raw); val canonical = runCatching { file.canonicalPath }.getOrNull() ?: return
            grants.add(DeviceFileGrant(canonical, setOf(file.absolutePath, canonical), writable))
        }
        root(app.dataDir, true); root(app.deviceProtectedDataDir, true)
        if (app.uid / 100000 == 0 && app.dataDir?.startsWith("/data/user/0/") == true) {
            runCatching { File(app.dataDir).canonicalPath }.getOrNull()?.let { canonical -> grants.add(DeviceFileGrant(canonical, setOf("/data/data/$pkg"), true)) }
        }
        // User and package come from the installed UID, not a caller-selected substring.
        val user = app.uid / 100000
        root("/storage/emulated/$user/Android/data/$pkg", true)
        root(app.nativeLibraryDir, false)
        for (apk in listOfNotNull(app.sourceDir) + app.splitSourceDirs.orEmpty()) {
            val file = runCatching { File(apk).canonicalFile }.getOrNull() ?: continue
            grants.add(DeviceFileGrant(checkNotNull(file.parent), setOf(checkNotNull(file.parent)), false, file.name))
        }
        val match = grants.mapNotNull { grant -> grant.relative(path)?.let { grant to it } }.maxByOrNull { it.first.anchor.length }
            ?: throw DeviceFault("PATH_DENIED", "path is outside installed package roots; package-name substring matching is not authorization")
        if (write && (!match.first.writable || match.second.isEmpty())) throw DeviceFault("PATH_DENIED", "only an existing ordinary authorized app-data text file can be edited")
        return Selection(match.first, match.second, app.uid)
    }
    fun validate(method: String, params: JSONObject) = DeviceFileRequests.validate(method, params)
    fun execute(method: String, params: JSONObject): JSONObject {
        validate(method, params)
        val selection = select(params.getString("package"), params.getString("path"), method == "files.writeText")
        try {
            val result = when (method) {
                "files.list" -> list(selection, params)
                "files.read" -> read(selection, params)
                "files.writeText" -> write(selection, params)
                else -> throw DeviceFault("UNSUPPORTED_METHOD", "typed file method unavailable")
            }
            val again = select(params.getString("package"), params.getString("path"), method == "files.writeText")
            if (again != selection) throw DeviceFault("SOURCE_CHANGED", "installed package roots or APP permission changed during the operation", method == "files.writeText")
            return result
        } catch (error: DeviceFault) { throw error }
        catch (error: android.system.ErrnoException) {
            throw DeviceFault(if (error.errno == OsConstants.ENOENT) "FILE_NOT_FOUND" else "FILE_ACCESS_DENIED", "fixed-FD file operation failed (${error.errno}); no shell fallback")
        }
    }
    private fun list(selection: Selection, params: JSONObject): JSONObject = directory(selection).use { dir ->
        val before = Os.fstat(dir.fileDescriptor); val names = mutableListOf<String>()
        Files.newDirectoryStream(File(fdPath(dir)).toPath()).use { entries ->
            for (entry in entries) { if (names.size >= 10_000) throw DeviceFault("DIRECTORY_LIMIT", "directory exceeds the bounded snapshot budget"); names.add(entry.fileName.toString()) }
        }
        names.sort()
        val rows = mutableListOf<JSONObject>(); val evidence = StringBuilder(statVersion(before)); var complete = true
        for (name in names) {
            val s = try { Os.lstat(fdPath(dir) + "/" + name) } catch (_: Exception) { complete = false; evidence.append("|missing:").append(name); continue }
            evidence.append('|').append(name.length).append(':').append(name).append(':').append(statVersion(s)).append(':').append(s.st_mode)
            val type = when { OsConstants.S_ISREG(s.st_mode) -> "file"; OsConstants.S_ISDIR(s.st_mode) -> "directory"; else -> { complete = false; continue } }
            rows.add(JSONObject().put("name", name).put("type", type).put("size", maxOf(0L, s.st_size)).put("mtime", s.st_mtim.tv_sec + s.st_mtim.tv_nsec / 1_000_000_000.0).put("mode", s.st_mode and 4095))
        }
        if (statVersion(before) != statVersion(Os.fstat(dir.fileDescriptor))) throw DeviceFault("SOURCE_CHANGED", "directory changed during the snapshot")
        val revision = DeviceRpc.sha256(evidence.toString().toByteArray(Charsets.UTF_8))
        if (params.has("revision") && params.getString("revision") != revision) throw DeviceFault("SOURCE_CHANGED", "directory pagination revision changed")
        val offset = params.getInt("offset"); val limit = params.getInt("limit")
        JSONObject().put("path", params.getString("path")).put("entries", JSONArray(rows.drop(offset).take(limit)))
            .put("nextOffset", if (offset + limit < rows.size) offset + limit else JSONObject.NULL).put("complete", complete).put("revision", revision)
    }
    private fun regular(selection: Selection, action: (ParcelFileDescriptor, ParcelFileDescriptor, String) -> JSONObject): JSONObject {
        if (selection.parts.isEmpty()) throw DeviceFault("FILE_TYPE_DENIED", "ordinary file path required")
        return directory(selection, selection.parts.dropLast(1)).use { parent ->
            val name = selection.parts.last()
            open(fdPath(parent) + "/" + name, false).use { file -> action(parent, file, name) }
        }
    }
    private fun bytes(file: ParcelFileDescriptor, offset: Long, maxBytes: Int): ByteArray {
        val out = ByteArray(maxBytes); var count = 0
        while (count < out.size) { val read = Os.pread(file.fileDescriptor, out, count, out.size - count, offset + count); if (read <= 0) break; count += read }
        return out.copyOf(count)
    }
    private fun read(selection: Selection, params: JSONObject): JSONObject = regular(selection) { _, file, _ ->
        val before = Os.fstat(file.fileDescriptor); val rev = revision(before)
        if (params.has("revision")) DeviceFileRevision.check(params.getString("revision"), statVersion(before))
        val offset = params.getLong("offset"); if (offset > before.st_size) throw DeviceFault("INVALID_ARGUMENT", "offset exceeds file length")
        val body = bytes(file, offset, minOf(params.getInt("maxBytes").toLong(), before.st_size - offset).toInt())
        if (statVersion(before) != statVersion(Os.fstat(file.fileDescriptor))) throw DeviceFault("SOURCE_CHANGED", "file changed during bounded read")
        JSONObject().put("path", params.getString("path")).put("offset", offset).put("totalBytes", before.st_size).put("bytesBase64", Base64.getEncoder().encodeToString(body))
            .put("sha256", DeviceRpc.sha256(body)).put("revision", rev).put("complete", offset + body.size == before.st_size)
    }
    private fun write(selection: Selection, params: JSONObject): JSONObject = regular(selection) { parent, file, name ->
        val before = Os.fstat(file.fileDescriptor)
        if (before.st_uid != selection.uid || before.st_size !in 0..32768 || before.st_mode and 0xC00 != 0) throw DeviceFault("FILE_EDIT_DENIED", "only bounded app-owned non-privileged text files are editable")
        val previous = bytes(file, 0, before.st_size.toInt())
        DeviceFileRevision.check(params.getString("revision"), statVersion(before))
        try { Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(previous)) }
        catch (_: java.nio.charset.CharacterCodingException) { throw DeviceFault("FILE_EDIT_DENIED", "existing file is not strict UTF-8 text") }
        if (previous.contains(0.toByte()) || previous.contains(13.toByte())) throw DeviceFault("FILE_EDIT_DENIED", "existing file must be UTF-8 LF text")
        if (previous.size.toLong() != before.st_size || revision(before) != params.getString("revision") || statVersion(before) != statVersion(Os.fstat(file.fileDescriptor))) throw DeviceFault("SOURCE_CHANGED", "existing text generation revision differs")
        val body = params.getString("text").toByteArray(Charsets.UTF_8)
        val tempName = ".adh-edit-${UUID.randomUUID()}.tmp"; val temporary = fdPath(parent) + "/" + tempName; val destination = fdPath(parent) + "/" + name
        val fd = Os.open(temporary, OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, before.st_mode and 511)
        var committed = false
        try {
            Os.fchown(fd, before.st_uid, before.st_gid); Os.fchmod(fd, before.st_mode and 511)
            // Preserve the original app-data label; never change SELinux policy/mode.
            val label = Os.getxattr(fdPath(file), "security.selinux")
            Os.setxattr(temporary, "security.selinux", label, 0)
            var sent = 0; while (sent < body.size) { val n = Os.write(fd, body, sent, body.size - sent); if (n <= 0) throw java.io.IOException("short staging write"); sent += n }
            Os.fsync(fd)
            if (statVersion(before) != statVersion(Os.lstat(destination)) || !bytes(file, 0, previous.size).contentEquals(previous)) throw DeviceFault("SOURCE_CHANGED", "file changed before atomic replacement")
            Os.rename(temporary, destination); committed = true; Os.fsync(parent.fileDescriptor)
            val restoredRevision = open(destination, false).use { restored ->
                val actual = Os.fstat(restored.fileDescriptor)
                if (actual.st_size != body.size.toLong() || !bytes(restored, 0, body.size).contentEquals(body)) throw DeviceFault("FILE_WRITE_UNCONFIRMED", "replacement readback differs", true)
                revision(actual)
            }
            JSONObject().put("ok", true).put("path", params.getString("path")).put("revision", restoredRevision).put("sha256", DeviceRpc.sha256(body)).put("bytes", body.size).put("readbackVerified", true)
        } catch (error: Exception) {
            if (committed && error !is DeviceFault) throw DeviceFault("FILE_WRITE_UNCONFIRMED", "replacement committed but durability/readback is unconfirmed", true)
            throw error
        } finally { Os.close(fd); if (!committed) runCatching { Os.remove(temporary) } }
    }
}
