package com.adh.manager.data

import org.json.JSONObject
import java.net.HttpURLConnection

/**
 * The published module update manifest. Same URL as `injector/zygisk/module/module.prop` `updateJson`.
 */
data class RemoteUpdate(
    val version: String,
    val versionCode: Int,
    val changelog: String,
    val zipUrl: String = "",
) {
    /** Prefer a human-readable GitHub Release page over a raw Markdown URL when clicking update. */
    val browseUrl: String?
        get() {
            val match = RELEASE_DOWNLOAD_REGEX.matchEntire(zipUrl.trim())
            if (match != null) {
                return "https://github.com/${match.groupValues[1]}/releases/tag/${match.groupValues[2]}"
            }
            val clean = changelog.trim()
            return if (clean.startsWith("http://") || clean.startsWith("https://")) clean else null
        }

    companion object {
        private val RELEASE_DOWNLOAD_REGEX =
            Regex("""^https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/.+$""")
    }
}

object UpdateJson {
    const val URL = "https://raw.githubusercontent.com/decrypthub/AndroidDecryptHub/main/injector/zygisk/update.json"
    private const val CACHE_TTL_MS = 5 * 60 * 1000L

    @Volatile
    private var cachedUrl: String? = null
    @Volatile
    private var cachedAtMs: Long = 0L
    @Volatile
    private var cachedResult: RemoteUpdate? = null

    fun parse(raw: String): RemoteUpdate? {
        val obj = try {
            JSONObject(raw)
        } catch (_: Exception) {
            return null
        }
        val version = obj.optString("version").trim().removePrefix("v")
        val code = obj.optInt("versionCode", -1)
        if (version.isEmpty() || code < 0) return null
        return RemoteUpdate(
            version = version,
            versionCode = code,
            changelog = obj.optString("changelog").trim(),
            zipUrl = obj.optString("zipUrl").trim(),
        )
    }

    /** True when the published manifest is newer than this build. */
    fun isNewer(localVersionCode: Int, remote: RemoteUpdate): Boolean = remote.versionCode > localVersionCode

    fun clearCache() {
        cachedUrl = null
        cachedAtMs = 0L
        cachedResult = null
    }

    fun fetch(url: String = URL, timeoutMs: Int = 8000, force: Boolean = false): RemoteUpdate? {
        val now = System.currentTimeMillis()
        if (!force && cachedUrl == url && cachedResult != null && (now - cachedAtMs) < CACHE_TTL_MS) {
            return cachedResult
        }
        val body = runCatching {
            val conn = java.net.URL(url).openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.instanceFollowRedirects = true
                conn.setRequestProperty("Accept", "application/json")
                conn.setRequestProperty("User-Agent", "ADH-Manager")
                if (conn.responseCode != HttpURLConnection.HTTP_OK) return@runCatching null
                conn.inputStream.bufferedReader().use { it.readText() }
            } finally {
                conn.disconnect()
            }
        }.getOrNull() ?: return null
        val parsed = parse(body) ?: return null
        cachedUrl = url
        cachedAtMs = now
        cachedResult = parsed
        return parsed
    }
}
