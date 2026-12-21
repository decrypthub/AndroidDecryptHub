package com.adh.manager.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateJsonTest {
    @Test
    fun parsesThePublishedShape() {
        val raw = """
            {"version":"v0.4.0","versionCode":23,"zipUrl":"https://github.com/decrypthub/AndroidDecryptHub/releases/download/v0.4.0/adh-bundle-v0.4.0.zip","changelog":"https://raw.githubusercontent.com/decrypthub/AndroidDecryptHub/v0.4.0/docs/RELEASE_0.4.0.md"}
        """.trimIndent()
        val update = UpdateJson.parse(raw)
        assertEquals("0.4.0", update?.version)
        assertEquals(23, update?.versionCode)
        assertEquals("https://raw.githubusercontent.com/decrypthub/AndroidDecryptHub/v0.4.0/docs/RELEASE_0.4.0.md", update?.changelog)
        assertEquals("https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v0.4.0", update?.browseUrl)
    }

    @Test
    fun fallsBackToChangelogWhenZipUrlIsNotGitHubRelease() {
        val update = RemoteUpdate("3.0.0", 38, "https://example.com/notes", "https://example.com/a.zip")
        assertEquals("https://example.com/notes", update.browseUrl)
    }

    @Test
    fun rejectsAManifestWithoutAVersion() {
        assertNull(UpdateJson.parse("{not-json"))
        assertNull(UpdateJson.parse("""{"version":"","versionCode":1}"""))
        assertNull(UpdateJson.parse("""{"version":"v0.4.0"}"""))
    }

    @Test
    fun newerMeansAHigherVersionCode() {
        val remote = RemoteUpdate("0.4.1", 24, "")
        assertTrue(UpdateJson.isNewer(23, remote))
        assertFalse(UpdateJson.isNewer(24, remote))
        assertFalse(UpdateJson.isNewer(25, remote))
    }

    @Test
    fun fallsBackToMirrorWhenPrimaryFailsOrReturnsInvalidJson() {
        UpdateJson.clearCache()
        val seen = mutableListOf<String>()
        val valid = """{"version":"v3.2.4","versionCode":46,"zipUrl":"https://github.com/decrypthub/AndroidDecryptHub/releases/download/v3.2.4/adh-bundle-v3.2.4.zip","changelog":""}"""
        val first = UpdateJson.fetch(force = true) { url, _ ->
            seen += url
            when (url) {
                UpdateJson.URL -> null
                UpdateJson.MIRROR_URLS[0] -> "<html>captive portal</html>"
                UpdateJson.MIRROR_URLS[1] -> valid
                else -> null
            }
        }
        assertEquals("3.2.4", first?.version)
        assertEquals(46, first?.versionCode)
        assertEquals(
            listOf(UpdateJson.URL, UpdateJson.MIRROR_URLS[0], UpdateJson.MIRROR_URLS[1]),
            seen,
        )

        // Remembers the last working mirror first on subsequent forced checks.
        seen.clear()
        val second = UpdateJson.fetch(force = true) { url, _ ->
            seen += url
            if (url == UpdateJson.MIRROR_URLS[1]) valid else null
        }
        assertEquals("3.2.4", second?.version)
        assertEquals(listOf(UpdateJson.MIRROR_URLS[1]), seen)
    }

    @Test
    fun explicitCustomUrlDoesNotHitDefaultMirrors() {
        UpdateJson.clearCache()
        val seen = mutableListOf<String>()
        val result = UpdateJson.fetch(url = "https://example.invalid/update.json", force = true) { url, _ ->
            seen += url
            null
        }
        assertNull(result)
        assertEquals(listOf("https://example.invalid/update.json"), seen)
    }
}
