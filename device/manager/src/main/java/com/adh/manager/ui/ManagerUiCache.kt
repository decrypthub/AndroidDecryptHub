package com.adh.manager.ui

import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.ImageBitmap
import com.adh.core.CaCert
import com.adh.manager.data.ModuleStatus
import com.adh.manager.data.RemoteUpdate
import com.adh.manager.ui.scope.AppRow
import org.json.JSONObject

data class HomeOverviewSnapshot(
    val scopeCount: Int? = null,
    val lanListening: Boolean? = null,
    val certCount: Int? = null,
    val pendingCertCount: Int = 0,
)

/**
 * In-memory per-session UI snapshot across bottom tabs so switching tabs never
 * flashes empty placeholders, replays loading skeletons, re-rasterizes icons on
 * the main thread, or shifts layout.
 */
class ManagerUiCache {
    var homeStatus by mutableStateOf(ModuleStatus())
    var homeSummary by mutableStateOf(HomeOverviewSnapshot())
    var remoteUpdate by mutableStateOf<RemoteUpdate?>(null)
    var updateChecked by mutableStateOf(false)

    var scopeRows by mutableStateOf<List<AppRow>>(emptyList())
    var scopeLoadedOnce by mutableStateOf(false)
    var scopeLastCatalogMs by mutableStateOf(0L)
    var scopeCanControl by mutableStateOf(false)
    var scopeCatalogIncomplete by mutableStateOf(false)
    var scopeDaemonUnavailable by mutableStateOf(false)
    var scopeLoadFailed by mutableStateOf(false)
    var scopeFilterOrdinal by mutableIntStateOf(-1)
    val scopeListState = LazyListState()
    val appIcons = mutableStateMapOf<String, ImageBitmap>()

    var connectionState by mutableStateOf<JSONObject?>(null)
    var connectionLoadedOnce by mutableStateOf(false)

    var certs by mutableStateOf<List<CaCert>>(emptyList())
    var certsLoadedOnce by mutableStateOf(false)
    var certsDaemonDown by mutableStateOf(false)
    var certsUnsupported by mutableStateOf(false)
}
