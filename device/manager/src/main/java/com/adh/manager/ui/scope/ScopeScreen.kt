package com.adh.manager.ui.scope

import android.os.SystemClock
import android.util.Log
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CheckCircleOutline
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DoNotDisturbOn
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.adh.core.PackageControl
import com.adh.manager.R
import com.adh.manager.data.ScopeRepository
import com.adh.manager.ui.ManagerUiCache
import com.adh.manager.ui.components.AdhCard
import com.adh.manager.ui.components.AdhEmptyState
import com.adh.manager.ui.components.AdhMonoTag
import com.adh.manager.ui.components.AdhSkeletonBox
import com.adh.manager.ui.theme.AdhThemeTokens
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class AppRow(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
)

private enum class AppListFilter {
    Enabled,
    Personal,
    System,
}

private const val CATALOG_TTL_MS = 15_000L

@Composable
fun ScopeScreen(
    repository: ScopeRepository,
    draft: ScopeDraft,
    onPersist: () -> Unit,
    uiCache: ManagerUiCache = remember { ManagerUiCache() },
) {
    val context = LocalContext.current
    val ext = AdhThemeTokens.colors
    val snackbar = remember { SnackbarHostState() }
    val coroutineScope = rememberCoroutineScope()
    val saveFailedMessage = stringResource(R.string.scope_save_failed)
    val controlDeniedMessage = stringResource(R.string.app_control_denied)

    var query by remember { mutableStateOf("") }
    var searching by remember { mutableStateOf(false) }
    val listFilter = when (uiCache.scopeFilterOrdinal) {
        AppListFilter.Enabled.ordinal -> AppListFilter.Enabled
        AppListFilter.Personal.ordinal -> AppListFilter.Personal
        AppListFilter.System.ordinal -> AppListFilter.System
        else -> if (uiCache.scopeLoadedOnce && draft.selected.isEmpty()) AppListFilter.Personal else AppListFilter.Enabled
    }
    fun selectFilter(filter: AppListFilter) {
        uiCache.scopeFilterOrdinal = filter.ordinal
    }

    val searchFocus = remember { FocusRequester() }
    val keyboard = LocalSoftwareKeyboardController.current
    val rows = uiCache.scopeRows
    var loading by remember { mutableStateOf(!uiCache.scopeLoadedOnce) }
    val loadFailed = uiCache.scopeLoadFailed
    val catalogIncomplete = uiCache.scopeCatalogIncomplete
    val daemonUnavailable = uiCache.scopeDaemonUnavailable
    val canControlPackages = uiCache.scopeCanControl
    var refreshVersion by remember { mutableIntStateOf(0) }
    var forceReloadVersion by remember { mutableIntStateOf(0) }
    var handledForceReload by remember { mutableIntStateOf(0) }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshVersion++ }
    // A background load may update the catalogue, never a dirty draft's CAS baseline.
    LaunchedEffect(draft.persistFailed) {
        if (draft.persistFailed) snackbar.showSnackbar(saveFailedMessage)
    }

    LaunchedEffect(repository, refreshVersion, forceReloadVersion) {
        if (refreshVersion == 0 && forceReloadVersion == 0) return@LaunchedEffect
        val forced = forceReloadVersion != handledForceReload
        handledForceReload = forceReloadVersion
        if (!uiCache.scopeLoadedOnce) loading = true
        val status = withContext(Dispatchers.IO) { repository.moduleStatus() }
        if (status.daemonAvailable == false) {
            uiCache.scopeDaemonUnavailable = true
            uiCache.scopeCanControl = false
            uiCache.scopeLoadFailed = false
            uiCache.scopeLoadedOnce = true
            loading = false
            return@LaunchedEffect
        }
        uiCache.scopeDaemonUnavailable = false
        uiCache.scopeCanControl = withContext(Dispatchers.IO) { repository.supportsPackageControl() }
        val beforeSelection = draft.selected
        val wasDirty = draft.dirty
        val loaded = try {
            withContext(Dispatchers.IO) { repository.load() }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Log.e(TAG, "scope read failed", t)
            if (!uiCache.scopeLoadedOnce) {
                uiCache.scopeLoadFailed = true
            }
            loading = false
            return@LaunchedEffect
        }
        uiCache.scopeLoadFailed = false
        if (!wasDirty && !draft.dirty && draft.selected == beforeSelection) {
            draft.selected = loaded.packages
        }
        if (uiCache.scopeFilterOrdinal < 0) {
            uiCache.scopeFilterOrdinal = if (draft.selected.isEmpty()) {
                AppListFilter.Personal.ordinal
            } else {
                AppListFilter.Enabled.ordinal
            }
        }

        val now = SystemClock.elapsedRealtime()
        val hasFreshCatalog = uiCache.scopeLoadedOnce &&
            !uiCache.scopeCatalogIncomplete &&
            uiCache.scopeRows.isNotEmpty() &&
            (now - uiCache.scopeLastCatalogMs) < CATALOG_TTL_MS
        if (!forced && hasFreshCatalog) {
            loading = false
            return@LaunchedEffect
        }

        val catalog = try {
            withContext(Dispatchers.IO) { repository.listApplications() }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Log.e(TAG, "installed application catalog failed", t)
            emptyList()
        }

        // Keep previously loaded full catalog if a transient refresh returns empty.
        if (catalog.isEmpty() && uiCache.scopeRows.isNotEmpty() && !uiCache.scopeCatalogIncomplete) {
            loading = false
            return@LaunchedEffect
        }

        uiCache.scopeCatalogIncomplete = catalog.isEmpty()
        if (catalog.isNotEmpty()) {
            uiCache.scopeLastCatalogMs = now
        }

        val merged = LinkedHashMap<String, AppRow>()
        for (app in catalog) {
            merged[app.packageName] = AppRow(
                packageName = app.packageName,
                label = app.label,
                isSystem = app.system,
            )
        }
        for (pkg in loaded.packages) {
            if (merged.containsKey(pkg)) continue
            merged[pkg] = AppRow(
                packageName = pkg,
                label = pkg,
                isSystem = false,
            )
        }
        val nextRows = merged.values.sortedWith(
            compareByDescending<AppRow> { loaded.packages.contains(it.packageName) }
                .thenBy { it.label.lowercase() },
        )
        if (nextRows != uiCache.scopeRows) {
            uiCache.scopeRows = nextRows
        }
        uiCache.scopeLoadedOnce = true
        loading = false
    }

    val selected = draft.selected
    val enabledCount = remember(rows, selected) {
        rows.count { selected.contains(it.packageName) }
    }
    val personalCount = remember(rows) {
        rows.count { !it.isSystem }
    }
    val systemCount = remember(rows) {
        rows.count { it.isSystem }
    }
    val filtered = remember(rows, query, listFilter, selected) {
        val normalized = query.trim().lowercase()
        rows.filter { row ->
            val enabled = selected.contains(row.packageName)
            val inTab = when (listFilter) {
                AppListFilter.Enabled -> enabled
                AppListFilter.Personal -> !row.isSystem
                AppListFilter.System -> row.isSystem
            }
            inTab && (normalized.isEmpty() ||
                row.label.lowercase().contains(normalized) ||
                row.packageName.lowercase().contains(normalized))
        }
    }

    fun closeSearch() {
        searching = false
        query = ""
        keyboard?.hide()
    }

    fun controlApp(row: AppRow, restart: Boolean) {
        coroutineScope.launch {
            val result = withContext(Dispatchers.IO) {
                repository.controlPackage(row.packageName, restart)
            }
            val message = when (result) {
                PackageControl.RESULT_OK ->
                    if (restart) context.getString(R.string.app_restarted, row.label)
                    else context.getString(R.string.app_stopped, row.label)
                PackageControl.RESULT_NO_LAUNCHER ->
                    context.getString(R.string.app_no_launcher, row.label)
                PackageControl.RESULT_DENIED -> controlDeniedMessage
                else -> context.getString(R.string.app_control_failed, row.label)
            }
            snackbar.showSnackbar(message)
        }
    }

    LaunchedEffect(searching) {
        if (searching) {
            searchFocus.requestFocus()
            keyboard?.show()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Fixed-height 64dp top bar matching HomeScreen and peer tabs with zero SubcomposeLayout jitter.
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .windowInsetsPadding(WindowInsets.statusBars),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(64.dp)
                        .padding(start = if (searching) 4.dp else 16.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (searching) {
                        IconButton(onClick = { closeSearch() }) {
                            Icon(
                                Icons.AutoMirrored.Rounded.ArrowBack,
                                contentDescription = stringResource(R.string.back),
                            )
                        }
                        BasicTextField(
                            value = query,
                            onValueChange = { query = it },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.titleMedium.copy(
                                color = MaterialTheme.colorScheme.onSurface,
                                fontWeight = FontWeight.Normal,
                            ),
                            cursorBrush = SolidColor(ext.signalGreen),
                            modifier = Modifier
                                .weight(1f)
                                .focusRequester(searchFocus),
                            decorationBox = { inner ->
                                Box(contentAlignment = Alignment.CenterStart) {
                                    if (query.isEmpty()) {
                                        Text(
                                            text = stringResource(R.string.search_apps),
                                            style = MaterialTheme.typography.bodyLarge,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    inner()
                                }
                            },
                        )
                        if (query.isNotEmpty()) {
                            IconButton(onClick = { query = "" }) {
                                Icon(
                                    Icons.Rounded.Close,
                                    contentDescription = stringResource(R.string.clear_search),
                                )
                            }
                        }
                    } else {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(
                                text = stringResource(R.string.apps_title),
                                style = MaterialTheme.typography.titleLarge,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            AdhMonoTag(
                                text = draft.selected.size.toString(),
                                containerColor = if (draft.selected.isNotEmpty()) ext.signalGreenSoft
                                else MaterialTheme.colorScheme.surfaceContainer,
                                contentColor = if (draft.selected.isNotEmpty()) ext.signalGreenText
                                else MaterialTheme.colorScheme.onSurfaceVariant,
                                borderColor = if (draft.selected.isNotEmpty()) ext.signalGreen.copy(alpha = 0.25f)
                                else ext.hairline,
                            )
                        }
                        IconButton(onClick = { searching = true }) {
                            Icon(
                                Icons.Rounded.Search,
                                contentDescription = stringResource(R.string.search_apps),
                                tint = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = ext.hairline)
            }

            ScopeFilterBar(
                selected = listFilter,
                enabledCount = if (loading) null else enabledCount,
                personalCount = if (loading) null else personalCount,
                systemCount = if (loading) null else systemCount,
                onSelect = ::selectFilter,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            )

            if (draft.dirty && draft.persistFailed) {
                DraftConflictBanner(
                    onDiscardReload = {
                        repository.discardDraft()
                        draft.dirty = false
                        draft.persistFailed = false
                        forceReloadVersion++
                    },
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 10.dp),
                )
            }

            when {
                loading -> ScopeLoadingSkeleton()
                daemonUnavailable -> AdhEmptyState(
                    icon = Icons.Rounded.ErrorOutline,
                    title = stringResource(R.string.status_daemon_unavailable),
                    body = stringResource(R.string.status_daemon_unavailable_detail),
                    isError = true,
                )
                loadFailed -> AdhEmptyState(
                    icon = Icons.Rounded.ErrorOutline,
                    title = stringResource(R.string.apps_load_failed),
                    body = stringResource(R.string.apps_load_failed_detail),
                    isError = true,
                )
                filtered.isEmpty() -> {
                    val enabledEmpty = listFilter == AppListFilter.Enabled && query.isBlank()
                    val catalogEmpty = catalogIncomplete && query.isBlank() && listFilter != AppListFilter.Enabled
                    AdhEmptyState(
                        icon = Icons.Rounded.Apps,
                        title = stringResource(
                            when {
                                catalogEmpty -> R.string.apps_catalog_empty
                                enabledEmpty -> R.string.apps_enabled_empty
                                else -> R.string.apps_empty
                            },
                        ),
                        body = if (enabledEmpty) "" else stringResource(
                            if (catalogEmpty) R.string.apps_catalog_empty_detail
                            else R.string.apps_empty_detail,
                        ),
                        actionLabel = if (enabledEmpty) stringResource(R.string.scope_browse_all) else null,
                        onAction = if (enabledEmpty) ({ selectFilter(AppListFilter.Personal) }) else null,
                    )
                }
                else -> Column(modifier = Modifier.weight(1f)) {
                    if (catalogIncomplete) {
                        Text(
                            text = stringResource(R.string.apps_catalog_unavailable),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(start = 18.dp, end = 18.dp, bottom = 8.dp),
                        )
                    }
                    LazyColumn(
                        state = uiCache.scopeListState,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 2.dp, bottom = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(filtered, key = { it.packageName }) { row ->
                            val cachedIcon = uiCache.appIcons[row.packageName]
                            AppRowItem(
                                row = row,
                                checked = draft.selected.contains(row.packageName),
                                showSystemBadge = row.isSystem && listFilter == AppListFilter.Enabled,
                                cachedBitmap = cachedIcon,
                                onToggleInjection = { enabled ->
                                    draft.selected = if (enabled) draft.selected + row.packageName
                                    else draft.selected - row.packageName
                                    onPersist()
                                },
                                canControl = canControlPackages,
                                onForceStop = { controlApp(row, restart = false) },
                                onRestart = { controlApp(row, restart = true) },
                                loadIconBitmap = { pkg ->
                                    uiCache.appIcons[pkg] ?: withContext(Dispatchers.IO) {
                                        val drawable = runCatching {
                                            context.packageManager.getApplicationIcon(pkg)
                                        }.getOrNull()
                                        val bmp = runCatching {
                                            drawable?.toBitmap(width = 96, height = 96)?.asImageBitmap()
                                        }.getOrNull() ?: repository.applicationIcon(pkg)?.let { bytes ->
                                            android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                                                ?.asImageBitmap()
                                        }
                                        bmp
                                    }?.also { bmp ->
                                        uiCache.appIcons[pkg] = bmp
                                    }
                                },
                            )
                        }
                    }
                }
            }
        }

        SnackbarHost(
            hostState = snackbar,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = 8.dp),
        )
    }
}

private const val TAG = "AdhScopeScreen"

@Composable
private fun DraftConflictBanner(
    onDiscardReload: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = AdhThemeTokens.colors
    AdhCard(
        modifier = modifier,
        containerColor = ext.dangerSoft,
        borderColor = ext.danger.copy(alpha = 0.28f),
        shape = RoundedCornerShape(12.dp),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.scope_save_failed),
                style = MaterialTheme.typography.bodySmall,
                color = ext.dangerText,
            )
            TextButton(
                onClick = onDiscardReload,
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
            ) {
                Text(
                    text = stringResource(R.string.scope_discard_reload),
                    style = MaterialTheme.typography.labelLarge,
                    color = ext.dangerText,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@Composable
private fun ScopeFilterBar(
    selected: AppListFilter,
    enabledCount: Int?,
    personalCount: Int?,
    systemCount: Int?,
    onSelect: (AppListFilter) -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = AdhThemeTokens.colors
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainer,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, ext.hairline),
        modifier = modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            ScopeFilterSegment(
                text = stringResource(R.string.scope_filter_enabled),
                count = enabledCount,
                selected = selected == AppListFilter.Enabled,
                onClick = { onSelect(AppListFilter.Enabled) },
                modifier = Modifier.weight(1f),
            )
            ScopeFilterSegment(
                text = stringResource(R.string.scope_filter_personal),
                count = personalCount,
                selected = selected == AppListFilter.Personal,
                onClick = { onSelect(AppListFilter.Personal) },
                modifier = Modifier.weight(1f),
            )
            ScopeFilterSegment(
                text = stringResource(R.string.scope_filter_system),
                count = systemCount,
                selected = selected == AppListFilter.System,
                onClick = { onSelect(AppListFilter.System) },
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun ScopeFilterSegment(
    text: String,
    count: Int?,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val contentColor = if (selected) MaterialTheme.colorScheme.onPrimary
    else MaterialTheme.colorScheme.onSurfaceVariant
    Row(
        modifier = modifier
            .height(36.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(if (selected) MaterialTheme.colorScheme.primary else Color.Transparent)
            .clickable(onClick = onClick),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = contentColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        if (count != null) {
            Text(
                text = count.toString(),
                style = AdhThemeTokens.monoSmall,
                color = contentColor.copy(alpha = if (selected) 0.78f else 0.7f),
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun ScopeLoadingSkeleton() {
    val ext = AdhThemeTokens.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        repeat(6) {
            Surface(
                color = ext.cardSurface,
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    AdhSkeletonBox(
                        modifier = Modifier.size(40.dp),
                        height = 40.dp,
                        cornerRadius = 10.dp,
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        AdhSkeletonBox(modifier = Modifier.fillMaxWidth(0.45f), height = 14.dp)
                        AdhSkeletonBox(modifier = Modifier.fillMaxWidth(0.72f), height = 11.dp)
                    }
                    AdhSkeletonBox(modifier = Modifier.width(20.dp), height = 20.dp, cornerRadius = 6.dp)
                }
            }
        }
    }
}

@Composable
private fun AppRowItem(
    row: AppRow,
    checked: Boolean,
    showSystemBadge: Boolean,
    cachedBitmap: ImageBitmap?,
    onToggleInjection: (Boolean) -> Unit,
    canControl: Boolean,
    onForceStop: () -> Unit,
    onRestart: () -> Unit,
    loadIconBitmap: suspend (String) -> ImageBitmap?,
) {
    val ext = AdhThemeTokens.colors
    var bitmap by remember(row.packageName) { mutableStateOf(cachedBitmap) }
    var menuOpen by remember { mutableStateOf(false) }
    LaunchedEffect(row.packageName) {
        if (bitmap == null) {
            bitmap = loadIconBitmap(row.packageName)
        }
    }

    val containerColor = if (checked) {
        if (ext.isDark) Color(0xFF111E1A) else Color(0xFFF3FBF8)
    } else {
        ext.cardSurface
    }
    val borderColor = if (checked) {
        ext.signalGreen.copy(alpha = if (ext.isDark) 0.48f else 0.44f)
    } else {
        ext.hairline
    }

    Surface(
        color = containerColor,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, borderColor),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable { menuOpen = true },
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 12.dp, end = 4.dp, top = 11.dp, bottom = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val currentBitmap = bitmap ?: cachedBitmap
            if (currentBitmap != null) {
                Image(
                    bitmap = currentBitmap,
                    contentDescription = null,
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .border(1.dp, ext.hairline, RoundedCornerShape(10.dp)),
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainer)
                        .border(1.dp, ext.hairline, RoundedCornerShape(10.dp)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        Icons.Rounded.Apps,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = row.label,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (showSystemBadge) {
                        AdhMonoTag(
                            text = stringResource(R.string.scope_system_badge),
                            containerColor = MaterialTheme.colorScheme.surfaceContainer,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            borderColor = ext.hairline,
                        )
                    }
                }
                Text(
                    text = row.packageName,
                    style = AdhThemeTokens.monoSmall.copy(fontWeight = FontWeight.Normal),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (checked) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = stringResource(R.string.scope_status_on),
                    tint = ext.signalGreen,
                    modifier = Modifier.size(18.dp),
                )
            }

            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(
                        Icons.Rounded.MoreVert,
                        contentDescription = stringResource(R.string.app_actions),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                }
                DropdownMenu(
                    expanded = menuOpen,
                    onDismissRequest = { menuOpen = false },
                    shape = RoundedCornerShape(12.dp),
                    containerColor = ext.cardSurface,
                    border = BorderStroke(1.dp, ext.hairline),
                    shadowElevation = 2.dp,
                ) {
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = stringResource(
                                    if (checked) R.string.scope_action_disable
                                    else R.string.scope_action_enable,
                                ),
                                color = if (checked) ext.dangerText else ext.signalGreenText,
                                fontWeight = FontWeight.Medium,
                            )
                        },
                        onClick = {
                            menuOpen = false
                            onToggleInjection(!checked)
                        },
                        leadingIcon = {
                            Icon(
                                imageVector = if (checked) Icons.Rounded.DoNotDisturbOn
                                else Icons.Rounded.CheckCircleOutline,
                                contentDescription = null,
                                tint = if (checked) ext.dangerText else ext.signalGreenText,
                            )
                        },
                    )
                    if (canControl) {
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 2.dp),
                            thickness = 1.dp,
                            color = ext.hairline,
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.app_restart)) },
                            onClick = {
                                menuOpen = false
                                onRestart()
                            },
                            leadingIcon = { Icon(Icons.Rounded.RestartAlt, contentDescription = null) },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.app_force_stop)) },
                            onClick = {
                                menuOpen = false
                                onForceStop()
                            },
                            leadingIcon = { Icon(Icons.Rounded.Stop, contentDescription = null) },
                        )
                    }
                }
            }
        }
    }
}
