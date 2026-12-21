package com.adh.manager.ui.home

import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.outlined.Android
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.SystemUpdate
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.rounded.BrightnessAuto
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.adh.manager.AppLocale
import com.adh.manager.BuildConfig
import com.adh.manager.R
import com.adh.manager.data.AppLocaleChoice
import com.adh.manager.data.AppThemeChoice
import com.adh.manager.data.ModuleStatus
import com.adh.manager.data.RemoteUpdate
import com.adh.manager.data.ScopeRepository
import com.adh.manager.data.UpdateJson
import com.adh.manager.ui.HomeOverviewSnapshot
import com.adh.manager.ui.ManagerUiCache
import com.adh.manager.ui.Routes
import com.adh.manager.ui.components.AdhCard
import com.adh.manager.ui.theme.AdhThemeTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
fun HomeScreen(
    repository: ScopeRepository,
    themeChoice: AppThemeChoice = AppThemeChoice.SYSTEM,
    onThemeChange: (AppThemeChoice) -> Unit = {},
    onNavigateTab: (String) -> Unit = {},
    uiCache: ManagerUiCache = remember { ManagerUiCache() },
) {
    val status = uiCache.homeStatus
    val summary = uiCache.homeSummary
    val remoteUpdate = uiCache.remoteUpdate
    val updateChecked = uiCache.updateChecked
    var refreshVersion by remember { mutableIntStateOf(0) }
    var manualRefreshVersion by remember { mutableIntStateOf(0) }
    var handledManualRefresh by remember { mutableIntStateOf(0) }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshVersion++ }

    LaunchedEffect(repository, refreshVersion) {
        if (refreshVersion == 0) return@LaunchedEffect
        val loadedStatus = withContext(Dispatchers.IO) { repository.moduleStatus() }
        uiCache.homeStatus = loadedStatus
        uiCache.homeSummary = if (loadedStatus.daemonAvailable == true) {
            withContext(Dispatchers.IO) {
                val scopeCount = runCatching { repository.load().packages.size }.getOrNull()
                val lanListening = runCatching {
                    repository.connectionState()?.let { raw ->
                        JSONObject(raw).optJSONObject("lan")?.optBoolean("listening")
                    }
                }.getOrNull()
                val certs = runCatching {
                    if (repository.supportsCaCerts()) repository.listCaCerts() else null
                }.getOrNull()
                HomeOverviewSnapshot(
                    scopeCount = scopeCount,
                    lanListening = lanListening,
                    certCount = certs?.size,
                    pendingCertCount = certs?.count { !it.active } ?: 0,
                )
            }
        } else {
            HomeOverviewSnapshot()
        }
    }

    LaunchedEffect(refreshVersion, manualRefreshVersion) {
        if (refreshVersion == 0 && manualRefreshVersion == 0) return@LaunchedEffect
        val force = manualRefreshVersion != handledManualRefresh
        handledManualRefresh = manualRefreshVersion
        if (force || !uiCache.updateChecked) {
            if (force) uiCache.updateChecked = false
            uiCache.remoteUpdate = withContext(Dispatchers.IO) { UpdateJson.fetch(force = force) }
            uiCache.updateChecked = true
        }
    }

    val unknown = stringResource(R.string.unknown)
    val published = remoteUpdate
    val hasNewerUpdate = updateChecked && published != null &&
        UpdateJson.isNewer(BuildConfig.VERSION_CODE, published)
    val isUpToDate = updateChecked && published != null && !hasNewerUpdate
    val updateLabel = when {
        !updateChecked -> stringResource(R.string.update_checking)
        published == null -> stringResource(R.string.update_failed)
        hasNewerUpdate -> published!!.version
        else -> stringResource(R.string.update_current_short)
    }
    val updateLink = if (hasNewerUpdate) published?.browseUrl else null
    val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: unknown
    val versionDisplay = formatVersionPair(status.version, BuildConfig.VERSION_NAME)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        HomeTopBar(
            themeChoice = themeChoice,
            onThemeChange = onThemeChange,
            refreshTick = manualRefreshVersion,
            onRefresh = {
                manualRefreshVersion++
                refreshVersion++
            },
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            UnifiedHeroCard(
                status = status,
                summary = summary,
                onOpenScope = { onNavigateTab(Routes.SCOPE) },
                onOpenConnections = { onNavigateTab(Routes.CONNECTIONS) },
                onOpenCerts = { onNavigateTab(Routes.CERTS) },
            )

            EnvironmentSpecCard(
                rows = listOf(
                    SpecRow(
                        icon = Icons.Outlined.Layers,
                        label = stringResource(R.string.fact_version),
                        value = versionDisplay,
                        isMono = true,
                    ),
                    SpecRow(
                        icon = Icons.Outlined.Smartphone,
                        label = stringResource(R.string.fact_device),
                        value = "${Build.MODEL} · $abi",
                        isMono = true,
                    ),
                    SpecRow(
                        icon = Icons.Outlined.Android,
                        label = stringResource(R.string.fact_system),
                        value = stringResource(
                            R.string.system_line,
                            Build.VERSION.RELEASE,
                            Build.VERSION.SDK_INT,
                        ),
                        isMono = false,
                    ),
                    SpecRow(
                        icon = Icons.Outlined.SystemUpdate,
                        label = stringResource(R.string.fact_update),
                        value = updateLabel,
                        isMono = hasNewerUpdate,
                        link = updateLink,
                        isUpToDate = isUpToDate,
                        onClick = if (updateChecked && published == null) {
                            { manualRefreshVersion++ }
                        } else {
                            null
                        },
                    ),
                ),
            )
        }
    }
}

private fun formatVersionPair(moduleVersion: String?, appVersion: String): String {
    val cleanApp = appVersion.removePrefix("v").trim()
    val cleanModule = moduleVersion?.removePrefix("v")?.trim().orEmpty()
    if (cleanModule.isEmpty() || cleanModule == cleanApp) {
        return "v$cleanApp"
    }
    return "v$cleanModule / v$cleanApp"
}

@Composable
private fun HomeTopBar(
    themeChoice: AppThemeChoice,
    onThemeChange: (AppThemeChoice) -> Unit,
    refreshTick: Int,
    onRefresh: () -> Unit,
) {
    val ext = AdhThemeTokens.colors
    var themeMenuOpen by remember { mutableStateOf(false) }
    val spin by animateFloatAsState(
        targetValue = refreshTick * 360f,
        animationSpec = tween(durationMillis = 520, easing = FastOutSlowInEasing),
        label = "refreshSpin",
    )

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
                .padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f),
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_raven_mark),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.size(width = 30.dp, height = 27.dp),
                )
                Text(
                    text = "ADH",
                    style = MaterialTheme.typography.titleMedium.copy(
                        letterSpacing = 0.8.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }

            Box {
                val themeIcon = when (themeChoice) {
                    AppThemeChoice.SYSTEM -> Icons.Rounded.BrightnessAuto
                    AppThemeChoice.LIGHT -> Icons.Rounded.LightMode
                    AppThemeChoice.DARK -> Icons.Rounded.DarkMode
                }
                TopActionButton(
                    onClick = { themeMenuOpen = true },
                    contentDescription = stringResource(R.string.theme_switch),
                ) {
                    Icon(
                        imageVector = themeIcon,
                        contentDescription = stringResource(R.string.theme_switch),
                        tint = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.size(18.dp),
                    )
                }
                DropdownMenu(
                    expanded = themeMenuOpen,
                    onDismissRequest = { themeMenuOpen = false },
                    shape = RoundedCornerShape(12.dp),
                    containerColor = ext.cardSurface,
                    border = BorderStroke(1.dp, ext.hairline),
                    shadowElevation = 2.dp,
                ) {
                    ThemeOptionItem(
                        label = stringResource(R.string.theme_auto),
                        icon = Icons.Rounded.BrightnessAuto,
                        selected = themeChoice == AppThemeChoice.SYSTEM,
                        onClick = {
                            themeMenuOpen = false
                            onThemeChange(AppThemeChoice.SYSTEM)
                        },
                    )
                    ThemeOptionItem(
                        label = stringResource(R.string.theme_light),
                        icon = Icons.Rounded.LightMode,
                        selected = themeChoice == AppThemeChoice.LIGHT,
                        onClick = {
                            themeMenuOpen = false
                            onThemeChange(AppThemeChoice.LIGHT)
                        },
                    )
                    ThemeOptionItem(
                        label = stringResource(R.string.theme_dark),
                        icon = Icons.Rounded.DarkMode,
                        selected = themeChoice == AppThemeChoice.DARK,
                        onClick = {
                            themeMenuOpen = false
                            onThemeChange(AppThemeChoice.DARK)
                        },
                    )
                }
            }

            LanguageToggle()

            TopActionButton(
                onClick = onRefresh,
                contentDescription = stringResource(R.string.refresh_status),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Refresh,
                    contentDescription = stringResource(R.string.refresh_status),
                    tint = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .size(18.dp)
                        .rotate(spin),
                )
            }
        }
        HorizontalDivider(thickness = 1.dp, color = ext.hairline)
    }
}

@Composable
private fun TopActionButton(
    onClick: () -> Unit,
    contentDescription: String,
    content: @Composable () -> Unit,
) {
    val ext = AdhThemeTokens.colors
    Box(
        modifier = Modifier
            .size(34.dp)
            .clip(RoundedCornerShape(9.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .border(1.dp, ext.hairline, RoundedCornerShape(9.dp))
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        content()
    }
}

@Composable
private fun ThemeOptionItem(
    label: String,
    icon: ImageVector,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val ext = AdhThemeTokens.colors
    DropdownMenuItem(
        text = {
            Text(
                text = label,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            )
        },
        leadingIcon = {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
        },
        trailingIcon = if (selected) {
            {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    tint = ext.signalGreenText,
                    modifier = Modifier.size(16.dp),
                )
            }
        } else {
            null
        },
        onClick = onClick,
    )
}

@Composable
private fun LanguageToggle(modifier: Modifier = Modifier) {
    val ext = AdhThemeTokens.colors
    val selected = AppLocale.selectedTag()
    Row(
        modifier = modifier
            .height(34.dp)
            .clip(RoundedCornerShape(9.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .border(1.dp, ext.hairline, RoundedCornerShape(9.dp))
            .padding(3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        LanguageChip(
            tag = AppLocaleChoice.ZH,
            label = "中",
            selected = selected == AppLocaleChoice.ZH,
        )
        LanguageChip(
            tag = AppLocaleChoice.EN,
            label = "EN",
            selected = selected == AppLocaleChoice.EN,
        )
    }
}

@Composable
private fun LanguageChip(
    tag: String,
    label: String,
    selected: Boolean,
) {
    Box(
        modifier = Modifier
            .fillMaxHeight()
            .width(34.dp)
            .clip(RoundedCornerShape(6.dp))
            .background(if (selected) MaterialTheme.colorScheme.primary else Color.Transparent)
            .clickable { AppLocale.apply(tag) },
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = if (selected) MaterialTheme.colorScheme.onPrimary
            else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun UnifiedHeroCard(
    status: ModuleStatus,
    summary: HomeOverviewSnapshot,
    onOpenScope: () -> Unit,
    onOpenConnections: () -> Unit,
    onOpenCerts: () -> Unit,
) {
    val ext = AdhThemeTokens.colors
    val checking = status.daemonAvailable == null
    val daemonUnavailable = status.daemonAvailable == false
    val active = status.daemonAvailable == true && status.installed && status.loaderActive
    val loaderInactive = status.daemonAvailable == true && status.installed && !status.loaderActive

    val signalColor = when {
        checking -> ext.consoleMuted
        active -> ext.signalGreen
        loaderInactive -> ext.warning
        else -> ext.danger
    }
    val title = stringResource(
        when {
            checking -> R.string.status_title_checking
            active -> R.string.status_title_running
            else -> R.string.status_title_abnormal
        },
    )
    val errorDetail = when {
        checking -> stringResource(R.string.status_detail_checking)
        daemonUnavailable -> stringResource(R.string.status_daemon_unavailable)
        active -> null
        status.installed -> stringResource(R.string.status_detail_loader_inactive)
        else -> stringResource(R.string.status_detail_not_installed)
    }

    val pulseAlpha = if (active || checking) {
        val transition = rememberInfiniteTransition(label = "heroDotPulse")
        val anim by transition.animateFloat(
            initialValue = 1f,
            targetValue = 0.32f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1500, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "heroDotAlpha",
        )
        anim
    } else {
        1f
    }

    Surface(
        color = ext.consoleSurface,
        shape = RoundedCornerShape(20.dp),
        border = BorderStroke(1.dp, ext.consoleBorder),
        shadowElevation = 0.dp,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            // Upper hero: status signal + raven silhouette
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 24.dp),
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_raven_mark),
                    contentDescription = null,
                    tint = ext.consoleInk.copy(alpha = 0.08f),
                    modifier = Modifier
                        .size(width = 84.dp, height = 75.dp)
                        .align(Alignment.CenterEnd),
                )
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(end = 72.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .alpha(pulseAlpha)
                                .clip(CircleShape)
                                .background(signalColor),
                        )
                        Text(
                            text = title,
                            style = MaterialTheme.typography.headlineSmall,
                            color = ext.consoleInk,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    if (errorDetail != null) {
                        Text(
                            text = errorDetail,
                            style = MaterialTheme.typography.bodyMedium,
                            color = ext.consoleMuted,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(start = 19.dp),
                        )
                    } else {
                        Row(
                            modifier = Modifier.padding(start = 19.dp),
                            horizontalArrangement = Arrangement.spacedBy(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            MiniStatusDot(
                                label = stringResource(R.string.home_metric_daemon),
                                color = ext.signalGreen,
                            )
                            MiniStatusDot(
                                label = stringResource(R.string.home_metric_loader),
                                color = ext.signalGreen,
                            )
                        }
                    }
                }
            }

            HorizontalDivider(thickness = 1.dp, color = ext.consoleBorder)

            // Lower integrated quick-tiles: icon-first, minimal text
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(ext.consoleHeader)
                    .height(IntrinsicSize.Min),
            ) {
                HeroQuickSlot(
                    icon = Icons.Outlined.Apps,
                    label = stringResource(R.string.tab_apps),
                    accentColor = if ((summary.scopeCount ?: 0) > 0) Color(0xFF34D399) else ext.consoleMuted,
                    onClick = onOpenScope,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = summary.scopeCount?.toString() ?: "—",
                        style = AdhThemeTokens.monoMetric.copy(fontSize = 19.sp),
                        color = ext.consoleInk,
                    )
                }

                Box(
                    modifier = Modifier
                        .width(1.dp)
                        .fillMaxHeight()
                        .background(ext.consoleBorder),
                )

                val lanOn = summary.lanListening == true
                HeroQuickSlot(
                    icon = Icons.Outlined.Link,
                    label = stringResource(R.string.home_card_lan),
                    accentColor = if (lanOn) Color(0xFF34D399) else ext.consoleMuted,
                    onClick = onOpenConnections,
                    modifier = Modifier.weight(1f),
                ) {
                    Box(
                        modifier = Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(
                                when (summary.lanListening) {
                                    true -> ext.signalGreen
                                    false -> Color(0xFF4B4B56)
                                    null -> Color(0xFF32323A)
                                },
                            ),
                    )
                }

                Box(
                    modifier = Modifier
                        .width(1.dp)
                        .fillMaxHeight()
                        .background(ext.consoleBorder),
                )

                HeroQuickSlot(
                    icon = Icons.Outlined.VerifiedUser,
                    label = stringResource(R.string.tab_certs),
                    accentColor = when {
                        summary.pendingCertCount > 0 -> Color(0xFFFCD34D)
                        (summary.certCount ?: 0) > 0 -> Color(0xFF34D399)
                        else -> ext.consoleMuted
                    },
                    badgeColor = if (summary.pendingCertCount > 0) ext.warning else null,
                    onClick = onOpenCerts,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = summary.certCount?.toString() ?: "—",
                        style = AdhThemeTokens.monoMetric.copy(fontSize = 19.sp),
                        color = ext.consoleInk,
                    )
                }
            }
        }
    }
}

@Composable
private fun MiniStatusDot(
    label: String,
    color: Color,
) {
    val ext = AdhThemeTokens.colors
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Box(
            modifier = Modifier
                .size(5.dp)
                .clip(CircleShape)
                .background(color),
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = ext.consoleMuted,
        )
    }
}

@Composable
private fun HeroQuickSlot(
    icon: ImageVector,
    label: String,
    accentColor: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    badgeColor: Color? = null,
    indicator: @Composable () -> Unit,
) {
    val ext = AdhThemeTokens.colors
    Column(
        modifier = modifier
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.height(26.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            Box {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = accentColor,
                    modifier = Modifier.size(18.dp),
                )
                if (badgeColor != null) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .align(Alignment.TopEnd)
                            .clip(CircleShape)
                            .background(badgeColor),
                    )
                }
            }
            indicator()
        }
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = ext.consoleMuted,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private data class SpecRow(
    val icon: ImageVector,
    val label: String,
    val value: String,
    val isMono: Boolean = false,
    val link: String? = null,
    val isUpToDate: Boolean = false,
    val onClick: (() -> Unit)? = null,
)

@Composable
private fun EnvironmentSpecCard(rows: List<SpecRow>) {
    val context = LocalContext.current
    val ext = AdhThemeTokens.colors
    AdhCard {
        rows.forEachIndexed { index, row ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .then(
                        when {
                            row.link != null -> Modifier.clickable {
                                runCatching {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(row.link)))
                                }
                            }
                            row.onClick != null -> Modifier.clickable(onClick = row.onClick)
                            else -> Modifier
                        },
                    )
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(0.36f),
                ) {
                    Icon(
                        imageVector = row.icon,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(17.dp),
                    )
                    Text(
                        text = row.label,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Row(
                    modifier = Modifier.weight(0.64f),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (row.isUpToDate) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = ext.signalGreen,
                            modifier = Modifier
                                .padding(end = 5.dp)
                                .size(15.dp),
                        )
                    }
                    Text(
                        text = row.value,
                        style = if (row.isMono) AdhThemeTokens.monoBody else MaterialTheme.typography.bodyMedium,
                        fontWeight = if (row.link != null || row.isUpToDate) FontWeight.Medium else FontWeight.Normal,
                        color = when {
                            row.link != null || row.isUpToDate -> ext.signalGreenText
                            else -> MaterialTheme.colorScheme.onSurface
                        },
                        textAlign = TextAlign.End,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (row.link != null) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowForward,
                            contentDescription = null,
                            tint = ext.signalGreenText,
                            modifier = Modifier
                                .padding(start = 4.dp)
                                .size(15.dp),
                        )
                    }
                }
            }
            if (index < rows.lastIndex) {
                HorizontalDivider(
                    modifier = Modifier.padding(horizontal = 16.dp),
                    thickness = 1.dp,
                    color = ext.hairline,
                )
            }
        }
    }
}
