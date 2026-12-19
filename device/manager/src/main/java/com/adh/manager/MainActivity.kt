package com.adh.manager

import android.graphics.Color as AndroidColor
import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.adh.core.ScopeConfig
import com.adh.manager.data.AppThemeChoice
import com.adh.manager.data.DaemonScopeRepository
import com.adh.manager.data.ScopeRepository
import com.adh.manager.data.ScopeWriter
import com.adh.manager.ui.ManagerUiCache
import com.adh.manager.ui.Routes
import com.adh.manager.ui.cert.CaCertScreen
import com.adh.manager.ui.connection.ConnectionScreen
import com.adh.manager.ui.home.HomeScreen
import com.adh.manager.ui.scope.ScopeDraft
import com.adh.manager.ui.scope.ScopeScreen
import com.adh.manager.ui.theme.AdhTheme
import com.adh.manager.ui.theme.AdhThemeTokens
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val repository: ScopeRepository = DaemonScopeRepository()
        val initialTheme = AppThemePrefs.load(this)
        setContent {
            var themeChoice by remember { mutableStateOf(initialTheme) }
            val dark = themeChoice.resolveDark(isSystemInDarkTheme())
            SideEffect {
                val barStyle = if (dark) {
                    SystemBarStyle.dark(AndroidColor.TRANSPARENT)
                } else {
                    SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
                }
                enableEdgeToEdge(statusBarStyle = barStyle, navigationBarStyle = barStyle)
            }
            AdhTheme(themeChoice = themeChoice) {
                AdhApp(
                    repository = repository,
                    themeChoice = themeChoice,
                    onThemeChange = { next ->
                        themeChoice = next
                        AppThemePrefs.save(this@MainActivity, next)
                    },
                )
            }
        }
    }
}

@Composable
fun AdhApp(
    repository: ScopeRepository,
    themeChoice: AppThemeChoice = AppThemeChoice.SYSTEM,
    onThemeChange: (AppThemeChoice) -> Unit = {},
) {
    val nav = rememberNavController()
    val repo = remember { repository }
    val draft = remember { ScopeDraft() }
    val uiCache = remember { ManagerUiCache() }
    val writer = remember { ScopeWriter { repo.savePackages(it.packages) } }
    val scope = rememberCoroutineScope()
    fun currentConfig() = ScopeConfig(
        packages = draft.selected,
    )
    fun persist() {
        val config = currentConfig()
        draft.dirty = true
        repo.beginEdit()
        scope.launch {
            val result = writer.submit(config)
            if (result == null) return@launch
            if (result.isSuccess) {
                if (currentConfig() == config) {
                    draft.dirty = false
                    repo.finishEdit()
                }
                draft.persistFailed = false
            } else {
                draft.persistFailed = true
            }
        }
    }
    val route = nav.currentBackStackEntryAsState().value?.destination?.route
    val showTabs = route == null ||
        route == Routes.HOME ||
        route == Routes.SCOPE ||
        route == Routes.CERTS ||
        route == Routes.CONNECTIONS

    fun openTab(target: String) {
        if (route == target) return
        nav.navigate(target) {
            popUpTo(nav.graph.findStartDestination().id) { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
    }

    val ext = AdhThemeTokens.colors
    val navItemColors = NavigationBarItemDefaults.colors(
        selectedIconColor = MaterialTheme.colorScheme.onSurface,
        selectedTextColor = MaterialTheme.colorScheme.onSurface,
        indicatorColor = MaterialTheme.colorScheme.secondaryContainer,
        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        bottomBar = {
            if (showTabs) {
                Column {
                    HorizontalDivider(thickness = 1.dp, color = ext.hairline)
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 0.dp,
                    ) {
                        val homeSelected = route == null || route == Routes.HOME
                        NavigationBarItem(
                            selected = homeSelected,
                            onClick = { openTab(Routes.HOME) },
                            icon = {
                                Icon(
                                    if (homeSelected) Icons.Rounded.Home else Icons.Outlined.Home,
                                    contentDescription = null,
                                )
                            },
                            label = {
                                Text(
                                    stringResource(R.string.tab_home),
                                    fontWeight = if (homeSelected) FontWeight.SemiBold else FontWeight.Normal,
                                )
                            },
                            colors = navItemColors,
                        )
                        val scopeSelected = route == Routes.SCOPE
                        NavigationBarItem(
                            selected = scopeSelected,
                            onClick = { openTab(Routes.SCOPE) },
                            icon = {
                                Icon(
                                    if (scopeSelected) Icons.Rounded.Apps else Icons.Outlined.Apps,
                                    contentDescription = null,
                                )
                            },
                            label = {
                                Text(
                                    stringResource(R.string.tab_apps),
                                    fontWeight = if (scopeSelected) FontWeight.SemiBold else FontWeight.Normal,
                                )
                            },
                            colors = navItemColors,
                        )
                        val connSelected = route == Routes.CONNECTIONS
                        NavigationBarItem(
                            selected = connSelected,
                            onClick = { openTab(Routes.CONNECTIONS) },
                            icon = {
                                Icon(
                                    if (connSelected) Icons.Rounded.Link else Icons.Outlined.Link,
                                    contentDescription = null,
                                )
                            },
                            label = {
                                Text(
                                    stringResource(R.string.tab_connections),
                                    fontWeight = if (connSelected) FontWeight.SemiBold else FontWeight.Normal,
                                )
                            },
                            colors = navItemColors,
                        )
                        val certSelected = route == Routes.CERTS
                        NavigationBarItem(
                            selected = certSelected,
                            onClick = { openTab(Routes.CERTS) },
                            icon = {
                                Icon(
                                    if (certSelected) Icons.Rounded.VerifiedUser else Icons.Outlined.VerifiedUser,
                                    contentDescription = null,
                                )
                            },
                            label = {
                                Text(
                                    stringResource(R.string.tab_certs),
                                    fontWeight = if (certSelected) FontWeight.SemiBold else FontWeight.Normal,
                                )
                            },
                            colors = navItemColors,
                        )
                    }
                }
            }
        },
    ) { padding ->
        NavHost(
            navController = nav,
            startDestination = Routes.HOME,
            modifier = Modifier.padding(padding),
            enterTransition = { EnterTransition.None },
            exitTransition = { ExitTransition.None },
            popEnterTransition = { EnterTransition.None },
            popExitTransition = { ExitTransition.None },
        ) {
            composable(Routes.HOME) {
                HomeScreen(
                    repository = repo,
                    themeChoice = themeChoice,
                    onThemeChange = onThemeChange,
                    onNavigateTab = ::openTab,
                    uiCache = uiCache,
                )
            }
            composable(Routes.CERTS) {
                CaCertScreen(
                    repository = repo,
                    uiCache = uiCache,
                )
            }
            composable(Routes.CONNECTIONS) {
                ConnectionScreen(
                    repository = repo,
                    uiCache = uiCache,
                )
            }
            composable(Routes.SCOPE) {
                ScopeScreen(
                    repository = repo,
                    draft = draft,
                    onPersist = { persist() },
                    uiCache = uiCache,
                )
            }
        }
    }
}
