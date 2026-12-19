package com.adh.manager.ui.connection

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.adh.manager.R
import com.adh.manager.data.LanConnectionCommand
import com.adh.manager.data.ScopeRepository
import com.adh.manager.ui.ManagerUiCache
import com.adh.manager.ui.components.AdhCard
import com.adh.manager.ui.components.AdhEmptyState
import com.adh.manager.ui.components.AdhMonoTag
import com.adh.manager.ui.components.AdhSectionHeader
import com.adh.manager.ui.components.AdhStatusPill
import com.adh.manager.ui.theme.AdhThemeTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Phone opt-in network switch. No computer enrollment, approval or Runtime analysis. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionScreen(
    repository: ScopeRepository,
    uiCache: ManagerUiCache = remember { ManagerUiCache() },
) {
    val ext = AdhThemeTokens.colors
    val state = uiCache.connectionState
    var error by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val cachedConfigured = remember(state) {
        state?.optJSONObject("lan")?.optJSONObject("configured")
    }
    var address by remember {
        mutableStateOf(cachedConfigured?.optString("address")?.takeIf { it.isNotBlank() } ?: "0.0.0.0")
    }
    var port by remember {
        mutableStateOf(cachedConfigured?.optInt("port", 8762)?.toString() ?: "8762")
    }
    var confirmEnable by remember { mutableStateOf(false) }
    var refreshVersion by remember { mutableIntStateOf(0) }
    val coroutine = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val snackbar = remember { SnackbarHostState() }
    val copiedMessage = stringResource(R.string.connection_copied)

    fun refresh(showProgress: Boolean = true) {
        coroutine.launch {
            if (showProgress) busy = true
            val observed = withContext(Dispatchers.IO) {
                runCatching { repository.connectionState()?.let { JSONObject(it) } }
            }
            uiCache.connectionState = observed.getOrNull()
            uiCache.connectionLoadedOnce = true
            error = observed.exceptionOrNull()?.message.orEmpty()
            uiCache.connectionState?.optJSONObject("lan")?.optJSONObject("configured")?.let {
                address = it.getString("address")
                port = it.getInt("port").toString()
            }
            if (showProgress) busy = false
        }
    }

    fun configure(enabled: Boolean) {
        val snapshot = state ?: return
        val portNum = port.toIntOrNull() ?: return
        coroutine.launch {
            busy = true
            val result = withContext(Dispatchers.IO) {
                repository.configureLan(enabled, address, portNum, snapshot.getLong("stateRevision"))
            }
            busy = false
            if (result.isSuccess) refresh(showProgress = true)
            else error = result.exceptionOrNull()?.message.orEmpty() // never replay an unknown write
        }
    }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshVersion++ }
    LaunchedEffect(repository, refreshVersion) {
        if (refreshVersion == 0) return@LaunchedEffect
        refresh(showProgress = !uiCache.connectionLoadedOnce)
    }

    val portValid = (port.toIntOrNull() ?: 0) in 1..65535

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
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
                        .padding(start = 16.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.connection_title),
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = { refresh(showProgress = true) }, enabled = !busy) {
                        Icon(
                            imageVector = Icons.Rounded.Refresh,
                            contentDescription = stringResource(R.string.connection_refresh),
                            tint = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = ext.hairline)
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            ) {
            val lan = state?.optJSONObject("lan")
            if (lan == null && uiCache.connectionLoadedOnce && !busy) {
                AdhEmptyState(
                    icon = Icons.Rounded.LinkOff,
                    title = stringResource(R.string.connection_title),
                    body = error.ifBlank { stringResource(R.string.connection_unsupported) },
                    isError = error.isNotBlank(),
                    actionLabel = stringResource(R.string.connection_refresh),
                    onAction = { refresh(showProgress = true) },
                )
            } else if (lan != null) {
                val configured = lan.getJSONObject("configured")
                val enabled = configured.getBoolean("enabled")
                val listening = lan.optBoolean("listening")
                val startupError = lan.optString("startupError")
                    .takeIf { it.isNotBlank() && it != "null" }
                val endpoints = lan.optJSONArray("endpoints")
                val endpointCount = endpoints?.length() ?: 0

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(18.dp),
                ) {
                    // Main LAN Debugging Switch Card
                    AdhCard {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(
                                        text = stringResource(R.string.connection_lan),
                                        style = MaterialTheme.typography.titleMedium,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    AdhStatusPill(
                                        label = stringResource(
                                            if (listening) R.string.connection_listening
                                            else R.string.connection_not_listening,
                                        ),
                                        dotColor = if (listening) ext.signalGreen else MaterialTheme.colorScheme.outline,
                                        textColor = if (listening) ext.signalGreenText else MaterialTheme.colorScheme.onSurfaceVariant,
                                        containerColor = if (listening) ext.signalGreenSoft else MaterialTheme.colorScheme.surfaceContainer,
                                        borderColor = if (listening) ext.signalGreen.copy(alpha = 0.28f) else ext.hairline,
                                        pulsing = listening,
                                    )
                                }
                                Switch(
                                    checked = enabled,
                                    onCheckedChange = {
                                        if (it) confirmEnable = true else configure(false)
                                    },
                                    enabled = !busy && portValid,
                                    colors = SwitchDefaults.colors(
                                        checkedThumbColor = Color.White,
                                        checkedTrackColor = ext.signalGreen,
                                        checkedBorderColor = ext.signalGreen,
                                        uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                        uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                        uncheckedBorderColor = ext.hairline,
                                    ),
                                )
                            }

                            HorizontalDivider(thickness = 1.dp, color = ext.hairline)

                            Text(
                                text = stringResource(R.string.connection_direct_help),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )

                            if (startupError != null) {
                                ErrorInlineBanner(message = startupError)
                            }
                        }
                    }

                    // Active Endpoints & CLI Command Blocks
                    if (listening) {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            AdhSectionHeader(
                                title = stringResource(R.string.connection_section_endpoints),
                                trailing = if (endpointCount > 0) endpointCount.toString() else null,
                            )
                            if (endpointCount == 0) {
                                AdhCard(
                                    containerColor = ext.warningSoft,
                                    borderColor = ext.warning.copy(alpha = 0.28f),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(14.dp),
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                        verticalAlignment = Alignment.Top,
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.WarningAmber,
                                            contentDescription = null,
                                            tint = ext.warningText,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Text(
                                            text = stringResource(R.string.connection_no_address),
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = ext.warningText,
                                        )
                                    }
                                }
                            } else {
                                for (index in 0 until endpointCount) {
                                    val endpoint = endpoints!!.getJSONObject(index)
                                    val command = remember(endpoint.toString()) {
                                        LanConnectionCommand.create(endpoint)
                                    }
                                    EndpointTerminalCard(
                                        endpoint = endpoint,
                                        command = command,
                                        onCopy = {
                                            clipboard.setText(AnnotatedString(command))
                                            coroutine.launch { snackbar.showSnackbar(copiedMessage) }
                                        },
                                    )
                                }
                            }
                        }
                    }

                    // Bind Address & Port Settings Card
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        AdhSectionHeader(title = stringResource(R.string.connection_section_settings))
                        AdhCard {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(14.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    OutlinedTextField(
                                        value = address,
                                        onValueChange = { address = it },
                                        label = { Text(stringResource(R.string.connection_address)) },
                                        textStyle = AdhThemeTokens.monoBody,
                                        enabled = !busy,
                                        singleLine = true,
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.weight(1.35f),
                                    )
                                    OutlinedTextField(
                                        value = port,
                                        onValueChange = { port = it },
                                        label = { Text(stringResource(R.string.connection_port)) },
                                        textStyle = AdhThemeTokens.monoBody,
                                        enabled = !busy,
                                        singleLine = true,
                                        isError = !portValid,
                                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.weight(0.85f),
                                    )
                                }
                                Button(
                                    onClick = { if (enabled) configure(true) else confirmEnable = true },
                                    enabled = !busy && portValid,
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = MaterialTheme.colorScheme.primary,
                                        contentColor = MaterialTheme.colorScheme.onPrimary,
                                    ),
                                    contentPadding = PaddingValues(vertical = 12.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = stringResource(R.string.connection_apply),
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.Medium,
                                    )
                                }
                            }
                        }
                    }

                    if (error.isNotBlank()) {
                        ErrorInlineBanner(message = error)
                    }

                    Spacer(Modifier.height(4.dp))
                }
            }

            if (busy) {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .align(Alignment.TopCenter),
                    color = ext.signalGreen,
                    trackColor = Color.Transparent,
                )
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

    if (confirmEnable) {
        AlertDialog(
            onDismissRequest = { confirmEnable = false },
            title = { Text(stringResource(R.string.connection_confirm_apply)) },
            text = { Text(stringResource(R.string.connection_lan_warning)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmEnable = false
                    configure(true)
                }) {
                    Text(
                        stringResource(R.string.connection_confirm),
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmEnable = false }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }
}

@Composable
private fun EndpointTerminalCard(
    endpoint: JSONObject,
    command: String,
    onCopy: () -> Unit,
) {
    val ext = AdhThemeTokens.colors
    val addressText = endpoint.getString("address") + ":" + endpoint.getInt("port")
    val iface = endpoint.optString("interface").takeIf { it.isNotBlank() }
    var justCopied by remember { mutableStateOf(false) }

    LaunchedEffect(justCopied) {
        if (justCopied) {
            delay(1800)
            justCopied = false
        }
    }

    Surface(
        color = ext.consoleSurface,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, ext.consoleBorder),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            // Terminal Header with Endpoint IP:Port & Interface tag
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(ext.consoleHeader)
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = addressText,
                    style = AdhThemeTokens.monoBody.copy(
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    color = ext.consoleInk,
                )
                if (iface != null) {
                    AdhMonoTag(
                        text = iface,
                        containerColor = ext.signalGreen.copy(alpha = 0.16f),
                        contentColor = Color(0xFF34D399),
                        borderColor = ext.signalGreen.copy(alpha = 0.34f),
                    )
                }
            }
            HorizontalDivider(thickness = 1.dp, color = ext.consoleBorder)

            // Command Body
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = stringResource(R.string.connection_cli_hint),
                    style = MaterialTheme.typography.labelSmall,
                    color = ext.consoleMuted,
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                ) {
                    Text(
                        text = command,
                        style = AdhThemeTokens.monoSmall.copy(
                            fontWeight = FontWeight.Normal,
                            lineHeight = 18.sp,
                        ),
                        color = ext.consoleInk.copy(alpha = 0.92f),
                        maxLines = 2,
                    )
                }
                OutlinedButton(
                    onClick = {
                        justCopied = true
                        onCopy()
                    },
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(
                        1.dp,
                        if (justCopied) ext.signalGreen.copy(alpha = 0.6f) else Color(0xFF3A3A40),
                    ),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = if (justCopied) Color(0xFF34D399) else ext.consoleInk,
                    ),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(
                        imageVector = if (justCopied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = stringResource(
                            if (justCopied) R.string.connection_copy_done
                            else R.string.connection_copy_command,
                        ),
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
            }
        }
    }
}

@Composable
private fun ErrorInlineBanner(message: String) {
    val ext = AdhThemeTokens.colors
    AdhCard(
        containerColor = ext.dangerSoft,
        borderColor = ext.danger.copy(alpha = 0.28f),
        shape = RoundedCornerShape(12.dp),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = Icons.Rounded.ErrorOutline,
                contentDescription = null,
                tint = ext.dangerText,
                modifier = Modifier.size(18.dp),
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = ext.dangerText,
            )
        }
    }
}
