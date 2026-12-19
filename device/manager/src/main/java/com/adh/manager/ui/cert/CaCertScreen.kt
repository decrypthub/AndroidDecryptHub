package com.adh.manager.ui.cert

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.adh.core.CaCert
import com.adh.core.CaCertStore
import com.adh.manager.R
import com.adh.manager.data.ScopeRepository
import com.adh.manager.data.readCertificateInput
import com.adh.manager.ui.ManagerUiCache
import com.adh.manager.ui.components.AdhCard
import com.adh.manager.ui.components.AdhEmptyState
import com.adh.manager.ui.components.AdhMonoTag
import com.adh.manager.ui.components.AdhSectionHeader
import com.adh.manager.ui.components.AdhStatusPill
import com.adh.manager.ui.theme.AdhThemeTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import java.time.ZoneId

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CaCertScreen(
    repository: ScopeRepository,
    uiCache: ManagerUiCache = remember { ManagerUiCache() },
) {
    val context = LocalContext.current
    val ext = AdhThemeTokens.colors
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var loading by remember { mutableStateOf(!uiCache.certsLoadedOnce) }
    val daemonDown = uiCache.certsDaemonDown
    val unsupported = uiCache.certsUnsupported
    val certs = uiCache.certs
    var busy by remember { mutableStateOf(false) }
    var refreshVersion by remember { mutableStateOf(0) }
    var pendingDelete by remember { mutableStateOf<CaCert?>(null) }
    var rebootPrompt by remember { mutableStateOf<RebootPrompt?>(null) }
    val noCa = stringResource(R.string.cert_no_ca)
    val writeFailed = stringResource(R.string.cert_write_failed)
    val readFailed = stringResource(R.string.cert_read_failed)
    val tooLarge = stringResource(R.string.cert_too_large)
    val deleteFailed = stringResource(R.string.cert_delete_failed)
    val rebootFailed = stringResource(R.string.cert_reboot_failed)

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshVersion++ }

    LaunchedEffect(repository, refreshVersion) {
        if (refreshVersion == 0) return@LaunchedEffect
        if (!uiCache.certsLoadedOnce) loading = true
        val status = withContext(Dispatchers.IO) { repository.moduleStatus() }
        if (status.daemonAvailable == false) {
            uiCache.certsDaemonDown = true
            uiCache.certsUnsupported = false
            uiCache.certs = emptyList()
            uiCache.certsLoadedOnce = true
            loading = false
            return@LaunchedEffect
        }
        uiCache.certsDaemonDown = false
        val supported = withContext(Dispatchers.IO) { repository.supportsCaCerts() }
        uiCache.certsUnsupported = !supported
        uiCache.certs = if (supported) {
            withContext(Dispatchers.IO) {
                runCatching { repository.listCaCerts() }.getOrDefault(emptyList())
            }
        } else {
            emptyList()
        }
        uiCache.certsLoadedOnce = true
        loading = false
    }

    val picker = rememberLauncherForActivityResult(OpenCertificateFile()) { uri ->
        if (uri == null || busy) return@rememberLauncherForActivityResult
        scope.launch {
            busy = true
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.let(::readCertificateInput)
                }.getOrNull()
            }
            val message = when {
                bytes == null -> readFailed
                bytes.size > CaCertStore.MAX_BUNDLE_BYTES -> tooLarge
                else -> {
                    val stored = withContext(Dispatchers.IO) { repository.putCaCert(bytes) }
                    when {
                        stored > 0 -> {
                            rebootPrompt = RebootPrompt.Stored
                            refreshVersion++
                            null
                        }
                        stored == 0 -> noCa
                        else -> writeFailed
                    }
                }
            }
            busy = false
            if (message != null) snackbar.showSnackbar(message)
        }
    }

    rebootPrompt?.let { prompt ->
        val body = when (prompt) {
            RebootPrompt.Stored -> R.string.cert_reboot_body
            RebootPrompt.Removed -> R.string.cert_reboot_removed
            RebootPrompt.Pending -> R.string.cert_reboot_pending
        }
        AlertDialog(
            onDismissRequest = { rebootPrompt = null },
            title = { Text(stringResource(R.string.cert_reboot_title)) },
            text = { Text(stringResource(body)) },
            confirmButton = {
                TextButton(onClick = {
                    rebootPrompt = null
                    scope.launch {
                        val ok = withContext(Dispatchers.IO) {
                            runCatching { repository.rebootDevice() }.getOrDefault(false)
                        }
                        if (!ok) snackbar.showSnackbar(rebootFailed)
                    }
                }) {
                    Text(
                        stringResource(R.string.cert_reboot_now),
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { rebootPrompt = null }) {
                    Text(stringResource(R.string.cert_reboot_later))
                }
            },
        )
    }

    pendingDelete?.let { cert ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text(stringResource(R.string.cert_delete_title)) },
            text = { Text(stringResource(R.string.cert_delete_body)) },
            confirmButton = {
                TextButton(onClick = {
                    pendingDelete = null
                    scope.launch {
                        busy = true
                        val ok = withContext(Dispatchers.IO) { repository.deleteCaCert(cert.fileName) }
                        busy = false
                        if (ok) {
                            rebootPrompt = RebootPrompt.Removed
                            refreshVersion++
                        } else {
                            snackbar.showSnackbar(deleteFailed)
                        }
                    }
                }) {
                    Text(
                        stringResource(R.string.cert_delete),
                        color = ext.dangerText,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }

    val pendingCount = certs.count { !it.active }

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
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            text = stringResource(R.string.cert_title),
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        if (!loading && !daemonDown && !unsupported) {
                            AdhMonoTag(
                                text = certs.size.toString(),
                                containerColor = MaterialTheme.colorScheme.surfaceContainer,
                                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                borderColor = ext.hairline,
                            )
                        }
                    }
                    IconButton(
                        onClick = { picker.launch(Unit) },
                        enabled = !busy && !daemonDown && !unsupported,
                    ) {
                        Icon(
                            Icons.Rounded.Add,
                            contentDescription = stringResource(R.string.cert_import),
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
            when {
                daemonDown -> AdhEmptyState(
                    icon = Icons.Rounded.ErrorOutline,
                    title = stringResource(R.string.status_daemon_unavailable),
                    body = stringResource(R.string.status_daemon_unavailable_detail),
                    isError = true,
                )
                unsupported -> AdhEmptyState(
                    icon = Icons.Rounded.VerifiedUser,
                    title = stringResource(R.string.cert_title),
                    body = stringResource(R.string.cert_unsupported),
                )
                certs.isEmpty() && !loading -> AdhEmptyState(
                    icon = Icons.Rounded.VerifiedUser,
                    title = stringResource(R.string.cert_empty),
                    body = stringResource(R.string.cert_empty_detail),
                    tags = listOf(".pem", ".crt", ".cer", ".der"),
                    actionLabel = stringResource(R.string.cert_import),
                    onAction = { picker.launch(Unit) },
                )
                !loading -> LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    if (pendingCount > 0) {
                        item(key = "pending_reboot_banner") {
                            PendingRebootBanner(
                                pendingCount = pendingCount,
                                onReboot = { rebootPrompt = RebootPrompt.Pending },
                            )
                        }
                    }
                    item(key = "section_header") {
                        AdhSectionHeader(
                            title = stringResource(R.string.cert_section_installed),
                            trailing = certs.size.toString(),
                        )
                    }
                    items(certs, key = { it.fileName }) { cert ->
                        CertRow(cert = cert, onDelete = { pendingDelete = cert })
                    }
                }
            }
            if (loading || busy) {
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
}

@Composable
private fun PendingRebootBanner(
    pendingCount: Int,
    onReboot: () -> Unit,
) {
    val ext = AdhThemeTokens.colors
    AdhCard(
        containerColor = ext.warningSoft,
        borderColor = ext.warning.copy(alpha = 0.3f),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Schedule,
                    contentDescription = null,
                    tint = ext.warningText,
                    modifier = Modifier.size(20.dp),
                )
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = stringResource(R.string.cert_pending_banner_title),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = ext.warningText,
                    )
                    Text(
                        text = stringResource(R.string.cert_pending_banner_body, pendingCount),
                        style = MaterialTheme.typography.bodySmall,
                        color = ext.warningText.copy(alpha = 0.88f),
                    )
                }
            }
            Button(
                onClick = onReboot,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                ),
                contentPadding = PaddingValues(vertical = 10.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(
                    imageVector = Icons.Rounded.RestartAlt,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.cert_reboot_action),
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }
    }
}

@Composable
private fun CertRow(cert: CaCert, onDelete: () -> Unit) {
    val ext = AdhThemeTokens.colors
    AdhCard(shape = RoundedCornerShape(14.dp)) {
        Column(
            modifier = Modifier.padding(start = 14.dp, top = 14.dp, end = 6.dp, bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (cert.active) ext.signalGreenSoft else ext.warningSoft)
                        .border(
                            1.dp,
                            if (cert.active) ext.signalGreen.copy(alpha = 0.28f)
                            else ext.warning.copy(alpha = 0.28f),
                            RoundedCornerShape(10.dp),
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = if (cert.active) Icons.Rounded.VerifiedUser else Icons.Rounded.Schedule,
                        contentDescription = null,
                        tint = if (cert.active) ext.signalGreenText else ext.warningText,
                        modifier = Modifier.size(18.dp),
                    )
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = cert.subject.ifBlank { cert.fileName },
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = stringResource(R.string.cert_valid, day(cert.notBeforeMs), day(cert.notAfterMs)),
                        style = AdhThemeTokens.monoSmall.copy(fontWeight = FontWeight.Normal),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                IconButton(onClick = onDelete) {
                    Icon(
                        Icons.Rounded.DeleteOutline,
                        contentDescription = stringResource(R.string.cert_delete),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(end = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                AdhMonoTag(
                    text = cert.fileName,
                    containerColor = MaterialTheme.colorScheme.surfaceContainer,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    borderColor = ext.hairline,
                )
                AdhStatusPill(
                    label = stringResource(if (cert.active) R.string.cert_active else R.string.cert_waiting),
                    dotColor = if (cert.active) ext.signalGreen else ext.warning,
                    textColor = if (cert.active) ext.signalGreenText else ext.warningText,
                    containerColor = if (cert.active) ext.signalGreenSoft else ext.warningSoft,
                    borderColor = if (cert.active) ext.signalGreen.copy(alpha = 0.25f) else ext.warning.copy(alpha = 0.28f),
                )
            }
        }
    }
}

private enum class RebootPrompt { Stored, Removed, Pending }

private fun day(ms: Long): String = runCatching {
    Instant.ofEpochMilli(ms).atZone(ZoneId.systemDefault()).toLocalDate().toString()
}.getOrDefault("")
