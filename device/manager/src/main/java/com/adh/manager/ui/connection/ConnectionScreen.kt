package com.adh.manager.ui.connection

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.adh.manager.R
import com.adh.manager.data.ScopeRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect

/** Connection and grant maintenance only. No Runtime command, algorithm or analysis UI. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionScreen(repository: ScopeRepository) {
    var state by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var enabled by remember { mutableStateOf(false) }
    var address by remember { mutableStateOf("0.0.0.0") }
    var port by remember { mutableStateOf("8762") }
    var pending by remember { mutableStateOf<String?>(null) }
    var refreshVersion by remember { mutableIntStateOf(0) }
    val coroutine = rememberCoroutineScope()
    fun refresh() { coroutine.launch {
        busy = true
        val observed = withContext(Dispatchers.IO) { runCatching { repository.connectionState()?.let { JSONObject(it) } } }
        state = observed.getOrNull(); error = observed.exceptionOrNull()?.message.orEmpty()
        state?.getJSONObject("lan")?.getJSONObject("configured")?.let { enabled = it.getBoolean("enabled"); address = it.getString("address"); port = it.getInt("port").toString() }
        busy = false
    } }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshVersion++ }
    LaunchedEffect(repository, refreshVersion) { refresh() }
    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.connection_title)) }) }) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            val snapshot = state
            if (snapshot == null) Text(stringResource(R.string.connection_unsupported)) else {
                snapshot.optJSONObject("device")?.let { Text(it.optString("deviceId"), style = MaterialTheme.typography.bodySmall) }
                Text(stringResource(R.string.connection_usb_pairing))
                Text(stringResource(if (snapshot.getJSONObject("lan").optBoolean("listening")) R.string.connection_listening else R.string.connection_not_listening))
                snapshot.getJSONObject("lan").optString("startupError").takeIf { it.isNotBlank() && it != "null" }?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(stringResource(R.string.connection_lan)); Switch(checked = enabled, onCheckedChange = { enabled = it }, enabled = !busy)
                }
                OutlinedTextField(value = address, onValueChange = { address = it }, label = { Text(stringResource(R.string.connection_address)) }, enabled = !busy, singleLine = true)
                OutlinedTextField(value = port, onValueChange = { port = it }, label = { Text(stringResource(R.string.connection_port)) }, enabled = !busy, singleLine = true)
                Button(onClick = { pending = "configure" }, enabled = !busy && (port.toIntOrNull() ?: 0) in 1..65535) { Text(stringResource(R.string.connection_apply)) }
                HorizontalDivider()
                snapshot.optString("legacyCallback").takeIf { it.isNotBlank() }?.let { Text(stringResource(R.string.connection_legacy_callback) + it, style = MaterialTheme.typography.bodySmall) }
                Text(stringResource(R.string.connection_grants), style = MaterialTheme.typography.titleMedium)
                val grants = snapshot.getJSONArray("grants")
                if (grants.length() == 0) Text(stringResource(R.string.connection_no_grants))
                for (index in 0 until grants.length()) {
                    val grant = grants.getJSONObject(index)
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(grant.optString("label").ifBlank { grant.getString("clientId").take(16) })
                        val permissions = grant.getJSONArray("permissions")
                        Text((0 until permissions.length()).joinToString(", ") { permissions.getString(it) }, style = MaterialTheme.typography.bodySmall)
                        if (grant.has("revokedAt")) Text(stringResource(R.string.connection_revoked))
                        else OutlinedButton(onClick = { pending = grant.getString("grantId") }, enabled = !busy) { Text(stringResource(R.string.connection_revoke)) }
                    }
                }
            }
            if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
            OutlinedButton(onClick = { refresh() }, enabled = !busy) { Text(stringResource(R.string.connection_refresh)) }
        }
    }
    pending?.let { action ->
        AlertDialog(onDismissRequest = { pending = null }, title = { Text(stringResource(if (action == "configure") R.string.connection_confirm_apply else R.string.connection_confirm_revoke)) },
            confirmButton = { TextButton(onClick = {
                pending = null
                val snapshot = state ?: return@TextButton
                coroutine.launch {
                    busy = true
                    val result = withContext(Dispatchers.IO) {
                        if (action == "configure") repository.configureLan(enabled, address, port.toInt(), snapshot.getLong("stateRevision"))
                        else repository.revokePairing(action, snapshot.getLong("stateRevision"))
                    }
                    busy = false; error = result.exceptionOrNull()?.message.orEmpty()
                    if (result.isSuccess) refresh() // failed writes are never automatically replayed
                }
            }) { Text(stringResource(R.string.connection_confirm)) } },
            dismissButton = { TextButton(onClick = { pending = null }) { Text(stringResource(R.string.cancel)) } })
    }
}
