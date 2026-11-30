package com.adh.manager.ui.connection

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.adh.manager.R
import com.adh.manager.data.ScopeRepository
import com.adh.manager.data.LanConnectionCommand
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Phone opt-in network switch. No computer enrollment, approval or Runtime analysis. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionScreen(repository: ScopeRepository) {
    var state by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var address by remember { mutableStateOf("0.0.0.0") }
    var port by remember { mutableStateOf("8762") }
    var confirmEnable by remember { mutableStateOf(false) }
    var refreshVersion by remember { mutableIntStateOf(0) }
    val coroutine = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    fun refresh() { coroutine.launch {
        busy = true
        val observed = withContext(Dispatchers.IO) { runCatching { repository.connectionState()?.let { JSONObject(it) } } }
        state = observed.getOrNull(); error = observed.exceptionOrNull()?.message.orEmpty()
        state?.getJSONObject("lan")?.getJSONObject("configured")?.let { address = it.getString("address"); port = it.getInt("port").toString() }
        busy = false
    } }
    fun configure(enabled: Boolean) {
        val snapshot = state ?: return
        coroutine.launch {
            busy = true
            val result = withContext(Dispatchers.IO) { repository.configureLan(enabled, address, port.toInt(), snapshot.getLong("stateRevision")) }
            busy = false
            if (result.isSuccess) refresh()
            else error = result.exceptionOrNull()?.message.orEmpty() // never replay an unknown write
        }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshVersion++ }
    LaunchedEffect(repository, refreshVersion) { refresh() }
    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.connection_title)) }) }) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            val lan = state?.optJSONObject("lan")
            if (lan == null) Text(stringResource(R.string.connection_unsupported)) else {
                val enabled = lan.getJSONObject("configured").getBoolean("enabled")
                Text(stringResource(R.string.connection_direct_help))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(stringResource(R.string.connection_lan))
                    Switch(checked = enabled, onCheckedChange = { if (it) confirmEnable = true else configure(false) }, enabled = !busy && (port.toIntOrNull() ?: 0) in 1..65535)
                }
                Text(stringResource(if (lan.optBoolean("listening")) R.string.connection_listening else R.string.connection_not_listening))
                lan.optString("startupError").takeIf { it.isNotBlank() && it != "null" }?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                val endpoints = lan.optJSONArray("endpoints")
                if (lan.optBoolean("listening") && (endpoints?.length() ?: 0) == 0) Text(stringResource(R.string.connection_no_address))
                for (index in 0 until (endpoints?.length() ?: 0)) {
                    val endpoint = endpoints!!.getJSONObject(index)
                    Text(endpoint.getString("address") + ":" + endpoint.getInt("port"), style = MaterialTheme.typography.titleLarge)
                    Text(endpoint.optString("interface"), style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { clipboard.setText(AnnotatedString(LanConnectionCommand.create(endpoint))) }) { Text(stringResource(R.string.connection_copy_command)) }
                }
                HorizontalDivider()
                OutlinedTextField(value = address, onValueChange = { address = it }, label = { Text(stringResource(R.string.connection_address)) }, enabled = !busy, singleLine = true)
                OutlinedTextField(value = port, onValueChange = { port = it }, label = { Text(stringResource(R.string.connection_port)) }, enabled = !busy, singleLine = true)
                Button(onClick = { if (enabled) configure(true) else confirmEnable = true }, enabled = !busy && (port.toIntOrNull() ?: 0) in 1..65535) { Text(stringResource(R.string.connection_apply)) }
            }
            if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
            OutlinedButton(onClick = { refresh() }, enabled = !busy) { Text(stringResource(R.string.connection_refresh)) }
        }
    }
    if (confirmEnable) AlertDialog(onDismissRequest = { confirmEnable = false },
        title = { Text(stringResource(R.string.connection_confirm_apply)) },
        text = { Text(stringResource(R.string.connection_lan_warning)) },
        confirmButton = { TextButton(onClick = { confirmEnable = false; configure(true) }) { Text(stringResource(R.string.connection_confirm)) } },
        dismissButton = { TextButton(onClick = { confirmEnable = false }) { Text(stringResource(R.string.cancel)) } })
}
