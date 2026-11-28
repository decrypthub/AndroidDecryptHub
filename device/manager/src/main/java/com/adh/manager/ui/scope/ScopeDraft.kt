package com.adh.manager.ui.scope

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * APP permission selection only. Runtime policies belong to the shared Host gateway;
 * the Device package-only CAS preserves them without exposing an editor here.
 */
class ScopeDraft {
    var selected by mutableStateOf<Set<String>>(emptySet())
    var dirty by mutableStateOf(false)
    var persistFailed by mutableStateOf(false)
}
