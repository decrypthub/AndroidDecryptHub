package com.adh.manager

import android.content.Context
import com.adh.manager.data.AppThemeChoice

object AppThemePrefs {
    private const val PREFS_NAME = "adh_manager_appearance"
    private const val KEY_THEME = "theme_choice"

    fun load(context: Context): AppThemeChoice {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return AppThemeChoice.fromStorage(prefs.getString(KEY_THEME, null))
    }

    fun save(context: Context, choice: AppThemeChoice) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_THEME, choice.storageValue)
            .apply()
    }
}
