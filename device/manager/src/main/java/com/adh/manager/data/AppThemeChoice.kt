package com.adh.manager.data

/** User appearance choice for ADH Manager: follow system, light, or dark. */
enum class AppThemeChoice(val storageValue: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark");

    fun resolveDark(systemInDarkTheme: Boolean): Boolean = when (this) {
        SYSTEM -> systemInDarkTheme
        LIGHT -> false
        DARK -> true
    }

    fun next(): AppThemeChoice = when (this) {
        SYSTEM -> LIGHT
        LIGHT -> DARK
        DARK -> SYSTEM
    }

    companion object {
        fun fromStorage(raw: String?): AppThemeChoice = when (raw?.trim()?.lowercase()) {
            LIGHT.storageValue -> LIGHT
            DARK.storageValue -> DARK
            else -> SYSTEM
        }
    }
}
