package com.adh.manager.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppThemeChoiceTest {
    @Test
    fun parsesStoredValuesAndFallsBackToSystem() {
        assertEquals(AppThemeChoice.LIGHT, AppThemeChoice.fromStorage("light"))
        assertEquals(AppThemeChoice.DARK, AppThemeChoice.fromStorage("DARK"))
        assertEquals(AppThemeChoice.SYSTEM, AppThemeChoice.fromStorage("system"))
        assertEquals(AppThemeChoice.SYSTEM, AppThemeChoice.fromStorage(""))
        assertEquals(AppThemeChoice.SYSTEM, AppThemeChoice.fromStorage(null))
        assertEquals(AppThemeChoice.SYSTEM, AppThemeChoice.fromStorage("unknown"))
    }

    @Test
    fun resolvesDarkModeRespectingExplicitChoice() {
        assertTrue(AppThemeChoice.SYSTEM.resolveDark(systemInDarkTheme = true))
        assertFalse(AppThemeChoice.SYSTEM.resolveDark(systemInDarkTheme = false))
        assertFalse(AppThemeChoice.LIGHT.resolveDark(systemInDarkTheme = true))
        assertTrue(AppThemeChoice.DARK.resolveDark(systemInDarkTheme = false))
    }

    @Test
    fun cyclesCleanlyAcrossAllModes() {
        assertEquals(AppThemeChoice.LIGHT, AppThemeChoice.SYSTEM.next())
        assertEquals(AppThemeChoice.DARK, AppThemeChoice.LIGHT.next())
        assertEquals(AppThemeChoice.SYSTEM, AppThemeChoice.DARK.next())
    }
}
