package com.adh.manager.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.adh.manager.data.AppThemeChoice

/**
 * ADH Design System — aligned with the official ADH website language:
 * clean white canvas (or near-black dark canvas), crisp neutral ink,
 * hairline borders, monospace technical telemetry, and a single signal green (#10A37F).
 */
@Immutable
data class AdhExtendedColors(
    val isDark: Boolean,
    val signalGreen: Color,
    val signalGreenText: Color,
    val signalGreenSoft: Color,
    val warning: Color,
    val warningText: Color,
    val warningSoft: Color,
    val danger: Color,
    val dangerText: Color,
    val dangerSoft: Color,
    val hairline: Color,
    val bodyText: Color,
    val consoleSurface: Color,
    val consoleHeader: Color,
    val consoleBorder: Color,
    val consoleInk: Color,
    val consoleMuted: Color,
    val cardSurface: Color,
)

private val LightExtended = AdhExtendedColors(
    isDark = false,
    signalGreen = Color(0xFF10A37F),
    signalGreenText = Color(0xFF0B7A5F),
    signalGreenSoft = Color(0x1C10A37F),
    warning = Color(0xFFD97706),
    warningText = Color(0xFF92400E),
    warningSoft = Color(0xFFFEF3C7),
    danger = Color(0xFFDC2626),
    dangerText = Color(0xFF991B1B),
    dangerSoft = Color(0xFFFEE2E2),
    hairline = Color(0xFFE5E5E5),
    bodyText = Color(0xFF353740),
    consoleSurface = Color(0xFF0D0D0D),
    consoleHeader = Color(0xFF171717),
    consoleBorder = Color(0xFF262626),
    consoleInk = Color(0xFFECECF1),
    consoleMuted = Color(0xFF8E8EA0),
    cardSurface = Color(0xFFFFFFFF),
)

private val DarkExtended = AdhExtendedColors(
    isDark = true,
    signalGreen = Color(0xFF10A37F),
    signalGreenText = Color(0xFF34D399),
    signalGreenSoft = Color(0x2610A37F),
    warning = Color(0xFFF59E0B),
    warningText = Color(0xFFFCD34D),
    warningSoft = Color(0xFF2C200B),
    danger = Color(0xFFEF4444),
    dangerText = Color(0xFFFCA5A5),
    dangerSoft = Color(0xFF321416),
    hairline = Color(0xFF26262A),
    bodyText = Color(0xFFD1D1DC),
    consoleSurface = Color(0xFF141416),
    consoleHeader = Color(0xFF1B1B1F),
    consoleBorder = Color(0xFF2A2A30),
    consoleInk = Color(0xFFECECF1),
    consoleMuted = Color(0xFF8E8EA0),
    cardSurface = Color(0xFF161618),
)

val LocalAdhColors = staticCompositionLocalOf { LightExtended }

private val LightColors = lightColorScheme(
    primary = Color(0xFF0D0D0D),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE6F6F1),
    onPrimaryContainer = Color(0xFF0B7A5F),
    secondary = Color(0xFF10A37F),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFECECF1),
    onSecondaryContainer = Color(0xFF0D0D0D),
    tertiary = Color(0xFFB45309),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEF3C7),
    onTertiaryContainer = Color(0xFF78350F),
    background = Color(0xFFFAFAFB),
    onBackground = Color(0xFF0D0D0D),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0D0D0D),
    surfaceVariant = Color(0xFFF2F2F5),
    onSurfaceVariant = Color(0xFF6E6E80),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFAFAFB),
    surfaceContainer = Color(0xFFF7F7F8),
    surfaceContainerHigh = Color(0xFFEFEFF2),
    surfaceContainerHighest = Color(0xFFE5E5EA),
    outline = Color(0xFFD4D4DC),
    outlineVariant = Color(0xFFE5E5E5),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFFECECF1),
    onPrimary = Color(0xFF0D0D0D),
    primaryContainer = Color(0xFF0E2F26),
    onPrimaryContainer = Color(0xFF34D399),
    secondary = Color(0xFF10A37F),
    onSecondary = Color(0xFF04261D),
    secondaryContainer = Color(0xFF232328),
    onSecondaryContainer = Color(0xFFECECF1),
    tertiary = Color(0xFFF59E0B),
    onTertiary = Color(0xFF271A04),
    tertiaryContainer = Color(0xFF2E210C),
    onTertiaryContainer = Color(0xFFFCD34D),
    background = Color(0xFF0D0D0D),
    onBackground = Color(0xFFECECF1),
    surface = Color(0xFF0D0D0D),
    onSurface = Color(0xFFECECF1),
    surfaceVariant = Color(0xFF1D1D21),
    onSurfaceVariant = Color(0xFF8E8EA0),
    surfaceContainerLowest = Color(0xFF0A0A0B),
    surfaceContainerLow = Color(0xFF121214),
    surfaceContainer = Color(0xFF171717),
    surfaceContainerHigh = Color(0xFF1F1F23),
    surfaceContainerHighest = Color(0xFF28282D),
    outline = Color(0xFF3A3A42),
    outlineVariant = Color(0xFF26262A),
    error = Color(0xFFF87171),
    onError = Color(0xFF2B0B0E),
    errorContainer = Color(0xFF351416),
    onErrorContainer = Color(0xFFFCA5A5),
)

private val AdhTypography = Typography(
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.5).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.4).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.3).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.5.sp,
        lineHeight = 22.sp,
        letterSpacing = (-0.15).sp,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        lineHeight = 20.sp,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 17.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 13.5.sp,
        lineHeight = 18.sp,
        letterSpacing = 0.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.2.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        letterSpacing = 0.4.sp,
        fontFeatureSettings = "tnum",
    ),
)

private val AdhShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

object AdhThemeTokens {
    val colors: AdhExtendedColors
        @Composable get() = LocalAdhColors.current

    val monoBody: TextStyle
        @Composable get() = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Normal,
            fontSize = 13.sp,
            lineHeight = 19.sp,
            fontFeatureSettings = "tnum",
        )

    val monoSmall: TextStyle
        @Composable get() = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            fontSize = 11.5.sp,
            lineHeight = 16.sp,
            fontFeatureSettings = "tnum",
        )

    val monoMetric: TextStyle
        @Composable get() = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            fontSize = 22.sp,
            lineHeight = 26.sp,
            letterSpacing = (-0.5).sp,
            fontFeatureSettings = "tnum",
        )
}

@Composable
fun AdhTheme(
    themeChoice: AppThemeChoice = AppThemeChoice.SYSTEM,
    content: @Composable () -> Unit,
) {
    val dark = themeChoice.resolveDark(isSystemInDarkTheme())
    val colors = if (dark) DarkColors else LightColors
    val extended = if (dark) DarkExtended else LightExtended
    CompositionLocalProvider(LocalAdhColors provides extended) {
        MaterialTheme(
            colorScheme = colors,
            typography = AdhTypography,
            shapes = AdhShapes,
            content = content,
        )
    }
}
