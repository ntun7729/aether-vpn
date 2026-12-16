package com.aether.vpn

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale

/**
 * Aether Horizon visual system tokens (Dark + Light) with >= 4.5:1 text contrast.
 * Semantic warning/working and error colors remain strictly semantic regardless of accent preference.
 */
@Immutable
data class HorizonColors(
    val isDark: Boolean,
    val background: Color,
    val surface: Color,
    val surfaceElevated: Color,
    val surfaceRecessed: Color,
    val navBackground: Color,
    val navPill: Color,
    val border: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val connectedAccent: Color,
    val connectedOnAccent: Color,
    val disconnectedAccent: Color,
    val disconnectedOnAccent: Color,
    val workingAccent: Color,
    val workingOnAccent: Color,
    val errorAccent: Color,
    val errorOnAccent: Color,
    val uploadSeries: Color,
    val navAccent: Color,
    val iconTileBg: Color
) {
    fun accentFor(phase: ConnectionPhase): Pair<Color, Color> = when (phase) {
        ConnectionPhase.CONNECTED -> connectedAccent to connectedOnAccent
        ConnectionPhase.CONNECTING,
        ConnectionPhase.RECONNECTING,
        ConnectionPhase.OFFLINE,
        ConnectionPhase.DISCONNECTING -> workingAccent to workingOnAccent
        ConnectionPhase.FAILED -> errorAccent to errorOnAccent
        ConnectionPhase.DISCONNECTED,
        ConnectionPhase.NO_PROFILE -> disconnectedAccent to disconnectedOnAccent
    }
}

object HorizonSpacing {
    val OuterMargin = 20.dp
    val RelatedGap = 12.dp
    val SectionGap = 24.dp
    val CardRadius = 20.dp
    val PillRadius = 40.dp
    val MinTouchTarget = 48.dp
    val AppBarHeight = 56.dp
    val NavBarMinHeight = 72.dp
    val PrimaryActionHeight = 56.dp
    val RouteRowMinHeight = 76.dp
}

fun buildHorizonColors(
    isDark: Boolean,
    accentKey: String = "emerald",
    amoledBlack: Boolean = false,
    dynamicPrimary: Color? = null
): HorizonColors {
    // Decorative/navigation accent retains user preference while preserving >= 4.5:1 button contrast.
    val (customDarkAccent, customDarkOn, customLightAccent, customLightOn) = when (accentKey.lowercase(Locale.US)) {
        "cyan" -> QuadColor(Color(0xFF7CE8FF), Color(0xFF04222B), Color(0xFF006680), Color.White)
        "amber" -> QuadColor(Color(0xFFFFD17A), Color(0xFF281A02), Color(0xFF805100), Color.White)
        "violet" -> QuadColor(Color(0xFFCBB6FF), Color(0xFF1D0D3B), Color(0xFF5D35A8), Color.White)
        "crimson" -> QuadColor(Color(0xFFFFA8BA), Color(0xFF330612), Color(0xFFA61B3E), Color.White)
        "titanium" -> QuadColor(Color(0xFFC5D5E4), Color(0xFF0F1B26), Color(0xFF3D5266), Color.White)
        "monochrome" -> QuadColor(Color(0xFFE4ECF2), Color(0xFF0B131C), Color(0xFF2B3945), Color.White)
        "dynamic" -> {
            val dyn = dynamicPrimary
            if (dyn != null) {
                QuadColor(
                    if (isDark) Color(0xFF8AF0D2) else dyn,
                    Color(0xFF092921),
                    Color(0xFF006B56),
                    Color.White
                )
            } else {
                QuadColor(Color(0xFF8AF0D2), Color(0xFF092921), Color(0xFF006B56), Color.White)
            }
        }
        else -> QuadColor(Color(0xFF8AF0D2), Color(0xFF092921), Color(0xFF006B56), Color.White)
    }

    return if (isDark) {
        val bg = if (amoledBlack) Color(0xFF000000) else Color(0xFF09131E)
        val surface = if (amoledBlack) Color(0xFF0B1218) else Color(0xFF14232E)
        val elevated = if (amoledBlack) Color(0xFF121C24) else Color(0xFF1B2E3C)
        val recessed = if (amoledBlack) Color(0xFF060A0E) else Color(0xFF0E1B26)
        val navBg = if (amoledBlack) Color(0xFF060A0F) else Color(0xFF0D1A25)
        HorizonColors(
            isDark = true,
            background = bg,
            surface = surface,
            surfaceElevated = elevated,
            surfaceRecessed = recessed,
            navBackground = navBg,
            navPill = customDarkAccent.copy(alpha = 0.17f),
            border = Color(0xFF293944),
            textPrimary = Color(0xFFF3F7FA),
            textSecondary = Color(0xFFA7B8C6),
            textMuted = Color(0xFF8CA0B0),
            connectedAccent = customDarkAccent,
            connectedOnAccent = customDarkOn,
            disconnectedAccent = Color(0xFFA1C6FF),
            disconnectedOnAccent = Color(0xFF081F3A),
            workingAccent = Color(0xFFFFCF84),
            workingOnAccent = Color(0xFF2C1D04),
            errorAccent = Color(0xFFFFAB99),
            errorOnAccent = Color(0xFF330F0A),
            uploadSeries = Color(0xFFC3B3FF),
            navAccent = customDarkAccent,
            iconTileBg = Color(0xFF253E46)
        )
    } else {
        HorizonColors(
            isDark = false,
            background = Color(0xFFF3F7F8),
            surface = Color(0xFFFFFFFF),
            surfaceElevated = Color(0xFFE7EFF2),
            surfaceRecessed = Color(0xFFEAF1F4),
            navBackground = Color(0xFFFAFCFD),
            navPill = customLightAccent.copy(alpha = 0.14f),
            border = Color(0xFFD0DCE3),
            textPrimary = Color(0xFF12212A),
            textSecondary = Color(0xFF465F6C),
            textMuted = Color(0xFF536D7A),
            connectedAccent = customLightAccent,
            connectedOnAccent = customLightOn,
            disconnectedAccent = Color(0xFF245E9C),
            disconnectedOnAccent = Color(0xFFFFFFFF),
            workingAccent = Color(0xFF805100),
            workingOnAccent = Color(0xFFFFFFFF),
            errorAccent = Color(0xFFA42D26),
            errorOnAccent = Color(0xFFFFFFFF),
            uploadSeries = Color(0xFF6942AB),
            navAccent = customLightAccent,
            iconTileBg = customLightAccent.copy(alpha = 0.12f)
        )
    }
}

private data class QuadColor(val a: Color, val b: Color, val c: Color, val d: Color)

val LocalHorizonColors = compositionLocalOf { buildHorizonColors(isDark = true) }

val HorizonTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 36.sp,
        lineHeight = 42.sp,
        letterSpacing = (-1.1).sp
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 34.sp,
        letterSpacing = (-0.8).sp
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.4).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 24.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 24.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 11.sp,
        lineHeight = 16.sp,
        letterSpacing = 1.4.sp
    )
)

@Composable
fun resolveHorizonDarkMode(themeMode: String): Boolean = when (themeMode.lowercase(Locale.US)) {
    "light" -> false
    "dark" -> true
    else -> isSystemInDarkTheme()
}

@Composable
fun HorizonTheme(
    themeMode: String,
    accentTheme: String,
    amoledBlack: Boolean,
    dynamicPrimary: Color? = null,
    content: @Composable () -> Unit
) {
    val isDark = resolveHorizonDarkMode(themeMode)
    val colors = buildHorizonColors(
        isDark = isDark,
        accentKey = accentTheme,
        amoledBlack = amoledBlack,
        dynamicPrimary = dynamicPrimary
    )
    val scheme = if (isDark) {
        darkColorScheme(
            primary = colors.connectedAccent,
            onPrimary = colors.connectedOnAccent,
            secondary = colors.disconnectedAccent,
            onSecondary = colors.disconnectedOnAccent,
            background = colors.background,
            onBackground = colors.textPrimary,
            surface = colors.surface,
            onSurface = colors.textPrimary,
            surfaceVariant = colors.surfaceElevated,
            onSurfaceVariant = colors.textSecondary,
            outline = colors.border,
            error = colors.errorAccent,
            onError = colors.errorOnAccent
        )
    } else {
        lightColorScheme(
            primary = colors.connectedAccent,
            onPrimary = colors.connectedOnAccent,
            secondary = colors.disconnectedAccent,
            onSecondary = colors.disconnectedOnAccent,
            background = colors.background,
            onBackground = colors.textPrimary,
            surface = colors.surface,
            onSurface = colors.textPrimary,
            surfaceVariant = colors.surfaceElevated,
            onSurfaceVariant = colors.textSecondary,
            outline = colors.border,
            error = colors.errorAccent,
            onError = colors.errorOnAccent
        )
    }
    CompositionLocalProvider(LocalHorizonColors provides colors) {
        MaterialTheme(
            colorScheme = scheme,
            typography = HorizonTypography,
            content = content
        )
    }
}
