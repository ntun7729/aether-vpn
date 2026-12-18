package com.aether.vpn

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import java.util.Locale

/**
 * Aether Horizon ("A quiet lake at dusk") visual tokens for Dusk (Dark), Daylight (Light),
 * and AMOLED black. Semantic healthy/download, upload, warning, and error colors remain
 * strictly semantic with >= 4.5:1 text contrast regardless of accent preference.
 */
@Immutable
data class HorizonColors(
    val isDark: Boolean,
    val amoledBlack: Boolean = false,
    val background: Color,
    val surface: Color,
    val surfaceElevated: Color,
    val surfaceRecessed: Color,
    val navBackground: Color,
    val navPill: Color,
    val border: Color,
    val divider: Color,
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
    val primaryButtonBg: Color,
    val primaryButtonText: Color,
    val skyBase: Color,
    val headerButtonBg: Color,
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
    val OuterMargin = 21.dp
    val RelatedGap = 12.dp
    val SectionGap = 24.dp
    val GroupPadding = 16.dp
    val CardRadius = 19.dp
    val RouteRadius = 20.dp
    val SearchRadius = 15.dp
    val SheetRadius = 28.dp
    val PillRadius = 100.dp
    val MinTouchTarget = 48.dp
    val AppBarHeight = 52.dp
    val NavBarMinHeight = 64.dp
    val PrimaryActionHeight = 56.dp
    val RouteRowMinHeight = 74.dp
}

fun buildHorizonColors(
    isDark: Boolean,
    accentKey: String = "emerald",
    amoledBlack: Boolean = false,
    dynamicPrimary: Color? = null
): HorizonColors {
    // Interactive/selected accent defaults to Dusk warm peach (#FFC199) / Daylight burnt sienna (#A54019).
    // Custom accent options adjust interactive selection while preserving semantic health/upload/warning/error tokens.
    val (darkInteractive, lightInteractive) = when (accentKey.lowercase(Locale.US)) {
        "mint" -> Color(0xFF94E3CD) to Color(0xFF126951)
        "cyan" -> Color(0xFF8CDDF5) to Color(0xFF0E6178)
        "amber" -> Color(0xFFFFCF85) to Color(0xFF8A5000)
        "violet" -> Color(0xFFCBB6FF) to Color(0xFF5D35A8)
        "crimson" -> Color(0xFFFFAEBF) to Color(0xFFA22243)
        "titanium" -> Color(0xFFC5D5E4) to Color(0xFF3A4E63)
        "monochrome" -> Color(0xFFE4E6EE) to Color(0xFF283447)
        "dynamic" -> {
            val dyn = dynamicPrimary
            if (dyn != null) {
                (if (isDark) Color(0xFFFFC199) else Color(0xFFA54019)) to Color(0xFFA54019)
            } else {
                Color(0xFFFFC199) to Color(0xFFA54019)
            }
        }
        // "horizon", "emerald" (existing default), or unknown -> signature quiet-lake-at-dusk interactive accent
        else -> Color(0xFFFFC199) to Color(0xFFA54019)
    }

    return if (isDark) {
        val bg = if (amoledBlack) Color(0xFF000000) else Color(0xFF10131E)
        val surface = if (amoledBlack) Color(0xFF0E111A) else Color(0xFF1C202E)
        val elevated = if (amoledBlack) Color(0xFF161B29) else Color(0xFF24293B)
        val recessed = if (amoledBlack) Color(0xFF07090F) else Color(0xFF151829)
        HorizonColors(
            isDark = true,
            amoledBlack = amoledBlack,
            background = bg,
            surface = surface,
            surfaceElevated = elevated,
            surfaceRecessed = recessed,
            navBackground = bg,
            navPill = darkInteractive.copy(alpha = 0.14f),
            border = Color(0x22FFFFFF),
            divider = Color(0x17FFFFFF),
            textPrimary = Color(0xFFF7F6FB),
            textSecondary = Color(0xFFADB2C6),
            textMuted = Color(0xFF8B91A8),
            connectedAccent = Color(0xFF94E3CD),
            connectedOnAccent = Color(0xFF0B241E),
            disconnectedAccent = darkInteractive,
            disconnectedOnAccent = Color(0xFF251C19),
            workingAccent = Color(0xFFFFC978),
            workingOnAccent = Color(0xFF291A06),
            errorAccent = Color(0xFFFF9E96),
            errorOnAccent = Color(0xFF330D0B),
            uploadSeries = Color(0xFFA9BDFF),
            navAccent = darkInteractive,
            primaryButtonBg = Color(0xFFFFF1DF),
            primaryButtonText = Color(0xFF251C19),
            skyBase = Color(0xFF151829),
            headerButtonBg = Color(0x1AFFFFFF),
            iconTileBg = Color(0xFF23283A)
        )
    } else {
        HorizonColors(
            isDark = false,
            amoledBlack = false,
            background = Color(0xFFFAF8F4),
            surface = Color(0xFFEDEAE5),
            surfaceElevated = Color(0xFFE4E0D9),
            surfaceRecessed = Color(0xFFF3F0EB),
            navBackground = Color(0xFFFAF8F4),
            navPill = lightInteractive.copy(alpha = 0.12f),
            border = Color(0x261C2B42),
            divider = Color(0x201C2B42),
            textPrimary = Color(0xFF182339),
            textSecondary = Color(0xFF556174),
            textMuted = Color(0xFF5F6B7E),
            connectedAccent = Color(0xFF126951),
            connectedOnAccent = Color(0xFFFFFFFF),
            disconnectedAccent = lightInteractive,
            disconnectedOnAccent = Color(0xFFFFFFFF),
            workingAccent = Color(0xFF8F5400),
            workingOnAccent = Color(0xFFFFFFFF),
            errorAccent = Color(0xFFB3261E),
            errorOnAccent = Color(0xFFFFFFFF),
            uploadSeries = Color(0xFF3355AF),
            navAccent = lightInteractive,
            primaryButtonBg = Color(0xFF1C304C),
            primaryButtonText = Color(0xFFFFFFFF),
            skyBase = Color(0xFFC9DEF4),
            headerButtonBg = Color(0x52FFFFFF),
            iconTileBg = Color(0xFFE3DFD7)
        )
    }
}

val LocalHorizonColors = compositionLocalOf { buildHorizonColors(isDark = true) }

val HorizonTypography = Typography(
    displayMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 38.sp,
        lineHeight = 44.sp,
        letterSpacing = (-1.4).sp
    ),
    displaySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 32.sp,
        lineHeight = 38.sp,
        letterSpacing = (-1.1).sp
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.7).sp
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.5).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 22.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 22.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 19.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp
    )
)

@Composable
fun resolveHorizonDarkMode(themeMode: String): Boolean = when (themeMode.lowercase(Locale.US)) {
    "light" -> false
    "dark" -> true
    else -> isSystemInDarkTheme()
}

private fun Context.findActivity(): Activity? {
    var ctx: Context? = this
    while (ctx is ContextWrapper) {
        if (ctx is Activity) return ctx
        ctx = ctx.baseContext
    }
    return null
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
    val view = LocalView.current
    SideEffect {
        val window = view.context.findActivity()?.window
        if (window != null) {
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = !isDark
            controller.isAppearanceLightNavigationBars = !isDark
        }
    }

    val scheme = if (isDark) {
        darkColorScheme(
            primary = colors.navAccent,
            onPrimary = colors.primaryButtonText,
            secondary = colors.connectedAccent,
            onSecondary = colors.connectedOnAccent,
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
            primary = colors.navAccent,
            onPrimary = Color.White,
            secondary = colors.connectedAccent,
            onSecondary = colors.connectedOnAccent,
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
