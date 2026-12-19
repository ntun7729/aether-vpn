package com.aether.vpn

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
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
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import java.util.Calendar
import java.util.Locale

/**
 * Aether Bloom 2.0 visual tokens — warm cream editorial paper & deep botanical night,
 * matched to the Bloom 2.0 specification with >= 4.5:1 text contrast on every surface.
 */
val BloomFrauncesFontFamily: FontFamily = FontFamily(
    Font(R.font.bloom_fraunces, weight = FontWeight.Normal),
    Font(R.font.bloom_fraunces, weight = FontWeight.Medium),
    Font(R.font.bloom_fraunces, weight = FontWeight.SemiBold)
)

@Immutable
data class BloomColors(
    val isNight: Boolean,
    val amoledBlack: Boolean,
    val paper: Color,
    val tile: Color,
    val base: Color,
    val fg: Color,
    val sub: Color,
    val line: Color,
    val btn: Color,
    val btnText: Color,
    val toggleOn: Color,
    val connectedDot: Color,
    val uploadAccent: Color,
    val warningAccent: Color,
    val errorAccent: Color,
    val scopeBg: Color,
    val scopeFg: Color,
    val scopeSub: Color,
    val scopeBase: Color,
    val scopeTile: Color,
    val scopeTraceDown: Color,
    val scopeTraceUp: Color,
    val mastButtonBg: Color,
    val mastFg: Color
)

object BloomSpacing {
    val PaperTopRadius = 32.dp
    val PaperHorizontalPadding = 22.dp
    val PrimaryActionHeight = 54.dp
    val PrimaryActionRadius = 30.dp
    val CardRadius = 20.dp
    val ScopeRadius = 24.dp
    val SearchRadius = 16.dp
    val SheetRadius = 28.dp
    val ThumbnailRadius = 13.dp
    val MinTouchTarget = 48.dp
    val NavBarMinHeight = 62.dp
}

fun buildBloomColors(isNight: Boolean, amoledBlack: Boolean = false): BloomColors {
    val scopeBg = Color(0xFF142922)
    val scopeFg = Color(0xFFF5F8EC)
    val scopeSub = Color(0xFFB6C9BE)
    val scopeBase = Color(0xFF223F35)
    val scopeTile = Color(0xFF3B6252)
    val scopeTraceDown = Color(0xFFB4EE99)
    val scopeTraceUp = Color(0xFFE59874)

    return if (isNight) {
        val paper = if (amoledBlack) Color(0xFF000000) else Color(0xFF142923)
        val tile = if (amoledBlack) Color(0xFF121C19) else Color(0xFF203730)
        val base = if (amoledBlack) Color(0xFF192722) else Color(0xFF223730)
        BloomColors(
            isNight = true,
            amoledBlack = amoledBlack,
            paper = paper,
            tile = tile,
            base = base,
            fg = Color(0xFFF6F1DF),
            sub = Color(0xFFB4C5BD),
            line = Color(0x24F6F1DF),
            btn = Color(0xFFA5E1B9),
            btnText = Color(0xFF10251F),
            toggleOn = Color(0xFF348163),
            connectedDot = Color(0xFF4CD69F),
            uploadAccent = Color(0xFFE59874),
            warningAccent = Color(0xFFF5C97B),
            errorAccent = Color(0xFFFF9B93),
            scopeBg = scopeBg,
            scopeFg = scopeFg,
            scopeSub = scopeSub,
            scopeBase = scopeBase,
            scopeTile = scopeTile,
            scopeTraceDown = scopeTraceDown,
            scopeTraceUp = scopeTraceUp,
            mastButtonBg = Color(0x26FFFFFF),
            mastFg = Color(0xFFFFF8EA)
        )
    } else {
        BloomColors(
            isNight = false,
            amoledBlack = false,
            paper = Color(0xFFFFFAF0),
            tile = Color(0xFFFFFDF8),
            base = Color(0xFFF1EDE3),
            fg = Color(0xFF202721),
            sub = Color(0xFF596559),
            line = Color(0x24202721),
            btn = Color(0xFF205943),
            btnText = Color(0xFFFFFFFF),
            toggleOn = Color(0xFF205943),
            connectedDot = Color(0xFF1AA876),
            uploadAccent = Color(0xFFCE7E59),
            warningAccent = Color(0xFF9A5B00),
            errorAccent = Color(0xFFB3261E),
            scopeBg = scopeBg,
            scopeFg = scopeFg,
            scopeSub = scopeSub,
            scopeBase = scopeBase,
            scopeTile = scopeTile,
            scopeTraceDown = scopeTraceDown,
            scopeTraceUp = scopeTraceUp,
            mastButtonBg = Color(0x63FFF3E6),
            mastFg = Color(0xFF21372C)
        )
    }
}

/**
 * Pure dark-mode resolution for Bloom:
 * - Preserves exact System / Light / Dark semantics when optional schedule is OFF.
 * - Optional 6 pm - 6 am schedule (labeled separately from System theme) activates Night
 *   between 18:00 and 05:59 local time when enabled.
 */
fun resolveBloomDarkModePure(
    themeMode: String,
    scheduleTheme: Boolean,
    systemDark: Boolean,
    hourOfDay24: Int
): Boolean {
    if (scheduleTheme) {
        return hourOfDay24 < 6 || hourOfDay24 >= 18
    }
    return when (themeMode.trim().lowercase(Locale.US)) {
        "light" -> false
        "dark" -> true
        else -> systemDark
    }
}

@Composable
fun resolveBloomDarkMode(themeMode: String, scheduleTheme: Boolean): Boolean {
    val systemDark = isSystemInDarkTheme()
    val hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)
    return resolveBloomDarkModePure(
        themeMode = themeMode,
        scheduleTheme = scheduleTheme,
        systemDark = systemDark,
        hourOfDay24 = hour
    )
}

/**
 * Maps BloomColors into HorizonColors so every shared production editor (Protocol, Apps & routing,
 * DNS & ad blocking, Encryption) renders natively in Bloom paper/forest tokens with zero Horizon slate leakage.
 */
fun bloomAsHorizonColors(bc: BloomColors): HorizonColors = HorizonColors(
    isDark = bc.isNight,
    amoledBlack = bc.amoledBlack,
    background = bc.paper,
    surface = bc.tile,
    surfaceElevated = bc.base,
    surfaceRecessed = bc.base,
    navBackground = bc.paper,
    navPill = bc.btn.copy(alpha = 0.14f),
    border = bc.line,
    divider = bc.line,
    textPrimary = bc.fg,
    textSecondary = bc.sub,
    textMuted = bc.sub.copy(alpha = 0.82f),
    connectedAccent = if (bc.isNight) bc.btn else bc.connectedDot,
    connectedOnAccent = bc.btnText,
    disconnectedAccent = bc.btn,
    disconnectedOnAccent = bc.btnText,
    workingAccent = bc.warningAccent,
    workingOnAccent = if (bc.isNight) Color(0xFF291A06) else Color(0xFFFFFFFF),
    errorAccent = bc.errorAccent,
    errorOnAccent = if (bc.isNight) Color(0xFF330D0B) else Color(0xFFFFFFFF),
    uploadSeries = bc.uploadAccent,
    navAccent = bc.btn,
    primaryButtonBg = bc.btn,
    primaryButtonText = bc.btnText,
    skyBase = if (bc.isNight) Color(0xFF162041) else Color(0xFFF7B9A5),
    headerButtonBg = bc.base,
    iconTileBg = bc.base
)

/**
 * Maps BloomColors into AetherPalette so shared fleet/domain-routing cards inherit Bloom styling natively.
 */
internal fun bloomAsAetherPalette(bc: BloomColors): AetherPalette = AetherPalette(
    bg = bc.paper,
    card = bc.tile,
    elevated = bc.base,
    recessed = bc.base,
    border = bc.line,
    specularTop = bc.line,
    accent = bc.btn,
    accentBright = bc.btn,
    onAccent = bc.btnText,
    dialCoreTop = bc.tile,
    dialCoreBottom = bc.paper,
    textPrimary = bc.fg,
    textSecondary = bc.sub,
    textDim = bc.sub.copy(alpha = 0.80f),
    signalAmber = bc.warningAccent,
    signalRose = bc.errorAccent
)

val LocalBloomColors = compositionLocalOf { buildBloomColors(isNight = false) }
val LocalBloomAdaptiveControls = compositionLocalOf { false }

val BloomTypography = Typography(
    displayLarge = TextStyle(
        fontFamily = BloomFrauncesFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 44.sp,
        lineHeight = 48.sp,
        letterSpacing = (-1.6).sp
    ),
    displayMedium = TextStyle(
        fontFamily = BloomFrauncesFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 36.sp,
        lineHeight = 41.sp,
        letterSpacing = (-1.2).sp
    ),
    headlineMedium = TextStyle(
        fontFamily = BloomFrauncesFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 25.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.8).sp
    ),
    titleLarge = TextStyle(
        fontFamily = BloomFrauncesFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 21.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.6).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.5.sp,
        lineHeight = 21.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.5.sp,
        lineHeight = 21.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        lineHeight = 19.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 12.sp,
        lineHeight = 16.sp
    )
)

private tailrec fun Context.findBloomActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findBloomActivity()
    else -> null
}

@Composable
fun BloomTheme(
    isNight: Boolean,
    amoledBlack: Boolean = false,
    content: @Composable () -> Unit
) {
    val bc = buildBloomColors(isNight = isNight, amoledBlack = amoledBlack)
    val hc = bloomAsHorizonColors(bc)
    val ap = bloomAsAetherPalette(bc)
    val view = LocalView.current

    if (!view.isInEditMode) {
        SideEffect {
            val window = view.context.findBloomActivity()?.window ?: return@SideEffect
            @Suppress("DEPRECATION")
            window.navigationBarColor = bc.paper.toArgb()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                window.isNavigationBarContrastEnforced = false
            }
            val ctrl = WindowCompat.getInsetsController(window, view)
            ctrl.isAppearanceLightStatusBars = !bc.isNight
            ctrl.isAppearanceLightNavigationBars = !bc.isNight
        }
    }

    val colorScheme = if (bc.isNight) {
        darkColorScheme(
            primary = bc.btn,
            onPrimary = bc.btnText,
            secondary = bc.toggleOn,
            onSecondary = Color(0xFFFFFFFF),
            background = bc.paper,
            onBackground = bc.fg,
            surface = bc.tile,
            onSurface = bc.fg,
            surfaceVariant = bc.base,
            onSurfaceVariant = bc.sub,
            outline = bc.line,
            error = bc.errorAccent,
            onError = Color(0xFF330D0B)
        )
    } else {
        lightColorScheme(
            primary = bc.btn,
            onPrimary = bc.btnText,
            secondary = bc.toggleOn,
            onSecondary = Color(0xFFFFFFFF),
            background = bc.paper,
            onBackground = bc.fg,
            surface = bc.tile,
            onSurface = bc.fg,
            surfaceVariant = bc.base,
            onSurfaceVariant = bc.sub,
            outline = bc.line,
            error = bc.errorAccent,
            onError = Color(0xFFFFFFFF)
        )
    }

    CompositionLocalProvider(
        LocalBloomColors provides bc,
        LocalBloomAdaptiveControls provides true,
        LocalHorizonColors provides hc,
        LocalAetherPalette provides ap
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = BloomTypography,
            content = content
        )
    }
}
