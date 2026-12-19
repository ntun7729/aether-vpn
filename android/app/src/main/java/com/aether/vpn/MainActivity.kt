package com.aether.vpn

import aethermobile.Aethermobile
import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.util.LruCache
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.repeatOnLifecycle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.sin

// Dynamic Obsidian / Pure AMOLED + Accent Theme System
internal data class AetherPalette(
    val bg: Color,
    val card: Color,
    val elevated: Color,
    val recessed: Color,
    val border: Color,
    val specularTop: Color,
    val accent: Color,
    val accentBright: Color,
    val onAccent: Color,
    val dialCoreTop: Color,
    val dialCoreBottom: Color,
    val textPrimary: Color = Color(0xFFFAFAFA),
    val textSecondary: Color = Color(0xFFA1A1AA),
    val textDim: Color = Color(0xFF71717A),
    val signalAmber: Color = Color(0xFFF59E0B),
    val signalRose: Color = Color(0xFFF43F5E)
)

private fun buildAetherPalette(
    accentKey: String,
    amoledBlack: Boolean,
    dynamicPrimary: Color? = null,
    dynamicSecondary: Color? = null
): AetherPalette {
    val bg = if (amoledBlack) Color(0xFF000000) else Color(0xFF09090B)
    val card = if (amoledBlack) Color(0xFF08080B) else Color(0xFF111114)
    val elevated = if (amoledBlack) Color(0xFF121216) else Color(0xFF18181B)
    val recessed = if (amoledBlack) Color(0xFF040406) else Color(0xFF0D0D10)
    val border = if (amoledBlack) Color(0xFF1D1D24) else Color(0xFF242429)
    val specularTop = Color.White.copy(alpha = if (amoledBlack) 0.13f else 0.10f)

    return when (accentKey.lowercase(Locale.US)) {
        "cyan" -> AetherPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed,
            border = border, specularTop = specularTop,
            accent = Color(0xFF06B6D4),
            accentBright = Color(0xFF22D3EE),
            onAccent = Color(0xFF031419),
            dialCoreTop = Color(0xFF0C222A),
            dialCoreBottom = Color(0xFF071115)
        )
        "amber" -> AetherPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed,
            border = border, specularTop = specularTop,
            accent = Color(0xFFF59E0B),
            accentBright = Color(0xFFFBBF24),
            onAccent = Color(0xFF1A1102),
            dialCoreTop = Color(0xFF261D0D),
            dialCoreBottom = Color(0xFF120E07)
        )
        "violet" -> AetherPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed,
            border = border, specularTop = specularTop,
            accent = Color(0xFF8B5CF6),
            accentBright = Color(0xFFA78BFA),
            onAccent = Color(0xFF140926),
            dialCoreTop = Color(0xFF1E1433),
            dialCoreBottom = Color(0xFF0E091A)
        )
        "crimson" -> AetherPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed,
            border = border, specularTop = specularTop,
            accent = Color(0xFFE11D48),
            accentBright = Color(0xFFFB7185),
            onAccent = Color(0xFF1F050B),
            dialCoreTop = Color(0xFF2B1018),
            dialCoreBottom = Color(0xFF14070B)
        )
        "titanium" -> AetherPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed,
            border = border, specularTop = specularTop,
            accent = Color(0xFF94A3B8),
            accentBright = Color(0xFFE2E8F0),
            onAccent = Color(0xFF0B111A),
            dialCoreTop = Color(0xFF1D2430),
            dialCoreBottom = Color(0xFF0D1117)
        )
        "dynamic" -> {
            val acc = dynamicPrimary ?: Color(0xFF38BDF8)
            val brt = dynamicSecondary ?: acc
            AetherPalette(
                bg = bg, card = card, elevated = elevated, recessed = recessed,
                border = border, specularTop = specularTop,
                accent = acc,
                accentBright = brt,
                onAccent = Color(0xFF080A0F),
                dialCoreTop = acc.copy(alpha = 0.22f),
                dialCoreBottom = bg
            )
        }
        "monochrome" -> AetherPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed,
            border = border, specularTop = specularTop,
            accent = Color(0xFFD4D4D8),
            accentBright = Color(0xFFFAFAFA),
            onAccent = Color(0xFF09090B),
            dialCoreTop = Color(0xFF212127),
            dialCoreBottom = Color(0xFF101014)
        )
        else -> AetherPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed,
            border = border, specularTop = specularTop,
            accent = Color(0xFF10B981),
            accentBright = Color(0xFF34D399),
            onAccent = Color(0xFF04140E),
            dialCoreTop = Color(0xFF10241D),
            dialCoreBottom = Color(0xFF09120F)
        )
    }
}

private val DefaultAetherPalette = buildAetherPalette("emerald", false)
internal val LocalAetherPalette = compositionLocalOf { DefaultAetherPalette }

private val BgCarbon: Color @Composable get() = LocalAetherPalette.current.bg
private val SurfaceCard: Color @Composable get() = LocalAetherPalette.current.card
private val SurfaceElevated: Color @Composable get() = LocalAetherPalette.current.elevated
private val SurfaceRecessed: Color @Composable get() = LocalAetherPalette.current.recessed
private val BorderHairline: Color @Composable get() = LocalAetherPalette.current.border
private val SignalEmerald: Color @Composable get() = LocalAetherPalette.current.accent
private val SignalEmeraldBright: Color @Composable get() = LocalAetherPalette.current.accentBright
private val OnEmeraldDark: Color @Composable get() = LocalAetherPalette.current.onAccent

private val TextPrimary: Color @Composable get() = LocalAetherPalette.current.textPrimary
private val TextSecondary: Color @Composable get() = LocalAetherPalette.current.textSecondary
private val TextDim: Color @Composable get() = LocalAetherPalette.current.textDim
private val SignalAmber: Color @Composable get() = LocalAetherPalette.current.signalAmber
private val SignalRose: Color @Composable get() = LocalAetherPalette.current.signalRose

@Composable
private fun specularCardBorderBrush(highlightAccent: Boolean = false): Brush {
    val p = LocalAetherPalette.current
    val top = if (highlightAccent) p.accentBright.copy(alpha = 0.55f) else p.specularTop
    val bottom = if (highlightAccent) p.accent.copy(alpha = 0.20f) else p.border.copy(alpha = 0.75f)
    return Brush.verticalGradient(listOf(top, p.border, bottom))
}

private fun Modifier.tactileClickable(
    enabled: Boolean = true,
    pressedScale: Float = 0.975f,
    onClick: () -> Unit
): Modifier = composed {
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val scaleVal by animateFloatAsState(
        targetValue = if (pressed && enabled) pressedScale else 1f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMedium
        ),
        label = "tactileScale"
    )
    this
        .scale(scaleVal)
        .clickable(
            interactionSource = interactionSource,
            indication = null,
            enabled = enabled,
            onClick = onClick
        )
}

private data class FloatingSaveState(
    val label: String,
    val onApply: () -> Unit
)

class MainActivity : ComponentActivity() {

    private val pendingDeepLinkUri = mutableStateOf<String?>(null)
    private val vpnPermissionDeclined = mutableStateOf(false)

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private fun captureDeepLink(intent: Intent?) {
        val raw = intent?.dataString?.trim() ?: return
        if (raw.startsWith("aether://", ignoreCase = true)) {
            pendingDeepLinkUri.value = raw
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureDeepLink(intent)
    }

    private var pendingStartCommandId: Long = 0L

    private val vpnPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            vpnPermissionDeclined.value = false
            val cmd = pendingStartCommandId
            pendingStartCommandId = 0L
            startVpnService(cmd)
        } else {
            pendingStartCommandId = 0L
            vpnPermissionDeclined.value = true
        }
    }

    private fun requestAndStartVpn(commandId: Long = 0L) {
        vpnPermissionDeclined.value = false
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingStartCommandId = commandId
            vpnPermLauncher.launch(prepareIntent)
        } else {
            startVpnService(commandId)
        }
    }

    private fun startVpnService(commandId: Long = 0L) {
        val intent = Intent(this, AetherVpnService::class.java).apply {
            action = AetherVpnService.ACTION_START
            if (commandId > 0L) putExtra(AetherVpnService.EXTRA_COMMAND_ID, commandId)
        }
        try {
            startForegroundService(intent)
        } catch (t: Throwable) {
            Toast.makeText(this, "Could not start VPN service: ${t.message ?: "system blocked"}", Toast.LENGTH_LONG).show()
        }
    }

    private fun reconnectVpnService(commandId: Long = 0L) {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingStartCommandId = commandId
            vpnPermLauncher.launch(prepareIntent)
            return
        }
        val intent = Intent(this, AetherVpnService::class.java).apply {
            action = AetherVpnService.ACTION_RECONNECT
            if (commandId > 0L) putExtra(AetherVpnService.EXTRA_COMMAND_ID, commandId)
        }
        try {
            startForegroundService(intent)
        } catch (t: Throwable) {
            Toast.makeText(this, "Could not reconnect VPN service: ${t.message ?: "system blocked"}", Toast.LENGTH_LONG).show()
        }
    }

    private fun stopVpnService() {
        val intent = Intent(this, AetherVpnService::class.java).apply {
            action = AetherVpnService.ACTION_STOP
        }
        try {
            startService(intent)
        } catch (_: Throwable) {
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        captureDeepLink(intent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )
        setContent {
            val initialCfg = remember { ConfigStore.load(this) }
            AetherApp(
                initial = initialCfg,
                deepLinkUri = pendingDeepLinkUri.value,
                vpnPermissionDeclined = vpnPermissionDeclined.value,
                onClearPermissionDeclined = { vpnPermissionDeclined.value = false },
                onDeepLinkHandled = { pendingDeepLinkUri.value = null },
                onSave = {
                    ConfigStore.save(this, it)
                    AetherWidgetProvider.updateAllWidgets(this)
                },
                onConnect = { cfg ->
                    ConfigStore.save(this, cfg)
                    AetherWidgetProvider.updateAllWidgets(this)
                    requestAndStartVpn()
                },
                onReconnect = { cfg ->
                    ConfigStore.save(this, cfg)
                    AetherWidgetProvider.updateAllWidgets(this)
                    reconnectVpnService()
                },
                onReconnectWithCommandId = { cfg, cmdId ->
                    ConfigStore.save(this, cfg)
                    AetherWidgetProvider.updateAllWidgets(this)
                    reconnectVpnService(cmdId)
                },
                onDisconnect = { stopVpnService() }
            )
        }
    }
}

private enum class MenuRoute(val title: String) {
    DIAGNOSTICS("Diagnostics & Speedtest"),
    ROUTES("Server & Routes"),
    PROTOCOL("Protocol & Transport"),
    ENCRYPTION("Encryption & Stealth"),
    DNS_SHIELD("DNS & AdBlock"),
    BYPASS_APPS("Split Tunneling & Apps"),
    ACCESS_KEY("Access Key & Appearance")
}

private data class LiveTelemetry(
    val running: Boolean = false,
    val connecting: Boolean = false,
    val endpoint: String = "Disconnected",
    val carriers: Int = 0,
    val streams: Int = 0,
    val rttMs: Long = 0,
    val jitterMs: Long = 0,
    val txBytes: Long = 0,
    val rxBytes: Long = 0,
    val failovers: Long = 0,
    val downMbps: Double = 0.0,
    val upMbps: Double = 0.0,
    val connectedSec: Long = 0,
    val activeTransport: String = "",
    val udpMode: String = "",
    val zeroCopyActive: Boolean = false,
    val realityActive: Boolean = false,
    val pqActive: Boolean = false,
    val pqLevel: String = "",
    val transcriptBound: Boolean = false,
    val echAccepted: Boolean = false,
    val fakeIpActive: Boolean = false,
    val fakeIpEntries: Int = 0,
    val handshakeMs: Long = 0,
    val protocolVersion: Int = 1,
    val ratchetEpoch: Int = 0,
    val zeroRttUsed: Boolean = false,
    val fecRecovered: Long = 0,
    val sackRetransmits: Long = 0,
    val carrierList: List<HomeCarrierPulse> = emptyList()
)

private data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val icon: ImageBitmap?
)

private fun fmtDuration(sec: Long): String {
    val h = sec / 3600
    val m = (sec % 3600) / 60
    val s = sec % 60
    return if (h > 0) {
        String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    } else {
        String.format(Locale.US, "%02d:%02d", m, s)
    }
}

private fun extractHost(url: String): String {
    val trimmed = url.trim()
    if (trimmed.isEmpty()) return "Not configured"
    return try {
        val parsed = URI(trimmed).host
        if (!parsed.isNullOrBlank()) {
            parsed
        } else {
            trimmed.removePrefix("wss://").removePrefix("ws://").removePrefix("https://").removePrefix("http://").substringBefore("/")
        }
    } catch (_: Exception) {
        trimmed.removePrefix("wss://").removePrefix("ws://").removePrefix("https://").removePrefix("http://").substringBefore("/")
    }
}

private fun transportLabel(transport: String): String = when (transport.lowercase(Locale.US)) {
    "spectra-quic" -> "Spectra QUIC"
    "spectra-reality" -> "Spectra REALITY"
    "spectra-h3-dgram" -> "Spectra H3+DG"
    "spectra-h3" -> "Spectra H3"
    "spectra-h2" -> "Spectra H2"
    "spectra", "sp" -> "Spectra"
    "quanta-h3" -> "Quanta H3"
    "quanta-h2" -> "Quanta H2"
    "quanta", "q" -> "Quanta"
    "strata", "prism", "multi_alpn", "multialpn", "media", "video", "stream" -> "Strata"
    "phantom", "hybrid" -> "PHANTOM"
    "vortex", "xhttp", "h2", "grpc", "rpc", "wsh2", "ws_h2", "asset" -> "Vortex"
    "helix", "range", "sse", "pulse", "doh" -> "Helix v2.1"
    "ws" -> "WebSocket"
    "h3", "http3", "http/3", "quic", "quic_multi" -> "H3 QUIC"
    else -> "AUTO"
}

private fun stripedLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "smart", "auto" -> "Smart Auto"
    "striped" -> "Striped"
    "pinned" -> "Pinned"
    else -> "Smart Auto"
}

private fun uaProfileLabel(ua: String): String = when (ua.lowercase(Locale.US)) {
    "chrome" -> "Chrome"
    "firefox" -> "Firefox"
    "safari" -> "Safari"
    "ios" -> "iOS"
    "api_sdk" -> "API SDK"
    "random" -> "Random"
    else -> "Auto"
}

private fun alpnModeLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "h3", "http/3", "http3" -> "H3"
    "h2" -> "H2"
    "http/1.1" -> "HTTP/1.1"
    else -> "Auto"
}

private fun connRotateLabel(sec: Int): String = when {
    sec <= 0 -> "Off"
    sec % 60 == 0 -> "${sec / 60}m"
    else -> "${sec}s"
}

private fun rekeyLabel(min: Int): String = if (min <= 0) "Off" else "${min}m"

private fun shortCipherName(cipher: String): String = when (cipher.lowercase(Locale.US)) {
    "aes-256-gcm" -> "AES-256"
    "aes-128-gcm" -> "AES-128"
    "chacha20-poly1305" -> "ChaCha20"
    "none" -> "TLS-Only"
    else -> "XChaCha20"
}

private fun fullCipherName(cipher: String): String = when (cipher.lowercase(Locale.US)) {
    "aes-256-gcm" -> "AES-256-GCM"
    "aes-128-gcm" -> "AES-128-GCM"
    "chacha20-poly1305" -> "ChaCha20-Poly1305"
    "none" -> "TLS-Only (VLESS)"
    else -> "XChaCha20-Poly1305"
}

private fun fingerprintLabel(fp: String): String = when (fp.lowercase(Locale.US)) {
    "firefox" -> "Firefox"
    "safari" -> "Safari"
    "ios" -> "iOS"
    "randomized", "random" -> "Random"
    else -> "Chrome"
}

private fun protocolProfileLabel(profile: String): String = when (profile.lowercase(Locale.US)) {
    "spectra" -> "Aether-Spectra"
    "quanta" -> "Aether-Quanta"
    "strata", "prism" -> "Aether-Strata"
    "phantom" -> "PHANTOM"
    "fast" -> "Aether-Fast"
    "ghost" -> "Aether-Ghost"
    "custom" -> "Custom"
    else -> "Aether-Mux"
}

private fun fragmentLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "balanced" -> "Balanced"
    "strict" -> "Strict"
    "record" -> "SNI Split"
    else -> "Off"
}

private fun pqLevelLabel(level: String, pqEnabled: Boolean): String = when {
    !pqEnabled || level.equals("off", ignoreCase = true) -> "X25519 ONLY"
    level.equals("1024", ignoreCase = true) -> "ML-KEM-1024 ✓"
    else -> "ML-KEM-768 ✓"
}

private fun windowProfileShort(profile: String): String = when (profile.lowercase(Locale.US)) {
    "max" -> "Max Speed"
    "balanced" -> "Balanced"
    "gaming" -> "Gaming"
    else -> "Auto"
}

private fun windowProfileDetail(profile: String): String = when (profile.lowercase(Locale.US)) {
    "max" -> "60KB / 16MB"
    "balanced" -> "32KB / 1MB"
    "gaming" -> "16KB / 256KB"
    else -> "BDP Adaptive"
}

private fun normalizedPath(path: String): String {
    val trimmed = path.trim().trimEnd('/')
    if (trimmed.isEmpty() || trimmed.equals("/health", ignoreCase = true)) return "/ws/sync"
    return if (trimmed.startsWith("/")) trimmed else "/$trimmed"
}

internal fun inferProtocolProfile(c: AetherConfig): String = when {
    c.cipher.equals("xchacha20-poly1305", ignoreCase = true) &&
        c.transport.equals("spectra", ignoreCase = true) &&
        c.pqLevel.equals("1024", ignoreCase = true) -> "spectra"
    c.cipher.equals("xchacha20-poly1305", ignoreCase = true) &&
        c.transport.equals("quanta", ignoreCase = true) &&
        c.pqLevel.equals("1024", ignoreCase = true) -> "quanta"
    c.cipher.equals("xchacha20-poly1305", ignoreCase = true) &&
        (c.transport.equals("strata", ignoreCase = true) || c.transport.equals("prism", ignoreCase = true)) &&
        c.pqLevel.equals("1024", ignoreCase = true) &&
        c.wireMask &&
        c.carriers == 4 -> "strata"
    c.cipher.equals("xchacha20-poly1305", ignoreCase = true) &&
        c.transport.equals("phantom", ignoreCase = true) &&
        c.pqLevel.equals("1024", ignoreCase = true) &&
        c.morphMode.equals("phantom", ignoreCase = true) &&
        c.totpPaths &&
        c.carriers == 4 -> "phantom"
    c.cipher.equals("none", ignoreCase = true) &&
        c.transport.equals("ws", ignoreCase = true) &&
        c.paddingMode.equals("off", ignoreCase = true) &&
        c.fragmentMode.equals("off", ignoreCase = true) &&
        c.windowProfile.equals("max", ignoreCase = true) &&
        c.carriers == 4 -> "fast"
    c.cipher.equals("xchacha20-poly1305", ignoreCase = true) &&
        (c.transport.equals("vortex", ignoreCase = true) || c.transport.equals("xhttp", ignoreCase = true)) &&
        c.fingerprint.equals("randomized", ignoreCase = true) &&
        c.paddingMode.equals("stealth", ignoreCase = true) &&
        c.fragmentMode.equals("strict", ignoreCase = true) &&
        c.windowProfile.equals("balanced", ignoreCase = true) &&
        c.carriers == 4 -> "ghost"
    c.cipher.equals("xchacha20-poly1305", ignoreCase = true) &&
        c.transport.equals("auto", ignoreCase = true) &&
        c.fingerprint.equals("chrome", ignoreCase = true) &&
        c.paddingMode.equals("balanced", ignoreCase = true) &&
        c.fragmentMode.equals("off", ignoreCase = true) &&
        (c.windowProfile.equals("auto", ignoreCase = true) || c.windowProfile.equals("max", ignoreCase = true)) &&
        c.carriers == 4 -> "mux"
    else -> "custom"
}

private fun dnsLabel(preset: String): String = when (preset.lowercase(Locale.US)) {
    "adguard_doh" -> "AdGuard DoH"
    "adguard_doq" -> "AdGuard DoQ"
    "cloudflare_doh" -> "CF DoH"
    "quad9_doh" -> "Quad9 DoH"
    "cloudflare" -> "Cloudflare"
    "google" -> "Google"
    "custom" -> "Custom"
    else -> "AdGuard"
}

private fun adblockPresetShortLabel(preset: String): String = when (preset.lowercase(Locale.US)) {
    "off" -> "Off"
    "hagezi_light" -> "HaGeZi Light"
    "hagezi_pro" -> "HaGeZi Pro"
    "oisd_small" -> "OISD Small"
    "oisd_big" -> "OISD Big"
    else -> "HaGeZi Light"
}

private fun buildClientSyncUrl(endpointUrl: String, customPath: String): String? {
    val raw = endpointUrl.trim()
    if (raw.isEmpty()) return null
    val httpUrl = when {
        raw.startsWith("wss://", ignoreCase = true) -> "https://" + raw.substring(6)
        raw.startsWith("ws://", ignoreCase = true) -> "http://" + raw.substring(5)
        raw.startsWith("https://", ignoreCase = true) || raw.startsWith("http://", ignoreCase = true) -> raw
        else -> "https://$raw"
    }
    return try {
        val uri = URI(httpUrl)
        val scheme = uri.scheme ?: "https"
        val authority = uri.rawAuthority ?: return null
        val customClean = customPath.trim().trimEnd('/')
        val rawPath = (uri.rawPath ?: "").trim().trimEnd('/')
        val basePath = when {
            customClean.isNotEmpty() && !customClean.equals("/health", ignoreCase = true) && !customClean.equals("/ws/sync", ignoreCase = true) ->
                normalizedPath(customClean)
            rawPath.isNotEmpty() && !rawPath.equals("/health", ignoreCase = true) -> rawPath
            else -> normalizedPath(customPath)
        }
        "$scheme://$authority$basePath/cfg"
    } catch (_: Exception) {
        null
    }
}

private fun sha256HexLower(data: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(data)
    val sb = StringBuilder(digest.size * 2)
    for (b in digest) sb.append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
    return sb.toString()
}

private fun hmacSha256HexLower(key: String, msg: String): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    val raw = mac.doFinal(msg.toByteArray(Charsets.UTF_8))
    val sb = StringBuilder(raw.size * 2)
    for (b in raw) sb.append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
    return sb.toString()
}

private val syncNonceRng = SecureRandom()

private fun applySyncAuthHeaders(conn: HttpURLConnection, method: String, psk: String, body: ByteArray) {
    val ts = (System.currentTimeMillis() / 1000L).toString()
    val nonceBytes = ByteArray(8)
    syncNonceRng.nextBytes(nonceBytes)
    val nonce = buildString(16) {
        for (b in nonceBytes) append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
    }
    val sig = buildHttpSyncSignature(method, ts, nonce, body, psk)
    conn.setRequestProperty("X-Sync-Ts", ts)
    conn.setRequestProperty("X-Sync-Nonce", nonce)
    conn.setRequestProperty("X-Sync-Auth", sig)
}

private fun syncCandidateUrls(cfg: AetherConfig): List<String> {
    val seen = LinkedHashSet<String>()
    if (cfg.primaryUrl.isNotBlank()) seen.add(cfg.primaryUrl.trim())
    if (cfg.fallbackUrl.isNotBlank()) seen.add(cfg.fallbackUrl.trim())
    for (node in cfg.savedNodes) {
        if (node.url.isNotBlank()) seen.add(node.url.trim())
    }
    return seen.toList()
}

private fun appVersionInfo(context: android.content.Context): Pair<String, Long> = try {
    val pi = context.packageManager.getPackageInfo(context.packageName, 0)
    val name = pi.versionName ?: "18.6.0"
    val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
    name to code
} catch (_: Throwable) {
    "18.6.0" to 72L
}

private fun postConfigOverHttps(cfg: AetherConfig, includeFallback: Boolean = true): Long? {
    val candidates = syncCandidateUrls(cfg)
    if (candidates.isEmpty() || cfg.psk.isBlank()) return null
    val patchStr = cfg.toSyncPatchJson(includeFallback = includeFallback)
    val payload = patchStr.toByteArray(Charsets.UTF_8)

    // 0. Preferred Go core HTTPS sync (/cfg): uTLS Chrome + TOTP + Clean Domain/IP + SNI + Host + CustomPath!
    try {
        val raw = Aethermobile.pushServerConfigHTTP(cfg.toCoreJson(), patchStr)
        if (raw.isNotBlank()) {
            val root = JSONObject(raw)
            if (root.optBoolean("ok", false)) {
                val srvTs = root.optJSONObject("sync_config")?.optLong("updated_at", 0L) ?: 0L
                return if (srvTs > 0L) srvTs else System.currentTimeMillis()
            }
        }
    } catch (_: Throwable) {
    }

    // 1. Stealth PSK-HMAC client sync route (/cfg) fallback via Android HTTPS stack
    for (ep in candidates) {
        val urlStr = buildClientSyncUrl(ep, cfg.customPath) ?: continue
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 5000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                applySyncAuthHeaders(this, "POST", cfg.psk, payload)
            }
            conn.outputStream.use { it.write(payload) }
            val code = conn.responseCode
            val ct = (conn.contentType ?: "").lowercase(Locale.US)
            if (code in 200..299 && ct.contains("application/json")) {
                val respBody = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                val root = JSONObject(respBody)
                if (root.optBoolean("ok", false)) {
                    val srvTs = root.optJSONObject("sync_config")?.optLong("updated_at", 0L) ?: 0L
                    return if (srvTs > 0L) srvTs else System.currentTimeMillis()
                }
            }
        } catch (_: Throwable) {
        } finally {
            try { conn?.disconnect() } catch (_: Throwable) {}
        }
    }
    return null
}

private fun fetchSyncOverHttps(cfg: AetherConfig): String? {
    val candidates = syncCandidateUrls(cfg)
    if (candidates.isEmpty() || cfg.psk.isBlank()) return null

    // 0. Preferred Go core HTTPS pull (/cfg): uTLS Chrome + TOTP + Clean Domain/IP + SNI + Host + CustomPath!
    try {
        val raw = Aethermobile.pullServerConfigHTTP(cfg.toCoreJson())
        if (raw.isNotBlank()) {
            val parsed = JSONObject(raw)
            if (parsed.has("updated_at") || parsed.has("cipher") || parsed.has("dns_preset")) {
                return raw
            }
        }
    } catch (_: Throwable) {
    }

    // 1. Stealth PSK-HMAC client sync route (/cfg) fallback via Android HTTPS stack
    for (ep in candidates) {
        val urlStr = buildClientSyncUrl(ep, cfg.customPath) ?: continue
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("Accept", "application/json")
                applySyncAuthHeaders(this, "GET", cfg.psk, ByteArray(0))
            }
            val code = conn.responseCode
            val ct = (conn.contentType ?: "").lowercase(Locale.US)
            if (code in 200..299 && ct.contains("application/json")) {
                val respBody = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                val parsed = JSONObject(respBody)
                if (parsed.has("updated_at") || parsed.has("cipher") || parsed.has("dns_preset")) {
                    return respBody
                }
            }
        } catch (_: Throwable) {
        } finally {
            try { conn?.disconnect() } catch (_: Throwable) {}
        }
    }
    return null
}

private val appIconCache = LruCache<String, ImageBitmap>(96)

@Composable
private fun AetherApp(
    initial: AetherConfig,
    deepLinkUri: String?,
    vpnPermissionDeclined: Boolean,
    onClearPermissionDeclined: () -> Unit,
    onDeepLinkHandled: () -> Unit,
    onSave: (AetherConfig) -> Unit,
    onConnect: (AetherConfig) -> Unit,
    onReconnect: (AetherConfig) -> Unit,
    onReconnectWithCommandId: (AetherConfig, Long) -> Unit,
    onDisconnect: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var tab by remember { mutableIntStateOf(0) } // 0 = Home, 1 = Settings
    var menuSubPage by remember { mutableStateOf<MenuRoute?>(null) }
    var updateState by remember { mutableStateOf<UpdateUiState>(UpdateUiState.Idle) }
    var showUpdateDialog by remember { mutableStateOf(false) }
    var bannerMessage by remember { mutableStateOf<AetherBannerMessage?>(null) }

    fun showBanner(text: String, tone: BannerTone = BannerTone.INFO) {
        bannerMessage = AetherBannerMessage(id = System.nanoTime(), text = text, tone = tone)
    }

    var cfg by remember { mutableStateOf(initial) }
    val latestCfg by rememberUpdatedState(cfg)

    var telemetry by remember { mutableStateOf(LiveTelemetry()) }
    var horizonTelemetry by remember { mutableStateOf(HorizonTelemetrySample()) }
    var throughputTracker by remember { mutableStateOf(BloomThroughputTrackerState()) }
    var sessionHistory by remember { mutableStateOf<List<ThroughputHistoryPoint>>(emptyList()) }
    var timelineEvents by remember { mutableStateOf<List<SessionTimelineEvent>>(emptyList()) }
    var serviceSnapshot by remember { mutableStateOf(AetherServiceStateStore.snapshot) }
    var nowElapsedMs by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    var serverSyncFailed by remember { mutableStateOf(false) }
    var pendingConfigBannerDismissed by remember { mutableStateOf(false) }
    var confirmedRoutePair by remember {
        mutableStateOf(
            ConfigStore.loadConfirmedRoutePair(context) ?: confirmedRoutePairFromConfig(initial)
        )
    }
    var pendingRouteSwitch by remember { mutableStateOf(ConfigStore.loadPendingRouteSwitch(context)) }
    var downHistory by remember { mutableStateOf(List(30) { 0f }) }
    var upHistory by remember { mutableStateOf(List(30) { 0f }) }
    var peakMbps by remember { mutableDoubleStateOf(0.0) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var syncJob by remember { mutableStateOf<Job?>(null) }
    var pendingReconnect by remember { mutableStateOf(false) }
    var dnsPullGen by remember { mutableIntStateOf(0) }
    var floatingSave by remember { mutableStateOf<FloatingSaveState?>(null) }
    val (curAppVersion, curAppVersionCode) = remember { appVersionInfo(context) }

    // Hoisted Diagnostics session state so switching tabs/screens never loses an active Speedtest, Security Check, or Benchmark!
    var diagState by remember { mutableStateOf(DiagSessionState()) }
    var speedTestJob by remember { mutableStateOf<Job?>(null) }
    var secCheckJob by remember { mutableStateOf<Job?>(null) }
    var benchJob by remember { mutableStateOf<Job?>(null) }
    var updateDownloadJob by remember { mutableStateOf<Job?>(null) }

    fun clearPrimaryNodeTransportOverride(c: AetherConfig): AetherConfig {
        val p = c.primaryUrl.trim()
        if (p.isBlank() || c.savedNodes.isEmpty()) return c
        val updatedNodes = c.savedNodes.map { n ->
            if (n.url.trim().equals(p, ignoreCase = true) && n.transport.isNotBlank()) {
                n.copy(transport = "")
            } else n
        }
        return if (updatedNodes != c.savedNodes) c.copy(savedNodes = updatedNodes) else c
    }

    fun runDiagnosticsSpeedTest() {
        if (diagState.testingSpeed) return
        speedTestJob?.cancel()
        diagState = diagState.copy(testingSpeed = true)
        speedTestJob = scope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    parseSpeedTestJson(Aethermobile.runSpeedTest())
                } catch (t: Throwable) {
                    SpeedTestState(ok = false, error = t.message ?: "Speed test failed")
                }
            }
            diagState = diagState.copy(testingSpeed = false, speedResult = res)
        }
    }

    fun cancelDiagnosticsSpeedTest() {
        speedTestJob?.cancel()
        speedTestJob = null
        scope.launch(Dispatchers.IO) {
            try { Aethermobile.cancelSpeedTest() } catch (_: Throwable) {}
        }
        diagState = diagState.copy(testingSpeed = false)
    }

    fun runDiagnosticsSecurityCheck() {
        if (diagState.checkingSecurity) return
        secCheckJob?.cancel()
        diagState = diagState.copy(checkingSecurity = true)
        secCheckJob = scope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    parseSecurityCheckJson(Aethermobile.runSecurityCheck())
                } catch (t: Throwable) {
                    SecurityCheckState(ok = false, error = t.message ?: "Security check failed")
                }
            }
            diagState = diagState.copy(checkingSecurity = false, secResult = res)
        }
    }

    fun runDiagnosticsBenchmark() {
        if (diagState.benchingProtos) return
        benchJob?.cancel()
        diagState = diagState.copy(benchingProtos = true, benchError = "")
        val coreJson = latestCfg.toCoreJson()
        benchJob = scope.launch {
            val (list, err) = withContext(Dispatchers.IO) {
                try {
                    val raw = Aethermobile.benchmarkProtocols(coreJson)
                    val trimmed = raw.trim()
                    if (trimmed.startsWith("{")) {
                        val obj = JSONObject(trimmed)
                        emptyList<ProtoRankItem>() to obj.optNonNullString("error", "Benchmark failed")
                    } else {
                        parseProtoBenchJson(trimmed) to ""
                    }
                } catch (t: Throwable) {
                    emptyList<ProtoRankItem>() to (t.message ?: "Benchmark failed")
                }
            }
            diagState = diagState.copy(
                benchingProtos = false,
                protoRankings = if (list.isNotEmpty()) list else diagState.protoRankings,
                benchError = err
            )
        }
    }

    fun reconnectTunnel(nextCfg: AetherConfig) {
        onSave(nextCfg)
        onReconnect(nextCfg)
    }

    fun syncToRailway(newCfg: AetherConfig, reconnectIfNeeded: Boolean, includeFallback: Boolean = true) {
        val stamped = newCfg.copy(configUpdatedAt = System.currentTimeMillis())
        cfg = stamped
        onSave(stamped)
        if (reconnectIfNeeded) {
            pendingReconnect = true
        }

        syncJob?.cancel()
        syncJob = scope.launch {
            val shouldReconnect = pendingReconnect
            var serverUpdatedAt: Long? = null
            val synced = if (stamped.psk.isNotBlank()) {
                withContext(Dispatchers.IO) {
                    val runningNow = try {
                        Aethermobile.isRunning()
                    } catch (_: Throwable) {
                        false
                    }
                    var pushed = false
                    if (runningNow) {
                        pushed = try {
                            Aethermobile.pushConfigJSON(stamped.toSyncPatchJson(includeFallback = includeFallback))
                            true
                        } catch (_: Throwable) {
                            false
                        }
                    }
                    if (pushed) {
                        // pushConfigJSON already waited for confirmed SyncAck from server!
                        if (shouldReconnect) {
                            delay(40L)
                        }
                        true
                    } else if (runningNow && shouldReconnect) {
                        // Never block an active-tunnel reconnect on slow direct-ISP HTTPS /cfg;
                        // RuntimeTuning TLV applies settings on connect immediately, while HTTPS sync runs in background.
                        scope.launch(Dispatchers.IO) {
                            try { postConfigOverHttps(stamped, includeFallback = includeFallback) } catch (_: Throwable) {}
                        }
                        false
                    } else {
                        // Disconnected OR live-only change where in-tunnel push failed: sync over uTLS HTTPS /cfg.
                        val ts = postConfigOverHttps(stamped, includeFallback = includeFallback)
                        if (ts != null) {
                            serverUpdatedAt = ts
                            true
                        } else {
                            false
                        }
                    }
                }
            } else {
                false
            }

            if (serverUpdatedAt != null && serverUpdatedAt!! > 0L) {
                val withServerTs = latestCfg.copy(configUpdatedAt = serverUpdatedAt!!)
                cfg = withServerTs
                onSave(withServerTs)
            }

            serverSyncFailed = !synced && stamped.psk.isNotBlank() && stamped.autoSync

            showBanner(
                if (synced) "Saved & synced with server" else if (serverSyncFailed) "Saved on this phone. Server sync failed." else "Saved locally",
                if (synced) BannerTone.SUCCESS else if (serverSyncFailed) BannerTone.WARNING else BannerTone.INFO
            )

            if (shouldReconnect) {
                pendingReconnect = false
                val stillRunning = withContext(Dispatchers.IO) {
                    try {
                        Aethermobile.isRunning()
                    } catch (_: Throwable) {
                        false
                    }
                }
                if (stillRunning || AetherVpnService.isConnecting) {
                    reconnectTunnel(latestCfg)
                }
            }
        }
    }

    LaunchedEffect(deepLinkUri) {
        val uriStr = deepLinkUri ?: return@LaunchedEffect
        val cur = latestCfg
        val imported = AetherConfig.fromShareUri(uriStr, cur)
        if (imported != null) {
            val needsReconnect = imported.toCoreJson() != cur.toCoreJson()
            syncToRailway(imported, reconnectIfNeeded = needsReconnect)
            Toast.makeText(context, "Imported aether:// configuration", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(context, "Invalid aether:// link", Toast.LENGTH_SHORT).show()
        }
        onDeepLinkHandled()
    }

    // Silent auto-update check on launch (rate-limited to every 6h) + stale APK cache cleanup
    LaunchedEffect(Unit) {
        AetherUpdateManager.cleanupOldApks(context)
        if (AetherUpdateManager.shouldAutoCheck(context)) {
            val res = AetherUpdateManager.checkForUpdate(context, curAppVersion)
            if (res is UpdateUiState.Available) {
                updateState = res
            }
        }
    }

    // System back inside Settings sub-screens returns to Settings Hub; from Settings Hub returns to Home
    BackHandler(enabled = tab != 0) {
        if (tab == 1 && menuSubPage != null) {
            menuSubPage = null
        } else {
            tab = 0
        }
    }

    // Live telemetry & bidirectional server sync loop (paused automatically in background)
    val lifecycleOwner = androidx.compose.ui.platform.LocalLifecycleOwner.current

    // Refresh "Install unknown apps" permission status when user returns from Android Settings
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                val st = updateState
                if (st is UpdateUiState.ReadyToInstall && st.needsUnknownSourcesPerm) {
                    val canInstall = runCatching { context.packageManager.canRequestPackageInstalls() }.getOrDefault(false)
                    if (canInstall) {
                        updateState = st.copy(needsUnknownSourcesPerm = false)
                    }
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    LaunchedEffect(lifecycleOwner) {
        var prevTx = 0L
        var prevRx = 0L
        var prevElapsedMs = 0L
        var startElapsedMs = 0L
        var smoothDown = 0.0
        var smoothUp = 0.0
        var lastSyncSeq = 0L
        var lastReloadGen = AetherVpnService.configReloadGen
        var prevConnectedForTimeline = false
        var prevRoamGenForTimeline = 0L
        var prevFallbackReasonForTimeline = ""

        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                val curReloadGen = AetherVpnService.configReloadGen
                if (curReloadGen != lastReloadGen) {
                    lastReloadGen = curReloadGen
                    val reloaded = withContext(Dispatchers.IO) { ConfigStore.load(context) }
                    val cur = latestCfg
                    if (reloaded.primaryUrl != cur.primaryUrl || reloaded.fallbackUrl != cur.fallbackUrl) {
                        cfg = cur.copy(primaryUrl = reloaded.primaryUrl, fallbackUrl = reloaded.fallbackUrl)
                    }
                }
                val isConnectingNow = AetherVpnService.isConnecting
                // Single IO dispatch per tick: reads isRunning + getStatsJSON + syncedConfigSeq together.
                val snapshot = withContext(Dispatchers.IO) {
                    val run = try { Aethermobile.isRunning() } catch (_: Throwable) { false }
                    if (!run) {
                        Triple(false, "", 0L)
                    } else {
                        val stats = try { Aethermobile.getStatsJSON() } catch (_: Throwable) { "" }
                        val seq = try { Aethermobile.getSyncedConfigSeq() } catch (_: Throwable) { 0L }
                        Triple(true, stats, seq)
                    }
                }
                val (isRun, statsRaw, seq) = snapshot
                errorText = AetherVpnService.lastError
                serviceSnapshot = AetherServiceStateStore.snapshot
                nowElapsedMs = SystemClock.elapsedRealtime()
                if (isRun) {
                    val parsedH = parseHorizonTelemetryJson(statsRaw, running = true)
                    horizonTelemetry = parsedH
                    val nowWallMs = System.currentTimeMillis()
                    throughputTracker = updateBloomThroughputTracker(
                        prev = throughputTracker,
                        sample = parsedH,
                        nowWallMs = nowWallMs,
                        isConnecting = isConnectingNow,
                        maxPoints = 900
                    )
                    sessionHistory = throughputTracker.history

                    // Confirmed, deduplicated session timeline events (zero domains, addresses, or keys)
                    val svcNowForEvents = AetherServiceStateStore.snapshot
                    val readyNow = parsedH.pathReady && svcNowForEvents.tunnelReady && !svcNowForEvents.reconnecting
                    if (readyNow && !prevConnectedForTimeline) {
                        val aliasNow = resolveSavedRouteAlias(latestCfg, parsedH.routeId, parsedH.endpoint)
                        val liveNow = resolveLiveTransportSnapshot(latestCfg, parsedH, isConnected = true, nowWallMs = nowWallMs)
                        timelineEvents = appendSessionTimelineEvent(
                            existing = timelineEvents,
                            kind = TimelineEventKind.CONNECTED,
                            title = "Connected",
                            detail = "$aliasNow · ${liveNow.primaryWording}",
                            timestampMs = nowWallMs
                        )
                        prevConnectedForTimeline = true
                        prevRoamGenForTimeline = parsedH.roamConfirmedGeneration
                    }
                    if (readyNow && parsedH.roamConfirmedGeneration > prevRoamGenForTimeline && prevRoamGenForTimeline > 0L) {
                        timelineEvents = appendSessionTimelineEvent(
                            existing = timelineEvents,
                            kind = TimelineEventKind.NETWORK_CHANGED,
                            title = "Network changed",
                            detail = "Session migrated cleanly to the active network.",
                            timestampMs = nowWallMs
                        )
                        prevRoamGenForTimeline = parsedH.roamConfirmedGeneration
                    } else if (parsedH.roamConfirmedGeneration > prevRoamGenForTimeline) {
                        prevRoamGenForTimeline = parsedH.roamConfirmedGeneration
                    }
                    val curFbReason = parsedH.h3FallbackReason.trim().lowercase(Locale.US)
                    val isFailureFb = curFbReason == "h3_dial_failed" ||
                        curFbReason == "h3_stream_error_rollover" ||
                        curFbReason == "control_resume_h2_fallback"
                    if (readyNow && isFailureFb && curFbReason != prevFallbackReasonForTimeline) {
                        timelineEvents = appendSessionTimelineEvent(
                            existing = timelineEvents,
                            kind = TimelineEventKind.FALLBACK,
                            title = "Fallback to HTTP/2",
                            detail = "QUIC attempt failed; traffic moved to HTTP/2.",
                            timestampMs = nowWallMs
                        )
                        prevFallbackReasonForTimeline = curFbReason
                    } else if (readyNow && prevFallbackReasonForTimeline.isNotEmpty() && parsedH.dataTransport.equals("h3", ignoreCase = true)) {
                        timelineEvents = appendSessionTimelineEvent(
                            existing = timelineEvents,
                            kind = TimelineEventKind.RESTORED,
                            title = "HTTP/3 restored",
                            detail = "Data traffic resumed over HTTP/3 (QUIC).",
                            timestampMs = nowWallMs
                        )
                        prevFallbackReasonForTimeline = ""
                    }
                    // Observe authoritative persisted pending/confirmed route state owned by AetherVpnService.
                    // Never resurrect cleared pending state from stale in-memory Compose state and never
                    // overwrite ConfirmedRoutePair with unverified newer UI drafts (latestCfg).
                    val storedPend = ConfigStore.loadPendingRouteSwitch(context)
                    val storedConf = ConfigStore.loadConfirmedRoutePair(context)
                    val svcNow = AetherServiceStateStore.snapshot
                    if (storedPend != null) {
                        when (reconcilePendingRouteSwitch(storedPend, svcNow, parsedH)) {
                            RouteSwitchOutcome.CONFIRMED_TARGET -> {
                                val nextState = ConfigStore.commitVerifiedRouteSwitch(context, storedPend, svcNow, parsedH)
                                confirmedRoutePair = nextState.confirmedPair
                                pendingRouteSwitch = nextState.pendingSwitch
                            }
                            RouteSwitchOutcome.SUPERSEDED -> {
                                pendingRouteSwitch = ConfigStore.retireSupersededPendingRouteSwitch(context, storedPend)
                                confirmedRoutePair = storedConf
                            }
                            RouteSwitchOutcome.USING_FALLBACK,
                            RouteSwitchOutcome.PENDING -> {
                                pendingRouteSwitch = storedPend
                                confirmedRoutePair = storedConf
                            }
                        }
                    } else {
                        if (pendingRouteSwitch != null) pendingRouteSwitch = null
                        if (storedConf != confirmedRoutePair) confirmedRoutePair = storedConf
                    }
                } else {
                    horizonTelemetry = HorizonTelemetrySample(running = false)
                    if (prevConnectedForTimeline) {
                        timelineEvents = appendSessionTimelineEvent(
                            existing = timelineEvents,
                            kind = TimelineEventKind.DISCONNECTED,
                            title = "Disconnected",
                            detail = "Tunnel closed.",
                            timestampMs = System.currentTimeMillis()
                        )
                        prevConnectedForTimeline = false
                        prevFallbackReasonForTimeline = ""
                    }
                    throughputTracker = updateBloomThroughputTracker(
                        prev = throughputTracker,
                        sample = HorizonTelemetrySample(running = false),
                        nowWallMs = System.currentTimeMillis(),
                        isConnecting = AetherVpnService.isConnecting,
                        maxPoints = 900
                    )
                    if (sessionHistory != throughputTracker.history) {
                        sessionHistory = throughputTracker.history
                    }
                }

                if (isRun) {
                    val nowMs = SystemClock.elapsedRealtime()
                    val svcStart = AetherVpnService.connectedSinceElapsedMs
                    if (svcStart > 0L) {
                        startElapsedMs = svcStart
                    } else if (startElapsedMs == 0L) {
                        startElapsedMs = nowMs
                    }

                    if (statsRaw.isNotBlank()) {
                        try {
                            val j = JSONObject(statsRaw)
                            val tx = j.optLong("tx_bytes")
                            val rx = j.optLong("rx_bytes")

                            val hasCoreRates = j.has("down_mbps") && j.has("up_mbps")
                            val coreDown = j.optDouble("down_mbps", 0.0).let { if (it.isFinite() && it >= 0.0) it else 0.0 }
                            val coreUp = j.optDouble("up_mbps", 0.0).let { if (it.isFinite() && it >= 0.0) it else 0.0 }
                            val corePeak = j.optDouble("peak_mbps", 0.0).let { if (it.isFinite() && it >= 0.0) it else 0.0 }

                            if (hasCoreRates) {
                                smoothDown = coreDown
                                smoothUp = coreUp
                                prevTx = tx
                                prevRx = rx
                                prevElapsedMs = nowMs
                            } else {
                                val dtSec = if (prevElapsedMs > 0L) (nowMs - prevElapsedMs) / 1000.0 else 0.0
                                if (prevElapsedMs == 0L) {
                                    prevTx = tx
                                    prevRx = rx
                                    prevElapsedMs = nowMs
                                } else if (dtSec in 0.4..2.5) {
                                    val rawDownMbps = ((rx - prevRx).coerceAtLeast(0L) * 8.0) / (dtSec * 1_000_000.0)
                                    val rawUpMbps = ((tx - prevTx).coerceAtLeast(0L) * 8.0) / (dtSec * 1_000_000.0)
                                    smoothDown = 0.65 * rawDownMbps + 0.35 * smoothDown
                                    smoothUp = 0.65 * rawUpMbps + 0.35 * smoothUp
                                    prevTx = tx
                                    prevRx = rx
                                    prevElapsedMs = nowMs
                                } else if (dtSec > 2.5) {
                                    smoothDown *= 0.35
                                    smoothUp *= 0.35
                                    prevTx = tx
                                    prevRx = rx
                                    prevElapsedMs = nowMs
                                }
                                // Note: when dtSec < 0.4s, keep prevTx/prevRx/prevElapsedMs intact so bytes aren't lost!
                            }

                            val samplePeak = max(corePeak, max(smoothDown, smoothUp))
                            if (samplePeak > peakMbps) peakMbps = samplePeak

                            val dArr = j.optJSONArray("down_history")
                            val uArr = j.optJSONArray("up_history")
                            if (dArr != null && dArr.length() >= 2 && uArr != null && uArr.length() >= 2) {
                                downHistory = List(dArr.length()) { idx ->
                                    val v = dArr.optDouble(idx, 0.0)
                                    if (v.isFinite() && v >= 0.0) v.toFloat() else 0f
                                }
                                upHistory = List(uArr.length()) { idx ->
                                    val v = uArr.optDouble(idx, 0.0)
                                    if (v.isFinite() && v >= 0.0) v.toFloat() else 0f
                                }
                            } else {
                                downHistory = downHistory.drop(1) + smoothDown.toFloat()
                                upHistory = upHistory.drop(1) + smoothUp.toFloat()
                            }

                            val parsedCarriers = try {
                                val cArr = j.optJSONArray("carriers")
                                if (cArr != null) {
                                    List(cArr.length()) { ci ->
                                        val co = cArr.getJSONObject(ci)
                                        HomeCarrierPulse(
                                            id = co.optLong("id"),
                                            transport = co.optNonNullString("transport", "ws"),
                                            rttMs = co.optLong("rtt_ms", 0L),
                                            jitterMs = co.optLong("jitter_ms", 0L),
                                            queueLen = co.optInt("queue_len", 0),
                                            degraded = co.optBoolean("degraded", false),
                                            txBytes = co.optLong("tx_bytes", 0L),
                                            rxBytes = co.optLong("rx_bytes", 0L)
                                        )
                                    }
                                } else emptyList()
                            } catch (_: Throwable) {
                                emptyList()
                            }

                            telemetry = LiveTelemetry(
                                running = true,
                                connecting = false,
                                endpoint = j.optNonNullString("endpoint", "connected"),
                                carriers = j.optInt("active_carriers"),
                                streams = j.optInt("active_streams"),
                                rttMs = j.optLong("rtt_ms"),
                                jitterMs = j.optLong("jitter_ms"),
                                txBytes = tx,
                                rxBytes = rx,
                                failovers = j.optLong("failovers"),
                                downMbps = smoothDown,
                                upMbps = smoothUp,
                                connectedSec = ((nowMs - startElapsedMs) / 1000L).coerceAtLeast(0L),
                                activeTransport = j.optNonNullString("active_transport", ""),
                                udpMode = j.optNonNullString("udp_mode", ""),
                                zeroCopyActive = j.optBoolean("zero_copy_active", false),
                                realityActive = j.optBoolean("reality_active", false),
                                pqActive = j.optBoolean("pq_active", false),
                                pqLevel = j.optNonNullString("pq_level", ""),
                                transcriptBound = j.optBoolean("transcript_bound", false),
                                echAccepted = j.optBoolean("ech_accepted", false),
                                fakeIpActive = j.optBoolean("fake_ip_active", false),
                                fakeIpEntries = j.optInt("fake_ip_entries", 0),
                                handshakeMs = j.optLong("handshake_ms", 0L),
                                protocolVersion = j.optInt("protocol_version", 1),
                                ratchetEpoch = j.optInt("ratchet_epoch", 0),
                                zeroRttUsed = j.optBoolean("zero_rtt_used", false),
                                fecRecovered = j.optLong("fec_recovered", 0L),
                                sackRetransmits = j.optLong("sack_retransmits", 0L),
                                carrierList = parsedCarriers
                            )
                        } catch (_: Throwable) {
                            telemetry = telemetry.copy(running = true, connecting = false)
                        }
                    }

                    // Auto-apply live config updates pushed from server over the encrypted tunnel
                    val current = latestCfg
                    if (current.autoSync && seq > lastSyncSeq) {
                        lastSyncSeq = seq
                        val rawSync = withContext(Dispatchers.IO) {
                            try {
                                Aethermobile.getSyncedConfigJSON()
                            } catch (_: Throwable) {
                                ""
                            }
                        }
                        if (rawSync.isNotBlank()) {
                            val (merged, needsReconnect) = current.mergeFromServerSync(rawSync)
                            if (!merged.sameEffectiveSettings(current)) {
                                cfg = merged
                                onSave(merged)
                                dnsPullGen++
                                floatingSave = null
                                showBanner("Synced settings from server", BannerTone.SUCCESS)
                                if (needsReconnect) {
                                    reconnectTunnel(merged)
                                }
                            } else if (merged.configUpdatedAt != current.configUpdatedAt) {
                                cfg = merged
                                onSave(merged)
                            }
                        }
                    }
                } else {
                    prevTx = 0L
                    prevRx = 0L
                    prevElapsedMs = 0L
                    startElapsedMs = 0L
                    smoothDown = 0.0
                    smoothUp = 0.0
                    lastSyncSeq = 0L
                    if (peakMbps != 0.0) peakMbps = 0.0
                    if (downHistory.any { it > 0f }) downHistory = List(30) { 0f }
                    if (upHistory.any { it > 0f }) upHistory = List(30) { 0f }
                    telemetry = LiveTelemetry(
                        running = false,
                        connecting = isConnectingNow
                    )
                }

                delay(
                    when {
                        isConnectingNow && !isRun -> 250L
                        latestCfg.resolvedUiStyle() != "legacy" -> 1000L
                        else -> 600L
                    }
                )
            }
        }
    }

    val dynScheme = remember(context, cfg.accentTheme) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && cfg.accentTheme.equals("dynamic", ignoreCase = true)) {
            dynamicDarkColorScheme(context)
        } else null
    }
    val targetPalette = remember(cfg.accentTheme, cfg.amoledBlack, dynScheme) {
        buildAetherPalette(cfg.accentTheme, cfg.amoledBlack, dynScheme?.primary, dynScheme?.tertiary)
    }
    // Never read gyroTiltState.value in root AetherApp composition — pass State<GyroTilt> down so tilt only redraws graphicsLayer/Canvas!
    // Only register accelerometer/gravity sensors when Legacy UI is active on the Home tab (Bloom and Horizon do not consume tilt).
    val gyroTiltState = rememberGyroParallax(enabled = cfg.resolvedUiStyle() == "legacy" && !cfg.reducedMotion && tab == 0)
    var shockwaveTrigger by remember { mutableIntStateOf(0) }
    var wasRunningPrev by remember { mutableStateOf(false) }
    LaunchedEffect(telemetry.running) {
        if (telemetry.running && !wasRunningPrev) {
            shockwaveTrigger++
            triggerQuantumHaptic(context, connected = true)
        } else if (!telemetry.running && wasRunningPrev) {
            triggerQuantumHaptic(context, connected = false)
        }
        wasRunningPrev = telemetry.running
    }
    val animBg by animateColorAsState(targetPalette.bg, tween(320), label = "palBg")
    val animCard by animateColorAsState(targetPalette.card, tween(320), label = "palCard")
    val animElevated by animateColorAsState(targetPalette.elevated, tween(320), label = "palElev")
    val animRecessed by animateColorAsState(targetPalette.recessed, tween(320), label = "palRec")
    val animBorder by animateColorAsState(targetPalette.border, tween(320), label = "palBorder")
    val animAccent by animateColorAsState(targetPalette.accent, tween(320), label = "palAccent")
    val animAccentBright by animateColorAsState(targetPalette.accentBright, tween(320), label = "palAccentB")
    val animOnAccent by animateColorAsState(targetPalette.onAccent, tween(320), label = "palOnAccent")
    val animDialTop by animateColorAsState(targetPalette.dialCoreTop, tween(320), label = "palDialTop")
    val animDialBot by animateColorAsState(targetPalette.dialCoreBottom, tween(320), label = "palDialBot")

    val livePalette = AetherPalette(
        bg = animBg,
        card = animCard,
        elevated = animElevated,
        recessed = animRecessed,
        border = animBorder,
        specularTop = targetPalette.specularTop,
        accent = animAccent,
        accentBright = animAccentBright,
        onAccent = animOnAccent,
        dialCoreTop = animDialTop,
        dialCoreBottom = animDialBot
    )

    val dynamicScheme = darkColorScheme(
        primary = livePalette.accent,
        onPrimary = livePalette.onAccent,
        secondary = livePalette.accentBright,
        onSecondary = livePalette.onAccent,
        background = livePalette.bg,
        onBackground = TextPrimary,
        surface = livePalette.card,
        onSurface = TextPrimary,
        surfaceVariant = livePalette.elevated,
        onSurfaceVariant = TextSecondary,
        outline = livePalette.border,
        error = SignalRose,
        onError = TextPrimary
    )

    var hubPulling by remember { mutableStateOf(false) }
    LaunchedEffect(tab, menuSubPage) {
        floatingSave = null
    }

    fun triggerManualUpdateCheck(openDialogOnResult: Boolean = true) {
        scope.launch {
            updateState = UpdateUiState.Checking
            val res = AetherUpdateManager.checkForUpdate(context, curAppVersion)
            updateState = res
            when (res) {
                is UpdateUiState.Available -> if (openDialogOnResult) showUpdateDialog = true
                is UpdateUiState.UpToDate -> Toast.makeText(context, "Up to date (v$curAppVersion)", Toast.LENGTH_SHORT).show()
                is UpdateUiState.Error -> Toast.makeText(context, "Update check: ${res.message}", Toast.LENGTH_SHORT).show()
                else -> {}
            }
        }
    }

    fun startUpdateDownload(release: AetherReleaseInfo) {
        if (updateDownloadJob?.isActive == true) return
        updateDownloadJob = scope.launch {
            updateState = UpdateUiState.Downloading(release, 0L, release.apkSizeBytes)
            val res = AetherUpdateManager.downloadAndVerifyApk(
                context = context,
                release = release,
                currentVersion = curAppVersion,
                onProgress = { dl, tot ->
                    updateState = if (tot > 0L && dl >= tot) {
                        UpdateUiState.Verifying(release)
                    } else {
                        UpdateUiState.Downloading(release, dl, tot)
                    }
                }
            )
            updateState = res
            if (res is UpdateUiState.ReadyToInstall) {
                Toast.makeText(context, "SHA-256 Verified ✓ Ready to install", Toast.LENGTH_SHORT).show()
            }
        }
    }

    fun importShareUriFromClipboard() {
        val cm = context.getSystemService(ClipboardManager::class.java)
        val primary = cm?.primaryClip
        val clip = if (primary != null && primary.itemCount > 0) {
            primary.getItemAt(0)?.text?.toString() ?: ""
        } else ""
        val imported = AetherConfig.fromShareUri(clip, latestCfg)
        if (imported != null) {
            val needsReconnect = imported.toCoreJson() != latestCfg.toCoreJson()
            syncToRailway(imported, reconnectIfNeeded = needsReconnect)
            Toast.makeText(context, "Imported aether:// config", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(context, "Copy an aether:// link first", Toast.LENGTH_SHORT).show()
        }
    }

    fun copyShareUriToClipboard() {
        val uri = latestCfg.toShareUri()
        val cm = context.getSystemService(ClipboardManager::class.java)
        cm?.setPrimaryClip(ClipData.newPlainText("AetherVPN", uri))
        Toast.makeText(context, "Copied aether:// share link", Toast.LENGTH_SHORT).show()
    }

    fun pullFromServer(onDone: () -> Unit = {}) {
        scope.launch {
            try {
                val current = latestCfg
                if (current.psk.isBlank()) {
                    Toast.makeText(context, "Set AETHER_PSK first", Toast.LENGTH_SHORT).show()
                    return@launch
                }
                val candidates = syncCandidateUrls(current)
                if (candidates.isEmpty()) {
                    Toast.makeText(context, "Add or import a server node first", Toast.LENGTH_SHORT).show()
                    return@launch
                }
                val raw = withContext(Dispatchers.IO) {
                    var inTunnel: String? = null
                    val isRunNow = try { Aethermobile.isRunning() } catch (_: Throwable) { false }
                    if (isRunNow) {
                        inTunnel = try {
                            Aethermobile.pullConfigSync(4000L).takeIf { it.isNotBlank() }
                        } catch (_: Throwable) {
                            null
                        }
                    }
                    inTunnel ?: fetchSyncOverHttps(current)
                }
                if (raw != null && raw.isNotBlank()) {
                    val (merged, needsReconnect) = latestCfg.mergeFromServerSync(raw, force = true)
                    cfg = merged
                    onSave(merged)
                    dnsPullGen++
                    floatingSave = null
                    Toast.makeText(context, "Pulled settings from server", Toast.LENGTH_SHORT).show()
                    if (needsReconnect && telemetry.running) {
                        reconnectTunnel(merged)
                    }
                } else {
                    Toast.makeText(context, "Could not reach server (check URL & PSK)", Toast.LENGTH_SHORT).show()
                }
            } finally {
                onDone()
            }
        }
    }

    // Device-local Interface selector: Bloom 2.0 (default), Horizon, or Legacy.
    // All three share the single VPN state owner below with zero VPN restart on UI switch.
    val activeUiStyle = cfg.resolvedUiStyle()
    if (activeUiStyle != "legacy") {
        val displayState = remember(
            cfg,
            serviceSnapshot,
            horizonTelemetry,
            nowElapsedMs,
            vpnPermissionDeclined,
            pendingConfigBannerDismissed,
            serverSyncFailed,
            pendingRouteSwitch
        ) {
            resolveDisplayState(
                cfg = cfg,
                service = serviceSnapshot,
                telemetry = horizonTelemetry,
                nowElapsedMs = nowElapsedMs,
                permissionDeclined = vpnPermissionDeclined,
                appliedBypassApps = AetherVpnService.appliedBypassApps,
                appliedSplitAppMode = AetherVpnService.appliedSplitAppMode,
                appliedBypassLan = AetherVpnService.appliedBypassLan,
                hasOtherPendingConfigChanges = AetherVpnService.appliedProtocolSignature?.let {
                    it != cfg.protocolSignature()
                } ?: false,
                serverSyncFailed = serverSyncFailed,
                pendingRouteSwitch = pendingRouteSwitch
            ).let { st ->
                if (pendingConfigBannerDismissed) st.copy(hasPendingConfigChanges = false) else st
            }
        }

        val toggleGamingHorizon: () -> Unit = {
            val nextGaming = !latestCfg.gamingMode
            val nextCfg = latestCfg.copy(gamingMode = nextGaming)
            cfg = nextCfg
            onSave(nextCfg)
            scope.launch(Dispatchers.IO) {
                try {
                    if (Aethermobile.isRunning()) {
                        Aethermobile.setGamingMode(nextGaming)
                    }
                } catch (_: Throwable) {}
            }
            syncToRailway(nextCfg, reconnectIfNeeded = false)
            showBanner(
                if (nextGaming) "Gaming QoS enabled" else "Gaming QoS disabled",
                if (nextGaming) BannerTone.SUCCESS else BannerTone.INFO
            )
        }

        val handleTogglePinRoute: (String) -> Unit = { routeId ->
            val cur = latestCfg
            val curPins = cur.pinnedRouteSet().toMutableSet()
            if (routeId in curPins) curPins.remove(routeId) else curPins.add(routeId)
            val updated = cur.copy(pinnedRouteIds = curPins.joinToString(","))
            cfg = updated
            onSave(updated)
        }

        val handleDeleteRoute: (ServerNode) -> Unit = { node ->
            val cur = latestCfg
            val remaining = cur.savedNodes.filterNot {
                (node.id.isNotBlank() && it.id == node.id) || routeUrlsEqual(it.url, node.url)
            }
            val fallbackCandidate = cur.fallbackUrl.trim().takeIf {
                it.isNotBlank() && !routeUrlsEqual(it, node.url)
            }
            if (remaining.isEmpty() && fallbackCandidate.isNullOrBlank()) {
                showBanner("At least one usable route is required", BannerTone.WARNING)
            } else {
                val deletingPrimary = routeUrlsEqual(cur.primaryUrl, node.url)
                val deletingFallback = routeUrlsEqual(cur.fallbackUrl, node.url)
                val nextPrimaryNode = if (deletingPrimary) remaining.firstOrNull() else null
                val nextPrimaryUrl = when {
                    deletingPrimary -> nextPrimaryNode?.url ?: fallbackCandidate.orEmpty()
                    else -> cur.primaryUrl
                }
                val nextPrimaryId = when {
                    deletingPrimary -> nextPrimaryNode?.id.orEmpty()
                    else -> cur.primaryNodeId
                }
                val nextFallbackNode = remaining.firstOrNull { !routeUrlsEqual(it.url, nextPrimaryUrl) }
                val nextFallbackUrl = when {
                    deletingFallback || routeUrlsEqual(cur.fallbackUrl, nextPrimaryUrl) -> nextFallbackNode?.url.orEmpty()
                    else -> cur.fallbackUrl
                }
                val nextFallbackId = when {
                    nextFallbackUrl.isBlank() -> ""
                    deletingFallback || routeUrlsEqual(cur.fallbackUrl, nextPrimaryUrl) -> nextFallbackNode?.id.orEmpty()
                    else -> cur.fallbackNodeId
                }
                val nextPins = cur.pinnedRouteSet().filterNot { it == node.id }.joinToString(",")
                val updated = cur.copy(
                    savedNodes = remaining,
                    primaryUrl = nextPrimaryUrl,
                    primaryNodeId = nextPrimaryId,
                    fallbackUrl = nextFallbackUrl,
                    fallbackNodeId = nextFallbackId,
                    pinnedRouteIds = nextPins
                )
                syncToRailway(updated, reconnectIfNeeded = deletingPrimary)
                showBanner("Removed ${node.name}", BannerTone.INFO)
            }
        }

        val handlePrimaryAction: () -> Unit = {
            onClearPermissionDeclined()
            when (displayState.phase) {
                ConnectionPhase.CONNECTED,
                ConnectionPhase.CONNECTING,
                ConnectionPhase.RECONNECTING,
                ConnectionPhase.OFFLINE -> onDisconnect()
                ConnectionPhase.DISCONNECTED -> {
                    pendingConfigBannerDismissed = false
                    onConnect(latestCfg)
                }
                ConnectionPhase.FAILED -> {
                    pendingConfigBannerDismissed = false
                    if (telemetry.running || horizonTelemetry.running || serviceSnapshot.serviceRunning || serviceSnapshot.connecting) {
                        reconnectTunnel(latestCfg)
                    } else {
                        onConnect(latestCfg)
                    }
                }
                else -> Unit
            }
        }

        val handleSwitchServerConfirmed: (ServerNode) -> Unit = { targetNode ->
            val cur = latestCfg
            val isActiveSession = displayState.phase in setOf(
                ConnectionPhase.CONNECTED,
                ConnectionPhase.CONNECTING,
                ConnectionPhase.RECONNECTING
            )
            if (isActiveSession) {
                val boundCmdId = AetherServiceStateStore.nextCommandId()
                val (updated, pending) = beginRouteSwitch(
                    cfg = cur,
                    targetNode = targetNode,
                    commandId = boundCmdId,
                    networkGen = AetherServiceStateStore.currentNetworkGen(),
                    existingPending = pendingRouteSwitch,
                    confirmedPair = confirmedRoutePair
                )
                pendingRouteSwitch = pending
                ConfigStore.savePendingRouteSwitch(context, pending)
                cfg = updated
                onSave(updated)
                onReconnectWithCommandId(updated, boundCmdId)
            } else {
                if (ConfigStore.loadConfirmedRoutePair(context) == null) {
                    val baseConf = confirmedRoutePair ?: confirmedRoutePairFromConfig(cur)
                    confirmedRoutePair = baseConf
                    ConfigStore.saveConfirmedRoutePair(context, baseConf)
                }
                val draft = applyDisconnectedRouteSelection(cur, targetNode, confirmedRoutePair)
                cfg = draft
                onSave(draft)
            }
        }

        val handleReturnToPreviousServer: (ServerNode) -> Unit = { _ ->
            val pend = pendingRouteSwitch
            val cur = latestCfg
            val restored = if (pend != null) rollbackRouteSwitch(cur, pend) else cur
            pendingRouteSwitch = null
            ConfigStore.savePendingRouteSwitch(context, null)
            cfg = restored
            onSave(restored)
            if (telemetry.running || horizonTelemetry.running || serviceSnapshot.serviceRunning || serviceSnapshot.connecting) {
                reconnectTunnel(restored)
            } else {
                onConnect(restored)
            }
        }

        val previousServerNode = resolvePreviousConfirmedNode(cfg, pendingRouteSwitch)
        val pendingSwitchTargetAlias = pendingRouteSwitch?.let { pend ->
            cfg.savedNodes.firstOrNull {
                (pend.targetId.isNotBlank() && it.id == pend.targetId) || routeUrlsEqual(it.url, pend.targetUrl)
            }?.name
        }

        val handleImportUriConfirmed: (String) -> Unit = { rawUri ->
            val imported = AetherConfig.fromShareUri(rawUri, latestCfg)
            if (imported != null) {
                val needsReconnect = imported.toCoreJson() != latestCfg.toCoreJson()
                syncToRailway(imported, reconnectIfNeeded = needsReconnect)
                showBanner("Imported connection profile", BannerTone.SUCCESS)
            } else {
                showBanner("Invalid aether:// link", BannerTone.WARNING)
            }
        }

        val handleSaveKey: (AetherConfig) -> Unit = { updated ->
            val pskChanged = updated.psk.trim() != latestCfg.psk.trim()
            cfg = updated
            onSave(updated)
            showBanner("Access key saved", BannerTone.SUCCESS)
            if (pskChanged && telemetry.running) {
                reconnectTunnel(updated)
            }
        }

        val handleUpdateAppearance: (AetherConfig) -> Unit = { updated ->
            cfg = updated
            onSave(updated)
        }

        val handleInstallVerifiedApk: (java.io.File) -> Unit = { apkFile ->
            val launched = AetherUpdateManager.launchApkInstaller(context, apkFile)
            if (!launched) {
                Toast.makeText(context, "Allow 'Install unknown apps' for AetherVPN, then tap Install again", Toast.LENGTH_LONG).show()
            }
        }

        val handleSelectTransport: (String) -> Unit = { tr ->
            val next = clearPrimaryNodeTransportOverride(latestCfg.copy(transport = tr))
            val updated = next.copy(protocolProfile = inferProtocolProfile(next))
            syncToRailway(updated, reconnectIfNeeded = true)
        }

        val sharedRoutesAdvancedContent: @Composable () -> Unit = {
            val ap = LocalAetherPalette.current
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                DomainRoutingCard(
                    cfg = cfg,
                    pullGen = dnsPullGen,
                    onApplyAndSync = { updated ->
                        syncToRailway(updated, reconnectIfNeeded = true)
                    }
                )
                NodesFleetScreen(
                    cfg = cfg,
                    pullGen = dnsPullGen,
                    cardColor = ap.card,
                    elevatedColor = ap.elevated,
                    recessedColor = ap.recessed,
                    borderColor = ap.border,
                    specularTop = ap.specularTop,
                    accent = ap.accent,
                    accentBright = ap.accentBright,
                    onAccent = ap.onAccent,
                    onSaveAndSync = { updated ->
                        val cur = latestCfg
                        val reconnect = updated.copy(autoReturnPrimary = cur.autoReturnPrimary).toCoreJson() != cur.toCoreJson()
                        syncToRailway(updated, reconnectIfNeeded = reconnect)
                    },
                    onFloatingChange = { lbl, _, act ->
                        floatingSave = if (lbl != null && act != null) {
                            FloatingSaveState(lbl, act)
                        } else null
                    }
                )
            }
        }

        val applyProtocolConfig: (AetherConfig) -> Unit = { updatedRaw ->
            val cur = latestCfg
            val updated = if (updatedRaw.transport != cur.transport || updatedRaw.protocolProfile != cur.protocolProfile) {
                clearPrimaryNodeTransportOverride(updatedRaw)
            } else updatedRaw
            val reconnect = updated.transport != cur.transport ||
                updated.outerPolicy != cur.outerPolicy ||
                updated.alpnMode != cur.alpnMode ||
                updated.savedNodes != cur.savedNodes ||
                updated.carriers != cur.carriers ||
                updated.cipher != cur.cipher ||
                updated.pqEnabled != cur.pqEnabled ||
                updated.pqLevel != cur.pqLevel ||
                updated.fingerprint != cur.fingerprint ||
                updated.fragmentMode != cur.fragmentMode ||
                updated.recordSplit != cur.recordSplit ||
                updated.wireMask != cur.wireMask ||
                updated.totpPaths != cur.totpPaths ||
                updated.zeroRtt != cur.zeroRtt ||
                updated.directZeroCopy != cur.directZeroCopy ||
                updated.customPath != cur.customPath
            syncToRailway(updated, reconnectIfNeeded = reconnect)
        }

        val sharedProtocolSettingsContent: @Composable (Boolean, () -> Unit) -> Unit = { expandAdv, onOpenAppQuic ->
            HorizonProtocolEditor(
                cfg = cfg,
                display = displayState,
                pullGen = dnsPullGen,
                reducedMotion = rememberEffectiveReducedMotion(cfg.reducedMotion),
                onApplyAndSync = applyProtocolConfig,
                onToggleGamingMode = toggleGamingHorizon,
                onOpenAppQuic = onOpenAppQuic,
                onDirtySaveChange = { lbl, act ->
                    floatingSave = if (lbl != null && act != null) FloatingSaveState(lbl, act) else null
                },
                initialExpandAdvanced = expandAdv
            )
        }

        val bloomProtocolSettingsContent: @Composable (Boolean, () -> Unit, () -> Unit) -> Unit = { expandAdv, onOpenAppQuic, onDone ->
            BloomProtocolEditor(
                cfg = cfg,
                display = displayState,
                pullGen = dnsPullGen,
                reducedMotion = rememberEffectiveReducedMotion(cfg.reducedMotion),
                initialExpandAdvanced = expandAdv,
                onApplyAndSync = applyProtocolConfig,
                onToggleGamingMode = toggleGamingHorizon,
                onOpenAppQuic = onOpenAppQuic,
                onDone = onDone,
                onDirtySaveChange = { lbl, act ->
                    floatingSave = if (lbl != null && act != null) FloatingSaveState(lbl, act) else null
                }
            )
        }

        val sharedAppsRoutingSettingsContent: @Composable () -> Unit = {
            HorizonAppsRoutingEditor(
                cfg = cfg,
                display = displayState,
                running = telemetry.running,
                reducedMotion = rememberEffectiveReducedMotion(cfg.reducedMotion),
                onUpdateBypass = { updated ->
                    pendingConfigBannerDismissed = false
                    cfg = updated
                    onSave(updated)
                },
                onReconnectNow = { updated ->
                    pendingConfigBannerDismissed = false
                    reconnectTunnel(updated)
                },
                modifier = Modifier.fillMaxSize()
            )
        }

        val sharedDnsSettingsContent: @Composable (Boolean) -> Unit = { expandCustomLists ->
            HorizonDnsAdblockEditor(
                cfg = cfg,
                display = displayState,
                pullGen = dnsPullGen,
                reducedMotion = rememberEffectiveReducedMotion(cfg.reducedMotion),
                onSyncToRailway = { updated ->
                    val cur = latestCfg
                    val autoSyncChanged = updated.autoSync != cur.autoSync
                    val onlyLocalChanged = updated.sameEffectiveSettings(cur)
                    if (onlyLocalChanged) {
                        cfg = updated
                        onSave(updated)
                        if (telemetry.running && autoSyncChanged) {
                            scope.launch(Dispatchers.IO) {
                                try { Aethermobile.pushConfigJSON("{\"auto_sync\":${updated.autoSync}}") } catch (_: Throwable) {}
                            }
                        }
                        showBanner("Saved local preferences", BannerTone.INFO)
                    } else {
                        if (telemetry.running && autoSyncChanged) {
                            scope.launch(Dispatchers.IO) {
                                try { Aethermobile.pushConfigJSON("{\"auto_sync\":${updated.autoSync}}") } catch (_: Throwable) {}
                            }
                        }
                        syncToRailway(updated, reconnectIfNeeded = false)
                    }
                },
                onPullFromRailway = { onDone -> pullFromServer(onDone) },
                onDirtySaveChange = { lbl, act ->
                    floatingSave = if (lbl != null && act != null) FloatingSaveState(lbl, act) else null
                },
                initialExpandCustomLists = expandCustomLists
            )
        }

        val sharedEncryptionSettingsContent: @Composable (Boolean) -> Unit = { expandAdvHeaders ->
            HorizonEncryptionEditor(
                cfg = cfg,
                display = displayState,
                pullGen = dnsPullGen,
                reducedMotion = rememberEffectiveReducedMotion(cfg.reducedMotion),
                onApplyAndSync = { updated ->
                    val reconnect = updated.cipher != cfg.cipher ||
                        updated.pqEnabled != cfg.pqEnabled ||
                        updated.pqLevel != cfg.pqLevel ||
                        updated.echEnabled != cfg.echEnabled ||
                        updated.echDomain != cfg.echDomain ||
                        updated.fingerprint != cfg.fingerprint ||
                        updated.fragmentMode != cfg.fragmentMode ||
                        updated.recordSplit != cfg.recordSplit ||
                        updated.wireMask != cfg.wireMask ||
                        updated.fragDelayMs != cfg.fragDelayMs ||
                        updated.uaProfile != cfg.uaProfile ||
                        updated.customReferer != cfg.customReferer ||
                        updated.customPath != cfg.customPath ||
                        updated.sniHost != cfg.sniHost ||
                        updated.hostHeader != cfg.hostHeader ||
                        updated.rotatePaths != cfg.rotatePaths ||
                        updated.totpPaths != cfg.totpPaths
                    syncToRailway(updated, reconnectIfNeeded = reconnect)
                },
                onDirtySaveChange = { lbl, act ->
                    floatingSave = if (lbl != null && act != null) FloatingSaveState(lbl, act) else null
                },
                initialExpandAdvancedHeaders = expandAdvHeaders
            )
        }

        if (activeUiStyle == "bloom") {
            val bloomIsNight = resolveBloomDarkMode(cfg.themeMode, cfg.bloomScheduleTheme)
            BloomTheme(
                isNight = bloomIsNight,
                amoledBlack = cfg.amoledBlack
            ) {
                val bc = LocalBloomColors.current
                Box(modifier = Modifier.fillMaxSize()) {
                    AetherBloomScaffold(
                        cfg = cfg,
                        display = displayState,
                        telemetry = horizonTelemetry,
                        sessionHistory = sessionHistory,
                        timelineEvents = timelineEvents,
                        liveCarriers = telemetry.carrierList,
                        diagState = diagState,
                        updateState = updateState,
                        appVersionName = curAppVersion,
                        appVersionCode = curAppVersionCode,
                        isNight = bloomIsNight,
                        onTogglePinRoute = handleTogglePinRoute,
                        onDeleteRoute = handleDeleteRoute,
                        hasDirtySettingsDraft = floatingSave != null,
                        floatingSaveLabel = floatingSave?.label,
                        onApplyFloatingSave = floatingSave?.onApply,
                        onDiscardFloatingSave = {
                            floatingSave = null
                            dnsPullGen++
                        },
                        onPrimaryAction = handlePrimaryAction,
                        onReconnectNow = {
                            pendingConfigBannerDismissed = false
                            reconnectTunnel(latestCfg)
                        },
                        onDismissPendingReconnect = { pendingConfigBannerDismissed = true },
                        onRetryServerSync = { syncToRailway(latestCfg, reconnectIfNeeded = false) },
                        onSwitchServerConfirmed = handleSwitchServerConfirmed,
                        onReturnToPreviousServer = handleReturnToPreviousServer,
                        previousServerNode = previousServerNode,
                        pendingSwitchTargetAlias = pendingSwitchTargetAlias,
                        onToggleGamingMode = toggleGamingHorizon,
                        onApplyPerformanceLive = { updated ->
                            syncToRailway(updated.copy(protocolProfile = inferProtocolProfile(updated)), reconnectIfNeeded = false)
                        },
                        onApplyPerformanceReconnect = applyProtocolConfig,
                        onImportUriConfirmed = handleImportUriConfirmed,
                        onSaveKey = handleSaveKey,
                        onUpdateAppearance = handleUpdateAppearance,
                        onCheckUpdates = { triggerManualUpdateCheck(openDialogOnResult = false) },
                        onStartUpdateDownload = { rel -> startUpdateDownload(rel) },
                        onInstallVerifiedApk = handleInstallVerifiedApk,
                        onRunSpeedTest = { runDiagnosticsSpeedTest() },
                        onCancelSpeedTest = { cancelDiagnosticsSpeedTest() },
                        onRunSecurityCheck = { runDiagnosticsSecurityCheck() },
                        onRunBenchmark = { runDiagnosticsBenchmark() },
                        onSelectTransport = handleSelectTransport,
                        routesAdvancedContent = sharedRoutesAdvancedContent,
                        protocolSettingsContent = bloomProtocolSettingsContent,
                        appsRoutingSettingsContent = sharedAppsRoutingSettingsContent,
                        dnsSettingsContent = sharedDnsSettingsContent,
                        encryptionSettingsContent = sharedEncryptionSettingsContent
                    )

                    AetherFloatingBannerHost(
                        message = bannerMessage,
                        cardColor = bc.tile,
                        borderColor = bc.line,
                        accent = bc.connectedDot,
                        accentBright = bc.btn,
                        onDismiss = { bannerMessage = null },
                        textColor = bc.fg,
                        modifier = Modifier
                            .align(Alignment.TopCenter)
                            .statusBarsPadding()
                            .padding(top = 56.dp)
                    )

                    if (showUpdateDialog) {
                        AetherUpdateDialog(
                            state = updateState,
                            currentVersion = curAppVersion,
                            accent = bc.btn,
                            accentBright = bc.connectedDot,
                            onAccent = bc.btnText,
                            cardBg = bc.tile,
                            recessedBg = bc.base,
                            borderColor = bc.line,
                            onDismiss = { showUpdateDialog = false },
                            onStartDownload = { rel -> startUpdateDownload(rel) },
                            onInstallNow = handleInstallVerifiedApk,
                            onRetryCheck = { triggerManualUpdateCheck(openDialogOnResult = true) },
                            textPrimary = bc.fg,
                            textSecondary = bc.sub
                        )
                    }
                }
            }
            return
        }

        val horizonIsDark = resolveHorizonDarkMode(cfg.themeMode)
        val horizonColors = remember(horizonIsDark, cfg.accentTheme, cfg.amoledBlack, dynScheme) {
            buildHorizonColors(
                isDark = horizonIsDark,
                accentKey = cfg.accentTheme,
                amoledBlack = cfg.amoledBlack,
                dynamicPrimary = dynScheme?.primary
            )
        }
        val horizonCompatPalette = remember(horizonColors) {
            AetherPalette(
                bg = horizonColors.background,
                card = horizonColors.surface,
                elevated = horizonColors.surfaceElevated,
                recessed = horizonColors.surfaceRecessed,
                border = horizonColors.border,
                specularTop = horizonColors.border,
                accent = horizonColors.connectedAccent,
                accentBright = horizonColors.connectedAccent,
                onAccent = horizonColors.connectedOnAccent,
                dialCoreTop = horizonColors.surfaceElevated,
                dialCoreBottom = horizonColors.background,
                textPrimary = horizonColors.textPrimary,
                textSecondary = horizonColors.textSecondary,
                textDim = horizonColors.textMuted,
                signalAmber = horizonColors.workingAccent,
                signalRose = horizonColors.errorAccent
            )
        }

        HorizonTheme(
            themeMode = cfg.themeMode,
            accentTheme = cfg.accentTheme,
            amoledBlack = cfg.amoledBlack,
            dynamicPrimary = dynScheme?.primary
        ) {
            CompositionLocalProvider(LocalAetherPalette provides horizonCompatPalette) {
                Box(modifier = Modifier.fillMaxSize()) {
                    AetherHorizonScaffold(
                        cfg = cfg,
                        display = displayState,
                        telemetry = horizonTelemetry,
                        sessionHistory = sessionHistory,
                        timelineEvents = timelineEvents,
                        liveCarriers = telemetry.carrierList,
                        diagState = diagState,
                        updateState = updateState,
                        appVersionName = curAppVersion,
                        appVersionCode = curAppVersionCode,
                        onTogglePinRoute = handleTogglePinRoute,
                        onDeleteRoute = handleDeleteRoute,
                        hasDirtySettingsDraft = floatingSave != null,
                        floatingSaveLabel = floatingSave?.label,
                        onApplyFloatingSave = floatingSave?.onApply,
                        onDiscardFloatingSave = {
                            floatingSave = null
                            dnsPullGen++
                        },
                        onPrimaryAction = handlePrimaryAction,
                        onReconnectNow = {
                            pendingConfigBannerDismissed = false
                            reconnectTunnel(latestCfg)
                        },
                        onDismissPendingReconnect = {
                            pendingConfigBannerDismissed = true
                        },
                        onRetryServerSync = {
                            syncToRailway(latestCfg, reconnectIfNeeded = false)
                        },
                        onSwitchServerConfirmed = handleSwitchServerConfirmed,
                        onReturnToPreviousServer = handleReturnToPreviousServer,
                        previousServerNode = previousServerNode,
                        pendingSwitchTargetAlias = pendingSwitchTargetAlias,
                        onToggleGamingMode = toggleGamingHorizon,
                        onImportUriConfirmed = handleImportUriConfirmed,
                        onSaveKey = handleSaveKey,
                        onUpdateAppearance = handleUpdateAppearance,
                        onOpenUpdateDialog = { showUpdateDialog = true },
                        onCheckUpdates = { triggerManualUpdateCheck(openDialogOnResult = false) },
                        onStartUpdateDownload = { rel -> startUpdateDownload(rel) },
                        onInstallVerifiedApk = handleInstallVerifiedApk,
                        onRunSpeedTest = { runDiagnosticsSpeedTest() },
                        onCancelSpeedTest = { cancelDiagnosticsSpeedTest() },
                        onRunSecurityCheck = { runDiagnosticsSecurityCheck() },
                        onRunBenchmark = { runDiagnosticsBenchmark() },
                        onSelectTransport = handleSelectTransport,
                        routesAdvancedContent = sharedRoutesAdvancedContent,
                        protocolSettingsContent = { onOpenAppQuic ->
                            sharedProtocolSettingsContent(false, onOpenAppQuic)
                        },
                        appsRoutingSettingsContent = sharedAppsRoutingSettingsContent,
                        dnsSettingsContent = {
                            sharedDnsSettingsContent(false)
                        },
                        encryptionSettingsContent = {
                            sharedEncryptionSettingsContent(false)
                        }
                    )

                    AetherFloatingBannerHost(
                        message = bannerMessage,
                        cardColor = horizonColors.surfaceElevated,
                        borderColor = horizonColors.border,
                        accent = horizonColors.connectedAccent,
                        accentBright = horizonColors.navAccent,
                        onDismiss = { bannerMessage = null },
                        textColor = horizonColors.textPrimary,
                        modifier = Modifier
                            .align(Alignment.TopCenter)
                            .statusBarsPadding()
                            .padding(top = 56.dp)
                    )

                    if (showUpdateDialog) {
                        AetherUpdateDialog(
                            state = updateState,
                            currentVersion = curAppVersion,
                            accent = horizonColors.primaryButtonBg,
                            accentBright = horizonColors.navAccent,
                            onAccent = horizonColors.primaryButtonText,
                            cardBg = horizonColors.surface,
                            recessedBg = horizonColors.surfaceRecessed,
                            borderColor = horizonColors.border,
                            onDismiss = { showUpdateDialog = false },
                            onStartDownload = { rel -> startUpdateDownload(rel) },
                            onInstallNow = handleInstallVerifiedApk,
                            onRetryCheck = { triggerManualUpdateCheck(openDialogOnResult = true) },
                            textPrimary = horizonColors.textPrimary,
                            textSecondary = horizonColors.textSecondary
                        )
                    }
                }
            }
        }
        return
    }

    CompositionLocalProvider(LocalAetherPalette provides livePalette) {
        MaterialTheme(colorScheme = dynamicScheme) {
            Scaffold(
                containerColor = BgCarbon,
                contentWindowInsets = WindowInsets(0, 0, 0, 0)
            ) { innerPad ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPad)
                        .background(BgCarbon)
                ) {
                    // U4: Live GPU AGSL Aurora / Plasma Mesh Shader + Precision Telemetry Dot Matrix
                    AetherAuroraBackdrop(
                        running = telemetry.running,
                        connecting = telemetry.connecting,
                        accent = livePalette.accent,
                        accentBright = livePalette.accentBright,
                        throughputMbps = telemetry.downMbps + telemetry.upMbps,
                        tiltState = gyroTiltState,
                        reducedMotion = cfg.reducedMotion,
                        isHomeTab = tab == 0
                    )
                    if (tab == 0 && !cfg.reducedMotion) {
                        Canvas(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(380.dp)
                                .align(Alignment.TopCenter)
                        ) {
                            val tilt = gyroTiltState.value
                            val step = 22.dp.toPx()
                            val cx = size.width * 0.5f + tilt.x * 14.dp.toPx()
                            val cy = size.height * 0.44f + tilt.y * 10.dp.toPx()
                            val maxR = size.width * 0.52f
                            val dotR = 1.dp.toPx()
                            var y = step
                            while (y < size.height * 0.92f) {
                                var x = step
                                while (x < size.width) {
                                    val dx = x - cx
                                    val dy = y - cy
                                    val dist = kotlin.math.sqrt(dx * dx + dy * dy)
                                    if (dist < maxR) {
                                        val fade = (1f - (dist / maxR)).coerceIn(0f, 1f)
                                        drawCircle(
                                            color = Color.White.copy(alpha = fade * fade * 0.08f),
                                            radius = dotR,
                                            center = Offset(x, y)
                                        )
                                    }
                                    x += step
                                }
                                y += step
                            }
                        }
                    }

                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .statusBarsPadding()
                    ) {
                        val updateTagAvailable = when (val st = updateState) {
                            is UpdateUiState.Available -> st.release.tagName
                            is UpdateUiState.ReadyToInstall -> st.release.tagName
                            else -> null
                        }
                        TopBrandBar(
                            running = telemetry.running,
                            connecting = telemetry.connecting,
                            reducedMotion = cfg.reducedMotion,
                            updateTag = updateTagAvailable,
                            onTapUpdate = { showUpdateDialog = true }
                        )

                        // Pinned Back Bar for Settings Sub-Screens
                        AnimatedVisibility(
                            visible = tab == 1 && menuSubPage != null,
                            enter = fadeIn(tween(150)) + slideInHorizontally(tween(200)) { it / 6 },
                            exit = fadeOut(tween(120))
                        ) {
                            val sub = menuSubPage
                            if (sub != null) {
                                SubPageTopBar(
                                    title = sub.title,
                                    onBack = { menuSubPage = null }
                                )
                            }
                        }

                        AnimatedContent(
                            targetState = Pair(tab, menuSubPage),
                            transitionSpec = {
                                val (oldTab, oldSub) = initialState
                                val (newTab, newSub) = targetState
                                when {
                                    oldTab == 1 && newTab == 1 && oldSub == null && newSub != null -> {
                                        (slideInHorizontally(tween(240, easing = FastOutSlowInEasing)) { it / 3 } + fadeIn(tween(200)))
                                            .togetherWith(slideOutHorizontally(tween(180)) { -it / 6 } + fadeOut(tween(140)))
                                    }
                                    oldTab == 1 && newTab == 1 && oldSub != null && newSub == null -> {
                                        (slideInHorizontally(tween(240, easing = FastOutSlowInEasing)) { -it / 4 } + fadeIn(tween(200)))
                                            .togetherWith(slideOutHorizontally(tween(180)) { it / 3 } + fadeOut(tween(140)))
                                    }
                                    else -> {
                                        fadeIn(animationSpec = tween(180)) togetherWith fadeOut(animationSpec = tween(130))
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f),
                            label = "screenTransition"
                        ) { (activeTab, activeSub) ->
                            when {
                                activeTab == 0 -> {
                                    val toggleGaming: () -> Unit = {
                                        val nextGaming = !latestCfg.gamingMode
                                        val nextCfg = latestCfg.copy(gamingMode = nextGaming)
                                        cfg = nextCfg
                                        onSave(nextCfg)
                                        scope.launch(Dispatchers.IO) {
                                            try {
                                                if (Aethermobile.isRunning()) {
                                                    Aethermobile.setGamingMode(nextGaming)
                                                }
                                            } catch (_: Throwable) {}
                                        }
                                        syncToRailway(nextCfg, reconnectIfNeeded = false)
                                        showBanner(
                                            if (nextGaming) "Gaming Mode ON — Low-Ping QoS active" else "Gaming Mode OFF — Full throughput mode",
                                            if (nextGaming) BannerTone.SUCCESS else BannerTone.INFO
                                        )
                                    }
                                    val cycleNode: (Int) -> Unit = { delta ->
                                        val cur = latestCfg
                                        val nodes = cur.savedNodes
                                        if (nodes.size >= 2) {
                                            val curIdx = nodes.indexOfFirst { it.url.trim().equals(cur.primaryUrl.trim(), ignoreCase = true) }.coerceAtLeast(0)
                                            val nextIdx = (curIdx + delta + nodes.size) % nodes.size
                                            val nextNode = nodes[nextIdx]
                                            val nextP = nextNode.url.trim()
                                            val nextF = when {
                                                cur.primaryUrl.isNotBlank() && !cur.primaryUrl.trim().equals(nextP, ignoreCase = true) -> cur.primaryUrl.trim()
                                                cur.fallbackUrl.isNotBlank() && !cur.fallbackUrl.trim().equals(nextP, ignoreCase = true) -> cur.fallbackUrl.trim()
                                                else -> nodes.firstOrNull { !it.url.trim().equals(nextP, ignoreCase = true) }?.url?.trim() ?: ""
                                            }
                                            val updated = cur.copy(primaryUrl = nextP, fallbackUrl = nextF)
                                            cfg = updated
                                            onSave(updated)
                                            showBanner("Switched node → ${nextNode.name}", BannerTone.INFO)
                                            if (telemetry.running || telemetry.connecting) {
                                                reconnectTunnel(updated)
                                            }
                                        }
                                    }
                                    val quickRace: ((() -> Unit) -> Unit) = { onDone ->
                                        val snapCfg = latestCfg
                                        val nodes = snapCfg.savedNodes
                                        if (nodes.size < 2) {
                                            showBanner("Add 2+ saved nodes to race", BannerTone.WARNING)
                                            onDone()
                                        } else {
                                            scope.launch {
                                                val bestPair = withContext(Dispatchers.IO) {
                                                    val req = JSONArray()
                                                    nodes.forEach { n ->
                                                        val useIp = if (!n.url.contains("railway.app", true) && !n.url.contains("onrender.com", true)) {
                                                            n.cfCleanIp.ifBlank { snapCfg.cfCleanIp }.trim()
                                                        } else ""
                                                        req.put(JSONObject().apply {
                                                            put("name", n.name)
                                                            put("url", n.url)
                                                            if (useIp.isNotBlank()) put("resolve_ip", useIp)
                                                            val sni = n.sniHost.ifBlank { snapCfg.sniHost }
                                                            if (sni.isNotBlank()) put("sni_host", sni)
                                                            val hh = n.hostHeader.ifBlank { snapCfg.hostHeader }
                                                            if (hh.isNotBlank()) put("host_header", hh)
                                                        })
                                                    }
                                                    val raw = try { Aethermobile.probeEndpoints(req.toString()) } catch (_: Throwable) { "[]" }
                                                    var bestNode: ServerNode? = null
                                                    var bestMs = Long.MAX_VALUE
                                                    var secondNode: ServerNode? = null
                                                    var secondMs = Long.MAX_VALUE
                                                    try {
                                                        val arr = JSONArray(raw)
                                                        for (i in 0 until arr.length()) {
                                                            val o = arr.optJSONObject(i) ?: continue
                                                            val idx = o.optInt("index", i)
                                                            val ms = o.optLong("rtt_ms", -1L)
                                                            if (o.optBoolean("ok", false) && ms >= 0L && idx in nodes.indices) {
                                                                if (ms < bestMs) {
                                                                    secondNode = bestNode
                                                                    secondMs = bestMs
                                                                    bestMs = ms
                                                                    bestNode = nodes[idx]
                                                                } else if (ms < secondMs) {
                                                                    secondMs = ms
                                                                    secondNode = nodes[idx]
                                                                }
                                                            }
                                                        }
                                                    } catch (_: Throwable) {}
                                                    bestNode?.let { Triple(it, bestMs, secondNode) }
                                                }
                                                if (bestPair != null) {
                                                    val (best, ms, second) = bestPair
                                                    val cur = latestCfg
                                                    val nextP = best.url.trim()
                                                    val changed = !nextP.equals(cur.primaryUrl.trim(), ignoreCase = true)
                                                    val nextF = when {
                                                        second != null && !second.url.trim().equals(nextP, ignoreCase = true) -> second.url.trim()
                                                        !cur.primaryUrl.trim().equals(nextP, ignoreCase = true) && cur.primaryUrl.isNotBlank() -> cur.primaryUrl.trim()
                                                        !cur.fallbackUrl.trim().equals(nextP, ignoreCase = true) -> cur.fallbackUrl.trim()
                                                        else -> cur.savedNodes.firstOrNull { !it.url.trim().equals(nextP, ignoreCase = true) }?.url?.trim() ?: ""
                                                    }
                                                    val updated = if (changed || nextF != cur.fallbackUrl.trim()) {
                                                        cur.copy(primaryUrl = nextP, fallbackUrl = nextF)
                                                    } else cur
                                                    cfg = updated
                                                    onSave(updated)
                                                    showBanner("Fastest: ${best.name} (${ms}ms)", BannerTone.SUCCESS)
                                                    if (changed && (telemetry.running || telemetry.connecting)) reconnectTunnel(updated)
                                                } else {
                                                    showBanner("No reachable nodes during race", BannerTone.WARNING)
                                                }
                                                onDone()
                                            }
                                        }
                                    }
                                    // True Zero-Scroll Home Instrument layout on phones (only falls back to scroll on ultra-short split-screen windows)
                                    BoxWithConstraints(
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .padding(horizontal = 20.dp)
                                    ) {
                                        val needsCompactScroll = maxHeight < 560.dp
                                        val rootMod = if (needsCompactScroll) {
                                            Modifier
                                                .fillMaxSize()
                                                .verticalScroll(rememberScrollState())
                                        } else {
                                            Modifier.fillMaxSize()
                                        }
                                        TunnelTab(
                                            cfg = cfg,
                                            telemetry = telemetry,
                                            downHistory = downHistory,
                                            upHistory = upHistory,
                                            peakMbps = peakMbps,
                                            gyroTiltState = gyroTiltState,
                                            shockwaveTrigger = shockwaveTrigger,
                                            errorText = errorText,
                                            compactScroll = needsCompactScroll,
                                            modifier = rootMod,
                                            onDismissError = {
                                                AetherVpnService.lastError = null
                                                errorText = null
                                            },
                                            onToggleGamingMode = toggleGaming,
                                            onCycleNode = cycleNode,
                                            onQuickRaceFastest = quickRace,
                                            onOpenDiagnostics = {
                                                tab = 1
                                                menuSubPage = MenuRoute.DIAGNOSTICS
                                            },
                                            onToggle = {
                                                if (telemetry.running || telemetry.connecting) {
                                                    onDisconnect()
                                                } else if (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank()) {
                                                    showBanner("Add a server node or import aether:// first", BannerTone.WARNING)
                                                    tab = 1
                                                    menuSubPage = MenuRoute.ROUTES
                                                } else {
                                                    onConnect(cfg)
                                                }
                                            }
                                        )
                                    }
                                }

                                activeSub == null -> {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .verticalScroll(rememberScrollState())
                                            .padding(horizontal = 20.dp)
                                    ) {
                                        Spacer(Modifier.height(4.dp))
                                        MenuHubTab(
                                            cfg = cfg,
                                            pulling = hubPulling,
                                            onOpen = { menuSubPage = it },
                                            onPull = {
                                                if (!hubPulling) {
                                                    hubPulling = true
                                                    pullFromServer { hubPulling = false }
                                                }
                                            },
                                            onPush = {
                                                syncToRailway(latestCfg, reconnectIfNeeded = false)
                                            }
                                        )
                                        Spacer(Modifier.height(104.dp))
                                        Spacer(Modifier.navigationBarsPadding())
                                    }
                                }

                                activeSub == MenuRoute.BYPASS_APPS -> {
                                    // Dedicated non-scrollable root so LazyColumn scrolls at 120 FPS
                                    BypassAppsSubScreen(
                                        cfg = cfg,
                                        running = telemetry.running,
                                        onUpdateBypass = { updated ->
                                            cfg = updated
                                            onSave(updated)
                                        },
                                        onReconnectNow = { updated ->
                                            reconnectTunnel(updated)
                                        },
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .padding(horizontal = 20.dp)
                                    )
                                }

                                else -> {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .verticalScroll(rememberScrollState())
                                            .padding(horizontal = 20.dp)
                                    ) {
                                        Spacer(Modifier.height(6.dp))
                                        when (activeSub) {
                                            MenuRoute.ROUTES -> Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                                Row(
                                                    modifier = Modifier.fillMaxWidth(),
                                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                                ) {
                                                    Box(
                                                        modifier = Modifier
                                                            .weight(1f)
                                                            .clip(RoundedCornerShape(12.dp))
                                                            .background(livePalette.elevated.copy(alpha = 0.85f))
                                                            .border(1.dp, livePalette.border, RoundedCornerShape(12.dp))
                                                            .clickable { importShareUriFromClipboard() }
                                                            .padding(vertical = 10.dp),
                                                        contentAlignment = Alignment.Center
                                                    ) {
                                                        Text(
                                                            text = "⬇ Import aether://",
                                                            fontSize = 11.sp,
                                                            fontFamily = FontFamily.Monospace,
                                                            fontWeight = FontWeight.Bold,
                                                            color = livePalette.accentBright,
                                                            maxLines = 1,
                                                            softWrap = false,
                                                            overflow = TextOverflow.Ellipsis
                                                        )
                                                    }
                                                    Box(
                                                        modifier = Modifier
                                                            .weight(1f)
                                                            .clip(RoundedCornerShape(12.dp))
                                                            .background(livePalette.elevated.copy(alpha = 0.85f))
                                                            .border(1.dp, livePalette.border, RoundedCornerShape(12.dp))
                                                            .clickable { copyShareUriToClipboard() }
                                                            .padding(vertical = 10.dp),
                                                        contentAlignment = Alignment.Center
                                                    ) {
                                                        Text(
                                                            text = "⬆ Share aether://",
                                                            fontSize = 11.sp,
                                                            fontFamily = FontFamily.Monospace,
                                                            fontWeight = FontWeight.Bold,
                                                            color = TextPrimary,
                                                            maxLines = 1,
                                                            softWrap = false,
                                                            overflow = TextOverflow.Ellipsis
                                                        )
                                                    }
                                                }
                                                DomainRoutingCard(
                                                    cfg = cfg,
                                                    pullGen = dnsPullGen,
                                                    onApplyAndSync = { updated ->
                                                        syncToRailway(updated, reconnectIfNeeded = true)
                                                    }
                                                )
                                                NodesFleetScreen(
                                                    cfg = cfg,
                                                    pullGen = dnsPullGen,
                                                    cardColor = livePalette.card,
                                                    elevatedColor = livePalette.elevated,
                                                    recessedColor = livePalette.recessed,
                                                    borderColor = livePalette.border,
                                                    specularTop = livePalette.specularTop,
                                                    accent = livePalette.accent,
                                                    accentBright = livePalette.accentBright,
                                                    onAccent = livePalette.onAccent,
                                                    onSaveAndSync = { updated ->
                                                        val cur = latestCfg
                                                        // Exclude live-only autoReturnPrimary so "Save Policy Live" never forces VPN reconnect
                                                        val reconnect = updated.copy(autoReturnPrimary = cur.autoReturnPrimary).toCoreJson() != cur.toCoreJson()
                                                        syncToRailway(updated, reconnectIfNeeded = reconnect)
                                                    },
                                                    onFloatingChange = { lbl, _, act ->
                                                        floatingSave = if (lbl != null && act != null) {
                                                            FloatingSaveState(lbl, act)
                                                        } else null
                                                    }
                                                )
                                            }

                                            MenuRoute.PROTOCOL -> ProtocolSubScreen(
                                                cfg = cfg,
                                                pullGen = dnsPullGen,
                                                onApplyAndSync = { updatedRaw ->
                                                    val cur = latestCfg
                                                    val updated = if (updatedRaw.transport != cur.transport || updatedRaw.protocolProfile != cur.protocolProfile) {
                                                        clearPrimaryNodeTransportOverride(updatedRaw)
                                                    } else updatedRaw
                                                    val reconnect = updated.transport != cur.transport ||
                                                        updated.outerPolicy != cur.outerPolicy ||
                                                        updated.alpnMode != cur.alpnMode ||
                                                        updated.savedNodes != cur.savedNodes ||
                                                        updated.carriers != cur.carriers ||
                                                        updated.cipher != cur.cipher ||
                                                        updated.pqEnabled != cur.pqEnabled ||
                                                        updated.pqLevel != cur.pqLevel ||
                                                        updated.fingerprint != cur.fingerprint ||
                                                        updated.fragmentMode != cur.fragmentMode ||
                                                        updated.recordSplit != cur.recordSplit ||
                                                        updated.wireMask != cur.wireMask ||
                                                        updated.totpPaths != cur.totpPaths ||
                                                        updated.zeroRtt != cur.zeroRtt ||
                                                        updated.directZeroCopy != cur.directZeroCopy ||
                                                        updated.customPath != cur.customPath
                                                    syncToRailway(updated, reconnectIfNeeded = reconnect)
                                                },
                                                onFloatingSave = { floatingSave = it }
                                            )

                                            MenuRoute.ENCRYPTION -> EncryptionSubScreen(
                                                cfg = cfg,
                                                pullGen = dnsPullGen,
                                                onApplyAndSync = { updated ->
                                                    val reconnect = updated.cipher != cfg.cipher ||
                                                        updated.pqEnabled != cfg.pqEnabled ||
                                                        updated.pqLevel != cfg.pqLevel ||
                                                        updated.echEnabled != cfg.echEnabled ||
                                                        updated.echDomain != cfg.echDomain ||
                                                        updated.fingerprint != cfg.fingerprint ||
                                                        updated.fragmentMode != cfg.fragmentMode ||
                                                        updated.recordSplit != cfg.recordSplit ||
                                                        updated.wireMask != cfg.wireMask ||
                                                        updated.fragDelayMs != cfg.fragDelayMs ||
                                                        updated.uaProfile != cfg.uaProfile ||
                                                        updated.customReferer != cfg.customReferer ||
                                                        updated.customPath != cfg.customPath ||
                                                        updated.sniHost != cfg.sniHost ||
                                                        updated.hostHeader != cfg.hostHeader ||
                                                        updated.rotatePaths != cfg.rotatePaths ||
                                                        updated.totpPaths != cfg.totpPaths
                                                    syncToRailway(updated, reconnectIfNeeded = reconnect)
                                                },
                                                onFloatingSave = { floatingSave = it }
                                            )

                                            MenuRoute.DNS_SHIELD -> DnsShieldSubScreen(
                                                cfg = cfg,
                                                pullGen = dnsPullGen,
                                                onSyncToRailway = { updated ->
                                                    val cur = latestCfg
                                                    val autoSyncChanged = updated.autoSync != cur.autoSync
                                                    val onlyLocalChanged = updated.sameEffectiveSettings(cur)
                                                    if (onlyLocalChanged) {
                                                        cfg = updated
                                                        onSave(updated)
                                                        if (telemetry.running && autoSyncChanged) {
                                                            scope.launch(Dispatchers.IO) {
                                                                try { Aethermobile.pushConfigJSON("{\"auto_sync\":${updated.autoSync}}") } catch (_: Throwable) {}
                                                            }
                                                        }
                                                        Toast.makeText(context, "Saved local preferences", Toast.LENGTH_SHORT).show()
                                                    } else {
                                                        if (telemetry.running && autoSyncChanged) {
                                                            scope.launch(Dispatchers.IO) {
                                                                try { Aethermobile.pushConfigJSON("{\"auto_sync\":${updated.autoSync}}") } catch (_: Throwable) {}
                                                            }
                                                        }
                                                        syncToRailway(updated, reconnectIfNeeded = false)
                                                    }
                                                },
                                                onPullFromRailway = { onDone ->
                                                    pullFromServer(onDone)
                                                },
                                                onFloatingSave = { floatingSave = it }
                                            )

                                            MenuRoute.ACCESS_KEY -> AccessKeySubScreen(
                                                cfg = cfg,
                                                updateState = updateState,
                                                onCheckUpdates = { triggerManualUpdateCheck(openDialogOnResult = true) },
                                                onOpenUpdateDialog = { showUpdateDialog = true },
                                                onCopyPsk = { keyVal ->
                                                    if (keyVal.isBlank()) {
                                                        Toast.makeText(context, "Secret key is empty", Toast.LENGTH_SHORT).show()
                                                    } else {
                                                        val cm = context.getSystemService(ClipboardManager::class.java)
                                                        cm?.setPrimaryClip(ClipData.newPlainText("AETHER_PSK", keyVal.trim()))
                                                        Toast.makeText(context, "Copied AETHER_PSK", Toast.LENGTH_SHORT).show()
                                                    }
                                                },
                                                onSaveKey = { updated ->
                                                    val pskChanged = updated.psk.trim() != cfg.psk.trim()
                                                    cfg = updated
                                                    onSave(updated)
                                                    Toast.makeText(context, "Access key saved", Toast.LENGTH_SHORT).show()
                                                    if (pskChanged && telemetry.running) {
                                                        reconnectTunnel(updated)
                                                    }
                                                },
                                                onUpdateAppearance = { updated ->
                                                    cfg = updated
                                                    onSave(updated)
                                                }
                                            )

                                            MenuRoute.DIAGNOSTICS -> DiagnosticsSubScreen(
                                                cfg = cfg,
                                                isRunning = telemetry.running,
                                                liveCarriers = telemetry.carrierList,
                                                diagState = diagState,
                                                palette = DiagPalette(
                                                    accent = SignalEmerald,
                                                    accentBright = SignalEmeraldBright,
                                                    card = SurfaceCard,
                                                    recessed = SurfaceRecessed,
                                                    border = BorderHairline,
                                                    textPrimary = TextPrimary,
                                                    textSecondary = TextSecondary,
                                                    textDim = TextDim,
                                                    onAccent = OnEmeraldDark,
                                                    amber = SignalAmber,
                                                    rose = SignalRose
                                                ),
                                                onRunSpeedTest = { runDiagnosticsSpeedTest() },
                                                onCancelSpeedTest = { cancelDiagnosticsSpeedTest() },
                                                onRunSecurityCheck = { runDiagnosticsSecurityCheck() },
                                                onRunBenchmark = { runDiagnosticsBenchmark() },
                                                onSelectTransport = { tr ->
                                                    val next = clearPrimaryNodeTransportOverride(latestCfg.copy(transport = tr))
                                                    val updated = next.copy(protocolProfile = inferProtocolProfile(next))
                                                    syncToRailway(updated, reconnectIfNeeded = true)
                                                }
                                            )

                                            MenuRoute.BYPASS_APPS -> Unit
                                        }
                                        Spacer(Modifier.height(if (floatingSave != null) 164.dp else 108.dp))
                                        Spacer(Modifier.navigationBarsPadding())
                                    }
                                }
                            }
                        }
                    }

                    // Soft bottom scrim so content dissolves cleanly under the floating bar & dock
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(if (floatingSave != null) 168.dp else 108.dp)
                            .align(Alignment.BottomCenter)
                            .background(
                                Brush.verticalGradient(
                                    colors = listOf(Color.Transparent, BgCarbon.copy(alpha = 0.90f), BgCarbon)
                                )
                            )
                    )

                    // Smart Floating Apply & Sync Bar (slides up cleanly whenever unsaved changes exist)
                    AnimatedVisibility(
                        visible = floatingSave != null && tab == 1 && menuSubPage != null,
                        enter = slideInVertically(
                            animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMedium)
                        ) { it } + fadeIn(tween(160)),
                        exit = slideOutVertically(tween(150)) { it } + fadeOut(tween(120)),
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .navigationBarsPadding()
                            .padding(horizontal = 20.dp)
                            .padding(bottom = 78.dp)
                    ) {
                        val action = floatingSave
                        if (action != null) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(16.dp))
                                    .background(SurfaceElevated.copy(alpha = 0.96f))
                                    .border(1.dp, specularCardBorderBrush(highlightAccent = true), RoundedCornerShape(16.dp))
                                    .padding(horizontal = 12.dp, vertical = 9.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(8.dp)
                                            .clip(CircleShape)
                                            .background(SignalEmeraldBright)
                                    )
                                    Text(
                                        text = "Unsaved changes",
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium,
                                        color = TextSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Button(
                                    onClick = { action.onApply() },
                                    modifier = Modifier.height(36.dp),
                                    shape = RoundedCornerShape(11.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = SignalEmerald,
                                        contentColor = OnEmeraldDark
                                    ),
                                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp)
                                ) {
                                    Text(
                                        text = action.label,
                                        fontSize = 12.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = OnEmeraldDark
                                    )
                                }
                            }
                        }
                    }

                    // U14: Floating Liquid-Glass 2-Tab Pill Bottom Dock (Home · Settings)
                    Box(modifier = Modifier.align(Alignment.BottomCenter)) {
                        AetherFloatingDock(
                            selectedTab = tab,
                            running = telemetry.running,
                            connecting = telemetry.connecting,
                            cardColor = livePalette.card,
                            borderColor = livePalette.border,
                            accent = livePalette.accent,
                            accentBright = livePalette.accentBright,
                            textDim = TextDim,
                            onSelectTab = { target ->
                                if (target == 1 && tab == 1 && menuSubPage != null) {
                                    menuSubPage = null
                                } else {
                                    tab = target
                                }
                            },
                            homeIcon = { col -> TunnelTabIcon(color = col, modifier = Modifier.size(17.dp)) },
                            menuIcon = { col -> MenuHubIcon(color = col, modifier = Modifier.size(17.dp)) }
                        )
                    }

                    // Sleek In-App Floating Pill Banner Host (replaces noisy Android Toast popups!)
                    AetherFloatingBannerHost(
                        message = bannerMessage,
                        cardColor = livePalette.elevated,
                        borderColor = livePalette.border,
                        accent = livePalette.accent,
                        accentBright = livePalette.accentBright,
                        onDismiss = { bannerMessage = null },
                        modifier = Modifier
                            .align(Alignment.TopCenter)
                            .statusBarsPadding()
                            .padding(top = 54.dp)
                    )

                    // Verified SHA-256 Auto-Update Sheet Dialog
                    if (showUpdateDialog) {
                        AetherUpdateDialog(
                            state = updateState,
                            currentVersion = curAppVersion,
                            accent = livePalette.accent,
                            accentBright = livePalette.accentBright,
                            onAccent = livePalette.onAccent,
                            cardBg = livePalette.card,
                            recessedBg = livePalette.recessed,
                            borderColor = livePalette.border,
                            onDismiss = { showUpdateDialog = false },
                            onStartDownload = { rel -> startUpdateDownload(rel) },
                            onInstallNow = { apkFile ->
                                val launched = AetherUpdateManager.launchApkInstaller(context, apkFile)
                                if (!launched) {
                                    Toast.makeText(context, "Allow 'Install unknown apps' for AetherVPN, then tap Install again", Toast.LENGTH_LONG).show()
                                }
                            },
                            onRetryCheck = { triggerManualUpdateCheck(openDialogOnResult = true) }
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TOP BRAND BAR, SUB-PAGE BAR & FLOATING 2-TAB DOCK
// ---------------------------------------------------------------------------

@Composable
private fun TopBrandBar(
    running: Boolean,
    connecting: Boolean = false,
    reducedMotion: Boolean = false,
    updateTag: String? = null,
    onTapUpdate: () -> Unit = {}
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BrandMarkIcon(
                active = running,
                modifier = Modifier.size(26.dp)
            )
            Spacer(Modifier.width(10.dp))
            Text(
                text = "Aether",
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.5).sp,
                color = TextPrimary,
                maxLines = 1,
                softWrap = false
            )
            Spacer(Modifier.width(8.dp))
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(SurfaceElevated)
                    .border(1.dp, BorderHairline, RoundedCornerShape(6.dp))
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            ) {
                val versionCtx = LocalContext.current
                val (verName, _) = remember { appVersionInfo(versionCtx) }
                Text(
                    text = "v$verName",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                    color = SignalEmeraldBright,
                    maxLines = 1,
                    softWrap = false
                )
            }
            if (!updateTag.isNullOrBlank()) {
                Spacer(Modifier.width(6.dp))
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(SignalAmber.copy(alpha = 0.18f))
                        .border(1.dp, SignalAmber.copy(alpha = 0.55f), RoundedCornerShape(999.dp))
                        .clickable { onTapUpdate() }
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = "↑ $updateTag",
                        fontSize = 9.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = SignalAmber,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
        Spacer(Modifier.width(8.dp))
        StatusBadge(running = running, connecting = connecting, reducedMotion = reducedMotion)
    }
}

@Composable
private fun SubPageTopBar(
    title: String,
    onBack: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp)
            .padding(bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(11.dp))
                .background(SurfaceCard)
                .border(1.dp, specularCardBorderBrush(), RoundedCornerShape(11.dp))
                .tactileClickable(pressedScale = 0.95f, onClick = onBack)
                .padding(horizontal = 11.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            ChevronLeftIcon(color = SignalEmeraldBright, modifier = Modifier.size(14.dp))
            Text(
                text = "Menu",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary
            )
        }
        Text(
            text = title,
            fontSize = 16.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = (-0.3).sp,
            color = TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun StatusBadge(running: Boolean, connecting: Boolean = false, reducedMotion: Boolean = false) {
    val dotAlphaState: State<Float>? = if ((running || connecting) && !reducedMotion) {
        val infinite = rememberInfiniteTransition(label = "badgePulse")
        infinite.animateFloat(
            initialValue = 1f,
            targetValue = 0.35f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "dotAlpha"
        )
    } else null

    val bg by animateColorAsState(
        targetValue = when {
            running -> SignalEmerald.copy(alpha = 0.14f)
            connecting -> SignalAmber.copy(alpha = 0.14f)
            else -> SurfaceCard
        },
        animationSpec = tween(350),
        label = "badgeBg"
    )
    val border by animateColorAsState(
        targetValue = when {
            running -> SignalEmerald.copy(alpha = 0.45f)
            connecting -> SignalAmber.copy(alpha = 0.50f)
            else -> BorderHairline
        },
        animationSpec = tween(350),
        label = "badgeBorder"
    )
    val labelColor by animateColorAsState(
        targetValue = when {
            running -> SignalEmeraldBright
            connecting -> SignalAmber
            else -> TextSecondary
        },
        animationSpec = tween(350),
        label = "badgeText"
    )
    val baseDotColor = when {
        running -> SignalEmeraldBright
        connecting -> SignalAmber
        else -> TextDim
    }

    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(999.dp))
            .padding(horizontal = 11.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(7.dp)
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .drawBehind {
                    val alpha = if (running || connecting) (dotAlphaState?.value ?: 1f) else 1f
                    drawCircle(color = baseDotColor.copy(alpha = alpha))
                }
        )
        Text(
            text = when {
                running -> "PROTECTED"
                connecting -> "LINKING"
                else -> "STANDBY"
            },
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            letterSpacing = 0.8.sp,
            color = labelColor,
            maxLines = 1,
            softWrap = false
        )
    }
}

// ---------------------------------------------------------------------------
// TAB 0: TUNNEL (Zero-Scroll Hero Instrument Screen)
// ---------------------------------------------------------------------------

@Composable
private fun TunnelTab(
    cfg: AetherConfig,
    telemetry: LiveTelemetry,
    downHistory: List<Float>,
    upHistory: List<Float>,
    peakMbps: Double,
    gyroTiltState: State<GyroTilt>,
    shockwaveTrigger: Int,
    errorText: String?,
    compactScroll: Boolean,
    modifier: Modifier = Modifier,
    onDismissError: () -> Unit,
    onToggleGamingMode: () -> Unit,
    onCycleNode: (Int) -> Unit,
    onQuickRaceFastest: (onDone: () -> Unit) -> Unit,
    onOpenDiagnostics: () -> Unit,
    onToggle: () -> Unit
) {
    val palette = LocalAetherPalette.current
    val haptic = LocalHapticFeedback.current
    var quickRacing by remember { mutableStateOf(false) }
    var swipeAccum by remember { mutableFloatStateOf(0f) }

    val titleColor by animateColorAsState(
        targetValue = when {
            telemetry.running -> SignalEmeraldBright
            telemetry.connecting -> SignalAmber
            else -> TextPrimary
        },
        animationSpec = tween(350),
        label = "statusTitleColor"
    )

    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = if (compactScroll) Arrangement.spacedBy(12.dp) else Arrangement.SpaceBetween
    ) {
        // Top Utility Row: Gaming QoS 1-tap toggle (left) + Race Fastest (right)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 2.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            val cyan = Color(0xFF38BDF8)
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(if (cfg.gamingMode) cyan.copy(alpha = 0.16f) else SurfaceCard.copy(alpha = 0.85f))
                    .border(
                        1.dp,
                        if (cfg.gamingMode) cyan.copy(alpha = 0.60f) else BorderHairline,
                        RoundedCornerShape(999.dp)
                    )
                    .clickable {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        onToggleGamingMode()
                    }
                    .padding(horizontal = 10.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(if (cfg.gamingMode) cyan else TextDim)
                )
                Text(
                    text = if (cfg.gamingMode) "GAMING ON" else "GAMING",
                    fontSize = 8.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.6.sp,
                    color = if (cfg.gamingMode) cyan else TextSecondary,
                    maxLines = 1,
                    softWrap = false
                )
            }

            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(if (quickRacing) SignalEmerald.copy(alpha = 0.22f) else SurfaceCard.copy(alpha = 0.85f))
                    .border(1.dp, if (quickRacing) SignalEmeraldBright else BorderHairline, RoundedCornerShape(999.dp))
                    .clickable(enabled = !quickRacing) {
                        quickRacing = true
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        onQuickRaceFastest { quickRacing = false }
                    }
                    .padding(horizontal = 10.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                PulseIcon(color = SignalEmeraldBright, modifier = Modifier.size(11.dp))
                Text(
                    text = if (quickRacing) "RACING..." else "RACE FASTEST",
                    fontSize = 8.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.6.sp,
                    color = SignalEmeraldBright,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }

        // Centerpiece: Quantum Power Dial + Status Headline + Swipeable Node Pill
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(226.dp)
                    .tilt3D(gyroTiltState, maxDegrees = if (cfg.reducedMotion) 0f else 6f),
                contentAlignment = Alignment.Center
            ) {
                ConnectShockwaveOverlay(
                    triggerKey = shockwaveTrigger,
                    accent = palette.accent,
                    accentBright = palette.accentBright,
                    reducedMotion = cfg.reducedMotion
                )
                Box(modifier = Modifier.size(222.dp), contentAlignment = Alignment.Center) {
                    CarrierOrbitalRingsOverlay(
                        running = telemetry.running,
                        connecting = telemetry.connecting,
                        carrierCount = if (telemetry.running) telemetry.carriers.coerceAtLeast(1) else cfg.carriers,
                        carriers = telemetry.carrierList,
                        throughputMbps = telemetry.downMbps + telemetry.upMbps,
                        accent = palette.accent,
                        accentBright = palette.accentBright,
                        reducedMotion = cfg.reducedMotion
                    )
                    MachinedPowerDial(
                        running = telemetry.running,
                        connecting = telemetry.connecting,
                        reducedMotion = cfg.reducedMotion,
                        onToggle = onToggle
                    )
                }
            }

            val latestOnCycleNode by rememberUpdatedState(onCycleNode)
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = when {
                        telemetry.running -> "Tunnel Protected"
                        telemetry.connecting -> "Connecting (${transportLabel(cfg.transport)})..."
                        else -> "Ready to Connect"
                    },
                    fontSize = 19.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.4).sp,
                    color = titleColor,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )

                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(SurfaceCard.copy(alpha = 0.88f))
                        .border(1.dp, if (telemetry.running) SignalEmerald.copy(alpha = 0.35f) else BorderHairline, RoundedCornerShape(999.dp))
                        .clickable(enabled = telemetry.connecting && !telemetry.running) {
                            onToggle()
                        }
                        .pointerInput(cfg.savedNodes.size, cfg.primaryUrl) {
                            detectHorizontalDragGestures(
                                onDragStart = { swipeAccum = 0f },
                                onDragEnd = {
                                    if (swipeAccum > 60f) {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        latestOnCycleNode(-1)
                                    } else if (swipeAccum < -60f) {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        latestOnCycleNode(1)
                                    }
                                    swipeAccum = 0f
                                },
                                onHorizontalDrag = { _, dragAmount ->
                                    swipeAccum += dragAmount
                                }
                            )
                        }
                        .padding(horizontal = 13.dp, vertical = 5.5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(
                                when {
                                    telemetry.running -> SignalEmerald
                                    telemetry.connecting -> SignalAmber
                                    else -> TextDim
                                }
                            )
                    )
                    val swipeHint = if (cfg.savedNodes.size >= 2) " ⇄" else ""
                    Text(
                        text = when {
                            telemetry.running -> {
                                val liveTr = telemetry.activeTransport.ifBlank { cfg.transport }
                                "${telemetry.endpoint} · ${transportLabel(liveTr)} · ${fmtDuration(telemetry.connectedSec)}$swipeHint"
                            }
                            telemetry.connecting -> {
                                val dialLabel = if (cfg.transport.equals("quanta", ignoreCase = true) || cfg.transport.equals("spectra", ignoreCase = true)) {
                                    "1:1 zero-mux"
                                } else {
                                    "${cfg.carriers}C pool"
                                }
                                "Dialing ${transportLabel(cfg.transport)} ($dialLabel) · tap to cancel"
                            }
                            else -> "${extractHost(cfg.primaryUrl).ifBlank { "No node" }} · ${shortCipherName(cfg.cipher)} · ${transportLabel(cfg.transport)}$swipeHint"
                        },
                        fontSize = 10.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = if (telemetry.running) TextSecondary else TextDim,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                // Single-line compact cryptographic/latency summary pills when connected
                if (telemetry.running) {
                    val pqBadge = when {
                        telemetry.pqLevel.contains("1024", ignoreCase = true) -> "KEM-1024"
                        telemetry.pqActive -> "KEM-768"
                        else -> "X25519"
                    }
                    val badges = buildList {
                        add(pqBadge)
                        if (telemetry.echAccepted) add("ECH")
                        if (telemetry.udpMode.equals("datagram", ignoreCase = true)) add("UDP-DG")
                        else if (telemetry.udpMode.equals("priority-lane", ignoreCase = true)) add("UDP-Fast")
                        if (telemetry.fakeIpActive) add("FakeIP")
                        if (telemetry.rttMs > 0) add("${telemetry.rttMs}ms")
                    }.take(4)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        badges.forEach { badge ->
                            Text(
                                text = badge,
                                fontSize = 8.5.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = SignalEmeraldBright,
                                maxLines = 1,
                                softWrap = false,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(999.dp))
                                    .background(SignalEmerald.copy(alpha = 0.12f))
                                    .border(1.dp, SignalEmerald.copy(alpha = 0.32f), RoundedCornerShape(999.dp))
                                    .padding(horizontal = 8.dp, vertical = 2.5.dp)
                            )
                        }
                    }
                } else if (telemetry.connecting) {
                    LinkingProgressStrip()
                }
            }

            // Inline Rose Error Banner (only when non-blank; tap to dismiss)
            if (!errorText.isNullOrBlank()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(13.dp))
                        .background(SignalRose.copy(alpha = 0.10f))
                        .border(1.dp, SignalRose.copy(alpha = 0.42f), RoundedCornerShape(13.dp))
                        .tactileClickable(pressedScale = 0.985f) { onDismissError() }
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(SignalRose)
                    )
                    Text(
                        text = errorText,
                        color = Color(0xFFFDA4AF),
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    CloseCrossIcon(
                        color = Color(0xFFFDA4AF),
                        modifier = Modifier.size(14.dp)
                    )
                }
            }
        }

        // Bottom Anchor: Unified Compact Telemetry + Carrier Health Card + Dock Clearance
        Column(modifier = Modifier.fillMaxWidth()) {
            CompactHomeTelemetryCard(
                running = telemetry.running,
                downHistory = downHistory,
                upHistory = upHistory,
                liveDownMbps = telemetry.downMbps,
                liveUpMbps = telemetry.upMbps,
                sessionPeakMbps = peakMbps,
                carriers = telemetry.carrierList,
                fallbackCarrierCount = if (telemetry.running) telemetry.carriers else cfg.carriers,
                rttMs = telemetry.rttMs,
                jitterMs = telemetry.jitterMs,
                gamingMode = cfg.gamingMode,
                cardColor = palette.card,
                recessedColor = palette.recessed,
                borderColor = palette.border,
                accent = palette.accent,
                accentBright = palette.accentBright,
                textPrimary = TextPrimary,
                textDim = TextDim,
                tiltState = gyroTiltState,
                reducedMotion = cfg.reducedMotion,
                onClickOpenDiag = onOpenDiagnostics
            )
            Spacer(Modifier.height(86.dp))
            Spacer(Modifier.navigationBarsPadding())
        }
    }
}

@Composable
private fun LinkingProgressStrip() {
    val infinite = rememberInfiniteTransition(label = "linkBar")
    val pos by infinite.animateFloat(
        initialValue = -0.35f,
        targetValue = 1.35f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "linkPos"
    )
    val amberCol = SignalAmber
    Canvas(
        modifier = Modifier
            .width(168.dp)
            .height(3.5.dp)
            .clip(RoundedCornerShape(999.dp))
            .background(SurfaceElevated)
    ) {
        val barW = size.width * 0.42f
        val startX = pos * size.width - barW * 0.5f
        drawRoundRect(
            brush = Brush.horizontalGradient(
                colors = listOf(Color.Transparent, amberCol, Color(0xFFFDE68A), amberCol, Color.Transparent),
                startX = startX,
                endX = startX + barW
            ),
            topLeft = Offset(startX, 0f),
            size = Size(barW, size.height),
            cornerRadius = CornerRadius(size.height, size.height)
        )
    }
}

@Composable
private fun MachinedPowerDial(
    running: Boolean,
    connecting: Boolean = false,
    reducedMotion: Boolean = false,
    onToggle: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val palette = LocalAetherPalette.current
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val pressScale by animateFloatAsState(
        targetValue = if (pressed) 0.935f else 1f,
        animationSpec = spring(
            dampingRatio = 0.55f,
            stiffness = 460f
        ),
        label = "dialPressScale"
    )
    val animateDial = (running || connecting) && !reducedMotion
    val sweepAngleState: State<Float>?
    val counterSweepState: State<Float>?
    val radarProgressState: State<Float>?
    if (animateDial) {
        val infinite = rememberInfiniteTransition(label = "dialAnim")
        sweepAngleState = infinite.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 2800, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "sweepAngle"
        )
        counterSweepState = infinite.animateFloat(
            initialValue = 360f,
            targetValue = 0f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 4800, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "counterSweep"
        )
        radarProgressState = infinite.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 2400, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "radarProgress"
        )
    } else {
        sweepAngleState = null
        counterSweepState = null
        radarProgressState = null
    }

    val glyphColor by animateColorAsState(
        targetValue = when {
            running -> SignalEmeraldBright
            connecting -> SignalAmber
            else -> TextPrimary
        },
        animationSpec = tween(350),
        label = "glyphColor"
    )
    val rimTopColor by animateColorAsState(
        targetValue = when {
            running -> SignalEmeraldBright.copy(alpha = 0.78f)
            connecting -> SignalAmber.copy(alpha = 0.72f)
            else -> Color(0xFF4B4B55)
        },
        animationSpec = tween(350),
        label = "rimTopColor"
    )
    val rimBottomColor by animateColorAsState(
        targetValue = when {
            running -> SignalEmerald.copy(alpha = 0.22f)
            connecting -> SignalAmber.copy(alpha = 0.22f)
            else -> BorderHairline
        },
        animationSpec = tween(350),
        label = "rimBottomColor"
    )
    val coreTop by animateColorAsState(
        targetValue = when {
            running -> palette.dialCoreTop
            connecting -> Color(0xFF231B0E)
            else -> Color(0xFF1D1D23)
        },
        animationSpec = tween(350),
        label = "coreTop"
    )
    val coreBottom by animateColorAsState(
        targetValue = when {
            running -> palette.dialCoreBottom
            connecting -> Color(0xFF120E09)
            else -> Color(0xFF0A0A0E)
        },
        animationSpec = tween(350),
        label = "coreBottom"
    )

    Box(
        modifier = Modifier.size(208.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val tickOuterR = size.minDimension * 0.478f
            val tickInnerMinor = size.minDimension * 0.440f
            val tickInnerMajor = size.minDimension * 0.422f
            val sweepRadius = size.minDimension * 0.394f
            val outerOrbRadius = size.minDimension * 0.492f

            if (running || connecting) {
                val radarProgress = radarProgressState?.value ?: 0.5f
                val baseR = size.minDimension * 0.34f
                val maxR = size.minDimension * 0.498f
                val waveR = baseR + (maxR - baseR) * radarProgress
                val pulseColor = if (running) palette.accent else palette.signalAmber
                if (!reducedMotion) {
                    drawCircle(
                        color = pulseColor.copy(alpha = (1f - radarProgress) * 0.28f),
                        radius = waveR,
                        center = center,
                        style = Stroke(width = 1.6.dp.toPx())
                    )
                }
            }

            val totalTicks = 36
            for (i in 0 until totalTicks) {
                val angleDeg = i * (360.0 / totalTicks) - 90.0
                val rad = angleDeg * (PI / 180.0)
                val cosA = cos(rad).toFloat()
                val sinA = sin(rad).toFloat()
                val isMajor = i % 9 == 0
                val innerR = if (isMajor) tickInnerMajor else tickInnerMinor

                val tickColor = when {
                    running -> if (isMajor) palette.accentBright.copy(alpha = 0.85f) else palette.accent.copy(alpha = 0.32f)
                    connecting -> if (isMajor) palette.signalAmber.copy(alpha = 0.80f) else palette.signalAmber.copy(alpha = 0.30f)
                    else -> if (isMajor) palette.textDim.copy(alpha = 0.72f) else palette.border
                }

                drawLine(
                    color = tickColor,
                    start = Offset(center.x + innerR * cosA, center.y + innerR * sinA),
                    end = Offset(center.x + tickOuterR * cosA, center.y + tickOuterR * sinA),
                    strokeWidth = if (isMajor) 2.1.dp.toPx() else 1.2.dp.toPx(),
                    cap = StrokeCap.Round
                )
            }

            drawCircle(
                color = when {
                    running -> palette.accent.copy(alpha = 0.16f)
                    connecting -> palette.signalAmber.copy(alpha = 0.18f)
                    else -> palette.border.copy(alpha = 0.75f)
                },
                radius = sweepRadius,
                center = center,
                style = Stroke(width = 2.dp.toPx())
            )

            if (running || connecting) {
                val sweepAngle = sweepAngleState?.value ?: 90f
                val counterSweep = counterSweepState?.value ?: 270f
                val arcTopLeft = Offset(center.x - sweepRadius, center.y - sweepRadius)
                val arcSize = Size(sweepRadius * 2f, sweepRadius * 2f)
                val tailColor = if (running) palette.accent.copy(alpha = 0.36f) else palette.signalAmber.copy(alpha = 0.36f)
                val headColor = if (running) palette.accentBright else palette.signalAmber
                drawArc(
                    color = tailColor,
                    startAngle = sweepAngle - 95f,
                    sweepAngle = 95f,
                    useCenter = false,
                    topLeft = arcTopLeft,
                    size = arcSize,
                    style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
                )
                drawArc(
                    color = headColor,
                    startAngle = sweepAngle - 28f,
                    sweepAngle = 28f,
                    useCenter = false,
                    topLeft = arcTopLeft,
                    size = arcSize,
                    style = Stroke(width = 3.2.dp.toPx(), cap = StrokeCap.Round)
                )

                // Subtle secondary counter-rotating outer orbital arc
                val orbTopLeft = Offset(center.x - outerOrbRadius, center.y - outerOrbRadius)
                val orbSize = Size(outerOrbRadius * 2f, outerOrbRadius * 2f)
                drawArc(
                    color = headColor.copy(alpha = 0.24f),
                    startAngle = counterSweep,
                    sweepAngle = 42f,
                    useCenter = false,
                    topLeft = orbTopLeft,
                    size = orbSize,
                    style = Stroke(width = 1.5.dp.toPx(), cap = StrokeCap.Round)
                )
            }
        }

        Box(
            modifier = Modifier
                .size(146.dp)
                .scale(pressScale)
                .clip(CircleShape)
                .background(SurfaceRecessed)
                .border(1.dp, specularCardBorderBrush(highlightAccent = running), CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Box(
                modifier = Modifier
                    .size(134.dp)
                    .clip(CircleShape)
                    .background(Brush.verticalGradient(listOf(coreTop, coreBottom)))
                    .border(
                        width = 1.6.dp,
                        brush = Brush.verticalGradient(listOf(rimTopColor, rimBottomColor)),
                        shape = CircleShape
                    )
                    .clickable(
                        interactionSource = interactionSource,
                        indication = null
                    ) {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        onToggle()
                    },
                contentAlignment = Alignment.Center
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Canvas(modifier = Modifier.size(36.dp)) {
                        val strokeW = 3.dp.toPx()
                        val inset = 4.5.dp.toPx()
                        drawArc(
                            color = glyphColor,
                            startAngle = -55f,
                            sweepAngle = 290f,
                            useCenter = false,
                            topLeft = Offset(inset, inset),
                            size = Size(size.width - inset * 2f, size.height - inset * 2f),
                            style = Stroke(width = strokeW, cap = StrokeCap.Round)
                        )
                        drawLine(
                            color = glyphColor,
                            start = Offset(size.width / 2f, 2.dp.toPx()),
                            end = Offset(size.width / 2f, size.height * 0.48f),
                            strokeWidth = strokeW,
                            cap = StrokeCap.Round
                        )
                    }
                    Spacer(Modifier.height(5.dp))
                    Text(
                        text = when {
                            running -> "ACTIVE"
                            connecting -> "CANCEL"
                            else -> "ENGAGE"
                        },
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.6.sp,
                        color = when {
                            running -> SignalEmeraldBright
                            connecting -> SignalAmber
                            else -> TextDim
                        }
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TAB 1: MENU HUB (Zero-Scroll 6-Item Control Center)
// ---------------------------------------------------------------------------

@Composable
private fun MenuHubTab(
    cfg: AetherConfig,
    pulling: Boolean,
    onOpen: (MenuRoute) -> Unit,
    onPull: () -> Unit,
    onPush: () -> Unit
) {
    val ctx = LocalContext.current
    val (verName, _) = remember { appVersionInfo(ctx) }
    val bypassCount = cfg.bypassSet().size
    val sysKillSwitch = AetherVpnService.systemLockdownEnabled

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 2.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "CONTROL CENTER",
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.1.sp,
                    color = TextDim
                )
                Text(
                    text = "Configuration & Control",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.4).sp,
                    color = TextPrimary
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(SurfaceCard)
                        .border(1.dp, BorderHairline, RoundedCornerShape(999.dp))
                        .clickable(enabled = !pulling, onClick = onPull)
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = if (pulling) "..." else "PULL",
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = SignalEmeraldBright
                    )
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(SurfaceCard)
                        .border(1.dp, BorderHairline, RoundedCornerShape(999.dp))
                        .clickable(onClick = onPush)
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = "SYNC",
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = TextSecondary
                    )
                }
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(if (cfg.autoSync) SignalEmerald.copy(alpha = 0.12f) else SurfaceCard)
                        .border(
                            1.dp,
                            if (cfg.autoSync) SignalEmerald.copy(alpha = 0.35f) else BorderHairline,
                            RoundedCornerShape(999.dp)
                        )
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(if (cfg.autoSync) SignalEmeraldBright else TextDim)
                    )
                    Text(
                        text = if (cfg.autoSync) "LIVE" else "LOCAL",
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = if (cfg.autoSync) SignalEmeraldBright else TextDim
                    )
                }
            }
        }

        MenuHubRow(
            title = "Diagnostics, Speedtest & Inspector",
            subtitle = "In-app DL/UL + 24-img burst · 7-protocol ranker · DNS leak check",
            icon = { ProtocolIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.DIAGNOSTICS) }
        )
        MenuHubRow(
            title = "Server & Routes",
            subtitle = "${extractHost(cfg.primaryUrl)}${if (cfg.domainMode == "split") " · Split Up/Down" else ""}${if (cfg.fallbackUrl.isNotBlank()) " → ${extractHost(cfg.fallbackUrl)}" else ""}${if (cfg.autoFastestNode) " · Auto-Fastest" else ""}",
            icon = { RoutesTabIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.ROUTES) }
        )
        MenuHubRow(
            title = "Protocol & Transport",
            subtitle = "${protocolProfileLabel(cfg.protocolProfile)} · ${transportLabel(cfg.transport)} · ${cfg.carriers}C · ${stripedLabel(cfg.stripedMode)}${if (cfg.idlePower) " · Idle" else ""}",
            icon = { ProtocolIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.PROTOCOL) }
        )
        MenuHubRow(
            title = "Encryption & Stealth",
            subtitle = "${shortCipherName(cfg.cipher)} · ${when { !cfg.pqEnabled || cfg.pqLevel == "off" -> "X25519"; cfg.pqLevel == "1024" -> "PQ ML-KEM-1024"; else -> "PQ ML-KEM-768" }} · ${if (cfg.echEnabled) "ECH ON" else "uTLS ${fingerprintLabel(cfg.fingerprint)}"}",
            icon = { ShieldLockIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.ENCRYPTION) }
        )
        MenuHubRow(
            title = "DNS & AdBlock",
            subtitle = "${dnsLabel(cfg.dnsPreset)} · AdBlock ${adblockPresetShortLabel(cfg.adblockPreset)}${if (cfg.fakeIp) " · FakeIP" else ""}${if (sysKillSwitch) " · Lockdown" else ""}",
            icon = { DnsGlobeIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.DNS_SHIELD) }
        )
        MenuHubRow(
            title = "Split Tunneling & Routing Rules",
            subtitle = "LAN ${if (cfg.bypassLan) "Bypass" else "Tunnel"} · ${if (cfg.splitAppMode == "include") "Include $bypassCount" else "Exclude $bypassCount"} ${if (bypassCount == 1) "app" else "apps"}",
            icon = { AppsGridIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.BYPASS_APPS) }
        )
        MenuHubRow(
            title = "Access Key & Appearance",
            subtitle = "${if (cfg.psk.isNotBlank()) "PSK Configured" else "PSK Missing"} · ${accentLabel(cfg.accentTheme)}${if (cfg.amoledBlack) " · AMOLED" else ""} · v$verName",
            icon = { KeyIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.ACCESS_KEY) }
        )
    }
}

private fun accentLabel(key: String): String = when (key.lowercase(Locale.US)) {
    "cyan" -> "Arctic Cyan"
    "amber" -> "Obsidian Gold"
    "violet" -> "Quantum Violet"
    "crimson" -> "Crimson Stealth"
    "titanium" -> "Titanium Silver"
    "dynamic" -> "Material You"
    "monochrome" -> "Monochrome"
    else -> "Emerald"
}

@Composable
private fun MenuHubRow(
    title: String,
    subtitle: String,
    icon: @Composable () -> Unit,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(SurfaceCard)
            .border(1.dp, specularCardBorderBrush(), RoundedCornerShape(16.dp))
            .tactileClickable(pressedScale = 0.98f, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(11.dp))
                .background(SignalEmerald.copy(alpha = 0.11f))
                .border(1.dp, SignalEmerald.copy(alpha = 0.24f), RoundedCornerShape(11.dp)),
            contentAlignment = Alignment.Center
        ) {
            icon()
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitle,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                color = TextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        ChevronRightIcon(color = TextDim, modifier = Modifier.size(15.dp))
    }
}

// ---------------------------------------------------------------------------
// SUB-SCREEN 2: PROTOCOL & TRANSPORT
// ---------------------------------------------------------------------------

@Composable
private fun DomainRoutingCard(
    cfg: AetherConfig,
    pullGen: Int,
    onApplyAndSync: (AetherConfig) -> Unit
) {
    var modeDraft by remember(cfg.domainMode, pullGen) {
        mutableStateOf(if (cfg.domainMode.equals("split", ignoreCase = true)) "split" else "main")
    }
    var upDraft by remember(cfg.uploadDomain, pullGen) { mutableStateOf(cfg.uploadDomain) }
    var downDraft by remember(cfg.downloadDomain, pullGen) { mutableStateOf(cfg.downloadDomain) }
    val isSplit = modeDraft == "split"
    val dirty = modeDraft != (if (cfg.domainMode.equals("split", ignoreCase = true)) "split" else "main") ||
        upDraft.trim() != cfg.uploadDomain.trim() ||
        downDraft.trim() != cfg.downloadDomain.trim()

    SectionCard(
        title = "DOMAIN ROUTING MODE",
        trailing = {
            Text(
                text = if (isSplit) "SPLIT UP/DOWN" else "MAIN (1 DOMAIN)",
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                color = if (isSplit) SignalEmeraldBright else TextSecondary,
                maxLines = 1,
                softWrap = false
            )
        }
    ) {
        Text(
            text = "Applies to all protocols (Spectra, Quanta, Strata, PHANTOM, Vortex, Helix, H3, WS).",
            fontSize = 11.sp,
            color = TextSecondary,
            lineHeight = 15.sp
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf("main" to "Main (1 Domain)", "split" to "Split (Up + Down)").forEach { (key, label) ->
                val sel = modeDraft == key
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (sel) SignalEmerald.copy(alpha = 0.16f) else SurfaceRecessed)
                        .border(1.dp, if (sel) SignalEmerald else BorderHairline, RoundedCornerShape(10.dp))
                        .tactileClickable(pressedScale = 0.96f) {
                            modeDraft = key
                            if (key == "main") {
                                onApplyAndSync(
                                    cfg.copy(
                                        domainMode = "main",
                                        asymmetricSwarm = false
                                    )
                                )
                            }
                        }
                        .padding(vertical = 10.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        fontSize = 11.5.sp,
                        fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                        color = if (sel) SignalEmeraldBright else TextSecondary,
                        maxLines = 1
                    )
                }
            }
        }
        if (isSplit) {
            AetherTextField(
                value = upDraft,
                onValueChange = { upDraft = it },
                label = "Upload Domain (TX)",
                placeholder = "up.example.com"
            )
            AetherTextField(
                value = downDraft,
                onValueChange = { downDraft = it },
                label = "Download Domain (RX)",
                placeholder = "down.example.com"
            )
            PrimaryActionButton(
                label = if (dirty) "Apply Split Domains & Sync" else "Split Domains Active",
                onClick = {
                    onApplyAndSync(
                        cfg.copy(
                            domainMode = "split",
                            uploadDomain = upDraft.trim(),
                            downloadDomain = downDraft.trim(),
                            asymmetricSwarm = true
                        )
                    )
                }
            )
        }
    }
}

@Composable
private fun ProtocolSubScreen(
    cfg: AetherConfig,
    pullGen: Int = 0,
    onApplyAndSync: (AetherConfig) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val activeProfile = cfg.protocolProfile.ifBlank { "mux" }
    var selectedTransport by remember(cfg.transport, pullGen) { mutableStateOf(cfg.transport.ifBlank { "auto" }) }
    var selectedOuterPolicy by remember(cfg.outerPolicy, pullGen) { mutableStateOf(cfg.outerPolicy.trim().lowercase(Locale.US)) }
    var selectedAlpnMode by remember(cfg.alpnMode, pullGen) { mutableStateOf(cfg.alpnMode.ifBlank { "auto" }) }
    var selectedCarriers by remember(cfg.carriers, pullGen) { mutableIntStateOf(cfg.carriers.coerceIn(1, 8)) }
    var selectedWindow by remember(cfg.windowProfile, pullGen) { mutableStateOf(cfg.windowProfile.ifBlank { "auto" }) }
    var selectedStriped by remember(cfg.stripedMode, pullGen) { mutableStateOf(cfg.stripedMode.ifBlank { "smart" }) }
    var selectedConnRotate by remember(cfg.connRotateSec, pullGen) { mutableIntStateOf(cfg.connRotateSec) }
    val initialPingSec = if (cfg.pingIntervalSec in listOf(10, 15, 30, 60)) cfg.pingIntervalSec else 15
    var selectedPingSec by remember(cfg.pingIntervalSec, pullGen) { mutableIntStateOf(initialPingSec) }
    var idlePower by remember(cfg.idlePower, pullGen) { mutableStateOf(cfg.idlePower) }
    var redundantCtrl by remember(cfg.redundantCtrl, pullGen) { mutableStateOf(cfg.redundantCtrl) }
    var selectedFecMode by remember(cfg.fecMode, pullGen) { mutableStateOf(cfg.fecMode.ifBlank { "auto" }) }
    var zeroRtt by remember(cfg.zeroRtt, pullGen) { mutableStateOf(cfg.zeroRtt) }
    var autoHealIp by remember(cfg.autoHealIp, pullGen) { mutableStateOf(cfg.autoHealIp) }
    var shadowProbe by remember(cfg.shadowProbe, pullGen) { mutableStateOf(cfg.shadowProbe) }
    var h2CwndReuse by remember(cfg.h2CwndReuse, pullGen) { mutableStateOf(cfg.h2CwndReuse) }
    var directZeroCopy by remember(cfg.directZeroCopy, pullGen) { mutableStateOf(cfg.directZeroCopy) }

    val policyCap = remember(cfg, selectedTransport, selectedOuterPolicy, selectedAlpnMode) {
        resolveTransportPolicyCapability(
            cfg = cfg,
            overrideTransport = selectedTransport,
            overrideOuterPolicy = selectedOuterPolicy,
            overrideAlpnMode = selectedAlpnMode
        )
    }

    fun buildProtocolConfig(): AetherConfig {
        val next = cfg.copy(
            transport = selectedTransport,
            outerPolicy = selectedOuterPolicy,
            alpnMode = selectedAlpnMode,
            carriers = selectedCarriers.coerceIn(1, 8),
            windowProfile = selectedWindow,
            stripedMode = selectedStriped,
            connRotateSec = selectedConnRotate,
            pingIntervalSec = selectedPingSec,
            idlePower = idlePower,
            redundantCtrl = redundantCtrl,
            fecMode = selectedFecMode,
            zeroRtt = zeroRtt,
            autoHealIp = autoHealIp,
            shadowProbe = shadowProbe,
            h2CwndReuse = h2CwndReuse,
            directZeroCopy = directZeroCopy
        )
        return next.copy(protocolProfile = inferProtocolProfile(next))
    }

    // Live-only updates patch ONLY the live knob on current saved cfg so uncommitted reconnect drafts don't fire!
    fun applyLiveKnob(transform: (AetherConfig) -> AetherConfig) {
        val next = transform(cfg)
        onApplyAndSync(next.copy(protocolProfile = inferProtocolProfile(next)))
    }

    val isDirty = !selectedTransport.equals(cfg.transport.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedOuterPolicy.equals(cfg.outerPolicy.trim(), ignoreCase = true) ||
        !selectedAlpnMode.equals(cfg.alpnMode.ifBlank { "auto" }, ignoreCase = true) ||
        selectedCarriers != cfg.carriers.coerceIn(1, 8) ||
        !selectedWindow.equals(cfg.windowProfile.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedStriped.equals(cfg.stripedMode.ifBlank { "smart" }, ignoreCase = true) ||
        selectedConnRotate != cfg.connRotateSec ||
        selectedPingSec != initialPingSec ||
        idlePower != cfg.idlePower ||
        redundantCtrl != cfg.redundantCtrl ||
        !selectedFecMode.equals(cfg.fecMode.ifBlank { "auto" }, ignoreCase = true) ||
        zeroRtt != cfg.zeroRtt ||
        autoHealIp != cfg.autoHealIp ||
        shadowProbe != cfg.shadowProbe ||
        h2CwndReuse != cfg.h2CwndReuse ||
        directZeroCopy != cfg.directZeroCopy

    LaunchedEffect(
        isDirty, selectedTransport, selectedOuterPolicy, selectedAlpnMode, selectedCarriers, selectedWindow,
        selectedStriped, selectedConnRotate, selectedPingSec, idlePower, redundantCtrl,
        selectedFecMode, zeroRtt, autoHealIp, shadowProbe, h2CwndReuse, directZeroCopy, cfg
    ) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState("Apply & Sync") {
                    onApplyAndSync(buildProtocolConfig())
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    val protocolModes = listOf(
        Triple("spectra", "Aether-Spectra (Dual-Mode Stealth + UDP)", "Zero-Magic PQ · REALITY TLS + Masked QUIC Datagrams on VPS · Rotating H3/H2 + UDP Fast-Lane on Edge"),
        Triple("quanta", "Aether-Quanta (1:1 Zero-Mux QUIC)", "1:1 Native QUIC/H3 & H2 Direct Streams · 0 HoL · 0-RTT Open · ML-KEM-1024 · CF Tunnel / Railway"),
        Triple("strata", "Aether-Strata (Multi-ALPN Swarm)", "Shared-QUIC Full-Duplex H3 Express/Media + WS/H2 Bulk · Exact N Sockets · ML-KEM-1024 · Copa"),
        Triple("phantom", "PHANTOM v2.2 (Standalone)", "Zero-Magic Cells · Full-Duplex H3/H2-gRPC + WS · Shared-QUIC · CellFEC · Noise PQ · /p"),
        Triple("mux", "Aether-Mux (Smart Auto)", "Auto Cascade (Helix v2.1 → Vortex H3/H2 → WS → H3 · Chrome · BDP Adaptive)"),
        Triple("fast", "Aether-Fast", "Max speed, zero double-encrypt (TLS-Only V5 · WS · Off pad · 60KB/16MB)"),
        Triple("ghost", "Aether-Ghost", "Heavy anti-DPI stealth (Aether-Vortex H3/H2-gRPC · Random Locked JA4/JA4H · Strict Split)")
    )

    data class TransportBento(val key: String, val title: String, val badge: String, val subtitle: String)
    val transports = listOf(
        TransportBento("spectra", "Aether-Spectra", "STEALTH + DG", "REALITY / Masked QUIC + RFC 9221 UDP Datagrams · Zero-Magic Edge H3/H2"),
        TransportBento("quanta", "Aether-Quanta", "ZERO-MUX H3", "1:1 Native QUIC/H2 Streams · 0 HoL · 0-RTT · CF Tunnel / Railway"),
        TransportBento("strata", "Aether-Strata", "MULTI-ALPN", "Shared-QUIC H3 Express/Media + WS/H2 Bulk · Exact N"),
        TransportBento("auto", "AUTO", "SMART", "Helix v2.1 → Vortex H3/H2 → WS → H3"),
        TransportBento("phantom", "PHANTOM v2.2", "STANDALONE", "Zero-Magic · Full-duplex H3/H2-gRPC & WS · CellFEC"),
        TransportBento("vortex", "Aether-Vortex", "H3 / H2", "Full-duplex H3/H2-gRPC stream-one + Worker fallback"),
        TransportBento("helix", "Aether-Helix v2.1", "BUDGETED", "Session-budgeted Express + Bulk strands · 0 bloat"),
        TransportBento("ws", "WebSocket", "TURBO", "0-alloc pool + WireMask + Copa pacer"),
        TransportBento("h3", "H3 / QUIC", "SHARED-Q", "Shared-QUIC full-duplex H3-gRPC · 0-RTT · ECH")
    )

    val windows = listOf(
        Triple("auto", "Auto", "BDP Adaptive"),
        Triple("max", "Max Speed", "60KB / 16MB"),
        Triple("balanced", "Balanced", "32KB / 1MB"),
        Triple("gaming", "Gaming", "16KB / 256KB")
    )

    val stripedModes = listOf(
        Triple("smart", "Smart Auto", "Adaptive Bond"),
        Triple("pinned", "Pinned", "Lowest Lat"),
        Triple("striped", "Striped", "Max Bond")
    )

    val rotateOptions = listOf(
        0 to "Off",
        75 to "75s",
        180 to "3m",
        300 to "5m"
    )

    val pingOptions = listOf(
        10 to "10s",
        15 to "15s",
        30 to "30s",
        60 to "60s"
    )

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        SectionCard(
            title = "1-TAP AETHER PROTOCOL MODE",
            trailing = {
                Text(
                    text = protocolProfileLabel(activeProfile),
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            protocolModes.forEach { (key, title, desc) ->
                SelectableOptionCard(
                    title = title,
                    description = desc,
                    selected = activeProfile.equals(key, ignoreCase = true),
                    onClick = {
                        val applied = cfg.withProtocolProfile(key)
                        selectedTransport = applied.transport
                        selectedOuterPolicy = applied.outerPolicy
                        selectedAlpnMode = applied.alpnMode
                        selectedCarriers = applied.carriers
                        selectedWindow = applied.windowProfile
                        selectedStriped = applied.stripedMode
                        selectedFecMode = applied.fecMode
                        zeroRtt = applied.zeroRtt
                        redundantCtrl = applied.redundantCtrl
                        idlePower = applied.idlePower
                        selectedConnRotate = applied.connRotateSec
                        selectedPingSec = applied.pingIntervalSec
                        onApplyAndSync(applied)
                    }
                )
            }
        }

        SectionCard(
            title = "TRANSPORT PROTOCOL",
            trailing = {
                Text(
                    text = transportLabel(selectedTransport),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            // Top flagship full-width tiles (Aether-Spectra, Aether-Quanta, Aether-Strata), followed by balanced 2x3 Bento grid
            transports.take(3).forEach { heroItem ->
                BentoOptionTile(
                    title = heroItem.title,
                    badge = heroItem.badge,
                    subtitle = heroItem.subtitle,
                    selected = selectedTransport.equals(heroItem.key, ignoreCase = true),
                    onClick = { selectedTransport = heroItem.key },
                    modifier = Modifier.fillMaxWidth()
                )
            }
            transports.drop(3).chunked(2).forEach { pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    pair.forEach { item ->
                        BentoOptionTile(
                            title = item.title,
                            badge = item.badge,
                            subtitle = item.subtitle,
                            selected = selectedTransport.equals(item.key, ignoreCase = true),
                            onClick = { selectedTransport = item.key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    if (pair.size == 1) {
                        Spacer(Modifier.weight(1f))
                    }
                }
            }
        }

        // Connection preference (outer HTTP/ALPN policy) directly below selected transport protocol
        SectionCard(
            title = "CONNECTION PREFERENCE",
            trailing = {
                Text(
                    text = policyCap.policyShortLabel,
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Controls outer tunnel protocol (ALPN). App QUIC for tunneled traffic is configured separately.",
                fontSize = 11.5.sp,
                lineHeight = 16.sp,
                color = TextSecondary
            )
            if (policyCap.incompatibleNotice != null) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(SignalAmber.copy(alpha = 0.12f))
                        .border(1.dp, SignalAmber.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = policyCap.incompatibleNotice,
                        fontSize = 12.sp,
                        lineHeight = 17.sp,
                        color = TextPrimary
                    )
                    val fixKind = policyCap.suggestedFixKind
                    if (fixKind != null) {
                        OutlinedButton(
                            onClick = {
                                val (nextOuter, nextAlpn) = connectionPreferenceToFields(fixKind)
                                selectedOuterPolicy = nextOuter
                                selectedAlpnMode = nextAlpn
                            },
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, SignalAmber.copy(alpha = 0.65f))
                        ) {
                            Text(
                                text = "Switch to ${fixKind.label}",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = SignalAmber
                            )
                        }
                    }
                }
            }
            if (policyCap.isFixedTransport) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(SurfaceRecessed)
                        .border(1.dp, BorderHairline, RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 12.dp)
                ) {
                    Text(
                        text = policyCap.fixedSummary ?: "Fixed transport protocol.",
                        fontSize = 12.5.sp,
                        lineHeight = 18.sp,
                        color = TextPrimary
                    )
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    policyCap.options.forEach { opt ->
                        val isSelected = policyCap.effectiveKind == opt.kind
                        val rowAlpha = if (opt.enabled) 1f else 0.55f
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 52.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (isSelected) SignalEmerald.copy(alpha = 0.14f) else SurfaceRecessed)
                                .border(
                                    width = if (isSelected) 1.25.dp else 1.dp,
                                    color = if (isSelected) SignalEmeraldBright else BorderHairline,
                                    shape = RoundedCornerShape(12.dp)
                                )
                                .clickable(enabled = opt.enabled) {
                                    val (nextOuter, nextAlpn) = connectionPreferenceToFields(opt.kind)
                                    selectedOuterPolicy = nextOuter
                                    selectedAlpnMode = nextAlpn
                                }
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(18.dp)
                                    .clip(CircleShape)
                                    .border(
                                        width = 1.8.dp,
                                        color = when {
                                            !opt.enabled -> TextDim
                                            isSelected -> SignalEmeraldBright
                                            else -> TextSecondary
                                        },
                                        shape = CircleShape
                                    ),
                                contentAlignment = Alignment.Center
                            ) {
                                if (isSelected) {
                                    Box(
                                        modifier = Modifier
                                            .size(9.dp)
                                            .clip(CircleShape)
                                            .background(SignalEmeraldBright)
                                    )
                                }
                            }
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = opt.label,
                                    fontSize = 13.5.sp,
                                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                                    color = TextPrimary.copy(alpha = rowAlpha)
                                )
                                Text(
                                    text = opt.disabledReason ?: opt.description,
                                    fontSize = 11.5.sp,
                                    lineHeight = 16.sp,
                                    color = if (opt.disabledReason != null) SignalAmber else TextSecondary.copy(alpha = rowAlpha)
                                )
                            }
                        }
                    }
                }
            }
        }

        SectionCard(
            title = "PARALLEL CARRIERS (1–8 POOL)",
            trailing = {
                Text(
                    text = "$selectedCarriers active pool",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = SignalEmeraldBright
                )
            }
        ) {
            listOf(
                listOf(1 to "SOLO", 2 to "LIGHT", 3 to "BALANCED"),
                listOf(4 to "OPTIMAL", 6 to "TURBO", 8 to "MAX")
            ).forEach { row ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    row.forEach { (count, tag) ->
                        val sel = selectedCarriers == count
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (sel) SignalEmerald.copy(alpha = 0.14f) else SurfaceRecessed)
                                .border(
                                    width = 1.dp,
                                    color = if (sel) SignalEmerald else BorderHairline,
                                    shape = RoundedCornerShape(12.dp)
                                )
                                .clickable { selectedCarriers = count }
                                .padding(vertical = 9.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Text(
                                text = "$count",
                                fontSize = 15.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = if (sel) SignalEmeraldBright else TextPrimary
                            )
                            Text(
                                text = tag,
                                fontSize = 8.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                letterSpacing = 0.5.sp,
                                color = if (sel) SignalEmeraldBright else TextDim
                            )
                        }
                    }
                }
            }
        }

        SectionCard(
            title = "AUTO-ADAPTIVE STREAM STRIPING",
            trailing = {
                Text(
                    text = "LIVE · AUTO-APPLY",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Smart Auto pins manhua/web bursts for zero jitter and automatically bonds all carriers using EDT + bandwidth weights on large downloads (>128KB).",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                stripedModes.forEach { (key, title, detail) ->
                    SegmentedChipWithSub(
                        label = title,
                        sublabel = detail,
                        selected = selectedStriped.equals(key, ignoreCase = true),
                        onClick = {
                            selectedStriped = key
                            applyLiveKnob { it.copy(stripedMode = key) }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        SectionCard(
            title = "AUTO-ROTATE CONNECTIONS (ALL PROTOCOLS)",
            trailing = {
                Text(
                    text = connRotateLabel(selectedConnRotate),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Proactively rotates long-lived sockets (Strata, PHANTOM, Vortex, Helix v2.1, WS, H3) with zero stream drops via make-before-break.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                rotateOptions.forEach { (sec, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedConnRotate == sec,
                        onClick = {
                            selectedConnRotate = sec
                            applyLiveKnob { it.copy(connRotateSec = sec) }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        SectionCard(
            title = "KEEPALIVE PING INTERVAL",
            trailing = {
                Text(
                    text = "${selectedPingSec}s · LIVE",
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                pingOptions.forEach { (sec, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedPingSec == sec,
                        onClick = {
                            selectedPingSec = sec
                            applyLiveKnob { it.copy(pingIntervalSec = sec) }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        SectionCard(
            title = "AUTO-ADAPTIVE CHUNK & WINDOW",
            trailing = {
                Text(
                    text = windowProfileDetail(selectedWindow),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Auto dynamically tunes chunks (16KB–60KB) and flow windows from live BDP, concurrency, and bufferbloat — fast burst start, max bulk throughput.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            windows.chunked(2).forEach { pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    pair.forEach { (key, title, detail) ->
                        SegmentedChipWithSub(
                            label = title,
                            sublabel = detail,
                            selected = selectedWindow.equals(key, ignoreCase = true),
                            onClick = {
                                selectedWindow = key
                                applyLiveKnob { it.copy(windowProfile = key) }
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        SectionCard(title = "PHANTOM ENGINE, FEC & POWER") {
            val fecOptions = listOf(
                Triple("auto", "FEC Auto", "0% clean"),
                Triple("always", "FEC On", "Cross-path"),
                Triple("off", "FEC Off", "Disabled")
            )
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Adaptive Cross-Carrier XOR-FEC (0-RTT Loss Recovery)",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = TextPrimary
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    fecOptions.forEach { (key, label, sub) ->
                        SegmentedChipWithSub(
                            label = label,
                            sublabel = sub,
                            selected = selectedFecMode.equals(key, ignoreCase = true),
                            onClick = {
                                selectedFecMode = key
                                applyLiveKnob { it.copy(fecMode = key) }
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Spectra Direct Zero-Copy (Vision)",
                subtitle = "Direct VPS only: bypass double encryption after PQ handshake + 5-packet TLS de-fingerprinting (Edge always keeps full inner AEAD)",
                checked = directZeroCopy,
                onCheckedChange = { directZeroCopy = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "0-RTT Encrypted Resumption Tickets",
                subtitle = "Resume sessions & piggyback first TCP flight into 0-RTT CellOpen (requires reconnect)",
                checked = zeroRtt,
                onCheckedChange = { zeroRtt = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Silent Clean-IP Auto-Heal (Live)",
                subtitle = "Automatically re-probe & hot-swap to a faster Cloudflare edge IP if RTT spikes or stalls",
                checked = autoHealIp,
                onCheckedChange = {
                    autoHealIp = it
                    applyLiveKnob { c -> c.copy(autoHealIp = it) }
                }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Adaptive Shadow Probe (Live)",
                subtitle = "Spectra & Quanta: probe the alternate HTTP/3 or HTTP/2 path with a bounded background transfer instead of risking a live download",
                checked = shadowProbe,
                onCheckedChange = {
                    shadowProbe = it
                    applyLiveKnob { c -> c.copy(shadowProbe = it) }
                }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "HTTP/2 CWND Lane Reuse (Live)",
                subtitle = "Spectra & Quanta: reuse the warm idle HTTP/2 lane after clean downloads to skip slow-start on sequential files",
                checked = h2CwndReuse,
                onCheckedChange = {
                    h2CwndReuse = it
                    applyLiveKnob { c -> c.copy(h2CwndReuse = it) }
                }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Redundant Express Lane (Live)",
                subtitle = "Mirror stream opens, window updates & DNS packets across 2 fast carriers with dedup to cut cellular spikes",
                checked = redundantCtrl,
                onCheckedChange = {
                    redundantCtrl = it
                    applyLiveKnob { c -> c.copy(redundantCtrl = it) }
                }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Idle Power Mode (Live)",
                subtitle = "Scale pool → 1 carrier when idle > 60s to save battery",
                checked = idlePower,
                onCheckedChange = {
                    idlePower = it
                    applyLiveKnob { c -> c.copy(idlePower = it) }
                }
            )
        }

        PrimaryActionButton(
            label = "Apply & Sync",
            onClick = { onApplyAndSync(buildProtocolConfig()) }
        )
    }
}

// ---------------------------------------------------------------------------
// SUB-SCREEN 3: ENCRYPTION & STEALTH
// ---------------------------------------------------------------------------

@Composable
private fun EncryptionSubScreen(
    cfg: AetherConfig,
    pullGen: Int = 0,
    onApplyAndSync: (AetherConfig) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val scope = rememberCoroutineScope()
    var selectedCipher by remember(cfg.cipher, pullGen) { mutableStateOf(cfg.cipher.ifBlank { "xchacha20-poly1305" }) }
    var selectedPqLevel by remember(cfg.pqLevel, cfg.pqEnabled, pullGen) {
        mutableStateOf(
            when {
                !cfg.pqEnabled || cfg.pqLevel.equals("off", ignoreCase = true) -> "off"
                cfg.pqLevel.equals("1024", ignoreCase = true) -> "1024"
                else -> "768"
            }
        )
    }
    val initialRekeyMin = if (cfg.rekeyIntervalMin <= 0) -1 else cfg.rekeyIntervalMin
    var selectedRekeyMin by remember(cfg.rekeyIntervalMin, pullGen) { mutableIntStateOf(initialRekeyMin) }

    // Unified Browser Persona (locks uTLS JA4 + HTTP JA4H together unless explicitly overridden in Advanced)
    var selectedFingerprint by remember(cfg.fingerprint, pullGen) { mutableStateOf(cfg.fingerprint.ifBlank { "chrome" }) }
    var selectedUa by remember(cfg.uaProfile, pullGen) { mutableStateOf(cfg.uaProfile.ifBlank { "auto" }) }

    // Unified TLS Handshake Shield (combines SNI Record Split + TCP Fragmentation cleanly)
    val initialTlsShield = remember(cfg.fragmentMode, cfg.recordSplit, pullGen) {
        val fm = cfg.fragmentMode.trim().lowercase(Locale.US)
        when {
            fm in listOf("strict", "balanced", "record") -> fm
            cfg.recordSplit -> "record"
            else -> "off"
        }
    }
    var selectedFragment by remember(initialTlsShield, pullGen) { mutableStateOf(initialTlsShield) }
    val initialFragDelay = if (cfg.fragDelayMs in listOf(0, 5, 20)) cfg.fragDelayMs else 0
    var selectedFragDelay by remember(cfg.fragDelayMs, pullGen) { mutableIntStateOf(initialFragDelay) }
    var echEnabled by remember(cfg.echEnabled, pullGen) { mutableStateOf(cfg.echEnabled) }
    var echDomainDraft by remember(cfg.echDomain, pullGen) { mutableStateOf(cfg.echDomain.ifBlank { "auto" }) }
    var probingEch by remember { mutableStateOf(false) }
    var echProbeHint by remember { mutableStateOf<String?>(null) }

    // Unified Traffic Shaping (decoupled from WireMask so live shape changes NEVER trigger unexpected reconnects!)
    val initialShape = remember(cfg.paddingMode, cfg.morphMode, pullGen) {
        val mm = cfg.morphMode.trim().lowercase(Locale.US)
        val pm = cfg.paddingMode.trim().lowercase(Locale.US)
        when {
            mm == "phantom" || pm == "stealth" -> "phantom"
            mm == "video" -> "video"
            mm == "https" -> "https"
            pm == "off" && (mm.isBlank() || mm == "off") -> "off"
            else -> "balanced"
        }
    }
    var selectedShape by remember(initialShape, pullGen) { mutableStateOf(initialShape) }
    var wireMask by remember(cfg.wireMask, pullGen) { mutableStateOf(cfg.wireMask) }
    var selectedChaff by remember(cfg.chaffMode, pullGen) { mutableStateOf(cfg.chaffMode.ifBlank { "off" }) }

    // Unified Endpoint Camouflage (Fixed | Rotate 9 Paths | TOTP 5m Crypto)
    val initialPathMode = remember(cfg.totpPaths, cfg.rotatePaths, pullGen) {
        when {
            cfg.totpPaths -> "totp"
            cfg.rotatePaths -> "rotate"
            else -> "fixed"
        }
    }
    var selectedPathMode by remember(initialPathMode, pullGen) { mutableStateOf(initialPathMode) }
    var customPathDraft by remember(cfg.customPath, pullGen) { mutableStateOf(normalizedPath(cfg.customPath)) }

    // Collapsible Advanced Overrides (collapsed by default unless user configured custom overrides)
    var sniHostDraft by remember(cfg.sniHost, pullGen) { mutableStateOf(cfg.sniHost) }
    var hostHeaderDraft by remember(cfg.hostHeader, pullGen) { mutableStateOf(cfg.hostHeader) }
    var customRefererDraft by remember(cfg.customReferer, pullGen) { mutableStateOf(cfg.customReferer) }
    val hasAdvancedOverrides = sniHostDraft.isNotBlank() ||
        hostHeaderDraft.isNotBlank() ||
        customRefererDraft.isNotBlank() ||
        !selectedUa.equals("auto", ignoreCase = true)
    var showAdvanced by remember(pullGen) { mutableStateOf(hasAdvancedOverrides) }

    fun shapeToFields(shape: String): Pair<String, String> = when (shape) {
        "off" -> "off" to "off"
        "https" -> "balanced" to "https"
        "video" -> "balanced" to "video"
        "phantom" -> "stealth" to "phantom"
        else -> "balanced" to "off"
    }

    fun buildEncryptionConfig(
        overrideCipher: String = selectedCipher,
        overridePq: String = selectedPqLevel,
        overrideRekey: Int = selectedRekeyMin,
        overrideFp: String = selectedFingerprint,
        overrideUa: String = selectedUa,
        overrideFrag: String = selectedFragment,
        overrideFragDelay: Int = selectedFragDelay,
        overrideEch: Boolean = echEnabled,
        overrideShape: String = selectedShape,
        overrideWireMask: Boolean = wireMask,
        overrideChaff: String = selectedChaff,
        overridePathMode: String = selectedPathMode
    ): AetherConfig {
        val effPqEnabled = !overridePq.equals("off", ignoreCase = true)
        val effRecordSplit = !overrideFrag.equals("off", ignoreCase = true)
        val effDelay = if (overrideFrag == "balanced" || overrideFrag == "strict") overrideFragDelay else 0
        // Preserve existing padding/morph when shape chip was not touched (prevents mutating PHANTOM balanced+phantom!)
        val (effPad, effMorph) = if (overrideShape == initialShape) {
            cfg.paddingMode.ifBlank { "balanced" } to cfg.morphMode.ifBlank { "off" }
        } else {
            shapeToFields(overrideShape)
        }
        val effTotp = overridePathMode == "totp"
        val effRotate = overridePathMode == "rotate"
        val next = cfg.copy(
            cipher = overrideCipher,
            pqEnabled = effPqEnabled,
            pqLevel = overridePq,
            recordSplit = effRecordSplit,
            wireMask = overrideWireMask,
            morphMode = effMorph,
            echEnabled = overrideEch,
            echDomain = echDomainDraft.trim().ifBlank { "auto" },
            fingerprint = overrideFp,
            paddingMode = effPad,
            fragmentMode = overrideFrag,
            fragDelayMs = effDelay,
            uaProfile = overrideUa,
            customReferer = customRefererDraft.trim(),
            rekeyIntervalMin = overrideRekey,
            chaffMode = overrideChaff,
            rotatePaths = effRotate,
            totpPaths = effTotp,
            customPath = normalizedPath(customPathDraft),
            sniHost = sniHostDraft.trim(),
            hostHeader = hostHeaderDraft.trim()
        )
        return next.copy(protocolProfile = inferProtocolProfile(next))
    }

    fun applyLiveStealth(transform: (AetherConfig) -> AetherConfig) {
        val next = transform(cfg)
        onApplyAndSync(next.copy(protocolProfile = inferProtocolProfile(next)))
    }

    val activeArmorPreset = when {
        selectedFragment == "off" && !echEnabled && !wireMask && selectedShape == "off" && selectedChaff == "off" && selectedPathMode == "fixed" -> "fast"
        selectedFragment == "record" && !echEnabled && wireMask && selectedShape == "balanced" && selectedChaff == "off" && selectedPathMode == "totp" && selectedPqLevel == "768" -> "balanced"
        selectedFragment == "strict" && echEnabled && wireMask && selectedShape == "phantom" && selectedChaff == "light" && selectedPathMode == "totp" && selectedPqLevel == "1024" -> "max"
        else -> "custom"
    }

    val initialPqLevel = when {
        !cfg.pqEnabled || cfg.pqLevel.equals("off", ignoreCase = true) -> "off"
        cfg.pqLevel.equals("1024", ignoreCase = true) -> "1024"
        else -> "768"
    }
    val isDirty = !selectedCipher.equals(cfg.cipher.ifBlank { "xchacha20-poly1305" }, ignoreCase = true) ||
        !selectedPqLevel.equals(initialPqLevel, ignoreCase = true) ||
        selectedRekeyMin != initialRekeyMin ||
        !selectedFingerprint.equals(cfg.fingerprint.ifBlank { "chrome" }, ignoreCase = true) ||
        !selectedUa.equals(cfg.uaProfile.ifBlank { "auto" }, ignoreCase = true) ||
        selectedFragment != initialTlsShield ||
        (if (selectedFragment == "balanced" || selectedFragment == "strict") selectedFragDelay else 0) != (if (initialTlsShield == "balanced" || initialTlsShield == "strict") initialFragDelay else 0) ||
        echEnabled != cfg.echEnabled ||
        !echDomainDraft.trim().ifBlank { "auto" }.equals(cfg.echDomain.ifBlank { "auto" }, ignoreCase = true) ||
        selectedShape != initialShape ||
        wireMask != cfg.wireMask ||
        !selectedChaff.equals(cfg.chaffMode.ifBlank { "off" }, ignoreCase = true) ||
        selectedPathMode != initialPathMode ||
        normalizedPath(customPathDraft) != normalizedPath(cfg.customPath) ||
        sniHostDraft.trim() != cfg.sniHost.trim() ||
        hostHeaderDraft.trim() != cfg.hostHeader.trim() ||
        customRefererDraft.trim() != cfg.customReferer.trim()

    LaunchedEffect(
        isDirty, selectedCipher, selectedPqLevel, selectedRekeyMin, selectedFingerprint, selectedUa,
        selectedFragment, selectedFragDelay, echEnabled, echDomainDraft, selectedShape, wireMask, selectedChaff,
        selectedPathMode, customPathDraft, sniHostDraft, hostHeaderDraft, customRefererDraft, cfg
    ) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState("Apply & Sync") {
                    onApplyAndSync(buildEncryptionConfig())
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    data class CipherBento(val key: String, val title: String, val badge: String, val subtitle: String)
    val ciphers = listOf(
        CipherBento("xchacha20-poly1305", "XChaCha20", "DEFAULT", "Balanced ARM64 AEAD"),
        CipherBento("aes-256-gcm", "AES-256-GCM", "HW-AES", "ARMv8 hardware crypto"),
        CipherBento("aes-128-gcm", "AES-128-GCM", "LOW-LAT", "Ultra-fast HW AEAD"),
        CipherBento("chacha20-poly1305", "ChaCha20", "RFC8439", "Standard stream AEAD"),
        CipherBento("none", "TLS-Only (VLESS)", "MAX-SPD", "Zero double-encrypt over uTLS 1.3")
    )

    val pqLevels = listOf(
        Triple("768", "ML-KEM-768", "FIPS 203 L3"),
        Triple("1024", "ML-KEM-1024", "Max L5 PQ"),
        Triple("off", "Off", "X25519 Only")
    )

    val rekeyOptions = listOf(-1 to "Off", 2 to "2m", 5 to "5m", 10 to "10m", 30 to "30m")

    val tlsShields = listOf(
        Triple("off", "Off", "Standard TLS"),
        Triple("record", "SNI Split", "0ms Rec Split"),
        Triple("balanced", "Balanced", "Split + 40-80B"),
        Triple("strict", "Strict", "Split + 10-30B")
    )

    val fragDelays = listOf(
        Triple(0, "0 ms", "Instant"),
        Triple(5, "5 ms", "Light DPI"),
        Triple(20, "20 ms", "Stateful DPI")
    )

    val echDomainPresets = listOf(
        listOf("auto" to "Auto", "cloudflare-ech.com" to "cf-ech.com", "crypto.cloudflare.com" to "crypto.cf"),
        listOf("steamdb.info" to "steamdb.info", "research.cloudflare.com" to "research.cf", "ifconfig.co" to "ifconfig.co")
    )

    val packetShapes = listOf(
        Triple("off", "Off", "Raw MTU"),
        Triple("balanced", "Balanced", "AnyTLS Pad"),
        Triple("https", "HTTPS", "Web burst"),
        Triple("video", "Video", "Media pacing"),
        Triple("phantom", "PHANTOM", "Markov+Stealth")
    )

    val chaffModes = listOf(
        Triple("off", "Off", "Zero overhead"),
        Triple("light", "Light", "1.5–4s jitter"),
        Triple("heavy", "Heavy", "0.35–1.2s decoy")
    )

    val pathModes = listOf(
        Triple("fixed", "Fixed", "Single path"),
        Triple("rotate", "Rotate", "9 HTTPS paths"),
        Triple("totp", "TOTP 5m", "HMAC crypto")
    )

    val pathPresetsRow1 = listOf("/ws/sync", "/api/v2/events", "/cdn/assets/sync")
    val pathPresetsRow2 = listOf("/v1/telemetry/batch", "/v1/chat/stream", "/graphql")

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // 1. 1-TAP STEALTH ARMOR PRESETS
        SectionCard(
            title = "STEALTH ARMOR (1-TAP)",
            trailing = {
                Text(
                    text = when (activeArmorPreset) {
                        "fast" -> "FAST"
                        "balanced" -> "BALANCED"
                        "max" -> "MAX STEALTH"
                        else -> "CUSTOM"
                    },
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Applies matched TLS shield, JA4+JA4H browser lock, traffic shaping, and rotating paths in one tap with zero conflicting knobs.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    Triple("fast", "Fast", "0ms overhead"),
                    Triple("balanced", "Balanced", "SNI+TOTP+AnyTLS"),
                    Triple("max", "Max Stealth", "ECH+Strict+PQ5")
                ).forEach { (presetKey, label, sub) ->
                    SegmentedChipWithSub(
                        label = label,
                        sublabel = sub,
                        selected = activeArmorPreset == presetKey,
                        onClick = {
                            when (presetKey) {
                                "fast" -> {
                                    selectedPqLevel = "768"
                                    selectedRekeyMin = 10
                                    selectedFingerprint = "chrome"
                                    selectedUa = "auto"
                                    selectedFragment = "off"
                                    selectedFragDelay = 0
                                    echEnabled = false
                                    selectedShape = "off"
                                    wireMask = false
                                    selectedChaff = "off"
                                    selectedPathMode = "fixed"
                                    onApplyAndSync(buildEncryptionConfig(
                                        overridePq = "768", overrideRekey = 10, overrideFp = "chrome",
                                        overrideUa = "auto", overrideFrag = "off", overrideFragDelay = 0,
                                        overrideEch = false, overrideShape = "off", overrideWireMask = false,
                                        overrideChaff = "off", overridePathMode = "fixed"
                                    ))
                                }
                                "balanced" -> {
                                    selectedPqLevel = "768"
                                    selectedRekeyMin = 10
                                    selectedFingerprint = "chrome"
                                    selectedUa = "auto"
                                    selectedFragment = "record"
                                    selectedFragDelay = 0
                                    echEnabled = false
                                    selectedShape = "balanced"
                                    wireMask = true
                                    selectedChaff = "off"
                                    selectedPathMode = "totp"
                                    onApplyAndSync(buildEncryptionConfig(
                                        overridePq = "768", overrideRekey = 10, overrideFp = "chrome",
                                        overrideUa = "auto", overrideFrag = "record", overrideFragDelay = 0,
                                        overrideEch = false, overrideShape = "balanced", overrideWireMask = true,
                                        overrideChaff = "off", overridePathMode = "totp"
                                    ))
                                }
                                "max" -> {
                                    selectedPqLevel = "1024"
                                    selectedRekeyMin = 5
                                    selectedFingerprint = "randomized"
                                    selectedUa = "auto"
                                    selectedFragment = "strict"
                                    selectedFragDelay = 5
                                    echEnabled = true
                                    selectedShape = "phantom"
                                    wireMask = true
                                    selectedChaff = "light"
                                    selectedPathMode = "totp"
                                    onApplyAndSync(buildEncryptionConfig(
                                        overridePq = "1024", overrideRekey = 5, overrideFp = "randomized",
                                        overrideUa = "auto", overrideFrag = "strict", overrideFragDelay = 5,
                                        overrideEch = true, overrideShape = "phantom", overrideWireMask = true,
                                        overrideChaff = "light", overridePathMode = "totp"
                                    ))
                                }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 2. CRYPTOGRAPHY & POST-QUANTUM (Cipher + ML-KEM + Live DH Rekey)
        SectionCard(
            title = "CRYPTOGRAPHY & QUANTUM",
            trailing = {
                Text(
                    text = "${shortCipherName(selectedCipher)} · ${rekeyLabel(selectedRekeyMin)}",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            ciphers.take(4).chunked(2).forEach { pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    pair.forEach { item ->
                        BentoOptionTile(
                            title = item.title,
                            badge = item.badge,
                            subtitle = item.subtitle,
                            selected = selectedCipher.equals(item.key, ignoreCase = true),
                            onClick = { selectedCipher = item.key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
            val vless = ciphers.last()
            BentoOptionTile(
                title = vless.title,
                badge = vless.badge,
                subtitle = vless.subtitle,
                selected = selectedCipher.equals(vless.key, ignoreCase = true),
                onClick = { selectedCipher = vless.key },
                modifier = Modifier.fillMaxWidth()
            )

            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "POST-QUANTUM KEY EXCHANGE (NIST FIPS 203)",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.7.sp,
                    color = TextDim
                )
                Text(
                    text = pqLevelLabel(selectedPqLevel, !selectedPqLevel.equals("off", ignoreCase = true)),
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (!selectedPqLevel.equals("off", ignoreCase = true)) SignalEmeraldBright else TextDim
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                pqLevels.forEach { (key, title, sub) ->
                    SegmentedChipWithSub(
                        label = title,
                        sublabel = sub,
                        selected = selectedPqLevel.equals(key, ignoreCase = true),
                        onClick = { selectedPqLevel = key },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "LIVE FORWARD-SECRET REKEY (NO DROP)",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.7.sp,
                    color = TextDim
                )
                Text(
                    text = "${rekeyLabel(selectedRekeyMin)} · LIVE",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                rekeyOptions.forEach { (min, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedRekeyMin == min,
                        onClick = {
                            selectedRekeyMin = min
                            applyLiveStealth { it.copy(rekeyIntervalMin = min) }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 3. BROWSER PERSONA & TLS SHIELD (Unified JA4+JA4H Lock + TLS Shield + Collapsible ECH)
        SectionCard(
            title = "BROWSER PERSONA & TLS SHIELD",
            trailing = {
                Text(
                    text = if (echEnabled) "ECH · ${fingerprintLabel(selectedFingerprint)}" else "${fingerprintLabel(selectedFingerprint)} · ${fragmentLabel(selectedFragment)}",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Locks uTLS ClientHello (JA4) and HTTP headers (JA4H) to the exact same real browser per connection — zero fingerprint mismatch.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("chrome" to "Chrome", "firefox" to "Firefox", "safari" to "Safari").forEach { (key, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedFingerprint.equals(key, ignoreCase = true),
                        onClick = { selectedFingerprint = key },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("ios" to "iOS", "randomized" to "Random (Locked)").forEach { (key, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedFingerprint.equals(key, ignoreCase = true),
                        onClick = { selectedFingerprint = key },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            Text(
                text = "TLS CLIENTHELLO SHIELD (SNI RECORD SPLIT + TCP FRAG)",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.7.sp,
                color = TextDim
            )
            tlsShields.chunked(2).forEach { pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    pair.forEach { (key, label, sub) ->
                        SegmentedChipWithSub(
                            label = label,
                            sublabel = sub,
                            selected = selectedFragment.equals(key, ignoreCase = true),
                            onClick = { selectedFragment = key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
            if (selectedFragment == "balanced" || selectedFragment == "strict") {
                Text(
                    text = "INTER-FRAGMENT JITTER DELAY",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.7.sp,
                    color = TextDim
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    fragDelays.forEach { (ms, label, sub) ->
                        SegmentedChipWithSub(
                            label = label,
                            sublabel = sub,
                            selected = selectedFragDelay == ms,
                            onClick = { selectedFragDelay = ms },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "TLS 1.3 ECH (Encrypted SNI)",
                subtitle = "Encrypts your real SNI inside HPKE via a third-party public ECH domain (Cloudflare Edge; auto-falls back if unsupported)",
                checked = echEnabled,
                onCheckedChange = { echEnabled = it }
            )
            if (echEnabled) {
                echDomainPresets.forEach { row ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        row.forEach { (dom, label) ->
                            SelectableChip(
                                label = label,
                                selected = echDomainDraft.trim().equals(dom, ignoreCase = true),
                                onClick = { echDomainDraft = dom },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
                AetherTextField(
                    value = echDomainDraft,
                    onValueChange = { echDomainDraft = it },
                    label = "Custom Public ECH Domain",
                    placeholder = "auto or any ECH-enabled domain (e.g. steamdb.info)"
                )
                OutlinedButton(
                    enabled = !probingEch,
                    onClick = {
                        probingEch = true
                        val target = echDomainDraft.trim().ifBlank { "auto" }
                        echProbeHint = "Fetching live DNS HTTPS ECH record from $target..."
                        scope.launch {
                            val raw = withContext(Dispatchers.IO) {
                                try {
                                    Aethermobile.probeECHDomain(target)
                                } catch (t: Throwable) {
                                    JSONObject().put("ok", false).put("error", t.message ?: "ECH probe failed").toString()
                                }
                            }
                            echProbeHint = try {
                                val j = JSONObject(raw)
                                if (j.optBoolean("ok", false)) {
                                    "OK · ${j.optString("domain")} → outer SNI ${j.optString("public_name")} (${j.optInt("bytes")} B · ${j.optLong("rtt_ms")} ms)"
                                } else {
                                    "Failed: ${j.optString("error", "no ECH HTTPS record")}"
                                }
                            } catch (_: Exception) {
                                "Failed to parse ECH probe response"
                            }
                            probingEch = false
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(38.dp),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalEmerald.copy(alpha = 0.45f)),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = SignalEmerald.copy(alpha = 0.10f),
                        contentColor = SignalEmeraldBright
                    )
                ) {
                    PulseIcon(color = SignalEmeraldBright, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (probingEch) "Verifying ECH DNS..." else "Test ECH Domain Live",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = SignalEmeraldBright
                    )
                }
                if (!echProbeHint.isNullOrBlank()) {
                    Text(
                        text = echProbeHint!!,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = if (echProbeHint!!.startsWith("OK")) SignalEmeraldBright else TextSecondary
                    )
                }
            }
        }

        // 4. TRAFFIC SHAPING, WIRE MASKING & CHAFF
        SectionCard(
            title = "TRAFFIC SHAPING & CHAFF",
            trailing = {
                Text(
                    text = "LIVE · AUTO-APPLY",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Combines AnyTLS opening-packet splitting and statistical packet-size morphing against ML DPI classifiers (applies live without reconnect).",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            packetShapes.chunked(2).forEach { pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    pair.forEach { (key, label, sub) ->
                        SegmentedChipWithSub(
                            label = label,
                            sublabel = sub,
                            selected = selectedShape.equals(key, ignoreCase = true),
                            onClick = {
                                selectedShape = key
                                val (effPad, effMorph) = shapeToFields(key)
                                applyLiveStealth { it.copy(paddingMode = effPad, morphMode = effMorph) }
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    if (pair.size == 1) {
                        Spacer(Modifier.weight(1f))
                    }
                }
            }

            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "PSK Wire Masking (All Protocols)",
                subtitle = "ChaCha20-masks outer frame headers across Strata, PHANTOM, Vortex, Helix v2.1, WS & H3 (requires reconnect)",
                checked = wireMask,
                onCheckedChange = { wireMask = it }
            )

            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            Text(
                text = "COVER TRAFFIC (DECOY CHAFF)",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.7.sp,
                color = TextDim
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                chaffModes.forEach { (key, label, sub) ->
                    SegmentedChipWithSub(
                        label = label,
                        sublabel = sub,
                        selected = selectedChaff.equals(key, ignoreCase = true),
                        onClick = {
                            selectedChaff = key
                            applyLiveStealth { it.copy(chaffMode = key) }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 5. ENDPOINT CAMOUFLAGE (Fixed | Rotate 9 Paths | TOTP 5m Crypto)
        SectionCard(
            title = "ENDPOINT CAMOUFLAGE",
            trailing = {
                Text(
                    text = when (selectedPathMode) {
                        "totp" -> "TOTP 5M"
                        "rotate" -> "ROTATE 9×"
                        else -> normalizedPath(customPathDraft)
                    },
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                pathModes.forEach { (key, label, sub) ->
                    SegmentedChipWithSub(
                        label = label,
                        sublabel = sub,
                        selected = selectedPathMode == key,
                        onClick = { selectedPathMode = key },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
            if (selectedPathMode == "totp") {
                Text(
                    text = "Deterministically rotates CDN/API tunnel URLs every 5 minutes using HMAC-SHA256(PSK, timeSlot). Works across PHANTOM (/p) and all protocols.",
                    fontSize = 10.5.sp,
                    lineHeight = 14.5.sp,
                    color = TextSecondary
                )
            } else if (selectedPathMode == "rotate") {
                Text(
                    text = "Cycles 9 realistic HTTPS/GraphQL paths across parallel lanes so no two sockets share the same URL.",
                    fontSize = 10.5.sp,
                    lineHeight = 14.5.sp,
                    color = TextSecondary
                )
            } else {
                listOf(pathPresetsRow1, pathPresetsRow2).forEach { row ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        row.forEach { preset ->
                            val sel = normalizedPath(customPathDraft).equals(preset, ignoreCase = true)
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(if (sel) SignalEmerald.copy(alpha = 0.14f) else SurfaceRecessed)
                                    .border(
                                        width = 1.dp,
                                        color = if (sel) SignalEmerald else BorderHairline,
                                        shape = RoundedCornerShape(10.dp)
                                    )
                                    .clickable { customPathDraft = preset }
                                    .padding(horizontal = 6.dp, vertical = 9.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = preset,
                                    fontSize = 9.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                                    color = if (sel) SignalEmeraldBright else TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
                AetherTextField(
                    value = customPathDraft,
                    onValueChange = { customPathDraft = it },
                    label = "Custom Endpoint Path",
                    placeholder = "/ws/sync"
                )
            }
        }

        // 6. COLLAPSIBLE ADVANCED HEADERS (SNI, Host, Referer, Manual UA)
        SectionCard(
            title = "ADVANCED HEADERS",
            trailing = {
                Text(
                    text = if (showAdvanced) "HIDE ▴" else if (hasAdvancedOverrides) "ACTIVE ▾" else "SHOW ▾",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (hasAdvancedOverrides || showAdvanced) SignalEmeraldBright else TextDim,
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .clickable { showAdvanced = !showAdvanced }
                        .padding(horizontal = 6.dp, vertical = 2.dp)
                )
            }
        ) {
            if (!showAdvanced) {
                Text(
                    text = "Optional domain fronting (Custom SNI, HTTP Host, Referer) or decoupled User-Agent. Outer HTTP/ALPN preference is under Protocol & transport.",
                    fontSize = 10.5.sp,
                    lineHeight = 14.5.sp,
                    color = TextSecondary,
                    modifier = Modifier.clickable { showAdvanced = true }
                )
            } else {
                AetherTextField(
                    value = sniHostDraft,
                    onValueChange = { sniHostDraft = it },
                    label = "Custom TLS SNI (Optional)",
                    placeholder = "Leave blank for automatic URL host"
                )
                AetherTextField(
                    value = hostHeaderDraft,
                    onValueChange = { hostHeaderDraft = it },
                    label = "Custom HTTP Host Header (Optional)",
                    placeholder = "Leave blank for automatic URL host"
                )
                AetherTextField(
                    value = customRefererDraft,
                    onValueChange = { customRefererDraft = it },
                    label = "Custom Referer / Origin (Optional)",
                    placeholder = "e.g. https://cdn.cloudflare.com/"
                )
                HorizontalDivider(color = BorderHairline, thickness = 1.dp)
                Text(
                    text = "HTTP USER-AGENT OVERRIDE (${if (selectedUa == "auto") "LOCKED TO TLS" else uaProfileLabel(selectedUa).uppercase(Locale.US)})",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.7.sp,
                    color = TextDim
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    listOf("auto" to "TLS Lock", "chrome" to "Chrome", "firefox" to "Firefox").forEach { (key, label) ->
                        SelectableChip(
                            label = label,
                            selected = selectedUa.equals(key, ignoreCase = true),
                            onClick = { selectedUa = key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    listOf("safari" to "Safari", "ios" to "iOS", "api_sdk" to "API SDK").forEach { (key, label) ->
                        SelectableChip(
                            label = label,
                            selected = selectedUa.equals(key, ignoreCase = true),
                            onClick = { selectedUa = key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        PrimaryActionButton(
            label = "Apply & Sync",
            onClick = { onApplyAndSync(buildEncryptionConfig()) }
        )
    }
}

// ---------------------------------------------------------------------------
// SUB-SCREEN 4: DNS & ADBLOCK
// ---------------------------------------------------------------------------

@Composable
private fun DnsShieldSubScreen(
    cfg: AetherConfig,
    pullGen: Int,
    onSyncToRailway: (AetherConfig) -> Unit,
    onPullFromRailway: (onDone: () -> Unit) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val palette = LocalAetherPalette.current
    var selectedDns by remember(cfg.dnsPreset, pullGen) { mutableStateOf(cfg.dnsPreset.ifBlank { "adguard" }) }
    var customDns by remember(cfg.customDns, pullGen) { mutableStateOf(cfg.customDns) }
    var selectedQuic by remember(cfg.quicMode, pullGen) { mutableStateOf(cfg.quicMode.ifBlank { "auto" }) }
    var blockDot by remember(cfg.blockDot, pullGen) { mutableStateOf(cfg.blockDot) }
    var selectedAdblockPreset by remember(cfg.adblockPreset, pullGen) { mutableStateOf(cfg.adblockPreset.ifBlank { "hagezi_light" }) }
    var adblockCustomUrls by remember(cfg.adblockCustomUrls, pullGen) { mutableStateOf(cfg.adblockCustomUrls) }
    var showCustomAdblockUrls by remember { mutableStateOf(cfg.adblockCustomUrls.isNotBlank()) }
    var adblockSni by remember(cfg.adblockSni, pullGen) { mutableStateOf(cfg.adblockSni) }
    var adblockBlock by remember(cfg.adblockBlock, pullGen) { mutableStateOf(cfg.adblockBlock) }
    var adblockAllow by remember(cfg.adblockAllow, pullGen) { mutableStateOf(cfg.adblockAllow) }
    var filterAaaa by remember(cfg.filterAaaa, pullGen) { mutableStateOf(cfg.filterAaaa) }
    var fakeIp by remember(cfg.fakeIp, pullGen) { mutableStateOf(cfg.fakeIp) }
    var autoConnectBoot by remember(cfg.autoConnectBoot, pullGen) { mutableStateOf(cfg.autoConnectBoot) }
    var autoSync by remember(cfg.autoSync, pullGen) { mutableStateOf(cfg.autoSync) }
    var pulling by remember { mutableStateOf(false) }

    fun buildDnsConfig(): AetherConfig = cfg.copy(
        dnsPreset = selectedDns,
        customDns = customDns.trim(),
        quicMode = selectedQuic,
        blockDot = blockDot,
        adblockPreset = selectedAdblockPreset,
        adblockCustomUrls = adblockCustomUrls.trim(),
        adblockSni = adblockSni,
        adblockBlock = adblockBlock.trim(),
        adblockAllow = adblockAllow.trim(),
        filterAaaa = filterAaaa,
        fakeIp = fakeIp,
        autoConnectBoot = autoConnectBoot,
        autoSync = autoSync
    )

    val isDirty = !selectedDns.equals(cfg.dnsPreset.ifBlank { "adguard" }, ignoreCase = true) ||
        customDns.trim() != cfg.customDns.trim() ||
        !selectedQuic.equals(cfg.quicMode.ifBlank { "auto" }, ignoreCase = true) ||
        blockDot != cfg.blockDot ||
        !selectedAdblockPreset.equals(cfg.adblockPreset.ifBlank { "hagezi_light" }, ignoreCase = true) ||
        adblockCustomUrls.trim() != cfg.adblockCustomUrls.trim() ||
        adblockSni != cfg.adblockSni ||
        adblockBlock.trim() != cfg.adblockBlock.trim() ||
        adblockAllow.trim() != cfg.adblockAllow.trim() ||
        filterAaaa != cfg.filterAaaa ||
        fakeIp != cfg.fakeIp ||
        autoConnectBoot != cfg.autoConnectBoot ||
        autoSync != cfg.autoSync

    LaunchedEffect(
        isDirty, selectedDns, customDns, selectedQuic, blockDot,
        selectedAdblockPreset, adblockCustomUrls, adblockSni, adblockBlock, adblockAllow,
        filterAaaa, fakeIp, autoConnectBoot, autoSync, cfg
    ) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState("Sync to Server") {
                    onSyncToRailway(buildDnsConfig())
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    val dnsPresets = listOf(
        Triple("adguard", "AdGuard DNS (UDP)", "94.140.14.14 · Ad & tracker blocking"),
        Triple("adguard_doh", "AdGuard DoH (Encrypted)", "HTTPS/2 RFC 8484 · Encrypted adblock"),
        Triple("adguard_doq", "AdGuard DoQ (QUIC/853)", "RFC 9250 QUIC · 0-RTT encrypted adblock"),
        Triple("cloudflare_doh", "Cloudflare DoH (Encrypted)", "https://1.1.1.1/dns-query · Zero ISP snoop"),
        Triple("quad9_doh", "Quad9 DoH (Encrypted)", "https://dns.quad9.net/dns-query · Malware shield"),
        Triple("cloudflare", "Cloudflare (UDP)", "1.1.1.1 · Ultra-low-latency resolver"),
        Triple("google", "Google (UDP)", "8.8.8.8 · Global Anycast resolver"),
        Triple("custom", "Custom (UDP / DoH / DoT / DoQ)", "Use https://, tls://, quic://, or IP:port upstreams")
    )

    val adblockPresets = listOf(
        "hagezi_light" to "HaGeZi Light",
        "hagezi_pro" to "HaGeZi Pro",
        "oisd_small" to "OISD Small",
        "oisd_big" to "OISD Big",
        "off" to "Off"
    )

    val quicModes = listOf(
        Triple("auto", "Auto (Smart)", "Best YT/Apps"),
        Triple("full", "Full QUIC", "All UDP"),
        Triple("force_tcp", "Force TCP", "Block UDP 443"),
        Triple("dns_only", "DNS Only", "UDP 53 Only")
    )

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // 1. SERVER-SIDE ADBLOCK (Zero Phone RAM/CPU — Auto-Updates Every 24h on Server)
        SectionCard(
            title = "SERVER-SIDE ADBLOCK",
            trailing = {
                val rulesBadge = when {
                    selectedAdblockPreset.equals("off", ignoreCase = true) -> "OFF"
                    cfg.adblockDomainsCount > 0 -> "${"%,d".format(cfg.adblockDomainsCount)} RULES"
                    else -> adblockPresetShortLabel(selectedAdblockPreset).uppercase(Locale.US)
                }
                Text(
                    text = rulesBadge,
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = if (selectedAdblockPreset.equals("off", true)) TextDim else SignalEmeraldBright,
                    maxLines = 1,
                    softWrap = false
                )
            }
        ) {
            Text(
                text = "Auto-updating blocklists run directly on your server — zero phone RAM or battery impact.",
                fontSize = 11.sp,
                lineHeight = 15.sp,
                color = TextSecondary
            )

            // Compact 2-column stats summary
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp))
                        .background(SurfaceRecessed)
                        .border(1.dp, BorderHairline, RoundedCornerShape(12.dp))
                        .padding(horizontal = 11.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = "Active Rules",
                        fontSize = 10.sp,
                        color = TextSecondary,
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = if (selectedAdblockPreset.equals("off", true)) {
                            "Off"
                        } else if (cfg.adblockDomainsCount > 0) {
                            "%,d".format(cfg.adblockDomainsCount)
                        } else {
                            "Syncing..."
                        },
                        fontSize = 14.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = SignalEmeraldBright,
                        maxLines = 1,
                        softWrap = false
                    )
                }
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp))
                        .background(SurfaceRecessed)
                        .border(1.dp, BorderHairline, RoundedCornerShape(12.dp))
                        .padding(horizontal = 11.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = "Blocked Hits",
                        fontSize = 10.sp,
                        color = TextSecondary,
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = "%,d".format(cfg.adblockBlockedCount.coerceAtLeast(0L)),
                        fontSize = 14.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF38BDF8),
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            // 2-column preset picker (strictly single-line safe pills)
            adblockPresets.chunked(2).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    rowItems.forEach { (id, label) ->
                        AetherSafePill(
                            text = label,
                            selected = selectedAdblockPreset.equals(id, ignoreCase = true),
                            accent = palette.accent,
                            accentBright = palette.accentBright,
                            surfaceColor = palette.recessed,
                            borderColor = palette.border,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                selectedAdblockPreset = id
                                adblockSni = !id.equals("off", ignoreCase = true)
                            }
                        )
                    }
                    if (rowItems.size == 1) {
                        Spacer(Modifier.weight(1f))
                    }
                }
            }

            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "SNI & Local 0ms AdBlock",
                subtitle = "Blocks ad/tracker DNS locally in <0.1ms AND drops ad TLS SNI on exit server",
                checked = adblockSni,
                onCheckedChange = { adblockSni = it }
            )

            if (!selectedAdblockPreset.equals("off", ignoreCase = true) || adblockSni) {
                AetherSafePill(
                    text = if (showCustomAdblockUrls) "Hide Custom List URLs" else "Custom Filter List URLs",
                    selected = showCustomAdblockUrls || adblockCustomUrls.isNotBlank(),
                    accent = palette.accent,
                    accentBright = palette.accentBright,
                    surfaceColor = palette.recessed,
                    borderColor = palette.border,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { showCustomAdblockUrls = !showCustomAdblockUrls }
                )
                if (showCustomAdblockUrls) {
                    AetherTextField(
                        value = adblockCustomUrls,
                        onValueChange = { adblockCustomUrls = it },
                        label = "Custom HTTPS Filter List URLs (comma or newline)",
                        placeholder = "https://example.com/blocklist.txt"
                    )
                }
                AetherTextField(
                    value = adblockBlock,
                    onValueChange = { adblockBlock = it },
                    label = "Custom Blocklist Domains (comma or newline)",
                    placeholder = "e.g. ads.example.com, tracker.net"
                )
                AetherTextField(
                    value = adblockAllow,
                    onValueChange = { adblockAllow = it },
                    label = "Custom Allowlist Domains (overrides blocklist)",
                    placeholder = "e.g. safe.example.com"
                )
            }
        }

        // 2. UPSTREAM DNS PRESET
        SectionCard(title = "UPSTREAM DNS PRESET (UDP / DoH / DoT)") {
            dnsPresets.forEach { (key, title, desc) ->
                SelectableOptionCard(
                    title = title,
                    description = desc,
                    selected = selectedDns.equals(key, ignoreCase = true),
                    onClick = { selectedDns = key }
                )
            }

            if (selectedDns.equals("custom", ignoreCase = true)) {
                AetherTextField(
                    value = customDns,
                    onValueChange = { customDns = it },
                    label = "Custom DNS Servers (UDP, https:// DoH, or tls:// DoT)",
                    placeholder = "https://1.1.1.1/dns-query, tls://9.9.9.9:853, 9.9.9.9:53"
                )
            }
        }

        // 3. QUIC / UDP MODE
        SectionCard(
            title = "QUIC / UDP MODE",
            trailing = {
                Text(
                    text = "LIVE · AUTO-APPLY",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                quicModes.forEach { (key, title, detail) ->
                    SegmentedChipWithSub(
                        label = title,
                        sublabel = detail,
                        selected = selectedQuic.equals(key, ignoreCase = true),
                        onClick = {
                            selectedQuic = key
                            // Patch ONLY quicMode on saved cfg so uncommitted DNS/AdBlock drafts are never silently committed!
                            onSyncToRailway(cfg.copy(quicMode = key))
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 4. DNS PROTECTION & SYSTEM
        SectionCard(title = "DNS PROTECTION & SYSTEM") {
            SwitchSettingRow(
                title = "FakeIP Zero-Latency DNS (<0.5ms)",
                subtitle = "Answer DNS locally & open streams in 1 RTT (massive speedup for manhua & image-heavy sites)",
                checked = fakeIp,
                onCheckedChange = { fakeIp = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            val killSwitchCtx = LocalContext.current
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        try {
                            killSwitchCtx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                        } catch (_: Throwable) {
                            Toast.makeText(killSwitchCtx, "Open Settings → Network → VPN to enable Always-On & Block without VPN", Toast.LENGTH_LONG).show()
                        }
                    }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "Android System Kill Switch",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = TextPrimary
                    )
                    Text(
                        text = "Open Android VPN settings → enable Always-On VPN & Block connections without VPN",
                        fontSize = 11.sp,
                        lineHeight = 14.5.sp,
                        color = TextSecondary
                    )
                }
                Text(
                    text = "OPEN",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = SignalEmeraldBright,
                    modifier = Modifier.padding(start = 10.dp)
                )
            }
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            val dnsLifecycle = androidx.compose.ui.platform.LocalLifecycleOwner.current
            fun readBatteryExempt(): Boolean = try {
                val pm = killSwitchCtx.getSystemService(android.os.PowerManager::class.java)
                pm?.isIgnoringBatteryOptimizations(killSwitchCtx.packageName) == true
            } catch (_: Throwable) {
                false
            }
            var batteryExempt by remember { mutableStateOf(readBatteryExempt()) }
            DisposableEffect(dnsLifecycle) {
                val obs = LifecycleEventObserver { _, ev ->
                    if (ev == Lifecycle.Event.ON_RESUME) {
                        batteryExempt = readBatteryExempt()
                    }
                }
                dnsLifecycle.lifecycle.addObserver(obs)
                onDispose { dnsLifecycle.lifecycle.removeObserver(obs) }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        try {
                            killSwitchCtx.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                        } catch (_: Throwable) {
                            Toast.makeText(killSwitchCtx, "Set AetherVPN battery mode to Unrestricted in Android Settings", Toast.LENGTH_LONG).show()
                        }
                    }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "Unrestricted Battery (Anti-Doze)",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = TextPrimary
                    )
                    Text(
                        text = if (batteryExempt) "Battery optimization disabled — VPN stays resilient during Doze sleep" else "Recommended on Xiaomi/Samsung/OnePlus to prevent background VPN kills",
                        fontSize = 11.sp,
                        lineHeight = 14.5.sp,
                        color = TextSecondary
                    )
                }
                Text(
                    text = if (batteryExempt) "EXEMPT" else "OPEN",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (batteryExempt) SignalEmeraldBright else SignalAmber,
                    modifier = Modifier.padding(start = 10.dp)
                )
            }
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Auto-Connect on Boot",
                subtitle = "Automatically start AetherVPN when your phone restarts",
                checked = autoConnectBoot,
                onCheckedChange = { autoConnectBoot = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Block DoT (Port 853)",
                subtitle = "Force apps through tunnel DNS without silent bypass",
                checked = blockDot,
                onCheckedChange = { blockDot = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Filter IPv6 (AAAA)",
                subtitle = "Prevent IPv6 DNS blackholes & leaks on IPv4-only servers (live)",
                checked = filterAaaa,
                onCheckedChange = { filterAaaa = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Auto-Sync with Server",
                subtitle = "Auto-apply live config changes pushed from dashboard",
                checked = autoSync,
                onCheckedChange = { autoSync = it }
            )
        }

        PrimaryActionButton(
            label = "Sync to Server",
            onClick = { onSyncToRailway(buildDnsConfig()) }
        )

        OutlinedButton(
            enabled = !pulling,
            onClick = {
                pulling = true
                onPullFromRailway { pulling = false }
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.dp, BorderHairline),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = SurfaceElevated,
                contentColor = TextPrimary
            )
        ) {
            SyncArrowsIcon(color = SignalEmeraldBright, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(8.dp))
            Text(
                text = if (pulling) "Pulling from Server..." else "Pull from Server",
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary
            )
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-SCREEN 5: SPLIT TUNNELING & BYPASS APPS (120 FPS LazyColumn)
// ---------------------------------------------------------------------------

private fun classifyRulesToDomainsAndCidrs(raw: String): Pair<String, String> {
    val domains = mutableListOf<String>()
    val cidrs = mutableListOf<String>()
    val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$")
    val ipv6Regex = Regex("^[0-9a-fA-F:]+(/\\d{1,3})?$")
    raw.split(",", "\n", ";", " ").map { it.trim() }.filter { it.isNotEmpty() }.forEach { rawTok ->
        // Strip pasted URL schemes/paths so "https://example.com/foo" becomes "example.com" instead of being misclassified as a CIDR!
        val tok = if (rawTok.contains("://")) {
            try {
                URI(rawTok).host?.trim().orEmpty().ifBlank { rawTok }
            } catch (_: Exception) {
                rawTok.substringAfter("://").substringBefore("/").substringBefore(":")
            }
        } else {
            rawTok
        }
        val isCidrOrIp = ipv4Regex.matches(tok) || (tok.contains(":") && ipv6Regex.matches(tok))
        if (isCidrOrIp) {
            cidrs.add(tok)
        } else {
            val cleanDomain = tok.substringBefore("/").substringBefore(":").trim().lowercase(Locale.US)
            if (cleanDomain.isNotEmpty()) domains.add(cleanDomain)
        }
    }
    return domains.joinToString(", ") to cidrs.joinToString(", ")
}

private fun combineDomainsAndCidrs(domains: String, cidrs: String): String =
    listOf(domains.trim(), cidrs.trim()).filter { it.isNotEmpty() }.joinToString(", ")

@Composable
private fun BypassAppsSubScreen(
    cfg: AetherConfig,
    running: Boolean,
    onUpdateBypass: (AetherConfig) -> Unit,
    onReconnectNow: (AetherConfig) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }
    var showRulesEditor by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(true) }
    var installedApps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var directRulesDraft by remember(cfg.directDomains, cfg.directCidrs) {
        mutableStateOf(combineDomainsAndCidrs(cfg.directDomains, cfg.directCidrs))
    }
    var proxyRulesDraft by remember(cfg.proxyDomains, cfg.proxyCidrs) {
        mutableStateOf(combineDomainsAndCidrs(cfg.proxyDomains, cfg.proxyCidrs))
    }
    var blockRulesDraft by remember(cfg.blockDomains, cfg.blockCidrs) {
        mutableStateOf(combineDomainsAndCidrs(cfg.blockDomains, cfg.blockCidrs))
    }

    val isIncludeMode = cfg.splitAppMode.equals("include", ignoreCase = true)
    var dirtyWhileConnected by remember(cfg.bypassApps, cfg.bypassLan, cfg.splitAppMode, running) {
        mutableStateOf(
            running && (
                (AetherVpnService.appliedBypassApps != null && AetherVpnService.appliedBypassApps != cfg.bypassApps) ||
                (AetherVpnService.appliedSplitAppMode != null && AetherVpnService.appliedSplitAppMode != cfg.splitAppMode) ||
                (AetherVpnService.appliedBypassLan != null && AetherVpnService.appliedBypassLan != cfg.bypassLan)
            )
        )
    }

    val bypassedSet = remember(cfg.bypassApps) { cfg.bypassSet() }
    val activeRulesCount = remember(cfg.directDomains, cfg.proxyDomains, cfg.blockDomains, cfg.directCidrs, cfg.proxyCidrs, cfg.blockCidrs) {
        listOf(cfg.directDomains, cfg.proxyDomains, cfg.blockDomains, cfg.directCidrs, cfg.proxyCidrs, cfg.blockCidrs)
            .sumOf { s -> s.split(",", "\n", ";", " ").count { it.isNotBlank() } }
    }

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val selfPkg = context.packageName
            val rawApps = try {
                pm.getInstalledApplications(0)
            } catch (_: Throwable) {
                emptyList()
            }
            rawApps
                .asSequence()
                .filter { it.packageName != selfPkg }
                .map { appInfo ->
                    val label = try {
                        pm.getApplicationLabel(appInfo)?.toString()?.ifBlank { appInfo.packageName }
                            ?: appInfo.packageName
                    } catch (_: Throwable) {
                        appInfo.packageName
                    }
                    val isSys = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                        (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                    InstalledAppItem(
                        packageName = appInfo.packageName,
                        label = label,
                        isSystem = isSys,
                        icon = appIconCache.get(appInfo.packageName)
                    )
                }
                .toList()
        }
        installedApps = loaded
        loading = false
    }

    val filteredApps = remember(installedApps, searchQuery, showSystemApps, bypassedSet) {
        val q = searchQuery.trim().lowercase(Locale.US)
        installedApps
            .filter { item ->
                val visOk = showSystemApps || !item.isSystem || (item.packageName in bypassedSet)
                val qOk = q.isEmpty() ||
                    item.label.lowercase(Locale.US).contains(q) ||
                    item.packageName.lowercase(Locale.US).contains(q)
                visOk && qOk
            }
            .sortedWith(
                compareByDescending<InstalledAppItem> { it.packageName in bypassedSet }
                    .thenBy { it.label.lowercase(Locale.US) }
            )
    }

    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Compact LAN Bypass Switch Card
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(15.dp))
                .background(SurfaceCard)
                .border(1.dp, BorderHairline, RoundedCornerShape(15.dp))
                .padding(horizontal = 14.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(end = 10.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = "Bypass Local LAN",
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TextPrimary
                )
                Text(
                    text = "Keep local Wi-Fi devices direct",
                    fontSize = 11.sp,
                    color = TextDim
                )
            }
            Switch(
                checked = cfg.bypassLan,
                onCheckedChange = { checked ->
                    onUpdateBypass(cfg.copy(bypassLan = checked))
                    if (running) dirtyWhileConnected = true
                },
                colors = SwitchDefaults.colors(
                    checkedThumbColor = OnEmeraldDark,
                    checkedTrackColor = SignalEmerald,
                    checkedBorderColor = SignalEmerald,
                    uncheckedThumbColor = TextSecondary,
                    uncheckedTrackColor = SurfaceRecessed,
                    uncheckedBorderColor = BorderHairline
                )
            )
        }

        // App Mode Toggle: Exclude Apps vs Include Only
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            SegmentedChipWithSub(
                label = "Exclude Apps",
                sublabel = "Selected bypass VPN",
                selected = !isIncludeMode,
                onClick = {
                    if (isIncludeMode) {
                        onUpdateBypass(cfg.copy(splitAppMode = "exclude"))
                        if (running) dirtyWhileConnected = true
                    }
                },
                modifier = Modifier.weight(1f)
            )
            SegmentedChipWithSub(
                label = "Include Only",
                sublabel = "Only selected use VPN",
                selected = isIncludeMode,
                onClick = {
                    if (!isIncludeMode) {
                        onUpdateBypass(cfg.copy(splitAppMode = "include"))
                        if (running) dirtyWhileConnected = true
                    }
                },
                modifier = Modifier.weight(1f)
            )
        }

        // Collapsible Domain & CIDR Split-Routing Rules Card (Applies Live, 0 Reconnect!)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(15.dp))
                .background(SurfaceCard)
                .border(1.dp, if (showRulesEditor) SignalEmerald.copy(alpha = 0.45f) else BorderHairline, RoundedCornerShape(15.dp))
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { showRulesEditor = !showRulesEditor },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "Domain & CIDR Split Rules",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TextPrimary
                    )
                    Text(
                        text = if (activeRulesCount > 0) "$activeRulesCount active rules · BLOCK > PROXY > DIRECT (Live)" else "Bypass, force proxy, or 0ms-block domains & CIDRs",
                        fontSize = 10.5.sp,
                        color = TextDim
                    )
                }
                Text(
                    text = if (showRulesEditor) "HIDE ▴" else "EDIT ▾",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = SignalEmeraldBright
                )
            }
            if (showRulesEditor) {
                AetherTextField(
                    value = directRulesDraft,
                    onValueChange = { directRulesDraft = it },
                    label = "Direct / Bypass (Domains or CIDRs)",
                    placeholder = "e.g. mybank.com, 192.168.50.0/24"
                )
                AetherTextField(
                    value = proxyRulesDraft,
                    onValueChange = { proxyRulesDraft = it },
                    label = "Force Proxy (Overrides Direct)",
                    placeholder = "e.g. api.example.com, 10.10.0.0/16"
                )
                AetherTextField(
                    value = blockRulesDraft,
                    onValueChange = { blockRulesDraft = it },
                    label = "0ms Local Block (Overrides All)",
                    placeholder = "e.g. telemetry.app.com, ads.net"
                )
                PrimaryActionButton(
                    label = if (running) "Apply Split Rules Live" else "Save Split Rules",
                    onClick = {
                        val (dd, dc) = classifyRulesToDomainsAndCidrs(directRulesDraft)
                        val (pd, pc) = classifyRulesToDomainsAndCidrs(proxyRulesDraft)
                        val (bd, bc) = classifyRulesToDomainsAndCidrs(blockRulesDraft)
                        val nextCfg = cfg.copy(
                            directDomains = dd,
                            directCidrs = dc,
                            proxyDomains = pd,
                            proxyCidrs = pc,
                            blockDomains = bd,
                            blockCidrs = bc
                        )
                        onUpdateBypass(nextCfg)
                        if (running) {
                            scope.launch {
                                val applied = withContext(Dispatchers.IO) {
                                    fun toArr(s: String) = JSONArray(s.split(",", "\n", ";", " ").map { it.trim() }.filter { it.isNotEmpty() })
                                    val patch = JSONObject().apply {
                                        put("direct_domains", toArr(dd))
                                        put("proxy_domains", toArr(pd))
                                        put("block_domains", toArr(bd))
                                        put("direct_cidrs", toArr(dc))
                                        put("proxy_cidrs", toArr(pc))
                                        put("block_cidrs", toArr(bc))
                                    }.toString()
                                    try {
                                        Aethermobile.pushConfigJSON(patch)
                                        true
                                    } catch (_: Throwable) {
                                        false
                                    }
                                }
                                Toast.makeText(
                                    context,
                                    if (applied) "Split rules applied live" else "Split rules saved (reconnect to apply)",
                                    Toast.LENGTH_SHORT
                                ).show()
                            }
                        } else {
                            Toast.makeText(context, "Split rules saved", Toast.LENGTH_SHORT).show()
                        }
                        showRulesEditor = false
                    }
                )
            }
        }

        if (running && dirtyWhileConnected && !(isIncludeMode && bypassedSet.isEmpty())) {
            PrimaryActionButton(
                label = "Apply App Split (Reconnect Tunnel)",
                onClick = {
                    dirtyWhileConnected = false
                    onReconnectNow(cfg)
                }
            )
        }

        if (isIncludeMode && bypassedSet.isEmpty()) {
            Text(
                text = "Include-Only active: select at least 1 installed app below before reconnecting.",
                fontSize = 10.5.sp,
                color = SignalAmber
            )
        }

        // Search Bar
        AetherTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            label = "Search installed apps...",
            placeholder = "App name or package",
            trailingIcon = if (searchQuery.isNotEmpty()) {
                {
                    TextButton(onClick = { searchQuery = "" }) {
                        Text(
                            text = "Clear",
                            fontSize = 11.sp,
                            color = TextSecondary
                        )
                    }
                }
            } else {
                null
            }
        )

        // Filter & Selected Count Strip
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(9.dp))
                        .background(if (showSystemApps) SignalEmerald.copy(alpha = 0.14f) else SurfaceCard)
                        .border(
                            1.dp,
                            if (showSystemApps) SignalEmerald.copy(alpha = 0.55f) else BorderHairline,
                            RoundedCornerShape(9.dp)
                        )
                        .clickable { showSystemApps = !showSystemApps }
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = "System Apps",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (showSystemApps) SignalEmeraldBright else TextSecondary
                    )
                }

                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(9.dp))
                        .background(SignalEmerald.copy(alpha = 0.12f))
                        .border(1.dp, SignalEmerald.copy(alpha = 0.35f), RoundedCornerShape(9.dp))
                        .padding(horizontal = 9.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = "${if (isIncludeMode) "Included" else "Excluded"}: ${bypassedSet.size}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = SignalEmeraldBright
                    )
                }
            }

            if (bypassedSet.isNotEmpty()) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(9.dp))
                        .background(SignalRose.copy(alpha = 0.12f))
                        .border(1.dp, SignalRose.copy(alpha = 0.35f), RoundedCornerShape(9.dp))
                        .clickable {
                            onUpdateBypass(cfg.copy(bypassApps = ""))
                            if (running) dirtyWhileConnected = true
                        }
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = "Clear",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFFFDA4AF)
                    )
                }
            }
        }

        // High-FPS App List
        if (loading) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Scanning installed apps...",
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = TextDim
                )
            }
        } else if (filteredApps.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "No matching apps found",
                    fontSize = 12.sp,
                    color = TextDim
                )
            }
        } else {
            val navBottomPad = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentPadding = PaddingValues(top = 2.dp, bottom = 116.dp + navBottomPad),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(filteredApps, key = { it.packageName }) { app ->
                    val excluded = app.packageName in bypassedSet
                    AppBypassRow(
                        app = app,
                        excluded = excluded,
                        onToggle = {
                            val next = bypassedSet.toMutableSet()
                            if (excluded) next.remove(app.packageName) else next.add(app.packageName)
                            val csv = next.sorted().joinToString(",")
                            onUpdateBypass(cfg.copy(bypassApps = csv))
                            if (running) dirtyWhileConnected = true
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun AppBypassRow(
    app: InstalledAppItem,
    excluded: Boolean,
    onToggle: () -> Unit
) {
    val context = LocalContext.current
    val lazyIcon by produceState<ImageBitmap?>(initialValue = app.icon ?: appIconCache.get(app.packageName), key1 = app.packageName) {
        if (value == null) {
            value = withContext(Dispatchers.IO) {
                appIconCache.get(app.packageName) ?: try {
                    val drawable = context.packageManager.getApplicationIcon(app.packageName)
                    val bmp = Bitmap.createBitmap(72, 72, Bitmap.Config.ARGB_8888)
                    val c = AndroidCanvas(bmp)
                    drawable.setBounds(0, 0, 72, 72)
                    drawable.draw(c)
                    bmp.asImageBitmap().also { appIconCache.put(app.packageName, it) }
                } catch (_: Throwable) {
                    null
                }
            }
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(if (excluded) SignalEmerald.copy(alpha = 0.09f) else SurfaceCard)
            .border(
                width = 1.dp,
                color = if (excluded) SignalEmerald.copy(alpha = 0.45f) else BorderHairline,
                shape = RoundedCornerShape(14.dp)
            )
            .clickable(onClick = onToggle)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(11.dp)
    ) {
        if (lazyIcon != null) {
            Image(
                bitmap = lazyIcon!!,
                contentDescription = app.label,
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(9.dp))
            )
        } else {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(9.dp))
                    .background(SurfaceElevated)
                    .border(1.dp, BorderHairline, RoundedCornerShape(9.dp)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = app.label.firstOrNull()?.uppercaseChar()?.toString() ?: "A",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    color = SignalEmeraldBright
                )
            }
        }

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(1.dp)
        ) {
            Text(
                text = app.label,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = app.packageName,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                color = TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        // Crisp custom checkbox badge
        Box(
            modifier = Modifier
                .size(22.dp)
                .clip(RoundedCornerShape(6.dp))
                .background(if (excluded) SignalEmerald else SurfaceRecessed)
                .border(
                    width = 1.2.dp,
                    color = if (excluded) SignalEmeraldBright else BorderHairline,
                    shape = RoundedCornerShape(6.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            if (excluded) {
                CheckmarkIcon(color = OnEmeraldDark, modifier = Modifier.size(13.dp))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-SCREEN 6: ACCESS KEY & ENGINE
// ---------------------------------------------------------------------------

@Composable
private fun AccessKeySubScreen(
    cfg: AetherConfig,
    updateState: UpdateUiState,
    onCheckUpdates: () -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onCopyPsk: (String) -> Unit,
    onSaveKey: (AetherConfig) -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit
) {
    val updCtx = LocalContext.current
    val (appVerName, appVerCode) = remember { appVersionInfo(updCtx) }
    var pskDraft by remember(cfg.psk) { mutableStateOf(cfg.psk) }
    var showKey by remember { mutableStateOf(false) }

    val themeSwatches = listOf(
        Triple("emerald", "Emerald", Color(0xFF10B981)),
        Triple("cyan", "Cyan", Color(0xFF06B6D4)),
        Triple("amber", "Gold", Color(0xFFF59E0B)),
        Triple("violet", "Violet", Color(0xFF8B5CF6)),
        Triple("crimson", "Crimson", Color(0xFFE11D48)),
        Triple("titanium", "Titanium", Color(0xFF94A3B8)),
        Triple("dynamic", "Wallpaper", Color(0xFF38BDF8)),
        Triple("monochrome", "Mono", Color(0xFFE4E4E7))
    )

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // Signed Release & Verified SHA-256 Auto-Updater
        SectionCard(
            title = "SOFTWARE UPDATES",
            trailing = {
                Text(
                    text = "v$appVerName ($appVerCode)",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright,
                    maxLines = 1,
                    softWrap = false
                )
            }
        ) {
            val statusLine = when (val st = updateState) {
                is UpdateUiState.Checking -> "Checking GitHub Releases for signed updates…"
                is UpdateUiState.Available -> "Update ${st.release.tagName} available · SHA-256 verified"
                is UpdateUiState.Downloading -> "Downloading ${st.release.tagName}…"
                is UpdateUiState.Verifying -> "Verifying SHA-256 checksum…"
                is UpdateUiState.ReadyToInstall -> "${st.release.tagName} verified and ready to install"
                is UpdateUiState.UpToDate -> "You are running the latest signed release (v$appVerName)"
                is UpdateUiState.Error -> "Check failed: ${st.message}"
                else -> "Signed release · automatic SHA-256 in-place upgrades"
            }
            Text(
                text = statusLine,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                color = if (updateState is UpdateUiState.Available || updateState is UpdateUiState.ReadyToInstall) SignalAmber else TextSecondary
            )
            val btnLabel = when (updateState) {
                is UpdateUiState.Checking -> "Checking…"
                is UpdateUiState.Available -> "Download & Install ${updateState.release.tagName}"
                is UpdateUiState.ReadyToInstall -> "Install ${updateState.release.tagName} Now"
                is UpdateUiState.Downloading, is UpdateUiState.Verifying -> "Open Update Progress"
                else -> "Check for Updates"
            }
            PrimaryActionButton(
                label = btnLabel,
                onClick = {
                    if (updateState is UpdateUiState.Available ||
                        updateState is UpdateUiState.ReadyToInstall ||
                        updateState is UpdateUiState.Downloading ||
                        updateState is UpdateUiState.Verifying
                    ) {
                        onOpenUpdateDialog()
                    } else if (updateState !is UpdateUiState.Checking) {
                        onCheckUpdates()
                    }
                }
            )
        }

        // Pro Themes + Material You + Reduced Motion (3D Globe removed)
        SectionCard(
            title = "APPEARANCE & MOTION",
            trailing = {
                Text(
                    text = accentLabel(cfg.accentTheme),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright,
                    maxLines = 1,
                    softWrap = false
                )
            }
        ) {
            themeSwatches.chunked(4).forEach { row ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    row.forEach { (key, label, swatchColor) ->
                        val sel = cfg.accentTheme.equals(key, ignoreCase = true)
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (sel) swatchColor.copy(alpha = 0.14f) else SurfaceRecessed)
                                .border(
                                    width = 1.dp,
                                    color = if (sel) swatchColor else BorderHairline,
                                    shape = RoundedCornerShape(12.dp)
                                )
                                .tactileClickable(pressedScale = 0.95f) {
                                    onUpdateAppearance(cfg.copy(accentTheme = key))
                                }
                                .padding(vertical = 9.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(20.dp)
                                    .clip(CircleShape)
                                    .background(swatchColor.copy(alpha = 0.25f))
                                    .border(1.5.dp, swatchColor, CircleShape),
                                contentAlignment = Alignment.Center
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(9.dp)
                                        .clip(CircleShape)
                                        .background(swatchColor)
                                )
                            }
                            Text(
                                text = label,
                                fontSize = 9.5.sp,
                                fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                                color = if (sel) TextPrimary else TextSecondary,
                                maxLines = 1
                            )
                        }
                    }
                }
            }

            HorizontalDivider(color = BorderHairline.copy(alpha = 0.7f), thickness = 1.dp)

            SwitchSettingRow(
                title = "Pure AMOLED Black",
                subtitle = "True #000000 pixel-off OLED surface for maximum contrast",
                checked = cfg.amoledBlack,
                onCheckedChange = { enabled ->
                    onUpdateAppearance(cfg.copy(amoledBlack = enabled))
                }
            )

            HorizontalDivider(color = BorderHairline.copy(alpha = 0.7f), thickness = 1.dp)

            SwitchSettingRow(
                title = "Reduced Motion / Battery Saver",
                subtitle = "Disable GPU aurora shader, gyroscope 3D tilt, orbital motion & rolling digits",
                checked = cfg.reducedMotion,
                onCheckedChange = { enabled ->
                    onUpdateAppearance(cfg.copy(reducedMotion = enabled))
                }
            )

            HorizontalDivider(color = BorderHairline.copy(alpha = 0.7f), thickness = 1.dp)

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Interface",
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Medium,
                    color = TextPrimary
                )
                Text(
                    text = "Switch between Bloom 2.0, Horizon, and Legacy on this phone without interrupting the VPN",
                    fontSize = 11.5.sp,
                    color = TextSecondary
                )
                val activeStyle = cfg.resolvedUiStyle()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf("bloom" to "Bloom", "horizon" to "Horizon", "legacy" to "Legacy").forEach { (styleKey, styleLabel) ->
                        val sel = activeStyle == styleKey
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (sel) SignalEmerald.copy(alpha = 0.18f) else SurfaceRecessed)
                                .border(
                                    width = 1.dp,
                                    color = if (sel) SignalEmerald else BorderHairline,
                                    shape = RoundedCornerShape(10.dp)
                                )
                                .tactileClickable(pressedScale = 0.96f) {
                                    onUpdateAppearance(cfg.withUiStyle(styleKey))
                                }
                                .padding(vertical = 10.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = styleLabel,
                                fontSize = 12.sp,
                                fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                                color = if (sel) TextPrimary else TextSecondary,
                                maxLines = 1
                            )
                        }
                    }
                }
            }
        }

        SectionCard(
            title = "AUTHENTICATION",
            trailing = {
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(SurfaceElevated)
                        .border(1.dp, BorderHairline, RoundedCornerShape(8.dp))
                        .tactileClickable(pressedScale = 0.95f) { onCopyPsk(pskDraft) }
                        .padding(horizontal = 9.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    ShareCopyIcon(color = TextSecondary, modifier = Modifier.size(12.dp))
                    Text(
                        text = "Copy",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        color = TextSecondary
                    )
                }
            }
        ) {
            AetherTextField(
                value = pskDraft,
                onValueChange = { pskDraft = it },
                label = "Secret Key (AETHER_PSK)",
                placeholder = "Paste shared tunnel key",
                visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    TextButton(onClick = { showKey = !showKey }) {
                        Text(
                            text = if (showKey) "Hide" else "Show",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = SignalEmeraldBright
                        )
                    }
                }
            )

            PrimaryActionButton(
                label = "Save Key",
                onClick = {
                    val trimmedKey = pskDraft.trim()
                    if (trimmedKey.isEmpty()) {
                        Toast.makeText(updCtx, "Secret key cannot be empty", Toast.LENGTH_SHORT).show()
                    } else {
                        onSaveKey(cfg.copy(psk = trimmedKey))
                    }
                }
            )
        }

        SectionCard(title = "ENGINE SPECIFICATION") {
            val specCtx = LocalContext.current
            val (verName, verCode) = remember { appVersionInfo(specCtx) }
            val ksStatus = when {
                AetherVpnService.systemLockdownEnabled -> "Lockdown ON"
                AetherVpnService.systemAlwaysOnEnabled -> "Always-On"
                else -> "System Settings"
            }
            val specs = listOf(
                "Protocol" to "Aether v$verName · ${protocolProfileLabel(cfg.protocolProfile)}",
                "Post-Quantum" to when {
                    !cfg.pqEnabled || cfg.pqLevel == "off" -> "Classical X25519"
                    cfg.pqLevel == "1024" -> "X25519 + ML-KEM-1024 (FIPS 203)"
                    else -> "X25519 + ML-KEM-768 (FIPS 203)"
                },
                "Active Cipher" to "${fullCipherName(cfg.cipher)} · Rekey ${rekeyLabel(cfg.rekeyIntervalMin)}",
                "Transport" to "${transportLabel(cfg.transport)} · ${cfg.carriers}C · ${stripedLabel(cfg.stripedMode)}",
                "TLS 1.3 ECH" to if (cfg.echEnabled) "ON (${cfg.echDomain.ifBlank { "auto" }})" else "OFF (uTLS ${fingerprintLabel(cfg.fingerprint)})",
                "DNS & FakeIP" to "${dnsLabel(cfg.dnsPreset)} · ${if (cfg.fakeIp) "FakeIP 0ms" else "Standard"} · ${if (cfg.filterAaaa) "IPv4" else "Dual"}",
                "Protection" to "KillSwitch $ksStatus · Boot ${if (cfg.autoConnectBoot) "ON" else "OFF"}",
                "Rotation & Ping" to "Rotate ${connRotateLabel(cfg.connRotateSec)} · Ping ${cfg.pingIntervalSec}s · Dial ${cfg.dialTimeoutSec}s",
                "Window & Power" to "${windowProfileShort(cfg.windowProfile)} (${windowProfileDetail(cfg.windowProfile)}) · ${if (cfg.idlePower) "Idle Save" else "Full Pool"}",
                "Build" to "v$verName ($verCode)"
            )
            Column {
                specs.forEachIndexed { idx, (key, value) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = key,
                            fontSize = 12.sp,
                            color = TextDim
                        )
                        Spacer(Modifier.width(12.dp))
                        Text(
                            text = value,
                            fontSize = 11.5.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Medium,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (idx < specs.lastIndex) {
                        HorizontalDivider(
                            color = BorderHairline.copy(alpha = 0.75f),
                            thickness = 1.dp
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SHARED UI PRIMITIVES
// ---------------------------------------------------------------------------

@Composable
private fun SectionCard(
    title: String,
    trailing: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(SurfaceCard)
            .border(1.dp, specularCardBorderBrush(), RoundedCornerShape(18.dp))
            .padding(15.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = title,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.1.sp,
                color = TextDim,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false)
            )
            if (trailing != null) {
                Spacer(Modifier.width(8.dp))
                trailing()
            }
        }
        content()
    }
}

@Composable
private fun BentoOptionTile(
    title: String,
    badge: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val bg by animateColorAsState(
        targetValue = if (selected) SignalEmerald.copy(alpha = 0.13f) else SurfaceRecessed,
        animationSpec = tween(200),
        label = "bentoBg"
    )
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .border(
                width = 1.dp,
                brush = if (selected) specularCardBorderBrush(highlightAccent = true) else specularCardBorderBrush(highlightAccent = false),
                shape = RoundedCornerShape(14.dp)
            )
            .tactileClickable(pressedScale = 0.965f, onClick = onClick)
            .padding(horizontal = 11.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(if (selected) SignalEmerald.copy(alpha = 0.22f) else SurfaceElevated)
                    .border(
                        1.dp,
                        if (selected) SignalEmerald.copy(alpha = 0.45f) else BorderHairline,
                        RoundedCornerShape(6.dp)
                    )
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            ) {
                Text(
                    text = badge,
                    fontSize = 8.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.6.sp,
                    color = if (selected) SignalEmeraldBright else TextDim,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Box(
                modifier = Modifier
                    .size(14.dp)
                    .clip(CircleShape)
                    .border(
                        width = 1.6.dp,
                        color = if (selected) SignalEmeraldBright else TextDim.copy(alpha = 0.55f),
                        shape = CircleShape
                    ),
                contentAlignment = Alignment.Center
            ) {
                if (selected) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(SignalEmeraldBright)
                    )
                }
            }
        }
        Text(
            text = title,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            color = if (selected) SignalEmeraldBright else TextPrimary,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = subtitle,
            fontSize = 10.sp,
            color = TextSecondary,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun SelectableOptionCard(
    title: String,
    description: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(13.dp))
            .background(if (selected) SignalEmerald.copy(alpha = 0.11f) else SurfaceRecessed)
            .border(
                width = 1.dp,
                color = if (selected) SignalEmerald.copy(alpha = 0.75f) else BorderHairline,
                shape = RoundedCornerShape(13.dp)
            )
            .tactileClickable(pressedScale = 0.98f, onClick = onClick)
            .padding(horizontal = 13.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(11.dp)
    ) {
        Box(
            modifier = Modifier
                .size(18.dp)
                .clip(CircleShape)
                .border(
                    width = 1.8.dp,
                    color = if (selected) SignalEmeraldBright else TextDim,
                    shape = CircleShape
                ),
            contentAlignment = Alignment.Center
        ) {
            if (selected) {
                Box(
                    modifier = Modifier
                        .size(9.dp)
                        .clip(CircleShape)
                        .background(SignalEmeraldBright)
                )
            }
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (selected) SignalEmeraldBright else TextPrimary
            )
            Text(
                text = description,
                fontSize = 11.sp,
                color = TextSecondary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun SelectableChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(11.dp))
            .background(if (selected) SignalEmerald.copy(alpha = 0.14f) else SurfaceRecessed)
            .border(
                width = 1.dp,
                color = if (selected) SignalEmerald else BorderHairline,
                shape = RoundedCornerShape(11.dp)
            )
            .tactileClickable(pressedScale = 0.96f, onClick = onClick)
            .padding(vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            color = if (selected) SignalEmeraldBright else TextSecondary,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 6.dp)
        )
    }
}

@Composable
private fun SegmentedChipWithSub(
    label: String,
    sublabel: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(11.dp))
            .background(if (selected) SignalEmerald.copy(alpha = 0.14f) else SurfaceRecessed)
            .border(
                width = 1.dp,
                color = if (selected) SignalEmerald else BorderHairline,
                shape = RoundedCornerShape(11.dp)
            )
            .tactileClickable(pressedScale = 0.96f, onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 9.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Text(
            text = label,
            fontSize = 11.5.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold,
            color = if (selected) SignalEmeraldBright else TextPrimary,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = sublabel,
            fontSize = 9.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            color = if (selected) SignalEmeraldBright.copy(alpha = 0.9f) else TextDim,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun SwitchSettingRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary
            )
            Text(
                text = subtitle,
                fontSize = 11.sp,
                color = TextDim
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = OnEmeraldDark,
                checkedTrackColor = SignalEmerald,
                checkedBorderColor = SignalEmerald,
                uncheckedThumbColor = TextSecondary,
                uncheckedTrackColor = SurfaceRecessed,
                uncheckedBorderColor = BorderHairline
            )
        )
    }
}

@Composable
private fun PrimaryActionButton(
    label: String,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        modifier = Modifier
            .fillMaxWidth()
            .height(48.dp),
        shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = SignalEmerald,
            contentColor = OnEmeraldDark
        )
    ) {
        Text(
            text = label,
            fontSize = 14.sp,
            fontWeight = FontWeight.Bold,
            color = OnEmeraldDark,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun AetherTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String = "",
    visualTransformation: VisualTransformation = VisualTransformation.None,
    trailingIcon: (@Composable () -> Unit)? = null
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, fontSize = 12.sp) },
        placeholder = if (placeholder.isNotEmpty()) {
            { Text(placeholder, fontSize = 12.5.sp, color = TextDim) }
        } else {
            null
        },
        textStyle = TextStyle(
            fontSize = 12.5.sp,
            fontFamily = FontFamily.Monospace,
            color = TextPrimary
        ),
        singleLine = true,
        visualTransformation = visualTransformation,
        trailingIcon = trailingIcon,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = SurfaceRecessed,
            unfocusedContainerColor = SurfaceRecessed,
            focusedBorderColor = SignalEmerald,
            unfocusedBorderColor = BorderHairline,
            focusedTextColor = TextPrimary,
            unfocusedTextColor = TextPrimary,
            focusedLabelColor = SignalEmeraldBright,
            unfocusedLabelColor = TextDim,
            cursorColor = SignalEmeraldBright,
            focusedPlaceholderColor = TextDim,
            unfocusedPlaceholderColor = TextDim
        )
    )
}

// ---------------------------------------------------------------------------
// CUSTOM CRISP VECTOR ICONS VIA COMPOSE CANVAS (1.8dp rounded strokes)
// ---------------------------------------------------------------------------

@Composable
private fun BrandMarkIcon(active: Boolean, modifier: Modifier = Modifier) {
    val strokeColor by animateColorAsState(
        targetValue = if (active) SignalEmeraldBright else TextPrimary,
        animationSpec = tween(350),
        label = "brandStroke"
    )
    val nodeColor by animateColorAsState(
        targetValue = if (active) SignalEmeraldBright else SignalEmerald,
        animationSpec = tween(350),
        label = "brandNode"
    )

    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val stroke = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)

        val shield = Path().apply {
            moveTo(w * 0.50f, h * 0.10f)
            lineTo(w * 0.86f, h * 0.24f)
            lineTo(w * 0.86f, h * 0.52f)
            cubicTo(w * 0.86f, h * 0.74f, w * 0.68f, h * 0.86f, w * 0.50f, h * 0.92f)
            cubicTo(w * 0.32f, h * 0.86f, w * 0.14f, h * 0.74f, w * 0.14f, h * 0.52f)
            lineTo(w * 0.14f, h * 0.24f)
            close()
        }
        drawPath(path = shield, color = strokeColor, style = stroke)

        val center = Offset(w * 0.50f, h * 0.50f)
        drawCircle(
            color = nodeColor.copy(alpha = 0.25f),
            radius = w * 0.17f,
            center = center
        )
        drawCircle(
            color = nodeColor,
            radius = w * 0.085f,
            center = center
        )
    }
}

@Composable
private fun TunnelTabIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val stroke = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        val shield = Path().apply {
            moveTo(w * 0.50f, h * 0.10f)
            lineTo(w * 0.84f, h * 0.23f)
            lineTo(w * 0.84f, h * 0.52f)
            cubicTo(w * 0.84f, h * 0.73f, w * 0.68f, h * 0.85f, w * 0.50f, h * 0.91f)
            cubicTo(w * 0.32f, h * 0.85f, w * 0.16f, h * 0.73f, w * 0.16f, h * 0.52f)
            lineTo(w * 0.16f, h * 0.23f)
            close()
        }
        drawPath(path = shield, color = color, style = stroke)
        drawLine(
            color = color,
            start = Offset(w * 0.50f, h * 0.36f),
            end = Offset(w * 0.50f, h * 0.64f),
            strokeWidth = 1.8.dp.toPx(),
            cap = StrokeCap.Round
        )
    }
}

@Composable
private fun MenuHubIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val knobR = w * 0.105f

        val rows = listOf(
            0.24f to 0.34f,
            0.50f to 0.68f,
            0.76f to 0.42f
        )
        rows.forEach { (yFrac, knobXFrac) ->
            val y = h * yFrac
            val kx = w * knobXFrac
            val leftEnd = (kx - knobR).coerceAtLeast(w * 0.12f)
            val rightStart = (kx + knobR).coerceAtMost(w * 0.88f)
            if (leftEnd > w * 0.12f) {
                drawLine(color = color, start = Offset(w * 0.12f, y), end = Offset(leftEnd, y), strokeWidth = sw, cap = StrokeCap.Round)
            }
            if (rightStart < w * 0.88f) {
                drawLine(color = color, start = Offset(rightStart, y), end = Offset(w * 0.88f, y), strokeWidth = sw, cap = StrokeCap.Round)
            }
            drawCircle(color = color, radius = knobR, center = Offset(kx, y), style = stroke)
        }
    }
}

@Composable
private fun RoutesTabIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)

        val n1 = Offset(w * 0.24f, h * 0.28f)
        val n2 = Offset(w * 0.24f, h * 0.74f)
        val n3 = Offset(w * 0.78f, h * 0.51f)
        val r = w * 0.115f

        drawLine(color = color, start = Offset(n1.x + r, n1.y + r * 0.35f), end = Offset(n3.x - r, n3.y - r * 0.35f), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(color = color, start = Offset(n2.x + r, n2.y - r * 0.35f), end = Offset(n3.x - r, n3.y + r * 0.35f), strokeWidth = sw, cap = StrokeCap.Round)
        drawCircle(color = color, radius = r, center = n1, style = stroke)
        drawCircle(color = color, radius = r, center = n2, style = stroke)
        drawCircle(color = color, radius = r, center = n3, style = stroke)
    }
}

@Composable
private fun ProtocolIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        // Stacked parallel stream layers
        val topLayer = Path().apply {
            moveTo(w * 0.50f, h * 0.14f)
            lineTo(w * 0.88f, h * 0.34f)
            lineTo(w * 0.50f, h * 0.54f)
            lineTo(w * 0.12f, h * 0.34f)
            close()
        }
        drawPath(path = topLayer, color = color, style = stroke)
        val midLayer = Path().apply {
            moveTo(w * 0.14f, h * 0.55f)
            lineTo(w * 0.50f, h * 0.74f)
            lineTo(w * 0.86f, h * 0.55f)
        }
        drawPath(path = midLayer, color = color, style = stroke)
        val botLayer = Path().apply {
            moveTo(w * 0.18f, h * 0.73f)
            lineTo(w * 0.50f, h * 0.90f)
            lineTo(w * 0.82f, h * 0.73f)
        }
        drawPath(path = botLayer, color = color, style = stroke)
    }
}

@Composable
private fun ShieldLockIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.20f, h * 0.44f),
            size = Size(w * 0.60f, h * 0.44f),
            cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
            style = stroke
        )
        drawArc(
            color = color,
            startAngle = 180f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = Offset(w * 0.31f, h * 0.16f),
            size = Size(w * 0.38f, h * 0.44f),
            style = stroke
        )
        drawLine(
            color = color,
            start = Offset(w * 0.31f, h * 0.38f),
            end = Offset(w * 0.31f, h * 0.44f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
        drawLine(
            color = color,
            start = Offset(w * 0.69f, h * 0.38f),
            end = Offset(w * 0.69f, h * 0.44f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
        drawCircle(
            color = color,
            radius = w * 0.06f,
            center = Offset(w * 0.50f, h * 0.66f)
        )
    }
}

@Composable
private fun DnsGlobeIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val r = size.minDimension * 0.38f
        val c = Offset(w * 0.50f, h * 0.50f)
        drawCircle(color = color, radius = r, center = c, style = stroke)
        drawOval(
            color = color,
            topLeft = Offset(c.x - r * 0.46f, c.y - r),
            size = Size(r * 0.92f, r * 2f),
            style = stroke
        )
        drawLine(
            color = color,
            start = Offset(c.x - r, c.y),
            end = Offset(c.x + r, c.y),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
    }
}

@Composable
private fun AppsGridIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val cell = w * 0.30f
        val cr = CornerRadius(2.2.dp.toPx(), 2.2.dp.toPx())
        drawRoundRect(color = color, topLeft = Offset(w * 0.14f, h * 0.14f), size = Size(cell, cell), cornerRadius = cr, style = stroke)
        drawRoundRect(color = color, topLeft = Offset(w * 0.56f, h * 0.14f), size = Size(cell, cell), cornerRadius = cr, style = stroke)
        drawRoundRect(color = color, topLeft = Offset(w * 0.14f, h * 0.56f), size = Size(cell, cell), cornerRadius = cr, style = stroke)
        drawRoundRect(color = color, topLeft = Offset(w * 0.56f, h * 0.56f), size = Size(cell, cell), cornerRadius = cr, style = stroke)
    }
}

@Composable
private fun KeyIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val headCenter = Offset(w * 0.31f, h * 0.50f)
        val headR = w * 0.17f
        drawCircle(color = color, radius = headR, center = headCenter, style = stroke)
        drawLine(
            color = color,
            start = Offset(headCenter.x + headR, h * 0.50f),
            end = Offset(w * 0.88f, h * 0.50f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
        drawLine(
            color = color,
            start = Offset(w * 0.72f, h * 0.50f),
            end = Offset(w * 0.72f, h * 0.67f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
        drawLine(
            color = color,
            start = Offset(w * 0.86f, h * 0.50f),
            end = Offset(w * 0.86f, h * 0.64f),
            strokeWidth = sw,
            cap = StrokeCap.Round
        )
    }
}

@Composable
private fun ChevronRightIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val path = Path().apply {
            moveTo(w * 0.36f, h * 0.20f)
            lineTo(w * 0.68f, h * 0.50f)
            lineTo(w * 0.36f, h * 0.80f)
        }
        drawPath(path = path, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
private fun ChevronLeftIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val path = Path().apply {
            moveTo(w * 0.66f, h * 0.20f)
            lineTo(w * 0.34f, h * 0.50f)
            lineTo(w * 0.66f, h * 0.80f)
        }
        drawPath(path = path, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
private fun CheckmarkIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 2.1.dp.toPx()
        val path = Path().apply {
            moveTo(w * 0.16f, h * 0.52f)
            lineTo(w * 0.42f, h * 0.78f)
            lineTo(w * 0.86f, h * 0.24f)
        }
        drawPath(path = path, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
private fun PulseIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val path = Path().apply {
            moveTo(w * 0.10f, h * 0.54f)
            lineTo(w * 0.30f, h * 0.54f)
            lineTo(w * 0.42f, h * 0.20f)
            lineTo(w * 0.58f, h * 0.82f)
            lineTo(w * 0.70f, h * 0.54f)
            lineTo(w * 0.90f, h * 0.54f)
        }
        drawPath(path = path, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
private fun SyncArrowsIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val inset = w * 0.18f
        drawArc(
            color = color,
            startAngle = -150f,
            sweepAngle = 140f,
            useCenter = false,
            topLeft = Offset(inset, inset),
            size = Size(w - inset * 2f, h - inset * 2f),
            style = stroke
        )
        drawArc(
            color = color,
            startAngle = 30f,
            sweepAngle = 140f,
            useCenter = false,
            topLeft = Offset(inset, inset),
            size = Size(w - inset * 2f, h - inset * 2f),
            style = stroke
        )
        val topHead = Path().apply {
            moveTo(w * 0.72f, h * 0.22f)
            lineTo(w * 0.84f, h * 0.36f)
            lineTo(w * 0.68f, h * 0.38f)
        }
        drawPath(path = topHead, color = color, style = stroke)
        val botHead = Path().apply {
            moveTo(w * 0.28f, h * 0.78f)
            lineTo(w * 0.16f, h * 0.64f)
            lineTo(w * 0.32f, h * 0.62f)
        }
        drawPath(path = botHead, color = color, style = stroke)
    }
}

@Composable
private fun ShareCopyIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.34f, h * 0.34f),
            size = Size(w * 0.52f, h * 0.54f),
            cornerRadius = CornerRadius(2.5.dp.toPx(), 2.5.dp.toPx()),
            style = stroke
        )
        val back = Path().apply {
            moveTo(w * 0.24f, h * 0.64f)
            lineTo(w * 0.18f, h * 0.64f)
            cubicTo(w * 0.14f, h * 0.64f, w * 0.14f, h * 0.60f, w * 0.14f, h * 0.56f)
            lineTo(w * 0.14f, h * 0.20f)
            cubicTo(w * 0.14f, h * 0.14f, w * 0.18f, h * 0.14f, w * 0.22f, h * 0.14f)
            lineTo(w * 0.58f, h * 0.14f)
            cubicTo(w * 0.64f, h * 0.14f, w * 0.64f, h * 0.18f, w * 0.64f, h * 0.24f)
        }
        drawPath(path = back, color = color, style = stroke)
    }
}

@Composable
private fun CloseCrossIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        drawLine(color = color, start = Offset(w * 0.22f, h * 0.22f), end = Offset(w * 0.78f, h * 0.78f), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(color = color, start = Offset(w * 0.78f, h * 0.22f), end = Offset(w * 0.22f, h * 0.78f), strokeWidth = sw, cap = StrokeCap.Round)
    }
}
