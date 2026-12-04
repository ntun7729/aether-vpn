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
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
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
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.sin

// Dynamic Obsidian / Pure AMOLED + Accent Theme System
private data class AetherPalette(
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
    val dialCoreBottom: Color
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
private val LocalAetherPalette = compositionLocalOf { DefaultAetherPalette }

private val BgCarbon: Color @Composable get() = LocalAetherPalette.current.bg
private val SurfaceCard: Color @Composable get() = LocalAetherPalette.current.card
private val SurfaceElevated: Color @Composable get() = LocalAetherPalette.current.elevated
private val SurfaceRecessed: Color @Composable get() = LocalAetherPalette.current.recessed
private val BorderHairline: Color @Composable get() = LocalAetherPalette.current.border
private val SignalEmerald: Color @Composable get() = LocalAetherPalette.current.accent
private val SignalEmeraldBright: Color @Composable get() = LocalAetherPalette.current.accentBright
private val OnEmeraldDark: Color @Composable get() = LocalAetherPalette.current.onAccent

private val TextPrimary = Color(0xFFFAFAFA)
private val TextSecondary = Color(0xFFA1A1AA)
private val TextDim = Color(0xFF71717A)
private val CoolSilver = Color(0xFFE4E4E7)
private val SignalAmber = Color(0xFFF59E0B)
private val SignalRose = Color(0xFFF43F5E)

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

    private val vpnPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService()
        }
    }

    private fun requestAndStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermLauncher.launch(prepareIntent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, AetherVpnService::class.java).apply {
            action = AetherVpnService.ACTION_START
        }
        startForegroundService(intent)
    }

    private fun reconnectVpnService() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermLauncher.launch(prepareIntent)
            return
        }
        val intent = Intent(this, AetherVpnService::class.java).apply {
            action = AetherVpnService.ACTION_RECONNECT
        }
        startForegroundService(intent)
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
            AetherApp(
                initial = ConfigStore.load(this),
                deepLinkUri = pendingDeepLinkUri.value,
                onDeepLinkHandled = { pendingDeepLinkUri.value = null },
                onSave = { ConfigStore.save(this, it) },
                onConnect = { cfg ->
                    ConfigStore.save(this, cfg)
                    requestAndStartVpn()
                },
                onReconnect = { cfg ->
                    ConfigStore.save(this, cfg)
                    reconnectVpnService()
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
    DNS_SHIELD("DNS & Shield"),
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
    val txBytes: Long = 0,
    val rxBytes: Long = 0,
    val failovers: Long = 0,
    val downMbps: Double = 0.0,
    val upMbps: Double = 0.0,
    val connectedSec: Long = 0,
    val activeTransport: String = "",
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

private fun fmtBytes(b: Long): String = when {
    b >= 1_000_000_000L -> String.format(Locale.US, "%.2f GB", b / 1e9)
    b >= 1_000_000L -> String.format(Locale.US, "%.2f MB", b / 1e6)
    b >= 1_000L -> String.format(Locale.US, "%.1f KB", b / 1e3)
    else -> "$b B"
}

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
    "phantom" -> "PHANTOM v5"
    "ws" -> "WebSocket"
    "media", "video", "stream" -> "Media"
    "range", "sse" -> "Range 206"
    "h3" -> "H3 QUIC"
    "quic", "quic_multi" -> "QUIC Multi"
    "xhttp" -> "XHTTP"
    "grpc" -> "gRPC"
    "h2" -> "HTTP/2"
    "rpc" -> "RPC Proto"
    "wsh2", "ws_h2" -> "WS-H2"
    "asset" -> "Asset WebP"
    "pulse" -> "Pulse"
    "doh" -> "DoH"
    "hybrid" -> "Hybrid"
    else -> "AUTO"
}

private fun mediaProfileLabel(profile: String): String = when (profile.lowercase(Locale.US)) {
    "google_video" -> "Google Video"
    "video_call" -> "Video Call"
    "live_stream" -> "Live HLS"
    else -> "CDN Video"
}

private fun stripedLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "smart" -> "Smart"
    "striped" -> "Striped"
    else -> "Pinned"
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

private fun paddingLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "stealth" -> "Stealth"
    "off" -> "Off"
    else -> "Balanced"
}

private fun protocolProfileLabel(profile: String): String = when (profile.lowercase(Locale.US)) {
    "phantom" -> "PHANTOM v5"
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

private fun morphModeLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "phantom" -> "PHANTOM Markov"
    "https" -> "HTTPS"
    "video" -> "Video"
    else -> "Off"
}

private fun quicLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "force_tcp" -> "Force TCP"
    "dns_only" -> "DNS Only"
    else -> "Full QUIC"
}

private fun windowProfileShort(profile: String): String = when (profile.lowercase(Locale.US)) {
    "balanced" -> "Balanced"
    "gaming" -> "Gaming"
    "auto" -> "Auto"
    else -> "Max Speed"
}

private fun windowProfileDetail(profile: String): String = when (profile.lowercase(Locale.US)) {
    "balanced" -> "32KB / 8MB"
    "gaming" -> "16KB / 1MB"
    "auto" -> "RTT Adaptive"
    else -> "60KB / 16MB"
}

private fun normalizedPath(path: String): String {
    val trimmed = path.trim().trimEnd('/')
    if (trimmed.isEmpty() || trimmed.equals("/health", ignoreCase = true)) return "/ws/sync"
    return if (trimmed.startsWith("/")) trimmed else "/$trimmed"
}

private fun inferProtocolProfile(c: AetherConfig): String = when {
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
        c.transport.equals("xhttp", ignoreCase = true) &&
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
        c.windowProfile.equals("max", ignoreCase = true) &&
        c.carriers == 4 -> "mux"
    else -> "custom"
}

private fun dnsLabel(preset: String): String = when (preset.lowercase(Locale.US)) {
    "adguard_doh" -> "AdGuard DoH"
    "cloudflare_doh" -> "CF DoH"
    "quad9_doh" -> "Quad9 DoH"
    "cloudflare" -> "Cloudflare"
    "google" -> "Google"
    "custom" -> "Custom"
    else -> "AdGuard"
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
        val rawPath = (uri.rawPath ?: "").trim().trimEnd('/')
        val basePath = if (rawPath.isNotEmpty() && !rawPath.equals("/health", ignoreCase = true)) {
            rawPath
        } else {
            normalizedPath(customPath)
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

private fun applySyncAuthHeaders(conn: HttpURLConnection, method: String, psk: String, body: ByteArray) {
    val ts = (System.currentTimeMillis() / 1000L).toString()
    val bodyHex = sha256HexLower(body)
    val msg = "aether-http-sync-v1:$method:$ts:$bodyHex"
    val sig = hmacSha256HexLower(psk.trim(), msg)
    conn.setRequestProperty("X-Sync-Ts", ts)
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

private fun buildAdminApiUrl(endpointUrl: String, psk: String, apiPath: String): String? {
    val cleanPsk = psk.trim()
    val raw = endpointUrl.trim()
    if (cleanPsk.isEmpty() || raw.isEmpty()) return null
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
        val encodedPsk = URLEncoder.encode(cleanPsk, "UTF-8").replace("+", "%20")
        "$scheme://$authority/$encodedPsk$apiPath"
    } catch (_: Exception) {
        null
    }
}

private fun appVersionInfo(context: android.content.Context): Pair<String, Long> = try {
    val pi = context.packageManager.getPackageInfo(context.packageName, 0)
    val name = pi.versionName ?: "10.0.0"
    val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
    name to code
} catch (_: Throwable) {
    "10.0.0" to 41L
}

private fun postConfigOverHttps(cfg: AetherConfig, includeFallback: Boolean = true): Long? {
    val candidates = syncCandidateUrls(cfg)
    if (candidates.isEmpty() || cfg.psk.isBlank()) return null
    val patchStr = cfg.toSyncPatchJson(includeFallback = includeFallback)
    val payload = patchStr.toByteArray(Charsets.UTF_8)

    // 0. Preferred Go core HTTPS sync (/cfg): honors per-node CF Clean IP, custom SNI, Host header, and CustomPath!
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

    // 1. Stealth PSK-HMAC client sync route (/cfg) — works both direct and behind Cloudflare Edge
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

    // 2. Fallback to legacy admin API route (older servers where ADMIN_KEY == AETHER_PSK)
    for (ep in candidates) {
        val urlStr = buildAdminApiUrl(ep, cfg.psk, "/api/config") ?: continue
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 5000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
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

    // 0. Preferred Go core HTTPS pull (/cfg): honors per-node CF Clean IP, custom SNI, Host header, and CustomPath!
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

    // 1. Stealth PSK-HMAC client sync route (/cfg) — works both direct and behind Cloudflare Edge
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

    // 2. Fallback to legacy admin API route (older servers where ADMIN_KEY == AETHER_PSK)
    for (ep in candidates) {
        val urlStr = buildAdminApiUrl(ep, cfg.psk, "/api/sync") ?: continue
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("Accept", "application/json")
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
    onDeepLinkHandled: () -> Unit,
    onSave: (AetherConfig) -> Unit,
    onConnect: (AetherConfig) -> Unit,
    onReconnect: (AetherConfig) -> Unit,
    onDisconnect: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var tab by remember { mutableIntStateOf(0) } // 0 = Tunnel, 1 = Menu
    var menuSubPage by remember { mutableStateOf<MenuRoute?>(null) }

    var cfg by remember { mutableStateOf(initial) }
    val latestCfg by rememberUpdatedState(cfg)

    var telemetry by remember { mutableStateOf(LiveTelemetry()) }
    var downHistory by remember { mutableStateOf(List(30) { 0f }) }
    var upHistory by remember { mutableStateOf(List(30) { 0f }) }
    var peakMbps by remember { mutableDoubleStateOf(0.0) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var syncJob by remember { mutableStateOf<Job?>(null) }
    var pendingReconnect by remember { mutableStateOf(false) }
    var dnsPullGen by remember { mutableIntStateOf(0) }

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
                    // When reconnecting (tearing down the tunnel right away) OR when offline, confirm via HTTPS /cfg
                    // so serverUpdatedAt is authoritative and FrameConfigSync can never be dropped in flight!
                    if (shouldReconnect || !pushed) {
                        val ts = postConfigOverHttps(stamped, includeFallback = includeFallback)
                        if (ts != null) {
                            serverUpdatedAt = ts
                            true
                        } else {
                            if (pushed && shouldReconnect) {
                                delay(260L)
                            }
                            pushed
                        }
                    } else {
                        true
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

            Toast.makeText(
                context,
                if (synced) "Saved & synced with Railway" else "Saved locally",
                Toast.LENGTH_SHORT
            ).show()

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

    // System back inside Menu sub-screens returns to Menu Hub; from Menu Hub returns to Tunnel tab
    BackHandler(enabled = tab == 1) {
        if (menuSubPage != null) {
            menuSubPage = null
        } else {
            tab = 0
        }
    }

    // 1-second telemetry & live bidirectional server sync loop (paused automatically in background)
    val lifecycleOwner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    LaunchedEffect(lifecycleOwner) {
        var prevTx = 0L
        var prevRx = 0L
        var prevElapsedMs = 0L
        var startElapsedMs = 0L
        var smoothDown = 0.0
        var smoothUp = 0.0
        var lastSyncSeq = 0L
        var lastReloadGen = AetherVpnService.configReloadGen

        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
            val curReloadGen = AetherVpnService.configReloadGen
            if (curReloadGen != lastReloadGen) {
                lastReloadGen = curReloadGen
                val reloaded = ConfigStore.load(context)
                val cur = latestCfg
                if (reloaded.primaryUrl != cur.primaryUrl || reloaded.fallbackUrl != cur.fallbackUrl) {
                    cfg = cur.copy(primaryUrl = reloaded.primaryUrl, fallbackUrl = reloaded.fallbackUrl)
                }
            }
            val isConnectingNow = AetherVpnService.isConnecting
            val isRun = withContext(Dispatchers.IO) {
                try {
                    Aethermobile.isRunning()
                } catch (_: Throwable) {
                    false
                }
            }
            errorText = AetherVpnService.lastError

            if (isRun) {
                val nowMs = SystemClock.elapsedRealtime()
                val svcStart = AetherVpnService.connectedSinceElapsedMs
                if (svcStart > 0L) {
                    startElapsedMs = svcStart
                } else if (startElapsedMs == 0L) {
                    startElapsedMs = nowMs
                }

                try {
                    val statsRaw = withContext(Dispatchers.IO) {
                        Aethermobile.getStatsJSON()
                    }
                    val j = JSONObject(statsRaw)
                    val tx = j.optLong("tx_bytes")
                    val rx = j.optLong("rx_bytes")

                    val dtSec = if (prevElapsedMs > 0L) (nowMs - prevElapsedMs) / 1000.0 else 0.0
                    if (prevElapsedMs > 0L && dtSec in 0.4..2.5) {
                        val rawDownMbps = ((rx - prevRx).coerceAtLeast(0L) * 8.0) / (dtSec * 1_000_000.0)
                        val rawUpMbps = ((tx - prevTx).coerceAtLeast(0L) * 8.0) / (dtSec * 1_000_000.0)
                        smoothDown = 0.65 * rawDownMbps + 0.35 * smoothDown
                        smoothUp = 0.65 * rawUpMbps + 0.35 * smoothUp
                    } else if (prevElapsedMs > 0L && dtSec > 2.5) {
                        // Discard background-resume spike bursts when dtSec > 2.5s
                        smoothDown *= 0.35
                        smoothUp *= 0.35
                    }
                    prevTx = tx
                    prevRx = rx
                    prevElapsedMs = nowMs

                    val samplePeak = max(smoothDown, smoothUp)
                    if (samplePeak > peakMbps) peakMbps = samplePeak

                    downHistory = downHistory.drop(1) + smoothDown.toFloat()
                    upHistory = upHistory.drop(1) + smoothUp.toFloat()

                    val parsedCarriers = try {
                        val cArr = j.optJSONArray("carriers")
                        if (cArr != null) {
                            List(cArr.length()) { ci ->
                                val co = cArr.getJSONObject(ci)
                                HomeCarrierPulse(
                                    id = co.optLong("id"),
                                    transport = co.optString("transport", "ws"),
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
                        endpoint = j.optString("endpoint", "connected"),
                        carriers = j.optInt("active_carriers"),
                        streams = j.optInt("active_streams"),
                        rttMs = j.optLong("rtt_ms"),
                        txBytes = tx,
                        rxBytes = rx,
                        failovers = j.optLong("failovers"),
                        downMbps = smoothDown,
                        upMbps = smoothUp,
                        connectedSec = ((nowMs - startElapsedMs) / 1000L).coerceAtLeast(0L),
                        activeTransport = j.optString("active_transport", ""),
                        pqActive = j.optBoolean("pq_active", false),
                        pqLevel = j.optString("pq_level", ""),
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

                // Auto-apply live config updates pushed from Railway over the encrypted tunnel
                val seq = withContext(Dispatchers.IO) {
                    try {
                        Aethermobile.getSyncedConfigSeq()
                    } catch (_: Throwable) {
                        0L
                    }
                }
                if (seq > lastSyncSeq) {
                    lastSyncSeq = seq
                    val current = latestCfg
                    if (current.autoSync) {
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
                                Toast.makeText(context, "Synced settings from Railway", Toast.LENGTH_SHORT).show()
                                if (needsReconnect) {
                                    reconnectTunnel(merged)
                                }
                            } else if (merged.configUpdatedAt != current.configUpdatedAt) {
                                cfg = merged
                                onSave(merged)
                            }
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

            delay(if (isConnectingNow && !isRun) 250L else 1000L)
            }
        }
    }

    val dynPrimary = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && cfg.accentTheme.equals("dynamic", ignoreCase = true)) {
        dynamicDarkColorScheme(context).primary
    } else null
    val dynSecondary = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && cfg.accentTheme.equals("dynamic", ignoreCase = true)) {
        dynamicDarkColorScheme(context).tertiary
    } else null
    val targetPalette = remember(cfg.accentTheme, cfg.amoledBlack, dynPrimary, dynSecondary) {
        buildAetherPalette(cfg.accentTheme, cfg.amoledBlack, dynPrimary, dynSecondary)
    }
    val gyroTilt by rememberGyroParallax(enabled = !cfg.reducedMotion && tab == 0)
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

    var floatingSave by remember { mutableStateOf<FloatingSaveState?>(null) }
    var hubPulling by remember { mutableStateOf(false) }
    LaunchedEffect(tab, menuSubPage) {
        floatingSave = null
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
                        tilt = gyroTilt,
                        reducedMotion = cfg.reducedMotion,
                        isHomeTab = tab == 0
                    )
                    Canvas(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(380.dp)
                            .align(Alignment.TopCenter)
                    ) {
                        if (tab == 0) {
                            val step = 22.dp.toPx()
                            val cx = size.width * 0.5f + gyroTilt.x * 14.dp.toPx()
                            val cy = size.height * 0.44f + gyroTilt.y * 10.dp.toPx()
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
                        TopBrandBar(running = telemetry.running, connecting = telemetry.connecting)

                        // Pinned Back Bar for Menu Sub-Screens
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
                                    Column(
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .verticalScroll(rememberScrollState())
                                            .padding(horizontal = 20.dp)
                                    ) {
                                        Spacer(Modifier.height(2.dp))
                                        TunnelTab(
                                            cfg = cfg,
                                            telemetry = telemetry,
                                            downHistory = downHistory,
                                            upHistory = upHistory,
                                            peakMbps = peakMbps,
                                            gyroTilt = gyroTilt,
                                            shockwaveTrigger = shockwaveTrigger,
                                            errorText = errorText,
                                            onDismissError = {
                                                AetherVpnService.lastError = null
                                                errorText = null
                                            },
                                            onSwitchHeroStyle = { style ->
                                                val updated = cfg.copy(heroStyle = style)
                                                cfg = updated
                                                onSave(updated)
                                            },
                                            onCycleNode = { delta ->
                                                val nodes = cfg.savedNodes
                                                if (nodes.size >= 2) {
                                                    val curIdx = nodes.indexOfFirst { it.url.trim().equals(cfg.primaryUrl.trim(), ignoreCase = true) }.coerceAtLeast(0)
                                                    val nextIdx = (curIdx + delta + nodes.size) % nodes.size
                                                    val nextNode = nodes[nextIdx]
                                                    val updated = cfg.copy(
                                                        primaryUrl = nextNode.url,
                                                        fallbackUrl = if (cfg.primaryUrl.isNotBlank() && !cfg.primaryUrl.equals(nextNode.url, ignoreCase = true)) cfg.primaryUrl else cfg.fallbackUrl
                                                    )
                                                    cfg = updated
                                                    onSave(updated)
                                                    Toast.makeText(context, "Switched node → ${nextNode.name}", Toast.LENGTH_SHORT).show()
                                                    if (telemetry.running) {
                                                        reconnectTunnel(updated)
                                                    }
                                                }
                                            },
                                            onQuickRaceFastest = { onDone ->
                                                val nodes = cfg.savedNodes
                                                if (nodes.size < 2) {
                                                    Toast.makeText(context, "Add 2+ saved nodes to race", Toast.LENGTH_SHORT).show()
                                                    onDone()
                                                } else {
                                                    scope.launch {
                                                        val bestPair = withContext(Dispatchers.IO) {
                                                            val req = JSONArray()
                                                            nodes.forEach { n ->
                                                                val useIp = if (!n.url.contains("railway.app", true) && !n.url.contains("onrender.com", true)) {
                                                                    n.cfCleanIp.ifBlank { cfg.cfCleanIp }.trim()
                                                                } else ""
                                                                req.put(JSONObject().apply {
                                                                    put("name", n.name)
                                                                    put("url", n.url)
                                                                    if (useIp.isNotBlank()) put("resolve_ip", useIp)
                                                                    val sni = n.sniHost.ifBlank { cfg.sniHost }
                                                                    if (sni.isNotBlank()) put("sni_host", sni)
                                                                })
                                                            }
                                                            val raw = try { Aethermobile.probeEndpoints(req.toString()) } catch (_: Throwable) { "[]" }
                                                            var bestNode: ServerNode? = null
                                                            var bestMs = Long.MAX_VALUE
                                                            try {
                                                                val arr = JSONArray(raw)
                                                                for (i in 0 until arr.length()) {
                                                                    val o = arr.optJSONObject(i) ?: continue
                                                                    val idx = o.optInt("index", i)
                                                                    val ms = o.optLong("rtt_ms", -1L)
                                                                    if (o.optBoolean("ok", false) && ms >= 0L && ms < bestMs && idx in nodes.indices) {
                                                                        bestMs = ms
                                                                        bestNode = nodes[idx]
                                                                    }
                                                                }
                                                            } catch (_: Throwable) {}
                                                            bestNode?.let { it to bestMs }
                                                        }
                                                        if (bestPair != null) {
                                                            val (best, ms) = bestPair
                                                            val changed = !best.url.trim().equals(cfg.primaryUrl.trim(), ignoreCase = true)
                                                            val updated = if (changed) cfg.copy(primaryUrl = best.url, fallbackUrl = cfg.primaryUrl) else cfg
                                                            cfg = updated
                                                            onSave(updated)
                                                            Toast.makeText(context, "Fastest: ${best.name} (${ms}ms)", Toast.LENGTH_SHORT).show()
                                                            if (changed && telemetry.running) reconnectTunnel(updated)
                                                        } else {
                                                            Toast.makeText(context, "No reachable nodes during race", Toast.LENGTH_SHORT).show()
                                                        }
                                                        onDone()
                                                    }
                                                }
                                            },
                                            onOpenDiagnostics = {
                                                tab = 1
                                                menuSubPage = MenuRoute.DIAGNOSTICS
                                            },
                                            onToggle = {
                                                if (telemetry.running || telemetry.connecting) {
                                                    onDisconnect()
                                                } else if (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank()) {
                                                    Toast.makeText(context, "Add a server node or import aether:// first", Toast.LENGTH_SHORT).show()
                                                    tab = 1
                                                    menuSubPage = MenuRoute.ROUTES
                                                } else {
                                                    onConnect(cfg)
                                                }
                                            }
                                        )
                                        Spacer(Modifier.height(104.dp))
                                        Spacer(Modifier.navigationBarsPadding())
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
                                            MenuRoute.ROUTES -> RoutesSubScreen(
                                                cfg = cfg,
                                                pullGen = dnsPullGen,
                                                onImport = {
                                                    val cm = context.getSystemService(ClipboardManager::class.java)
                                                    val primary = cm?.primaryClip
                                                    val clip = if (primary != null && primary.itemCount > 0) {
                                                        primary.getItemAt(0)?.text?.toString() ?: ""
                                                    } else ""
                                                    val imported = AetherConfig.fromShareUri(clip, cfg)
                                                    if (imported != null) {
                                                        val needsReconnect = imported.toCoreJson() != cfg.toCoreJson()
                                                        syncToRailway(imported, reconnectIfNeeded = needsReconnect)
                                                    } else {
                                                        Toast.makeText(context, "Copy an aether:// link first", Toast.LENGTH_SHORT).show()
                                                    }
                                                },
                                                onCopy = {
                                                    val uri = cfg.toShareUri()
                                                    val cm = context.getSystemService(ClipboardManager::class.java)
                                                    cm?.setPrimaryClip(ClipData.newPlainText("AetherVPN", uri))
                                                    Toast.makeText(context, "Copied aether:// share link", Toast.LENGTH_SHORT).show()
                                                },
                                                onSwap = { swapped ->
                                                    syncToRailway(swapped, reconnectIfNeeded = true, includeFallback = false)
                                                },
                                                onSaveAndSync = { updated ->
                                                    val reconnect = updated.toCoreJson() != cfg.toCoreJson()
                                                    syncToRailway(updated, reconnectIfNeeded = reconnect)
                                                },
                                                onFloatingSave = { floatingSave = it }
                                            )

                                            MenuRoute.PROTOCOL -> ProtocolSubScreen(
                                                cfg = cfg,
                                                pullGen = dnsPullGen,
                                                onApplyAndSync = { updated ->
                                                    val reconnect = updated.transport != cfg.transport ||
                                                        updated.mediaProfile != cfg.mediaProfile ||
                                                        updated.carriers != cfg.carriers ||
                                                        updated.cipher != cfg.cipher ||
                                                        updated.fingerprint != cfg.fingerprint ||
                                                        updated.fragmentMode != cfg.fragmentMode ||
                                                        updated.customPath != cfg.customPath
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
                                                        updated.alpnMode != cfg.alpnMode ||
                                                        updated.customPath != cfg.customPath ||
                                                        updated.sniHost != cfg.sniHost ||
                                                        updated.hostHeader != cfg.hostHeader ||
                                                        updated.rotatePaths != cfg.rotatePaths
                                                    syncToRailway(updated, reconnectIfNeeded = reconnect)
                                                },
                                                onFloatingSave = { floatingSave = it }
                                            )

                                            MenuRoute.DNS_SHIELD -> DnsShieldSubScreen(
                                                cfg = cfg,
                                                pullGen = dnsPullGen,
                                                onSyncToRailway = { updated ->
                                                    val fakeChanged = updated.fakeIp != cfg.fakeIp
                                                    if (fakeChanged && telemetry.running) {
                                                        scope.launch(Dispatchers.IO) {
                                                            try { Aethermobile.setFakeIP(updated.fakeIp) } catch (_: Throwable) {}
                                                        }
                                                    }
                                                    syncToRailway(updated, reconnectIfNeeded = false)
                                                },
                                                onPullFromRailway = { onDone ->
                                                    pullFromServer(onDone)
                                                },
                                                onFloatingSave = { floatingSave = it }
                                            )

                                            MenuRoute.ACCESS_KEY -> AccessKeySubScreen(
                                                cfg = cfg,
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
                                                onSelectTransport = { tr ->
                                                    val next = cfg.copy(transport = tr)
                                                    val updated = next.copy(protocolProfile = inferProtocolProfile(next))
                                                    syncToRailway(updated, reconnectIfNeeded = true)
                                                    Toast.makeText(context, "Switched transport to ${transportLabel(tr)}", Toast.LENGTH_SHORT).show()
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

                    // U14: Floating Liquid-Glass Pill Bottom Dock with Morphing Capsule & Live Status Dot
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
                            homeIcon = { col -> TunnelTabIcon(color = col, modifier = Modifier.size(18.dp)) },
                            menuIcon = { col -> MenuHubIcon(color = col, modifier = Modifier.size(18.dp)) }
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
private fun TopBrandBar(running: Boolean, connecting: Boolean = false) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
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
                color = TextPrimary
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
                    color = SignalEmeraldBright
                )
            }
        }
        StatusBadge(running = running, connecting = connecting)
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
private fun StatusBadge(running: Boolean, connecting: Boolean = false) {
    val infinite = rememberInfiniteTransition(label = "badgePulse")
    val dotAlpha by infinite.animateFloat(
        initialValue = 1f,
        targetValue = 0.35f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "dotAlpha"
    )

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
                .clip(CircleShape)
                .background(
                    when {
                        running -> SignalEmeraldBright.copy(alpha = dotAlpha)
                        connecting -> SignalAmber.copy(alpha = dotAlpha)
                        else -> TextDim
                    }
                )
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
            color = labelColor
        )
    }
}

@Composable
private fun FloatingNavDock(
    selectedTab: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val tabs = listOf("Tunnel", "Menu")
    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(28.dp))
            .background(
                Brush.verticalGradient(
                    listOf(SurfaceElevated.copy(alpha = 0.94f), SurfaceCard.copy(alpha = 0.97f))
                )
            )
            .border(1.dp, specularCardBorderBrush(), RoundedCornerShape(28.dp))
            .padding(6.dp)
    ) {
        val gap = 6.dp
        val pillWidth = ((maxWidth - gap) / 2f).coerceAtLeast(1.dp)
        val indicatorOffset by animateDpAsState(
            targetValue = if (selectedTab == 0) 0.dp else pillWidth + gap,
            animationSpec = spring(
                dampingRatio = 0.74f,
                stiffness = 440f
            ),
            label = "dockSlide"
        )

        // Spring-animated sliding frosted highlight pill
        Box(
            modifier = Modifier
                .offset(x = indicatorOffset)
                .width(pillWidth)
                .height(44.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(SignalEmerald.copy(alpha = 0.22f), SignalEmerald.copy(alpha = 0.11f))
                    )
                )
                .border(
                    width = 1.dp,
                    brush = Brush.verticalGradient(
                        listOf(SignalEmeraldBright.copy(alpha = 0.50f), SignalEmerald.copy(alpha = 0.22f))
                    ),
                    shape = RoundedCornerShape(22.dp)
                )
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(gap),
            verticalAlignment = Alignment.CenterVertically
        ) {
            tabs.forEachIndexed { idx, label ->
                val selected = selectedTab == idx
                val contentColor by animateColorAsState(
                    targetValue = if (selected) SignalEmeraldBright else TextDim,
                    animationSpec = tween(220),
                    label = "pillContent$idx"
                )

                Row(
                    modifier = Modifier
                        .weight(1f)
                        .height(44.dp)
                        .clip(RoundedCornerShape(22.dp))
                        .tactileClickable(pressedScale = 0.96f) { onSelect(idx) },
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    when (idx) {
                        0 -> TunnelTabIcon(color = contentColor, modifier = Modifier.size(18.dp))
                        else -> MenuHubIcon(color = contentColor, modifier = Modifier.size(18.dp))
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = label,
                        fontSize = 13.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                        color = contentColor,
                        maxLines = 1
                    )
                }
            }
        }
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
    gyroTilt: GyroTilt,
    shockwaveTrigger: Int,
    errorText: String?,
    onDismissError: () -> Unit,
    onSwitchHeroStyle: (String) -> Unit,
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
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Hero Mode Switcher (Quantum Dial | 3D Globe) + 1-Tap Fastest Race Radar (U1 + U9)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(SurfaceCard.copy(alpha = 0.85f))
                    .border(1.dp, BorderHairline, RoundedCornerShape(999.dp))
                    .padding(3.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                listOf("dial" to "QUANTUM DIAL", "globe" to "3D GLOBE").forEach { (key, label) ->
                    val sel = cfg.heroStyle.equals(key, ignoreCase = true)
                    Text(
                        text = label,
                        fontSize = 8.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.6.sp,
                        color = if (sel) OnEmeraldDark else TextSecondary,
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(if (sel) SignalEmeraldBright else Color.Transparent)
                            .clickable { onSwitchHeroStyle(key) }
                            .padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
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
                    color = SignalEmeraldBright
                )
            }
        }

        // U1 + U2 + U3 + U8: Gyroscope-Tilted 3D Hero Stage (Orbital Quantum Dial OR Interactive 3D Globe + Shockwave)
        Box(
            modifier = Modifier
                .size(248.dp)
                .tilt3D(gyroTilt, maxDegrees = if (cfg.reducedMotion) 0f else 6f),
            contentAlignment = Alignment.Center
        ) {
            ConnectShockwaveOverlay(
                triggerKey = shockwaveTrigger,
                accent = palette.accent,
                accentBright = palette.accentBright,
                reducedMotion = cfg.reducedMotion
            )
            AnimatedContent(
                targetState = cfg.heroStyle.equals("globe", ignoreCase = true),
                transitionSpec = { fadeIn(tween(280)) togetherWith fadeOut(tween(220)) },
                label = "heroModeSwitch"
            ) { isGlobe ->
                if (isGlobe) {
                    HolographicGlobe3D(
                        running = telemetry.running,
                        connecting = telemetry.connecting,
                        endpointLabel = if (telemetry.running) telemetry.endpoint else cfg.primaryUrl,
                        throughputMbps = telemetry.downMbps + telemetry.upMbps,
                        accent = palette.accent,
                        accentBright = palette.accentBright,
                        reducedMotion = cfg.reducedMotion,
                        onTapToggle = onToggle
                    )
                } else {
                    Box(modifier = Modifier.size(244.dp), contentAlignment = Alignment.Center) {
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
                            onToggle = onToggle
                        )
                    }
                }
            }
        }

        // Status Headline + U9 Swipe-to-Switch Active Node Telemetry Pill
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
                color = titleColor
            )
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(SurfaceCard.copy(alpha = 0.88f))
                    .border(1.dp, if (telemetry.running) SignalEmerald.copy(alpha = 0.35f) else BorderHairline, RoundedCornerShape(999.dp))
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
                    .padding(horizontal = 12.dp, vertical = 5.dp),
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
                        telemetry.connecting -> "Dialing ${transportLabel(cfg.transport)} (${telemetry.carriers}/${cfg.carriers} carriers) · tap to cancel"
                        else -> "${extractHost(cfg.primaryUrl).ifBlank { "No node" }} · ${shortCipherName(cfg.cipher)} · ${transportLabel(cfg.transport)}$swipeHint"
                    },
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    color = if (telemetry.running) TextSecondary else TextDim,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            // Live Cryptographic & Speed Engine Telemetry Badges (ML-KEM-1024/768, Transcript-v4, ECH, FakeIP)
            if (telemetry.running) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val pqBadge = when {
                        telemetry.pqLevel.contains("1024", ignoreCase = true) -> "ML-KEM-1024 ✓"
                        telemetry.pqActive -> "ML-KEM-768 ✓"
                        else -> "X25519"
                    }
                    val badges = buildList {
                        add(pqBadge)
                        if (telemetry.transcriptBound) add("HKDF-v4")
                        if (telemetry.echAccepted) add("ECH ✓")
                        if (telemetry.fakeIpActive) add("FakeIP (${telemetry.fakeIpEntries})")
                        if (telemetry.rttMs > 0) add("${telemetry.rttMs}ms")
                    }
                    badges.forEach { badge ->
                        Text(
                            text = badge,
                            fontSize = 8.5.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = SignalEmeraldBright,
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .background(SignalEmerald.copy(alpha = 0.13f))
                                .border(1.dp, SignalEmerald.copy(alpha = 0.35f), RoundedCornerShape(999.dp))
                                .padding(horizontal = 7.dp, vertical = 3.dp)
                        )
                    }
                }
            }

            // Animated Linking Shimmer Progress Bar
            AnimatedVisibility(
                visible = telemetry.connecting && !telemetry.running,
                enter = fadeIn(tween(180)),
                exit = fadeOut(tween(150))
            ) {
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
                    .padding(horizontal = 12.dp, vertical = 10.dp),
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
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                    modifier = Modifier.weight(1f)
                )
                CloseCrossIcon(
                    color = Color(0xFFFDA4AF),
                    modifier = Modifier.size(14.dp)
                )
            }
        }

        // U10: Interactive Dual-Stream Scrubbing Throughput Chart with Odometer Digits & Peak Markers
        InteractiveThroughputChart(
            running = telemetry.running,
            downHistory = downHistory,
            upHistory = upHistory,
            liveDownMbps = telemetry.downMbps,
            liveUpMbps = telemetry.upMbps,
            cardColor = palette.card,
            recessedColor = palette.recessed,
            borderColor = palette.border,
            accent = palette.accent,
            accentBright = palette.accentBright,
            textPrimary = TextPrimary,
            textDim = TextDim,
            tilt = gyroTilt,
            reducedMotion = cfg.reducedMotion
        )

        // U11: Real-Time Per-Carrier Live Health Equalizer Strip (Tap to open Diagnostics)
        CarrierHealthStrip(
            running = telemetry.running,
            carriers = telemetry.carrierList,
            fallbackCount = if (telemetry.running) telemetry.carriers else cfg.carriers,
            cardColor = palette.card,
            recessedColor = palette.recessed,
            borderColor = palette.border,
            accent = palette.accent,
            accentBright = palette.accentBright,
            textPrimary = TextPrimary,
            textDim = TextDim,
            reducedMotion = cfg.reducedMotion,
            onClickOpenDiag = onOpenDiagnostics
        )

        // PHANTOM v5 Live Protocol Telemetry Strip (shown when active session negotiated v5)
        if (telemetry.running && telemetry.protocolVersion >= 5) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(palette.card)
                    .border(1.dp, palette.accent.copy(alpha = 0.28f), RoundedCornerShape(14.dp))
                    .padding(horizontal = 12.dp, vertical = 9.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "PHANTOM v${telemetry.protocolVersion}",
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                        color = palette.accentBright
                    )
                    if (telemetry.zeroRttUsed) {
                        Text(
                            text = "0-RTT",
                            fontSize = 9.5.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace,
                            color = SignalEmeraldBright
                        )
                    }
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "R#${telemetry.ratchetEpoch}",
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TextSecondary
                    )
                    Text(
                        text = "FEC ${telemetry.fecRecovered}",
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = if (telemetry.fecRecovered > 0) SignalEmeraldBright else TextDim
                    )
                    Text(
                        text = "SACK ${telemetry.sackRetransmits}",
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = if (telemetry.sackRetransmits > 0) SignalAmber else TextDim
                    )
                }
            }
        }

        // U6: Quantum Shield & Encryption Flow Pipeline Visualizer
        val pqShort = when {
            telemetry.pqLevel.contains("1024", true) || cfg.pqLevel.equals("1024", true) -> "KEM-1024"
            cfg.pqEnabled -> "KEM-768"
            else -> "X25519"
        }
        QuantumPipelineCard(
            running = telemetry.running,
            pqLabel = pqShort,
            echActive = telemetry.echAccepted || cfg.echEnabled,
            recordSplit = cfg.recordSplit || cfg.fragmentMode.equals("record", true),
            wireMask = cfg.wireMask,
            cipherShort = shortCipherName(cfg.cipher).take(8),
            activeCarriers = if (telemetry.running) telemetry.carriers else cfg.carriers,
            exitLabel = extractHost(if (telemetry.running) telemetry.endpoint else cfg.primaryUrl).ifBlank { "EXIT" },
            cardColor = palette.card,
            recessedColor = palette.recessed,
            borderColor = palette.border,
            accent = palette.accent,
            accentBright = palette.accentBright,
            textPrimary = TextPrimary,
            textDim = TextDim,
            tilt = gyroTilt,
            reducedMotion = cfg.reducedMotion
        )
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
                colors = listOf(Color.Transparent, SignalAmber, Color(0xFFFDE68A), SignalAmber, Color.Transparent),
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
    val animateDial = running || connecting
    val sweepAngle: Float
    val counterSweep: Float
    val radarProgress: Float
    if (animateDial) {
        val infinite = rememberInfiniteTransition(label = "dialAnim")
        sweepAngle = infinite.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 2800, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "sweepAngle"
        ).value
        counterSweep = infinite.animateFloat(
            initialValue = 360f,
            targetValue = 0f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 4800, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "counterSweep"
        ).value
        radarProgress = infinite.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 2400, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "radarProgress"
        ).value
    } else {
        sweepAngle = 0f
        counterSweep = 0f
        radarProgress = 0f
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
                val baseR = size.minDimension * 0.34f
                val maxR = size.minDimension * 0.498f
                val waveR = baseR + (maxR - baseR) * radarProgress
                val pulseColor = if (running) palette.accent else SignalAmber
                drawCircle(
                    color = pulseColor.copy(alpha = (1f - radarProgress) * 0.28f),
                    radius = waveR,
                    center = center,
                    style = Stroke(width = 1.6.dp.toPx())
                )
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
                    connecting -> if (isMajor) SignalAmber.copy(alpha = 0.80f) else SignalAmber.copy(alpha = 0.30f)
                    else -> if (isMajor) TextDim.copy(alpha = 0.72f) else palette.border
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
                    connecting -> SignalAmber.copy(alpha = 0.18f)
                    else -> palette.border.copy(alpha = 0.75f)
                },
                radius = sweepRadius,
                center = center,
                style = Stroke(width = 2.dp.toPx())
            )

            if (running || connecting) {
                val arcTopLeft = Offset(center.x - sweepRadius, center.y - sweepRadius)
                val arcSize = Size(sweepRadius * 2f, sweepRadius * 2f)
                val tailColor = if (running) palette.accent.copy(alpha = 0.36f) else SignalAmber.copy(alpha = 0.36f)
                val headColor = if (running) palette.accentBright else SignalAmber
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

@Composable
private fun ThroughputSparklineCard(
    telemetry: LiveTelemetry,
    downSamples: List<Float>,
    upSamples: List<Float>,
    peakMbps: Double
) {
    val palette = LocalAetherPalette.current
    val rttColor = when {
        !telemetry.running || telemetry.rttMs <= 0 -> TextPrimary
        telemetry.rttMs <= 120L -> SignalEmeraldBright
        telemetry.rttMs <= 280L -> SignalAmber
        else -> SignalRose
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(SurfaceCard)
            .border(1.dp, specularCardBorderBrush(highlightAccent = telemetry.running), RoundedCornerShape(18.dp))
    ) {
        // Header Row: Live ↓ Down & ↑ Up Mbps + RTT & Peak mono pills
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 15.dp, end = 15.dp, top = 12.dp, bottom = 6.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Top
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = "LIVE THROUGHPUT",
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.sp,
                    color = TextDim
                )
                Row(
                    verticalAlignment = Alignment.Bottom,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.Bottom) {
                        Text(
                            text = "↓",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (telemetry.running) SignalEmeraldBright else TextDim,
                            modifier = Modifier.padding(bottom = 2.dp, end = 2.dp)
                        )
                        Text(
                            text = String.format(Locale.US, "%.1f", telemetry.downMbps),
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace,
                            letterSpacing = (-0.6).sp,
                            color = if (telemetry.running) TextPrimary else TextSecondary
                        )
                    }
                    Row(verticalAlignment = Alignment.Bottom) {
                        Text(
                            text = "↑",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (telemetry.running) CoolSilver else TextDim,
                            modifier = Modifier.padding(bottom = 2.dp, end = 2.dp)
                        )
                        Text(
                            text = String.format(Locale.US, "%.1f", telemetry.upMbps),
                            fontSize = 17.sp,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace,
                            letterSpacing = (-0.4).sp,
                            color = if (telemetry.running) CoolSilver else TextDim
                        )
                        Spacer(Modifier.width(4.dp))
                        Text(
                            text = "Mbps",
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            color = TextDim,
                            modifier = Modifier.padding(bottom = 2.dp)
                        )
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                MonoTelemetryPill(
                    label = "RTT",
                    value = if (telemetry.running && telemetry.rttMs > 0) "${telemetry.rttMs}ms" else "--",
                    valueColor = rttColor
                )
                MonoTelemetryPill(
                    label = "Peak",
                    value = if (telemetry.running) String.format(Locale.US, "%.1f", peakMbps) else "--"
                )
            }
        }

        // 66dp Dual-Series Canvas Sparkline (Down = Accent Filled Area, Up = Cool Silver Line)
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(66.dp)
                .padding(horizontal = 15.dp, vertical = 4.dp)
        ) {
            val w = size.width
            val h = size.height
            val baseY = h - 2.dp.toPx()
            val topPad = 4.dp.toPx()
            val drawH = (baseY - topPad).coerceAtLeast(1f)

            val dash = PathEffect.dashPathEffect(floatArrayOf(6f, 6f), 0f)
            drawLine(
                color = palette.border.copy(alpha = 0.55f),
                start = Offset(0f, topPad + drawH * 0.5f),
                end = Offset(w, topPad + drawH * 0.5f),
                strokeWidth = 1.dp.toPx(),
                pathEffect = dash
            )
            drawLine(
                color = palette.border,
                start = Offset(0f, baseY),
                end = Offset(w, baseY),
                strokeWidth = 1.dp.toPx(),
                pathEffect = dash
            )

            val count = downSamples.size
            if (count >= 2 && upSamples.size == count) {
                val maxDown = downSamples.maxOrNull() ?: 0f
                val maxUp = upSamples.maxOrNull() ?: 0f
                val maxVal = max(1f, max(maxDown, maxUp) * 1.18f)
                val stepX = w / (count - 1).toFloat()

                fun buildSmoothPath(series: List<Float>): Pair<Path, List<Offset>> {
                    val pts = List(count) { idx ->
                        val ratio = (series[idx] / maxVal).coerceIn(0f, 1f)
                        Offset(x = idx * stepX, y = baseY - (ratio * drawH))
                    }
                    val path = Path().apply {
                        moveTo(pts.first().x, pts.first().y)
                        for (i in 0 until pts.lastIndex) {
                            val p0 = pts[i]
                            val p1 = pts[i + 1]
                            val midX = (p0.x + p1.x) / 2f
                            cubicTo(midX, p0.y, midX, p1.y, p1.x, p1.y)
                        }
                    }
                    return path to pts
                }

                val (downPath, downPts) = buildSmoothPath(downSamples)
                val (upPath, upPts) = buildSmoothPath(upSamples)

                val fillPath = Path().apply {
                    addPath(downPath)
                    lineTo(downPts.last().x, baseY)
                    lineTo(downPts.first().x, baseY)
                    close()
                }

                if (telemetry.running) {
                    drawPath(
                        path = fillPath,
                        brush = Brush.verticalGradient(
                            colors = listOf(palette.accent.copy(alpha = 0.30f), Color.Transparent),
                            startY = topPad,
                            endY = baseY
                        )
                    )
                }

                // Upload crisp silver line
                drawPath(
                    path = upPath,
                    color = if (telemetry.running) CoolSilver.copy(alpha = 0.85f) else TextDim.copy(alpha = 0.30f),
                    style = Stroke(
                        width = 1.5.dp.toPx(),
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round
                    )
                )

                // Download primary accent line
                drawPath(
                    path = downPath,
                    color = if (telemetry.running) palette.accentBright else TextDim.copy(alpha = 0.45f),
                    style = Stroke(
                        width = 2.1.dp.toPx(),
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round
                    )
                )

                // Live terminal beacons with soft halo
                if (telemetry.running) {
                    val lastUp = upPts.last()
                    drawCircle(
                        color = CoolSilver,
                        radius = 2.2.dp.toPx(),
                        center = lastUp
                    )
                    val lastDown = downPts.last()
                    drawCircle(
                        color = palette.accent.copy(alpha = 0.34f),
                        radius = 6.dp.toPx(),
                        center = lastDown
                    )
                    drawCircle(
                        color = palette.accentBright,
                        radius = 2.8.dp.toPx(),
                        center = lastDown
                    )
                }
            }
        }

        HorizontalDivider(color = BorderHairline, thickness = 1.dp)

        // Footer Split Row: Total Download | Total Upload
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 15.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(SignalEmerald.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center
                ) {
                    DownloadArrowIcon(color = SignalEmeraldBright, modifier = Modifier.size(14.dp))
                }
                Column {
                    Text(
                        text = "DOWNLOAD",
                        fontSize = 8.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.8.sp,
                        color = TextDim
                    )
                    Text(
                        text = fmtBytes(telemetry.rxBytes),
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace,
                        color = TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Box(
                modifier = Modifier
                    .width(1.dp)
                    .height(24.dp)
                    .background(BorderHairline)
            )

            Spacer(Modifier.width(12.dp))

            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(SurfaceElevated),
                    contentAlignment = Alignment.Center
                ) {
                    UploadArrowIcon(color = CoolSilver, modifier = Modifier.size(14.dp))
                }
                Column {
                    Text(
                        text = "UPLOAD",
                        fontSize = 8.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.8.sp,
                        color = TextDim
                    )
                    Text(
                        text = fmtBytes(telemetry.txBytes),
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace,
                        color = TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun MonoTelemetryPill(
    label: String,
    value: String,
    valueColor: Color = TextPrimary
) {
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(SurfaceElevated)
            .border(1.dp, BorderHairline, RoundedCornerShape(8.dp))
            .padding(horizontal = 7.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(
            text = label,
            fontSize = 9.5.sp,
            fontFamily = FontFamily.Monospace,
            color = TextDim
        )
        Text(
            text = value,
            fontSize = 9.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            color = valueColor
        )
    }
}

@Composable
private fun CarrierMatrixBar(
    activeCarriers: Int,
    targetCarriers: Int,
    streams: Int,
    failovers: Long,
    running: Boolean,
    flowing: Boolean = false
) {
    val totalSlots = targetCarriers.coerceIn(1, 8)
    val infinite = rememberInfiniteTransition(label = "carrierFlow")
    val shimmerPhase by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1100, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "shimmerPhase"
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(SurfaceCard)
            .border(1.dp, specularCardBorderBrush(), RoundedCornerShape(16.dp))
            .padding(horizontal = 15.dp, vertical = 11.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "CARRIER MATRIX",
                fontSize = 9.5.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.sp,
                color = TextDim
            )
            Text(
                text = "$activeCarriers/$totalSlots carriers · $streams streams · $failovers failovers",
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                color = if (running && activeCarriers > 0) TextSecondary else TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            for (slot in 0 until totalSlots) {
                val lit = running && slot < activeCarriers
                val pulseBoost = if (lit && flowing) {
                    val slotPos = (slot.toFloat() / totalSlots.toFloat())
                    val dist = kotlin.math.abs(((shimmerPhase - slotPos + 1f) % 1f))
                    if (dist < 0.28f) (1f - dist / 0.28f) else 0f
                } else 0f

                val segColor by animateColorAsState(
                    targetValue = when {
                        lit -> if (pulseBoost > 0.35f) SignalEmeraldBright else SignalEmerald
                        running && activeCarriers == 0 -> SignalAmber.copy(alpha = 0.25f)
                        else -> SurfaceElevated
                    },
                    animationSpec = tween(220),
                    label = "carrierSeg$slot"
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(7.5.dp)
                        .clip(RoundedCornerShape(4.dp))
                        .background(segColor)
                        .border(
                            width = 1.dp,
                            color = if (lit) SignalEmeraldBright.copy(alpha = 0.55f + pulseBoost * 0.35f) else BorderHairline,
                            shape = RoundedCornerShape(4.dp)
                        )
                )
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
            subtitle = "In-app DL/UL + 24-img burst · 13-protocol ranker · live connections",
            icon = { ProtocolIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.DIAGNOSTICS) }
        )
        MenuHubRow(
            title = "Server & Routes",
            subtitle = "${extractHost(cfg.primaryUrl)} → ${extractHost(cfg.fallbackUrl)}${if (cfg.autoFastestNode) " · Auto-Fastest" else ""}",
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
            title = "DNS & Shield",
            subtitle = "${dnsLabel(cfg.dnsPreset)} · ${if (cfg.fakeIp) "FakeIP 0ms" else "Standard DNS"}${if (sysKillSwitch) " · Lockdown" else ""}",
            icon = { DnsGlobeIcon(color = SignalEmeraldBright, modifier = Modifier.size(18.dp)) },
            onClick = { onOpen(MenuRoute.DNS_SHIELD) }
        )
        MenuHubRow(
            title = "Split Tunneling & Bypass Apps",
            subtitle = "LAN Bypass ${if (cfg.bypassLan) "ON" else "OFF"} · $bypassCount ${if (bypassCount == 1) "app" else "apps"} excluded",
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
// SUB-SCREEN 1: SERVER & ROUTES
// ---------------------------------------------------------------------------

@Composable
private fun RoutesSubScreen(
    cfg: AetherConfig,
    pullGen: Int = 0,
    onImport: () -> Unit,
    onCopy: () -> Unit,
    onSwap: (AetherConfig) -> Unit,
    onSaveAndSync: (AetherConfig) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var primaryUrl by remember(cfg.primaryUrl, pullGen) { mutableStateOf(cfg.primaryUrl) }
    var fallbackUrl by remember(cfg.fallbackUrl, pullGen) { mutableStateOf(cfg.fallbackUrl) }
    var cfCleanIp by remember(cfg.cfCleanIp, pullGen) { mutableStateOf(cfg.cfCleanIp) }
    var nodes by remember(cfg.savedNodes, pullGen) { mutableStateOf(cfg.savedNodes) }
    var dialTimeoutSec by remember(cfg.dialTimeoutSec, pullGen) { mutableIntStateOf(if (cfg.dialTimeoutSec in listOf(5, 8, 15)) cfg.dialTimeoutSec else 8) }
    var autoReturnPrimary by remember(cfg.autoReturnPrimary, pullGen) { mutableStateOf(cfg.autoReturnPrimary) }
    var autoFastestNode by remember(cfg.autoFastestNode, pullGen) { mutableStateOf(cfg.autoFastestNode) }
    var sessionTtlSec by remember(cfg.sessionTtlSec, pullGen) { mutableIntStateOf(if (cfg.sessionTtlSec in listOf(60, 90, 180)) cfg.sessionTtlSec else 90) }
    var decoyUrl by remember(cfg.decoyUrl, pullGen) { mutableStateOf(cfg.decoyUrl) }
    var scanCidrsDraft by remember(cfg.cfScanCidrs, pullGen) { mutableStateOf(cfg.cfScanCidrs) }
    var scanCount by remember(cfg.cfScanCount, pullGen) { mutableIntStateOf(cfg.cfScanCount.coerceIn(10, 500)) }
    var customCountDraft by remember(cfg.cfScanCount, pullGen) { mutableStateOf(cfg.cfScanCount.coerceIn(10, 500).toString()) }

    fun buildRoutesConfig(
        overridePrimary: String = primaryUrl.trim(),
        overrideFallback: String = fallbackUrl.trim(),
        overrideCleanIp: String = cfCleanIp.trim(),
        overrideNodes: List<ServerNode> = nodes,
        baseCfg: AetherConfig = cfg
    ): AetherConfig {
        val effCount = customCountDraft.trim().toIntOrNull()?.coerceIn(10, 500) ?: scanCount.coerceIn(10, 500)
        return baseCfg.copy(
            primaryUrl = overridePrimary,
            fallbackUrl = overrideFallback,
            cfCleanIp = overrideCleanIp,
            savedNodes = overrideNodes,
            dialTimeoutSec = dialTimeoutSec,
            autoReturnPrimary = autoReturnPrimary,
            autoFastestNode = autoFastestNode,
            sessionTtlSec = sessionTtlSec,
            decoyUrl = decoyUrl.trim(),
            cfScanCidrs = scanCidrsDraft.trim(),
            cfScanCount = effCount
        )
    }

    val effectiveCountNow = customCountDraft.trim().toIntOrNull()?.coerceIn(10, 500) ?: scanCount.coerceIn(10, 500)
    val isDirty = primaryUrl.trim() != cfg.primaryUrl.trim() ||
        fallbackUrl.trim() != cfg.fallbackUrl.trim() ||
        cfCleanIp.trim() != cfg.cfCleanIp.trim() ||
        dialTimeoutSec != cfg.dialTimeoutSec ||
        autoReturnPrimary != cfg.autoReturnPrimary ||
        autoFastestNode != cfg.autoFastestNode ||
        sessionTtlSec != cfg.sessionTtlSec ||
        decoyUrl.trim() != cfg.decoyUrl.trim() ||
        scanCidrsDraft.trim() != cfg.cfScanCidrs.trim() ||
        effectiveCountNow != cfg.cfScanCount.coerceIn(10, 500)

    LaunchedEffect(
        isDirty, primaryUrl, fallbackUrl, cfCleanIp, nodes,
        dialTimeoutSec, autoReturnPrimary, autoFastestNode, sessionTtlSec, decoyUrl, scanCidrsDraft, scanCount, customCountDraft, cfg
    ) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState("Save & Sync") {
                    onSaveAndSync(buildRoutesConfig())
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    var pinging by remember { mutableStateOf(false) }
    var primaryPingMs by remember { mutableStateOf<Long?>(null) }
    var fallbackPingMs by remember { mutableStateOf<Long?>(null) }

    var racing by remember { mutableStateOf(false) }
    var nodePings by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var showAddNode by remember { mutableStateOf(false) }
    var editingNodeId by remember { mutableStateOf<String?>(null) }
    var newNodeName by remember { mutableStateOf("") }
    var newNodeUrl by remember { mutableStateOf("") }
    var newNodeCleanIp by remember { mutableStateOf("") }
    var newNodeTransport by remember { mutableStateOf("") }
    var newNodeFingerprint by remember { mutableStateOf("") }
    var newNodePath by remember { mutableStateOf("") }
    var newNodeSni by remember { mutableStateOf("") }
    var newNodeHost by remember { mutableStateOf("") }

    var scanningCf by remember { mutableStateOf(false) }
    var cfScanResults by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }
    var cfScanHint by remember { mutableStateOf<String?>(null) }

    fun cfScanHost(): String {
        val candidate = listOf(fallbackUrl, primaryUrl).firstOrNull {
            it.isNotBlank() && !it.contains("railway.app", ignoreCase = true) && !it.contains("onrender.com", ignoreCase = true)
        } ?: listOf(fallbackUrl, primaryUrl).firstOrNull { it.isNotBlank() } ?: ""
        return if (candidate.isBlank()) "" else extractHost(candidate)
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // 1-Tap Provisioning Row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = onImport,
                modifier = Modifier
                    .weight(1f)
                    .height(44.dp),
                shape = RoundedCornerShape(13.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TextPrimary,
                    contentColor = BgCarbon
                ),
                contentPadding = PaddingValues(horizontal = 12.dp)
            ) {
                ClipboardImportIcon(color = BgCarbon, modifier = Modifier.size(15.dp))
                Spacer(Modifier.width(7.dp))
                Text(
                    text = "Import aether://",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    color = BgCarbon,
                    maxLines = 1
                )
            }

            OutlinedButton(
                onClick = onCopy,
                modifier = Modifier
                    .weight(1f)
                    .height(44.dp),
                shape = RoundedCornerShape(13.dp),
                border = BorderStroke(1.dp, BorderHairline),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = SurfaceElevated,
                    contentColor = TextPrimary
                ),
                contentPadding = PaddingValues(horizontal = 12.dp)
            ) {
                ShareCopyIcon(color = TextPrimary, modifier = Modifier.size(15.dp))
                Spacer(Modifier.width(7.dp))
                Text(
                    text = "Copy Share Link",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TextPrimary,
                    maxLines = 1
                )
            }
        }

        // Visual PRIMARY → FALLBACK Route Card + Swap & Ping
        SectionCard(title = "ACTIVE FAILOVER ROUTE") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(SurfaceRecessed)
                    .border(1.dp, BorderHairline, RoundedCornerShape(12.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(SignalEmerald)
                        )
                        Text(
                            text = "PRIMARY",
                            fontSize = 9.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.8.sp,
                            color = SignalEmeraldBright
                        )
                    }
                    Text(
                        text = extractHost(primaryUrl),
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    PingBadge(ms = primaryPingMs, pinging = pinging)
                }

                ArrowRightIcon(
                    color = SignalEmeraldBright,
                    modifier = Modifier
                        .padding(horizontal = 8.dp)
                        .size(16.dp)
                )

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(TextDim)
                        )
                        Text(
                            text = "FALLBACK",
                            fontSize = 9.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.8.sp,
                            color = TextSecondary
                        )
                    }
                    Text(
                        text = extractHost(fallbackUrl),
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TextSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    PingBadge(ms = fallbackPingMs, pinging = pinging)
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        val oldP = primaryUrl
                        primaryUrl = fallbackUrl
                        fallbackUrl = oldP
                        val oldPing = primaryPingMs
                        primaryPingMs = fallbackPingMs
                        fallbackPingMs = oldPing
                        onSwap(
                            cfg.copy(
                                primaryUrl = primaryUrl,
                                fallbackUrl = fallbackUrl,
                                cfCleanIp = cfCleanIp,
                                savedNodes = nodes
                            )
                        )
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(40.dp),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, BorderHairline),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = SurfaceElevated,
                        contentColor = TextPrimary
                    ),
                    contentPadding = PaddingValues(horizontal = 10.dp)
                ) {
                    SwapArrowsIcon(color = SignalEmeraldBright, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = "Swap",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TextPrimary
                    )
                }

                OutlinedButton(
                    enabled = !pinging,
                    onClick = {
                        pinging = true
                        scope.launch {
                            val pIp = if (!primaryUrl.contains("railway.app", ignoreCase = true)) cfCleanIp.trim() else ""
                            val fIp = if (!fallbackUrl.contains("railway.app", ignoreCase = true)) cfCleanIp.trim() else ""
                            val (pMs, fMs) = withContext(Dispatchers.IO) {
                                coroutineScope {
                                    val d1 = async {
                                        try {
                                            Aethermobile.pingEndpointWithIP(primaryUrl, pIp, cfg.sniHost)
                                        } catch (_: Throwable) {
                                            -1L
                                        }
                                    }
                                    val d2 = async {
                                        try {
                                            Aethermobile.pingEndpointWithIP(fallbackUrl, fIp, cfg.sniHost)
                                        } catch (_: Throwable) {
                                            -1L
                                        }
                                    }
                                    d1.await() to d2.await()
                                }
                            }
                            primaryPingMs = pMs
                            fallbackPingMs = fMs
                            pinging = false
                        }
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(40.dp),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalEmerald.copy(alpha = 0.42f)),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = SignalEmerald.copy(alpha = 0.10f),
                        contentColor = SignalEmeraldBright
                    ),
                    contentPadding = PaddingValues(horizontal = 10.dp)
                ) {
                    PulseIcon(color = SignalEmeraldBright, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (pinging) "Testing..." else "Test Latency",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = SignalEmeraldBright,
                        maxLines = 1
                    )
                }
            }
        }

        // Feature #1: Multi-Node Profiles + 1-Tap Auto-Fastest Race
        SectionCard(
            title = "SAVED SERVER NODES",
            trailing = {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "${nodes.size} saved",
                        fontSize = 10.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = SignalEmeraldBright
                    )
                    if (nodes.isNotEmpty()) {
                        Text(
                            text = "Clear All",
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = Color(0xFFFDA4AF),
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .background(SignalRose.copy(alpha = 0.12f))
                                .border(1.dp, SignalRose.copy(alpha = 0.35f), RoundedCornerShape(6.dp))
                                .clickable {
                                    nodes = emptyList()
                                    primaryUrl = ""
                                    fallbackUrl = ""
                                    editingNodeId = null
                                    showAddNode = false
                                    onSaveAndSync(
                                        buildRoutesConfig(
                                            overridePrimary = "",
                                            overrideFallback = "",
                                            overrideNodes = emptyList()
                                        )
                                    )
                                    Toast.makeText(context, "Cleared all server nodes", Toast.LENGTH_SHORT).show()
                                }
                                .padding(horizontal = 7.dp, vertical = 3.dp)
                        )
                    }
                }
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    enabled = !racing && nodes.isNotEmpty(),
                    onClick = {
                        racing = true
                        scope.launch {
                            val measured = withContext(Dispatchers.IO) {
                                val reqArr = JSONArray()
                                nodes.forEach { node ->
                                    val useIp = if (!node.url.contains("railway.app", ignoreCase = true) &&
                                        !node.url.contains("onrender.com", ignoreCase = true)
                                    ) {
                                        node.cfCleanIp.ifBlank { cfCleanIp }.trim()
                                    } else ""
                                    reqArr.put(JSONObject().apply {
                                        put("name", node.name)
                                        put("url", node.url)
                                        if (useIp.isNotBlank()) put("resolve_ip", useIp)
                                        val sni = node.sniHost.ifBlank { cfg.sniHost }
                                        if (sni.isNotBlank()) put("sni_host", sni)
                                    })
                                }
                                val raw = try {
                                    Aethermobile.probeEndpoints(reqArr.toString())
                                } catch (_: Throwable) {
                                    "[]"
                                }
                                val parsed = mutableMapOf<Int, Long>()
                                try {
                                    val arr = JSONArray(raw)
                                    for (i in 0 until arr.length()) {
                                        val obj = arr.optJSONObject(i) ?: continue
                                        val idx = obj.optInt("index", i)
                                        val ms = if (obj.optBoolean("ok", false)) obj.optLong("rtt_ms", -1L) else -1L
                                        parsed[idx] = ms
                                    }
                                } catch (_: Throwable) {}
                                nodes.mapIndexed { idx, node -> node to (parsed[idx] ?: -1L) }
                            }
                            nodePings = measured.associate { (n, ms) -> n.id to ms }
                            val ranked = measured.filter { it.second >= 0L }.sortedBy { it.second }
                            if (ranked.isNotEmpty()) {
                                val best = ranked[0]
                                val second = ranked.getOrNull(1)
                                primaryUrl = best.first.url
                                primaryPingMs = best.second
                                if (second != null) {
                                    fallbackUrl = second.first.url
                                    fallbackPingMs = second.second
                                }
                                onSaveAndSync(
                                    buildRoutesConfig(
                                        overridePrimary = primaryUrl,
                                        overrideFallback = fallbackUrl,
                                        overrideNodes = nodes
                                    )
                                )
                                Toast.makeText(
                                    context,
                                    "Auto-Fastest: ${best.first.name} (${best.second} ms)",
                                    Toast.LENGTH_SHORT
                                ).show()
                            } else {
                                Toast.makeText(context, "No reachable nodes during race", Toast.LENGTH_SHORT).show()
                            }
                            racing = false
                        }
                    },
                    modifier = Modifier
                        .weight(1.3f)
                        .height(40.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = SignalEmerald,
                        contentColor = OnEmeraldDark
                    ),
                    contentPadding = PaddingValues(horizontal = 10.dp)
                ) {
                    PulseIcon(color = OnEmeraldDark, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (racing) "Racing..." else "Auto-Fastest Race",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = OnEmeraldDark,
                        maxLines = 1
                    )
                }

                OutlinedButton(
                    onClick = {
                        if (showAddNode) {
                            showAddNode = false
                            editingNodeId = null
                            newNodeName = ""
                            newNodeUrl = ""
                            newNodeCleanIp = ""
                            newNodeTransport = ""
                            newNodeFingerprint = ""
                            newNodePath = ""
                            newNodeSni = ""
                            newNodeHost = ""
                        } else {
                            editingNodeId = null
                            showAddNode = true
                        }
                    },
                    modifier = Modifier
                        .weight(0.7f)
                        .height(40.dp),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, BorderHairline),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = SurfaceElevated,
                        contentColor = TextPrimary
                    ),
                    contentPadding = PaddingValues(horizontal = 10.dp)
                ) {
                    Text(
                        text = if (showAddNode) "Cancel" else "+ Add Node",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TextPrimary,
                        maxLines = 1
                    )
                }
            }

            if (showAddNode) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(SurfaceRecessed)
                        .border(1.dp, SignalEmerald.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                        .padding(11.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    AetherTextField(
                        value = newNodeName,
                        onValueChange = { newNodeName = it },
                        label = "Node Label",
                        placeholder = "e.g. Singapore CF Edge"
                    )
                    AetherTextField(
                        value = newNodeUrl,
                        onValueChange = { newNodeUrl = it },
                        label = "Endpoint URL",
                        placeholder = "wss://example.workers.dev/ws/sync"
                    )
                    AetherTextField(
                        value = newNodeCleanIp,
                        onValueChange = { newNodeCleanIp = it },
                        label = "Optional Clean IP",
                        placeholder = "e.g. 104.16.132.229"
                    )
                    Text(
                        text = "PER-NODE TRANSPORT OVERRIDE",
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.8.sp,
                        color = TextDim
                    )
                    listOf(
                        listOf("" to "Inherit", "ws" to "WS", "media" to "Media", "range" to "Range"),
                        listOf("h3" to "H3", "quic" to "QUIC", "h2" to "H2", "xhttp" to "XHTTP"),
                        listOf("grpc" to "gRPC", "rpc" to "RPC", "wsh2" to "WS-H2", "asset" to "Asset"),
                        listOf("pulse" to "Pulse", "doh" to "DoH", "hybrid" to "Hybrid")
                    ).forEach { row ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            row.forEach { (key, label) ->
                                SelectableChip(
                                    label = label,
                                    selected = newNodeTransport.equals(key, ignoreCase = true),
                                    onClick = { newNodeTransport = key },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                    Text(
                        text = "PER-NODE uTLS FINGERPRINT OVERRIDE",
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.8.sp,
                        color = TextDim
                    )
                    listOf(
                        listOf("" to "Inherit", "chrome" to "Chrome", "firefox" to "Firefox"),
                        listOf("safari" to "Safari", "ios" to "iOS", "randomized" to "Random")
                    ).forEach { row ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            row.forEach { (key, label) ->
                                SelectableChip(
                                    label = label,
                                    selected = newNodeFingerprint.equals(key, ignoreCase = true),
                                    onClick = { newNodeFingerprint = key },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                    AetherTextField(
                        value = newNodePath,
                        onValueChange = { newNodePath = it },
                        label = "Optional Camouflage Path",
                        placeholder = "Leave blank to inherit (e.g. /api/v2/events)"
                    )
                    AetherTextField(
                        value = newNodeSni,
                        onValueChange = { newNodeSni = it },
                        label = "Optional Custom SNI",
                        placeholder = "Leave blank to inherit"
                    )
                    AetherTextField(
                        value = newNodeHost,
                        onValueChange = { newNodeHost = it },
                        label = "Optional HTTP Host Header",
                        placeholder = "Leave blank to inherit"
                    )
                    Button(
                        onClick = {
                            val u = newNodeUrl.trim()
                            if (u.isBlank()) {
                                Toast.makeText(context, "Enter an endpoint URL", Toast.LENGTH_SHORT).show()
                                return@Button
                            }
                            val label = newNodeName.trim().ifBlank { extractHost(u) }
                            val editId = editingNodeId
                            val updatedNodes = if (editId != null) {
                                val oldNode = nodes.firstOrNull { it.id == editId }
                                val edited = ServerNode(
                                    id = editId,
                                    name = label,
                                    url = u,
                                    cfCleanIp = newNodeCleanIp.trim(),
                                    sniHost = newNodeSni.trim(),
                                    hostHeader = newNodeHost.trim(),
                                    transport = newNodeTransport.trim(),
                                    customPath = newNodePath.trim(),
                                    fingerprint = newNodeFingerprint.trim()
                                )
                                if (oldNode != null) {
                                    if (primaryUrl.trim().equals(oldNode.url.trim(), ignoreCase = true)) {
                                        primaryUrl = u
                                    }
                                    if (fallbackUrl.trim().equals(oldNode.url.trim(), ignoreCase = true)) {
                                        fallbackUrl = u
                                    }
                                }
                                nodes.map { if (it.id == editId) edited else it }
                            } else {
                                val added = ServerNode(
                                    id = "node_${System.currentTimeMillis()}",
                                    name = label,
                                    url = u,
                                    cfCleanIp = newNodeCleanIp.trim(),
                                    sniHost = newNodeSni.trim(),
                                    hostHeader = newNodeHost.trim(),
                                    transport = newNodeTransport.trim(),
                                    customPath = newNodePath.trim(),
                                    fingerprint = newNodeFingerprint.trim()
                                )
                                if (primaryUrl.isBlank()) {
                                    primaryUrl = u
                                }
                                nodes + added
                            }
                            nodes = updatedNodes
                            editingNodeId = null
                            newNodeName = ""
                            newNodeUrl = ""
                            newNodeCleanIp = ""
                            newNodeTransport = ""
                            newNodeFingerprint = ""
                            newNodePath = ""
                            newNodeSni = ""
                            newNodeHost = ""
                            showAddNode = false
                            onSaveAndSync(buildRoutesConfig(overridePrimary = primaryUrl.trim(), overrideFallback = fallbackUrl.trim(), overrideNodes = updatedNodes))
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(38.dp),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = TextPrimary,
                            contentColor = BgCarbon
                        )
                    ) {
                        Text(
                            text = if (editingNodeId != null) "Update Node" else "Save Node",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = BgCarbon
                        )
                    }
                }
            }

            if (nodes.isEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(SurfaceRecessed)
                        .border(1.dp, BorderHairline, RoundedCornerShape(12.dp))
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "No server endpoints configured",
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TextPrimary
                    )
                    Text(
                        text = "Tap Import aether:// above or + Add Node to add your own server. You can edit or delete any node freely.",
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        color = TextSecondary
                    )
                }
            }

            nodes.forEach { node ->
                val isPrimary = node.url.trim().equals(primaryUrl.trim(), ignoreCase = true)
                val isFallback = node.url.trim().equals(fallbackUrl.trim(), ignoreCase = true)
                val rttMs = nodePings[node.id]
                val nodeSummary = buildString {
                    append(extractHost(node.url))
                    if (node.transport.isNotBlank()) append(" · ${transportLabel(node.transport)}")
                    if (node.customPath.isNotBlank()) append(" · ${node.customPath}")
                    if (node.cfCleanIp.isNotBlank()) append(" · IP ${node.cfCleanIp}")
                    if (node.sniHost.isNotBlank()) append(" · SNI ${node.sniHost}")
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(if (isPrimary) SignalEmerald.copy(alpha = 0.08f) else SurfaceRecessed)
                        .border(
                            1.dp,
                            if (isPrimary) SignalEmerald.copy(alpha = 0.45f) else BorderHairline,
                            RoundedCornerShape(12.dp)
                        )
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = node.name,
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (isPrimary) {
                                    Text(
                                        text = "PRIMARY",
                                        fontSize = 8.5.sp,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        color = SignalEmeraldBright
                                    )
                                } else if (isFallback) {
                                    Text(
                                        text = "FALLBACK",
                                        fontSize = 8.5.sp,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        color = TextSecondary
                                    )
                                }
                            }
                            Text(
                                text = nodeSummary,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                                color = TextDim,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        PingBadge(ms = rttMs, pinging = racing)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (isPrimary) SignalEmerald.copy(alpha = 0.16f) else SurfaceElevated)
                                .border(1.dp, if (isPrimary) SignalEmerald else BorderHairline, RoundedCornerShape(8.dp))
                                .clickable {
                                    primaryUrl = node.url
                                    onSaveAndSync(buildRoutesConfig(overridePrimary = node.url))
                                }
                                .padding(vertical = 6.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Use Primary",
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (isPrimary) SignalEmeraldBright else TextSecondary
                            )
                        }
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (isFallback) SignalEmerald.copy(alpha = 0.12f) else SurfaceElevated)
                                .border(1.dp, if (isFallback) SignalEmerald.copy(alpha = 0.5f) else BorderHairline, RoundedCornerShape(8.dp))
                                .clickable {
                                    fallbackUrl = node.url
                                    onSaveAndSync(buildRoutesConfig(overrideFallback = node.url))
                                }
                                .padding(vertical = 6.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Use Fallback",
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (isFallback) SignalEmeraldBright else TextSecondary
                            )
                        }
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(SurfaceElevated)
                                .border(1.dp, BorderHairline, RoundedCornerShape(8.dp))
                                .clickable {
                                    editingNodeId = node.id
                                    newNodeName = node.name
                                    newNodeUrl = node.url
                                    newNodeCleanIp = node.cfCleanIp
                                    newNodeTransport = node.transport
                                    newNodeFingerprint = node.fingerprint
                                    newNodePath = node.customPath
                                    newNodeSni = node.sniHost
                                    newNodeHost = node.hostHeader
                                    showAddNode = true
                                }
                                .padding(horizontal = 9.dp, vertical = 6.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Edit",
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = TextSecondary
                            )
                        }
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(SignalRose.copy(alpha = 0.10f))
                                .border(1.dp, SignalRose.copy(alpha = 0.35f), RoundedCornerShape(8.dp))
                                .clickable {
                                    val nextNodes = nodes.filterNot { it.id == node.id }
                                    nodes = nextNodes
                                    if (editingNodeId == node.id) {
                                        editingNodeId = null
                                        showAddNode = false
                                    }
                                    var nextP = primaryUrl.trim()
                                    var nextF = fallbackUrl.trim()
                                    if (nextP.equals(node.url.trim(), ignoreCase = true)) {
                                        nextP = nextNodes.firstOrNull()?.url?.trim() ?: ""
                                    }
                                    if (nextF.equals(node.url.trim(), ignoreCase = true)) {
                                        nextF = nextNodes.firstOrNull { !it.url.trim().equals(nextP, ignoreCase = true) }?.url?.trim() ?: ""
                                    }
                                    primaryUrl = nextP
                                    fallbackUrl = nextF
                                    onSaveAndSync(
                                        buildRoutesConfig(
                                            overridePrimary = nextP,
                                            overrideFallback = nextF,
                                            overrideNodes = nextNodes
                                        )
                                    )
                                }
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Del",
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = Color(0xFFFDA4AF)
                            )
                        }
                    }
                }
            }
        }

        // Feature #1 + v5.3: CIDR-Based Cloudflare Clean IP Scanner with User-Chosen IP Count
        SectionCard(
            title = "CLOUDFLARE CLEAN IP SCANNER (CIDR)",
            trailing = {
                Text(
                    text = cfScanHost(),
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    color = TextDim
                )
            }
        ) {
            Text(
                text = "Randomly samples IPs across all 14 official Cloudflare IPv4 Anycast CIDRs (or your custom CIDRs) and verifies real TLS SNI + /health directly from your phone.",
                fontSize = 11.sp,
                lineHeight = 15.sp,
                color = TextSecondary
            )

            // Quick Scan Count Picker (20 / 50 / 100 / 200)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(7.dp)
            ) {
                listOf(20, 50, 100, 200).forEach { presetCount ->
                    val sel = effectiveCountNow == presetCount
                    SelectableChip(
                        label = "$presetCount IPs",
                        selected = sel,
                        onClick = {
                            scanCount = presetCount
                            customCountDraft = presetCount.toString()
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Box(modifier = Modifier.weight(0.38f)) {
                    AetherTextField(
                        value = customCountDraft,
                        onValueChange = { txt ->
                            val filtered = txt.filter { it.isDigit() }.take(3)
                            customCountDraft = filtered
                            filtered.toIntOrNull()?.let { v ->
                                if (v in 10..500) scanCount = v
                            }
                        },
                        label = "IPs (10–500)",
                        placeholder = "50"
                    )
                }
                Box(modifier = Modifier.weight(0.62f)) {
                    AetherTextField(
                        value = scanCidrsDraft,
                        onValueChange = { scanCidrsDraft = it },
                        label = "Custom CIDRs (Optional)",
                        placeholder = "Blank = all 14 CF CIDRs"
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    enabled = !scanningCf && cfScanHost().isNotBlank(),
                    onClick = {
                        val targetHost = cfScanHost()
                        if (targetHost.isBlank()) {
                            Toast.makeText(context, "Add a server endpoint first to scan Cloudflare IPs", Toast.LENGTH_SHORT).show()
                            return@OutlinedButton
                        }
                        val targetCount = customCountDraft.trim().toIntOrNull()?.coerceIn(10, 500) ?: scanCount.coerceIn(10, 500)
                        scanCount = targetCount
                        customCountDraft = targetCount.toString()
                        scanningCf = true
                        cfScanHint = "Scanning $targetCount random CIDR IPs across Cloudflare edge..."
                        scope.launch {
                            val raw = withContext(Dispatchers.IO) {
                                try {
                                    Aethermobile.scanCloudflareCIDRs(targetHost, scanCidrsDraft.trim(), targetCount.toLong())
                                } catch (_: Throwable) {
                                    "{}"
                                }
                            }
                            val parsed = mutableListOf<Pair<String, Long>>()
                            var scannedN = targetCount
                            var foundN = 0
                            try {
                                val trimmedRaw = raw.trim()
                                if (trimmedRaw.startsWith("{")) {
                                    val root = JSONObject(trimmedRaw)
                                    scannedN = root.optInt("scanned", targetCount)
                                    foundN = root.optInt("found", 0)
                                    val arr = root.optJSONArray("results")
                                    if (arr != null) {
                                        for (i in 0 until arr.length()) {
                                            val o = arr.optJSONObject(i) ?: continue
                                            val ip = o.optString("ip", "").trim()
                                            val rtt = o.optLong("rtt_ms", -1L)
                                            if (ip.isNotBlank() && rtt >= 0L) parsed.add(ip to rtt)
                                        }
                                    }
                                    if (foundN == 0) foundN = parsed.size
                                } else if (trimmedRaw.startsWith("[")) {
                                    val arr = JSONArray(trimmedRaw)
                                    for (i in 0 until arr.length()) {
                                        val o = arr.optJSONObject(i) ?: continue
                                        val ip = o.optString("ip", "").trim()
                                        val rtt = o.optLong("rtt_ms", -1L)
                                        if (ip.isNotBlank() && rtt >= 0L) parsed.add(ip to rtt)
                                    }
                                    foundN = parsed.size
                                }
                            } catch (_: Exception) {
                            }
                            cfScanResults = parsed
                            cfScanHint = if (parsed.isEmpty()) {
                                "Scanned $scannedN CIDR IPs · 0 clean responded (try pausing VPN or widening CIDR)"
                            } else {
                                "Scanned $scannedN CIDR IPs · $foundN clean · showing top ${parsed.take(10).size}"
                            }
                            scanningCf = false
                        }
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(40.dp),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalEmerald.copy(alpha = 0.45f)),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = SignalEmerald.copy(alpha = 0.12f),
                        contentColor = SignalEmeraldBright
                    )
                ) {
                    PulseIcon(color = SignalEmeraldBright, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (scanningCf) "Scanning $effectiveCountNow IPs..." else "Scan $effectiveCountNow CIDR IPs",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = SignalEmeraldBright,
                        maxLines = 1
                    )
                }

                if (cfCleanIp.isNotBlank()) {
                    OutlinedButton(
                        onClick = {
                            cfCleanIp = ""
                            val targetHost = cfScanHost()
                            val updatedNodes = nodes.map {
                                if (targetHost.isNotBlank() && extractHost(it.url).equals(targetHost, ignoreCase = true)) {
                                    it.copy(cfCleanIp = "")
                                } else it
                            }
                            nodes = updatedNodes
                            onSaveAndSync(buildRoutesConfig(overrideCleanIp = "", overrideNodes = updatedNodes))
                        },
                        modifier = Modifier.height(40.dp),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, BorderHairline),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = SurfaceElevated,
                            contentColor = TextSecondary
                        )
                    ) {
                        Text(
                            text = "Clear IP",
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = TextSecondary
                        )
                    }
                }
            }

            if (!cfScanHint.isNullOrBlank()) {
                Text(
                    text = cfScanHint!!,
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    color = if (cfScanResults.isNotEmpty()) SignalEmeraldBright else TextDim
                )
            }

            if (cfScanResults.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    cfScanResults.take(10).forEach { (ip, rtt) ->
                        val activeIp = cfCleanIp.trim() == ip
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (activeIp) SignalEmerald.copy(alpha = 0.14f) else SurfaceRecessed)
                                .border(
                                    1.dp,
                                    if (activeIp) SignalEmerald else BorderHairline,
                                    RoundedCornerShape(10.dp)
                                )
                                .clickable {
                                    cfCleanIp = ip
                                    val targetHost = cfScanHost()
                                    val updatedNodes = nodes.map { n ->
                                        if (targetHost.isNotBlank() && extractHost(n.url).equals(targetHost, ignoreCase = true)) {
                                            n.copy(cfCleanIp = ip)
                                        } else n
                                    }
                                    nodes = updatedNodes
                                    onSaveAndSync(buildRoutesConfig(overrideCleanIp = ip, overrideNodes = updatedNodes))
                                    Toast.makeText(context, "Applied CF Clean IP $ip ($rtt ms) to $targetHost", Toast.LENGTH_SHORT).show()
                                }
                                .padding(horizontal = 11.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = ip,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = if (activeIp) FontWeight.Bold else FontWeight.Medium,
                                color = if (activeIp) SignalEmeraldBright else TextPrimary
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                PingBadge(ms = rtt, pinging = false)
                                Text(
                                    text = if (activeIp) "APPLIED" else "APPLY",
                                    fontSize = 9.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = if (activeIp) SignalEmeraldBright else TextSecondary
                                )
                            }
                        }
                    }
                }
            }
        }

        // Endpoints Editor Card
        SectionCard(title = "MANUAL ENDPOINTS") {
            AetherTextField(
                value = primaryUrl,
                onValueChange = { primaryUrl = it },
                label = "Primary Endpoint URL",
                placeholder = "wss://your-server.example.com/ws/sync"
            )
            AetherTextField(
                value = fallbackUrl,
                onValueChange = { fallbackUrl = it },
                label = "Fallback Endpoint URL (Optional)",
                placeholder = "wss://your-edge.example.com/ws/sync"
            )
            AetherTextField(
                value = cfCleanIp,
                onValueChange = { cfCleanIp = it },
                label = "Optional Cloudflare Clean IP",
                placeholder = "Leave blank for automatic DNS"
            )
        }

        // Server Policy & Failover Resilience Card (v5.3)
        SectionCard(
            title = "SERVER POLICY & FAILOVER",
            trailing = {
                Text(
                    text = "Dial ${dialTimeoutSec}s · TTL ${sessionTtlSec}s",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "DIAL TIMEOUT",
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.8.sp,
                color = TextDim
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    Triple(5, "5s", "Fast Failover"),
                    Triple(8, "8s", "Default"),
                    Triple(15, "15s", "High Latency")
                ).forEach { (sec, label, sub) ->
                    SegmentedChipWithSub(
                        label = label,
                        sublabel = sub,
                        selected = dialTimeoutSec == sec,
                        onClick = { dialTimeoutSec = sec },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            HorizontalDivider(color = BorderHairline.copy(alpha = 0.7f), thickness = 1.dp)

            SwitchSettingRow(
                title = "Auto-Return to Primary",
                subtitle = "Probe primary every 60s when on fallback and seamlessly switch back",
                checked = autoReturnPrimary,
                onCheckedChange = { autoReturnPrimary = it }
            )

            HorizontalDivider(color = BorderHairline.copy(alpha = 0.7f), thickness = 1.dp)

            SwitchSettingRow(
                title = "Auto-Fastest Node on Connect",
                subtitle = "Concurrently ping all saved nodes before connecting and pick the lowest-latency server",
                checked = autoFastestNode,
                onCheckedChange = { autoFastestNode = it }
            )

            HorizontalDivider(color = BorderHairline.copy(alpha = 0.7f), thickness = 1.dp)

            Text(
                text = "SERVER SESSION IDLE TTL",
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.8.sp,
                color = TextDim
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    Triple(60, "60s", "Tight"),
                    Triple(90, "90s", "Default"),
                    Triple(180, "180s", "Long Sleep")
                ).forEach { (sec, label, sub) ->
                    SegmentedChipWithSub(
                        label = label,
                        sublabel = sub,
                        selected = sessionTtlSec == sec,
                        onClick = { sessionTtlSec = sec },
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            HorizontalDivider(color = BorderHairline.copy(alpha = 0.7f), thickness = 1.dp)

            AetherTextField(
                value = decoyUrl,
                onValueChange = { decoyUrl = it },
                label = "Live Decoy Website URL (Optional)",
                placeholder = "https://example.com (blank = built-in cover site)"
            )
        }

        PrimaryActionButton(
            label = "Save & Sync",
            onClick = { onSaveAndSync(buildRoutesConfig()) }
        )
    }
}

@Composable
private fun PingBadge(ms: Long?, pinging: Boolean) {
    val (text, color) = when {
        pinging -> "Pinging..." to TextDim
        ms == null -> "Untested" to TextDim
        ms < 0L -> "Unreachable" to SignalRose
        ms <= 120L -> "$ms ms" to SignalEmeraldBright
        ms <= 280L -> "$ms ms" to SignalAmber
        else -> "$ms ms" to SignalRose
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.30f), RoundedCornerShape(6.dp))
            .padding(horizontal = 7.dp, vertical = 2.dp)
    ) {
        Text(
            text = text,
            fontSize = 9.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            color = color
        )
    }
}

// ---------------------------------------------------------------------------
// SUB-SCREEN 2: PROTOCOL & TRANSPORT
// ---------------------------------------------------------------------------

@Composable
private fun ProtocolSubScreen(
    cfg: AetherConfig,
    pullGen: Int = 0,
    onApplyAndSync: (AetherConfig) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val activeProfile = cfg.protocolProfile.ifBlank { "mux" }
    var selectedTransport by remember(cfg.transport, pullGen) { mutableStateOf(cfg.transport.ifBlank { "auto" }) }
    var selectedMediaProfile by remember(cfg.mediaProfile, pullGen) { mutableStateOf(cfg.mediaProfile.ifBlank { "cdn_video" }) }
    var selectedCarriers by remember(cfg.carriers, pullGen) { mutableIntStateOf(cfg.carriers.coerceIn(1, 8)) }
    var selectedWindow by remember(cfg.windowProfile, pullGen) { mutableStateOf(cfg.windowProfile.ifBlank { "max" }) }
    var selectedStriped by remember(cfg.stripedMode, pullGen) { mutableStateOf(cfg.stripedMode.ifBlank { "pinned" }) }
    var selectedConnRotate by remember(cfg.connRotateSec, pullGen) { mutableIntStateOf(cfg.connRotateSec) }
    var selectedPingSec by remember(cfg.pingIntervalSec, pullGen) { mutableIntStateOf(if (cfg.pingIntervalSec in listOf(10, 15, 30, 60)) cfg.pingIntervalSec else 15) }
    var idlePower by remember(cfg.idlePower, pullGen) { mutableStateOf(cfg.idlePower) }
    var redundantCtrl by remember(cfg.redundantCtrl, pullGen) { mutableStateOf(cfg.redundantCtrl) }
    var selectedFecMode by remember(cfg.fecMode, pullGen) { mutableStateOf(cfg.fecMode.ifBlank { "auto" }) }
    var totpPaths by remember(cfg.totpPaths, pullGen) { mutableStateOf(cfg.totpPaths) }
    var zeroRtt by remember(cfg.zeroRtt, pullGen) { mutableStateOf(cfg.zeroRtt) }
    var asymmetricSwarm by remember(cfg.asymmetricSwarm, pullGen) { mutableStateOf(cfg.asymmetricSwarm) }

    fun buildProtocolConfig(
        overrideStriped: String = selectedStriped,
        overrideRotate: Int = selectedConnRotate,
        overridePing: Int = selectedPingSec,
        overrideRedundant: Boolean = redundantCtrl,
        overrideFec: String = selectedFecMode,
        overrideTotp: Boolean = totpPaths,
        overrideZeroRtt: Boolean = zeroRtt,
        overrideAsym: Boolean = asymmetricSwarm
    ): AetherConfig {
        val next = cfg.copy(
            transport = selectedTransport,
            mediaProfile = selectedMediaProfile,
            carriers = selectedCarriers.coerceIn(1, 8),
            windowProfile = selectedWindow,
            stripedMode = overrideStriped,
            connRotateSec = overrideRotate,
            pingIntervalSec = overridePing,
            idlePower = idlePower,
            redundantCtrl = overrideRedundant,
            fecMode = overrideFec,
            totpPaths = overrideTotp,
            zeroRtt = overrideZeroRtt,
            asymmetricSwarm = overrideAsym
        )
        return next.copy(protocolProfile = inferProtocolProfile(next))
    }

    val isDirty = !selectedTransport.equals(cfg.transport.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedMediaProfile.equals(cfg.mediaProfile.ifBlank { "cdn_video" }, ignoreCase = true) ||
        selectedCarriers != cfg.carriers.coerceIn(1, 8) ||
        !selectedWindow.equals(cfg.windowProfile.ifBlank { "max" }, ignoreCase = true) ||
        !selectedStriped.equals(cfg.stripedMode.ifBlank { "pinned" }, ignoreCase = true) ||
        selectedConnRotate != cfg.connRotateSec ||
        selectedPingSec != cfg.pingIntervalSec ||
        idlePower != cfg.idlePower ||
        redundantCtrl != cfg.redundantCtrl ||
        !selectedFecMode.equals(cfg.fecMode.ifBlank { "auto" }, ignoreCase = true) ||
        totpPaths != cfg.totpPaths ||
        zeroRtt != cfg.zeroRtt ||
        asymmetricSwarm != cfg.asymmetricSwarm

    LaunchedEffect(
        isDirty, selectedTransport, selectedMediaProfile, selectedCarriers, selectedWindow,
        selectedStriped, selectedConnRotate, selectedPingSec, idlePower, redundantCtrl,
        selectedFecMode, totpPaths, zeroRtt, asymmetricSwarm, cfg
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
        Triple("phantom", "PHANTOM v5 (Flagship)", "9-Pillar PQ Double-Ratchet · 0-RTT · SACK · XOR-FEC · Asymmetric Swarm · TOTP Paths"),
        Triple("mux", "Aether-Mux", "Default X25519 + AEAD multi-path (Auto · Chrome · Balanced)"),
        Triple("fast", "Aether-Fast", "Max speed, zero double-encrypt (TLS-Only · WS · Off pad · 60KB/8MB)"),
        Triple("ghost", "Aether-Ghost", "Heavy anti-DPI stealth (XHTTP · Random uTLS · Strict TLS Frag · Stealth pad)")
    )

    data class TransportBento(val key: String, val title: String, val badge: String, val subtitle: String)
    val transports = listOf(
        TransportBento("phantom", "PHANTOM v5", "FLAGSHIP", "H3+WS+Media+XHTTP · SACK · FEC · Bandit"),
        TransportBento("auto", "AUTO", "SMART", "WS → Media → Range → H3 → XHTTP → H2 → gRPC → RPC → DoH"),
        TransportBento("ws", "WebSocket", "FASTEST", "0-alloc pool · Railway & CF"),
        TransportBento("media", "Aether-Media", "VIDEO-CDN", "4×DL/6×UL fMP4·WebM·RTC"),
        TransportBento("range", "Aether-Range", "206-CDN", "Stateless 206 Range bursts"),
        TransportBento("h3", "H3 / QUIC", "UDP-443", "4×/6× QUIC + 0-RTT + ECH"),
        TransportBento("quic", "QUIC-Multi", "0-RTT", "4G/5G multi-stream QUIC"),
        TransportBento("hybrid", "Aether-Hybrid", "4-IN-1", "WS + H3/RPC + Media + Range"),
        TransportBento("xhttp", "XHTTP", "H2+H1.1", "Dual-stack 4×DL/6×UL"),
        TransportBento("grpc", "gRPC", "TURBO", "4×DL/6×UL H2 gRPC frames"),
        TransportBento("h2", "HTTP/2", "TURBO", "4×DL/6×UL binary H2"),
        TransportBento("rpc", "Aether-RPC", "PROTOBUF", "Cloud API Protobuf H2"),
        TransportBento("wsh2", "Aether-WS-H2", "ALPN-H2", "RFC 6455 frames inside H2"),
        TransportBento("asset", "Aether-Asset", "WEBP-CDN", "RIFF WebP/WASM pipeline"),
        TransportBento("pulse", "Aether-Pulse", "STATELESS", "4× overlapping H2 bursts"),
        TransportBento("doh", "Aether-DoH", "DNS-MSG", "RFC 8484 DNS-over-HTTPS")
    )

    val mediaPersonas = listOf(
        Triple("cdn_video", "CDN Video", "fMP4 / ISO"),
        Triple("google_video", "Google Video", "YouTube DASH"),
        Triple("video_call", "Video Call", "Zoom/Meet WebM"),
        Triple("live_stream", "Live Stream", "HLS MPEG-TS")
    )

    val windows = listOf(
        Triple("max", "Max Speed", "60KB / 16MB"),
        Triple("balanced", "Balanced", "32KB / 8MB"),
        Triple("gaming", "Gaming", "16KB / 1MB"),
        Triple("auto", "Auto", "RTT Adaptive")
    )

    val stripedModes = listOf(
        Triple("pinned", "Pinned", "Lowest Lat"),
        Triple("smart", "Smart", "Seq>4 Bond"),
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
                        selectedCarriers = applied.carriers
                        selectedWindow = applied.windowProfile
                        selectedStriped = applied.stripedMode
                        selectedFecMode = applied.fecMode
                        totpPaths = applied.totpPaths
                        zeroRtt = applied.zeroRtt
                        asymmetricSwarm = applied.asymmetricSwarm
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
            // Full-width AUTO tile on top, followed by sleek 2-column Bento grid for all 8 transports
            val autoItem = transports.first()
            BentoOptionTile(
                title = autoItem.title,
                badge = autoItem.badge,
                subtitle = autoItem.subtitle,
                selected = selectedTransport.equals(autoItem.key, ignoreCase = true),
                onClick = { selectedTransport = autoItem.key },
                modifier = Modifier.fillMaxWidth()
            )
            transports.drop(1).chunked(2).forEach { pair ->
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

        // Aether-Media Streaming / Video Call / Google Video / CDN Video Persona
        SectionCard(
            title = "AETHER-MEDIA STREAMING PERSONA",
            trailing = {
                Text(
                    text = mediaProfileLabel(selectedMediaProfile),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Binary video/RTC container framing (zero Base64 bloat, 4×DL / 6×UL HTTP/2). Mimics MP4 CDN segments, Google Video DASH, Zoom/Meet WebM calls, or HLS live streams.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            mediaPersonas.chunked(2).forEach { pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    pair.forEach { (key, title, sub) ->
                        SegmentedChipWithSub(
                            label = title,
                            sublabel = sub,
                            selected = selectedMediaProfile.equals(key, ignoreCase = true),
                            onClick = {
                                selectedMediaProfile = key
                                if (!selectedTransport.equals("media", ignoreCase = true)) {
                                    selectedTransport = "media"
                                }
                            },
                            modifier = Modifier.weight(1f)
                        )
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
            title = "SINGLE-STREAM MULTI-CARRIER STRIPING",
            trailing = {
                Text(
                    text = "LIVE · NO RESTART",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Pinned = lowest latency for manhua/web. Smart = pinned for images (seq ≤ 4) & bonds all carriers on large downloads. Striped = always bond every stream.",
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
                            onApplyAndSync(buildProtocolConfig(overrideStriped = key))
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
                text = "Proactively rotates long-lived carrier sockets (WS, Media, gRPC, H3, QUIC, XHTTP, H2, RPC, WS-H2, Asset, Hybrid) with zero stream drops to defeat stateful DPI & proxy idle caps.",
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
                            onApplyAndSync(buildProtocolConfig(overrideRotate = sec))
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
                            onApplyAndSync(buildProtocolConfig(overridePing = sec))
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        SectionCard(
            title = "CHUNK & WINDOW PROFILE",
            trailing = {
                Text(
                    text = windowProfileDetail(selectedWindow),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    color = SignalEmeraldBright
                )
            }
        ) {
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
                            onClick = { selectedWindow = key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        SectionCard(title = "PHANTOM v5 ENGINE, FEC & POWER") {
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
                                onApplyAndSync(buildProtocolConfig(overrideFec = key))
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "0-RTT Encrypted Resumption Tickets",
                subtitle = "Resume sessions & roaming with encrypted single-use tickets on flight #1",
                checked = zeroRtt,
                onCheckedChange = { zeroRtt = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "HMAC-TOTP 5-Min Rotating Paths",
                subtitle = "Deterministically rotate CDN/API endpoint URLs every 5 minutes using PSK",
                checked = totpPaths,
                onCheckedChange = { totpPaths = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Asymmetric Split-Path Swarm (UL ≠ DL)",
                subtitle = "Separate upload and download onto different carriers in PHANTOM mode to break ML flow correlation",
                checked = asymmetricSwarm,
                onCheckedChange = {
                    asymmetricSwarm = it
                    onApplyAndSync(buildProtocolConfig(overrideAsym = it))
                }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Redundant Express Lane (Live)",
                subtitle = "Mirror stream opens, window updates & small DNS packets across 2 fast carriers with receiver dedup to eliminate cellular tail spikes",
                checked = redundantCtrl,
                onCheckedChange = {
                    redundantCtrl = it
                    onApplyAndSync(buildProtocolConfig(overrideRedundant = it))
                }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Idle Power Mode",
                subtitle = "Scale pool → 1 carrier when idle > 60s to save battery",
                checked = idlePower,
                onCheckedChange = { idlePower = it }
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
    var recordSplit by remember(cfg.recordSplit, pullGen) { mutableStateOf(cfg.recordSplit) }
    var wireMask by remember(cfg.wireMask, pullGen) { mutableStateOf(cfg.wireMask) }
    var selectedMorph by remember(cfg.morphMode, pullGen) { mutableStateOf(cfg.morphMode.ifBlank { "off" }) }
    var echEnabled by remember(cfg.echEnabled, pullGen) { mutableStateOf(cfg.echEnabled) }
    var echDomainDraft by remember(cfg.echDomain, pullGen) { mutableStateOf(cfg.echDomain.ifBlank { "auto" }) }
    var probingEch by remember { mutableStateOf(false) }
    var echProbeHint by remember { mutableStateOf<String?>(null) }
    var selectedFingerprint by remember(cfg.fingerprint, pullGen) { mutableStateOf(cfg.fingerprint.ifBlank { "chrome" }) }
    var selectedPadding by remember(cfg.paddingMode, pullGen) { mutableStateOf(cfg.paddingMode.ifBlank { "balanced" }) }
    var selectedFragment by remember(cfg.fragmentMode, pullGen) { mutableStateOf(cfg.fragmentMode.ifBlank { "off" }) }
    var selectedFragDelay by remember(cfg.fragDelayMs, pullGen) { mutableIntStateOf(if (cfg.fragDelayMs in listOf(0, 5, 20)) cfg.fragDelayMs else 0) }
    var selectedUa by remember(cfg.uaProfile, pullGen) { mutableStateOf(cfg.uaProfile.ifBlank { "auto" }) }
    var customRefererDraft by remember(cfg.customReferer, pullGen) { mutableStateOf(cfg.customReferer) }
    var selectedAlpn by remember(cfg.alpnMode, pullGen) { mutableStateOf(cfg.alpnMode.ifBlank { "auto" }) }
    var selectedRekeyMin by remember(cfg.rekeyIntervalMin, pullGen) { mutableIntStateOf(cfg.rekeyIntervalMin) }
    var selectedChaff by remember(cfg.chaffMode, pullGen) { mutableStateOf(cfg.chaffMode.ifBlank { "off" }) }
    var rotatePaths by remember(cfg.rotatePaths, pullGen) { mutableStateOf(cfg.rotatePaths) }
    var customPathDraft by remember(cfg.customPath, pullGen) { mutableStateOf(normalizedPath(cfg.customPath)) }
    var sniHostDraft by remember(cfg.sniHost, pullGen) { mutableStateOf(cfg.sniHost) }
    var hostHeaderDraft by remember(cfg.hostHeader, pullGen) { mutableStateOf(cfg.hostHeader) }

    fun buildEncryptionConfig(
        overrideChaff: String = selectedChaff,
        overrideMorph: String = selectedMorph,
        overrideRekey: Int = selectedRekeyMin
    ): AetherConfig {
        val effPqEnabled = !selectedPqLevel.equals("off", ignoreCase = true)
        val next = cfg.copy(
            cipher = selectedCipher,
            pqEnabled = effPqEnabled,
            pqLevel = selectedPqLevel,
            recordSplit = recordSplit,
            wireMask = wireMask,
            morphMode = overrideMorph,
            echEnabled = echEnabled,
            echDomain = echDomainDraft.trim().ifBlank { "auto" },
            fingerprint = selectedFingerprint,
            paddingMode = selectedPadding,
            fragmentMode = selectedFragment,
            fragDelayMs = selectedFragDelay,
            uaProfile = selectedUa,
            customReferer = customRefererDraft.trim(),
            alpnMode = selectedAlpn,
            rekeyIntervalMin = overrideRekey,
            chaffMode = overrideChaff,
            rotatePaths = rotatePaths,
            customPath = normalizedPath(customPathDraft),
            sniHost = sniHostDraft.trim(),
            hostHeader = hostHeaderDraft.trim()
        )
        return next.copy(protocolProfile = inferProtocolProfile(next))
    }

    val initialPqLevel = when {
        !cfg.pqEnabled || cfg.pqLevel.equals("off", ignoreCase = true) -> "off"
        cfg.pqLevel.equals("1024", ignoreCase = true) -> "1024"
        else -> "768"
    }
    val isDirty = !selectedCipher.equals(cfg.cipher.ifBlank { "xchacha20-poly1305" }, ignoreCase = true) ||
        !selectedPqLevel.equals(initialPqLevel, ignoreCase = true) ||
        recordSplit != cfg.recordSplit ||
        wireMask != cfg.wireMask ||
        !selectedMorph.equals(cfg.morphMode.ifBlank { "off" }, ignoreCase = true) ||
        echEnabled != cfg.echEnabled ||
        !echDomainDraft.trim().ifBlank { "auto" }.equals(cfg.echDomain.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedFingerprint.equals(cfg.fingerprint.ifBlank { "chrome" }, ignoreCase = true) ||
        !selectedPadding.equals(cfg.paddingMode.ifBlank { "balanced" }, ignoreCase = true) ||
        !selectedFragment.equals(cfg.fragmentMode.ifBlank { "off" }, ignoreCase = true) ||
        selectedFragDelay != cfg.fragDelayMs ||
        !selectedUa.equals(cfg.uaProfile.ifBlank { "auto" }, ignoreCase = true) ||
        customRefererDraft.trim() != cfg.customReferer.trim() ||
        !selectedAlpn.equals(cfg.alpnMode.ifBlank { "auto" }, ignoreCase = true) ||
        selectedRekeyMin != cfg.rekeyIntervalMin ||
        !selectedChaff.equals(cfg.chaffMode.ifBlank { "off" }, ignoreCase = true) ||
        rotatePaths != cfg.rotatePaths ||
        normalizedPath(customPathDraft) != normalizedPath(cfg.customPath) ||
        sniHostDraft.trim() != cfg.sniHost.trim() ||
        hostHeaderDraft.trim() != cfg.hostHeader.trim()

    LaunchedEffect(
        isDirty, selectedCipher, selectedPqLevel, recordSplit, wireMask, selectedMorph, echEnabled, echDomainDraft, selectedFingerprint, selectedPadding,
        selectedFragment, selectedFragDelay, selectedUa, customRefererDraft, selectedAlpn, selectedRekeyMin,
        selectedChaff, rotatePaths, customPathDraft, sniHostDraft, hostHeaderDraft, cfg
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

    val echDomainPresets = listOf(
        listOf("auto" to "Auto", "cloudflare-ech.com" to "cf-ech.com", "crypto.cloudflare.com" to "crypto.cf"),
        listOf("steamdb.info" to "steamdb.info", "pcpartpicker.com" to "pcpartpicker", "comick.io" to "comick.io"),
        listOf("research.cloudflare.com" to "research.cf", "ifconfig.co" to "ifconfig.co", "sub.to" to "sub.to")
    )

    data class CipherBento(val key: String, val title: String, val badge: String, val subtitle: String)
    val ciphers = listOf(
        CipherBento("xchacha20-poly1305", "XChaCha20", "DEFAULT", "Balanced ARM64 AEAD"),
        CipherBento("aes-256-gcm", "AES-256-GCM", "HW-AES", "ARMv8 hardware crypto"),
        CipherBento("aes-128-gcm", "AES-128-GCM", "LOW-LAT", "Ultra-fast HW AEAD"),
        CipherBento("chacha20-poly1305", "ChaCha20", "RFC8439", "Standard stream AEAD"),
        CipherBento("none", "TLS-Only (VLESS)", "MAX-SPD", "Zero double-encrypt over uTLS 1.3")
    )

    val fragments = listOf(
        Triple("off", "Off", "Standard"),
        Triple("balanced", "Balanced", "40–80B"),
        Triple("strict", "Strict", "10–30B"),
        Triple("record", "SNI Split", "TLS Rec")
    )

    val fragDelays = listOf(
        Triple(0, "0 ms", "Instant"),
        Triple(5, "5 ms", "Light DPI"),
        Triple(20, "20 ms", "Stateful DPI")
    )

    val rekeyOptions = listOf(
        -1 to "Off",
        2 to "2m",
        5 to "5m",
        10 to "10m",
        30 to "30m"
    )

    val chaffModes = listOf(
        Triple("off", "Off", "Zero overhead"),
        Triple("light", "Light", "1.5–4s jitter"),
        Triple("heavy", "Heavy", "0.35–1.2s decoy")
    )

    val morphModes = listOf(
        Triple("off", "Off", "Raw frames"),
        Triple("https", "HTTPS", "512–1380B"),
        Triple("video", "Video", "1280B/MTU"),
        Triple("phantom", "PHANTOM", "Markov+TLS")
    )

    val pqLevels = listOf(
        Triple("768", "ML-KEM-768", "FIPS 203 L3"),
        Triple("1024", "ML-KEM-1024", "Max L5 PQ"),
        Triple("off", "Off", "X25519 Only")
    )

    val pathPresetsRow1 = listOf("/ws/sync", "/api/v2/events", "/cdn/assets/sync")
    val pathPresetsRow2 = listOf("/v1/telemetry/batch", "/v1/chat/stream", "/graphql")
    val pathPresetsRow3 = listOf("/v2/sync/delta", "/api/v1/rum", "/player/heartbeat")

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        SectionCard(
            title = "CIPHER SUITE",
            trailing = {
                Text(
                    text = shortCipherName(selectedCipher),
                    fontSize = 10.5.sp,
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
        }

        // Post-Quantum Hybrid Key Exchange (NIST FIPS 203 ML-KEM-768 / ML-KEM-1024 + X25519 + Transcript-v4)
        SectionCard(
            title = "POST-QUANTUM HYBRID HANDSHAKE",
            trailing = {
                Text(
                    text = pqLevelLabel(selectedPqLevel, !selectedPqLevel.equals("off", ignoreCase = true)),
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (!selectedPqLevel.equals("off", ignoreCase = true)) SignalEmeraldBright else TextDim
                )
            }
        ) {
            Text(
                text = "Combines NIST FIPS 203 ML-KEM-768 or ML-KEM-1024 with X25519 + SHA-256 Transcript-Bound HKDF v4 & blinded unlinkable SessionIDs.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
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
        }

        // Live AEAD Key Rotation (FrameRekey)
        SectionCard(
            title = "LIVE AEAD KEY ROTATION",
            trailing = {
                Text(
                    text = "${rekeyLabel(selectedRekeyMin)} · LIVE",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Rotates XChaCha20/AES-GCM session keys via encrypted FrameRekey without dropping active streams.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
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
                            onApplyAndSync(buildEncryptionConfig(overrideRekey = min))
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Genuine TLS 1.3 Encrypted Client Hello (ECH) with Third-Party Public Domains
        SectionCard(
            title = "TLS 1.3 ECH (ENCRYPTED CLIENT HELLO)",
            trailing = {
                Text(
                    text = if (echEnabled) "ECH ACTIVE" else "OFF",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (echEnabled) SignalEmeraldBright else TextDim
                )
            }
        ) {
            SwitchSettingRow(
                title = "Enable TLS 1.3 ECH",
                subtitle = "Encrypts your real SNI inside HPKE using a third-party public ECH domain (Cloudflare Edge + Clean IPs; auto-falls back on non-ECH servers)",
                checked = echEnabled,
                onCheckedChange = { echEnabled = it }
            )

            Text(
                text = "PUBLIC THIRD-PARTY ECH DOMAIN (NEVER QUERIES OUR DOMAIN)",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.7.sp,
                color = TextDim
            )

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
                                "{\"ok\":false,\"error\":\"${t.message}\"}"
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

        SectionCard(title = "uTLS BROWSER FINGERPRINT") {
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
                listOf("ios" to "iOS", "randomized" to "Random").forEach { (key, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedFingerprint.equals(key, ignoreCase = true),
                        onClick = { selectedFingerprint = key },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Browser-Matched HTTP Persona (UA + Sec-CH-UA headers)
        SectionCard(
            title = "HTTP PERSONA (USER-AGENT)",
            trailing = {
                Text(
                    text = uaProfileLabel(selectedUa),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(7.dp)
            ) {
                listOf("auto" to "Auto", "chrome" to "Chrome", "firefox" to "Firefox", "safari" to "Safari").forEach { (key, label) ->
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
                listOf("ios" to "iOS", "api_sdk" to "API SDK", "random" to "Random").forEach { (key, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedUa.equals(key, ignoreCase = true),
                        onClick = { selectedUa = key },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // TLS ALPN Mode Override (Auto / HTTP/1.1 / Force H2 / Force H3)
        SectionCard(
            title = "TLS ALPN NEGOTIATION",
            trailing = {
                Text(
                    text = alpnModeLabel(selectedAlpn),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(
                        Triple("auto", "Auto", "Fast H1.1 / Default"),
                        Triple("http/1.1", "HTTP/1.1", "No H2 Drop")
                    ).forEach { (key, label, sub) ->
                        SegmentedChipWithSub(
                            label = label,
                            sublabel = sub,
                            selected = selectedAlpn.equals(key, ignoreCase = true),
                            onClick = { selectedAlpn = key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(
                        Triple("h2", "Force H2", "HTTP/2 Dual-Conn"),
                        Triple("h3", "Force H3", "UDP/443 QUIC")
                    ).forEach { (key, label, sub) ->
                        SegmentedChipWithSub(
                            label = label,
                            sublabel = sub,
                            selected = selectedAlpn.equals(key, ignoreCase = true),
                            onClick = { selectedAlpn = key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        SectionCard(title = "ANTI-DPI PADDING") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    "balanced" to "Balanced",
                    "stealth" to "Stealth",
                    "off" to "Off"
                ).forEach { (key, label) ->
                    SelectableChip(
                        label = label,
                        selected = selectedPadding.equals(key, ignoreCase = true),
                        onClick = { selectedPadding = key },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        SectionCard(title = "TLS CLIENTHELLO FRAGMENTATION & WIRE STEALTH") {
            fragments.chunked(2).forEach { pair ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    pair.forEach { (key, label, range) ->
                        SegmentedChipWithSub(
                            label = label,
                            sublabel = range,
                            selected = selectedFragment.equals(key, ignoreCase = true),
                            onClick = { selectedFragment = key },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
            Text(
                text = "INTER-FRAGMENT JITTER DELAY",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.8.sp,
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
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "SNI-Targeted TLS Record Splitting",
                subtitle = "Always split TLS ClientHello into 3 RFC records right across the SNI hostname to defeat DPI even without TCP fragmentation",
                checked = recordSplit,
                onCheckedChange = { recordSplit = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "PSK ChaCha20 Wire Masking (Turbo)",
                subtitle = "Mask Turbo frame length headers on XHTTP/H2/gRPC/RPC/Media/Range with a PSK-derived stream so headers look like high-entropy noise",
                checked = wireMask,
                onCheckedChange = { wireMask = it }
            )
        }

        // Statistical Traffic Morphing (Live No-Restart)
        SectionCard(
            title = "STATISTICAL TRAFFIC MORPHING",
            trailing = {
                Text(
                    text = "${morphModeLabel(selectedMorph)} · LIVE",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
                )
            }
        ) {
            Text(
                text = "Shapes packet-size distribution to mimic real HTTPS browsing or 4K video streaming against ML/statistical traffic classifiers.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = TextSecondary
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                morphModes.forEach { (key, label, sub) ->
                    SegmentedChipWithSub(
                        label = label,
                        sublabel = sub,
                        selected = selectedMorph.equals(key, ignoreCase = true),
                        onClick = {
                            selectedMorph = key
                            onApplyAndSync(buildEncryptionConfig(overrideMorph = key))
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Feature #3: Traffic Shaping / Chaff Mode (Live No-Restart)
        SectionCard(
            title = "TRAFFIC SHAPING / CHAFF MODE",
            trailing = {
                Text(
                    text = "LIVE · NO RESTART",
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
                chaffModes.forEach { (key, label, sub) ->
                    SegmentedChipWithSub(
                        label = label,
                        sublabel = sub,
                        selected = selectedChaff.equals(key, ignoreCase = true),
                        onClick = {
                            selectedChaff = key
                            onApplyAndSync(buildEncryptionConfig(overrideChaff = key))
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Feature #3: 9 Polymorphic Camouflage Path Presets + Rotating Paths per Carrier (incl. gRPC & H3)
        SectionCard(title = "CAMOUFLAGE PATH & ROTATION") {
            SwitchSettingRow(
                title = "Rotate Path per Carrier",
                subtitle = "Cycle 9 polymorphic HTTPS paths across parallel carriers (works across all 14 Aether transports & Hybrid)",
                checked = rotatePaths,
                onCheckedChange = { rotatePaths = it }
            )

            listOf(pathPresetsRow1, pathPresetsRow2, pathPresetsRow3).forEach { row ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    row.forEach { preset ->
                        val sel = !rotatePaths && normalizedPath(customPathDraft).equals(preset, ignoreCase = true)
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
                                .clickable {
                                    rotatePaths = false
                                    customPathDraft = preset
                                }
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

        // Feature #3 + v5.3: Custom TLS SNI, HTTP Host & Referer/Origin Headers
        SectionCard(title = "CUSTOM SNI, HOST & REFERER") {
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
        }

        PrimaryActionButton(
            label = "Apply & Sync",
            onClick = { onApplyAndSync(buildEncryptionConfig()) }
        )
    }
}

// ---------------------------------------------------------------------------
// SUB-SCREEN 4: DNS & SHIELD
// ---------------------------------------------------------------------------

@Composable
private fun DnsShieldSubScreen(
    cfg: AetherConfig,
    pullGen: Int,
    onSyncToRailway: (AetherConfig) -> Unit,
    onPullFromRailway: (onDone: () -> Unit) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    var selectedDns by remember(cfg.dnsPreset, pullGen) { mutableStateOf(cfg.dnsPreset.ifBlank { "adguard" }) }
    var customDns by remember(cfg.customDns, pullGen) { mutableStateOf(cfg.customDns) }
    var selectedQuic by remember(cfg.quicMode, pullGen) { mutableStateOf(cfg.quicMode.ifBlank { "full" }) }
    var blockDot by remember(cfg.blockDot, pullGen) { mutableStateOf(cfg.blockDot) }
    var adblockSni by remember(cfg.adblockSni, pullGen) { mutableStateOf(cfg.adblockSni) }
    var adblockBlock by remember(cfg.adblockBlock, pullGen) { mutableStateOf(cfg.adblockBlock) }
    var adblockAllow by remember(cfg.adblockAllow, pullGen) { mutableStateOf(cfg.adblockAllow) }
    var filterAaaa by remember(cfg.filterAaaa, pullGen) { mutableStateOf(cfg.filterAaaa) }
    var fakeIp by remember(cfg.fakeIp, pullGen) { mutableStateOf(cfg.fakeIp) }
    var killSwitch by remember(cfg.killSwitch, pullGen) { mutableStateOf(cfg.killSwitch) }
    var autoConnectBoot by remember(cfg.autoConnectBoot, pullGen) { mutableStateOf(cfg.autoConnectBoot) }
    var autoSync by remember(cfg.autoSync, pullGen) { mutableStateOf(cfg.autoSync) }
    var pulling by remember { mutableStateOf(false) }

    val isDirty = !selectedDns.equals(cfg.dnsPreset.ifBlank { "adguard" }, ignoreCase = true) ||
        customDns.trim() != cfg.customDns.trim() ||
        !selectedQuic.equals(cfg.quicMode.ifBlank { "full" }, ignoreCase = true) ||
        blockDot != cfg.blockDot ||
        adblockSni != cfg.adblockSni ||
        adblockBlock.trim() != cfg.adblockBlock.trim() ||
        adblockAllow.trim() != cfg.adblockAllow.trim() ||
        filterAaaa != cfg.filterAaaa ||
        fakeIp != cfg.fakeIp ||
        killSwitch != cfg.killSwitch ||
        autoConnectBoot != cfg.autoConnectBoot ||
        autoSync != cfg.autoSync

    LaunchedEffect(isDirty, selectedDns, customDns, selectedQuic, blockDot, adblockSni, adblockBlock, adblockAllow, filterAaaa, fakeIp, killSwitch, autoConnectBoot, autoSync, cfg) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState("Sync to Railway") {
                    onSyncToRailway(
                        cfg.copy(
                            dnsPreset = selectedDns,
                            customDns = customDns.trim(),
                            quicMode = selectedQuic,
                            blockDot = blockDot,
                            adblockSni = adblockSni,
                            adblockBlock = adblockBlock.trim(),
                            adblockAllow = adblockAllow.trim(),
                            filterAaaa = filterAaaa,
                            fakeIp = fakeIp,
                            killSwitch = killSwitch,
                            autoConnectBoot = autoConnectBoot,
                            autoSync = autoSync
                        )
                    )
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    val dnsPresets = listOf(
        Triple("adguard", "AdGuard DNS (UDP)", "94.140.14.14 · Ad & tracker blocking"),
        Triple("adguard_doh", "AdGuard DoH (Encrypted)", "HTTPS/2 RFC 8484 · Encrypted adblock"),
        Triple("cloudflare_doh", "Cloudflare DoH (Encrypted)", "https://1.1.1.1/dns-query · Zero ISP snoop"),
        Triple("quad9_doh", "Quad9 DoH (Encrypted)", "https://dns.quad9.net/dns-query · Malware shield"),
        Triple("cloudflare", "Cloudflare (UDP)", "1.1.1.1 · Ultra-low-latency resolver"),
        Triple("google", "Google (UDP)", "8.8.8.8 · Global Anycast resolver"),
        Triple("custom", "Custom (UDP / DoH / DoT)", "Use https://, tls://, or IP:port upstreams")
    )

    val quicModes = listOf(
        Triple("full", "Full QUIC", "All UDP"),
        Triple("force_tcp", "Force TCP", "Block UDP 443"),
        Triple("dns_only", "DNS Only", "UDP 53 Only")
    )

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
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

        SectionCard(
            title = "QUIC / UDP MODE",
            trailing = {
                Text(
                    text = "LIVE · NO RESTART",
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
                            onSyncToRailway(
                                cfg.copy(
                                    dnsPreset = selectedDns,
                                    customDns = customDns.trim(),
                                    quicMode = key,
                                    blockDot = blockDot,
                                    adblockSni = adblockSni,
                                    adblockBlock = adblockBlock.trim(),
                                    adblockAllow = adblockAllow.trim(),
                                    filterAaaa = filterAaaa,
                                    fakeIp = fakeIp,
                                    killSwitch = killSwitch,
                                    autoConnectBoot = autoConnectBoot,
                                    autoSync = autoSync
                                )
                            )
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        SectionCard(title = "SHIELD, FAKEIP & KILL SWITCH") {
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
                title = "SNI AdBlock",
                subtitle = "Drop ad & tracker TLS handshakes on Railway server",
                checked = adblockSni,
                onCheckedChange = { adblockSni = it }
            )
            if (adblockSni) {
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
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Filter IPv6 (AAAA)",
                subtitle = "Prevent IPv6 DNS blackholes & leaks on IPv4-only servers (live)",
                checked = filterAaaa,
                onCheckedChange = { filterAaaa = it }
            )
            HorizontalDivider(color = BorderHairline, thickness = 1.dp)
            SwitchSettingRow(
                title = "Auto-Sync with Railway",
                subtitle = "Auto-apply live config changes pushed from dashboard",
                checked = autoSync,
                onCheckedChange = { autoSync = it }
            )
        }

        PrimaryActionButton(
            label = "Sync to Railway",
            onClick = {
                onSyncToRailway(
                    cfg.copy(
                        dnsPreset = selectedDns,
                        customDns = customDns.trim(),
                        quicMode = selectedQuic,
                        blockDot = blockDot,
                        adblockSni = adblockSni,
                        adblockBlock = adblockBlock.trim(),
                        adblockAllow = adblockAllow.trim(),
                        filterAaaa = filterAaaa,
                        fakeIp = fakeIp,
                        killSwitch = killSwitch,
                        autoConnectBoot = autoConnectBoot,
                        autoSync = autoSync
                    )
                )
            }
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
                text = if (pulling) "Pulling from Railway..." else "Pull from Railway",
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

@Composable
private fun BypassAppsSubScreen(
    cfg: AetherConfig,
    running: Boolean,
    onUpdateBypass: (AetherConfig) -> Unit,
    onReconnectNow: (AetherConfig) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var searchQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(true) }
    var installedApps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var dirtyWhileConnected by remember(cfg.bypassApps, cfg.bypassLan, running) {
        mutableStateOf(
            running && (
                (AetherVpnService.appliedBypassApps != null && AetherVpnService.appliedBypassApps != cfg.bypassApps) ||
                (AetherVpnService.appliedBypassLan != null && AetherVpnService.appliedBypassLan != cfg.bypassLan)
            )
        )
    }

    val bypassedSet = remember(cfg.bypassApps) { cfg.bypassSet() }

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

        if (running && dirtyWhileConnected) {
            PrimaryActionButton(
                label = "Apply Bypass (Reconnect Tunnel)",
                onClick = {
                    dirtyWhileConnected = false
                    onReconnectNow(cfg)
                }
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

        // Filter & Excluded Count Strip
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
                        text = "Excluded: ${bypassedSet.size}",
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
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentPadding = PaddingValues(top = 2.dp, bottom = 116.dp),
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
    onCopyPsk: (String) -> Unit,
    onSaveKey: (AetherConfig) -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit
) {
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
        // U13: Expanded Pro Themes + Material You + Hero Visual Style + Reduced Motion
        SectionCard(
            title = "APPEARANCE, 3D HERO & MOTION",
            trailing = {
                Text(
                    text = accentLabel(cfg.accentTheme),
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = SignalEmeraldBright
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

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    Triple("dial", "Quantum Dial", "3D Carrier Orbits"),
                    Triple("globe", "3D Globe", "Interactive Sphere")
                ).forEach { (key, title, sub) ->
                    SegmentedChipWithSub(
                        label = title,
                        sublabel = sub,
                        selected = cfg.heroStyle.equals(key, ignoreCase = true),
                        onClick = { onUpdateAppearance(cfg.copy(heroStyle = key)) },
                        modifier = Modifier.weight(1f)
                    )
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
                    onSaveKey(cfg.copy(psk = pskDraft.trim()))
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
                "Media Persona" to "${mediaProfileLabel(cfg.mediaProfile)} · 4×DL / 6×UL Binary",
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
                color = TextDim
            )
            trailing?.invoke()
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
                    color = if (selected) SignalEmeraldBright else TextDim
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
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = subtitle,
            fontSize = 10.sp,
            color = TextSecondary,
            maxLines = 1,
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
            maxLines = 1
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
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = sublabel,
            fontSize = 9.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            color = if (selected) SignalEmeraldBright.copy(alpha = 0.9f) else TextDim,
            maxLines = 1,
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
            color = OnEmeraldDark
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
private fun DownloadArrowIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        drawLine(color = color, start = Offset(w * 0.50f, h * 0.16f), end = Offset(w * 0.50f, h * 0.72f), strokeWidth = sw, cap = StrokeCap.Round)
        val chev = Path().apply {
            moveTo(w * 0.26f, h * 0.50f)
            lineTo(w * 0.50f, h * 0.74f)
            lineTo(w * 0.74f, h * 0.50f)
        }
        drawPath(path = chev, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
        drawLine(color = color, start = Offset(w * 0.22f, h * 0.88f), end = Offset(w * 0.78f, h * 0.88f), strokeWidth = sw, cap = StrokeCap.Round)
    }
}

@Composable
private fun UploadArrowIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        drawLine(color = color, start = Offset(w * 0.50f, h * 0.76f), end = Offset(w * 0.50f, h * 0.20f), strokeWidth = sw, cap = StrokeCap.Round)
        val chev = Path().apply {
            moveTo(w * 0.26f, h * 0.42f)
            lineTo(w * 0.50f, h * 0.18f)
            lineTo(w * 0.74f, h * 0.42f)
        }
        drawPath(path = chev, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
        drawLine(color = color, start = Offset(w * 0.22f, h * 0.88f), end = Offset(w * 0.78f, h * 0.88f), strokeWidth = sw, cap = StrokeCap.Round)
    }
}

@Composable
private fun SwapArrowsIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color = color, start = Offset(w * 0.16f, h * 0.34f), end = Offset(w * 0.84f, h * 0.34f), strokeWidth = sw, cap = StrokeCap.Round)
        val rightHead = Path().apply {
            moveTo(w * 0.66f, h * 0.18f)
            lineTo(w * 0.84f, h * 0.34f)
            lineTo(w * 0.66f, h * 0.50f)
        }
        drawPath(path = rightHead, color = color, style = stroke)
        drawLine(color = color, start = Offset(w * 0.84f, h * 0.68f), end = Offset(w * 0.16f, h * 0.68f), strokeWidth = sw, cap = StrokeCap.Round)
        val leftHead = Path().apply {
            moveTo(w * 0.34f, h * 0.52f)
            lineTo(w * 0.16f, h * 0.68f)
            lineTo(w * 0.34f, h * 0.84f)
        }
        drawPath(path = leftHead, color = color, style = stroke)
    }
}

@Composable
private fun ClipboardImportIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.18f, h * 0.22f),
            size = Size(w * 0.64f, h * 0.68f),
            cornerRadius = CornerRadius(2.5.dp.toPx(), 2.5.dp.toPx()),
            style = stroke
        )
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.36f, h * 0.10f),
            size = Size(w * 0.28f, h * 0.16f),
            cornerRadius = CornerRadius(1.5.dp.toPx(), 1.5.dp.toPx()),
            style = stroke
        )
        drawLine(color = color, start = Offset(w * 0.50f, h * 0.42f), end = Offset(w * 0.50f, h * 0.72f), strokeWidth = sw, cap = StrokeCap.Round)
        val chev = Path().apply {
            moveTo(w * 0.36f, h * 0.58f)
            lineTo(w * 0.50f, h * 0.73f)
            lineTo(w * 0.64f, h * 0.58f)
        }
        drawPath(path = chev, color = color, style = stroke)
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
private fun ArrowRightIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = 1.8.dp.toPx()
        val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color = color, start = Offset(w * 0.16f, h * 0.50f), end = Offset(w * 0.82f, h * 0.50f), strokeWidth = sw, cap = StrokeCap.Round)
        val head = Path().apply {
            moveTo(w * 0.56f, h * 0.24f)
            lineTo(w * 0.84f, h * 0.50f)
            lineTo(w * 0.56f, h * 0.76f)
        }
        drawPath(path = head, color = color, style = stroke)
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
