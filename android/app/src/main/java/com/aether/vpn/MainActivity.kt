package com.aether.vpn

import aethermobile.Aethermobile
import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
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
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal data class FloatingSaveState(
    val label: String,
    val isLiveOnly: Boolean = false,
    val onApply: () -> Unit
)

internal data class LiveTelemetry(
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
    val echAccepted: Boolean = false,
    val fakeIpActive: Boolean = false,
    val handshakeMs: Long = 0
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

// ---------------------------------------------------------------------------
// SHARED FORMATTERS & PROTOCOL HELPERS
// ---------------------------------------------------------------------------

internal fun fmtDuration(sec: Long): String {
    val h = sec / 3600
    val m = (sec % 3600) / 60
    val s = sec % 60
    return if (h > 0) {
        String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    } else {
        String.format(Locale.US, "%02d:%02d", m, s)
    }
}

internal fun extractHost(url: String): String {
    val trimmed = url.trim()
    if (trimmed.isEmpty()) return ""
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

internal fun transportLabel(transport: String): String = when (transport.lowercase(Locale.US)) {
    "phantom" -> "PHANTOM v5"
    "ws" -> "WebSocket"
    "media", "video", "stream" -> "Aether-Media"
    "range", "sse" -> "Aether-Range"
    "h3" -> "HTTP/3 QUIC"
    "quic", "quic_multi" -> "QUIC Multi"
    "xhttp" -> "XHTTP"
    "grpc" -> "gRPC"
    "h2" -> "HTTP/2"
    "rpc" -> "Aether-RPC"
    "wsh2", "ws_h2" -> "WS-H2"
    "asset" -> "Aether-Asset"
    "pulse" -> "Aether-Pulse"
    "doh" -> "Aether-DoH"
    "hybrid" -> "Aether-Hybrid"
    else -> "Auto"
}

internal fun alpnModeLabel(mode: String): String = when (mode.lowercase(Locale.US)) {
    "h3", "http/3", "http3" -> "H3"
    "h2" -> "H2"
    "http/1.1" -> "HTTP/1.1"
    else -> "Auto"
}

internal fun connRotateLabel(sec: Int): String = when {
    sec <= 0 -> "Off"
    sec % 60 == 0 -> "${sec / 60}m"
    else -> "${sec}s"
}

internal fun rekeyLabel(min: Int): String = if (min <= 0) "Off" else "${min}m"

internal fun shortCipherName(cipher: String): String = when (cipher.lowercase(Locale.US)) {
    "aes-256-gcm" -> "AES-256"
    "aes-128-gcm" -> "AES-128"
    "chacha20-poly1305" -> "ChaCha20"
    "none" -> "TLS-Only"
    else -> "XChaCha20"
}

internal fun protocolProfileLabel(profile: String): String = when (profile.lowercase(Locale.US)) {
    "phantom" -> "PHANTOM v5"
    "fast" -> "Fast"
    "ghost" -> "Ghost"
    "custom" -> "Custom"
    else -> "Balanced"
}

internal fun pqLevelLabel(level: String, pqEnabled: Boolean): String = when {
    !pqEnabled || level.equals("off", ignoreCase = true) -> "X25519"
    level.equals("1024", ignoreCase = true) -> "PQ-1024"
    else -> "PQ-768"
}

internal fun normalizedPath(path: String): String {
    val trimmed = path.trim().trimEnd('/')
    if (trimmed.isEmpty() || trimmed.equals("/health", ignoreCase = true)) return "/ws/sync"
    return if (trimmed.startsWith("/")) trimmed else "/$trimmed"
}

internal fun inferProtocolProfile(c: AetherConfig): String = when {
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

internal fun dnsLabel(preset: String): String = when (preset.lowercase(Locale.US)) {
    "adguard_doh" -> "AdGuard DoH"
    "cloudflare_doh" -> "Cloudflare DoH"
    "quad9_doh" -> "Quad9 DoH"
    "cloudflare" -> "Cloudflare"
    "google" -> "Google"
    "custom" -> "Custom"
    else -> "AdGuard"
}

// ---------------------------------------------------------------------------
// RAILWAY HTTPS & TUNNEL SYNC HELPERS
// ---------------------------------------------------------------------------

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

private fun appVersionInfo(context: Context): Pair<String, Long> = try {
    val pi = context.packageManager.getPackageInfo(context.packageName, 0)
    val name = pi.versionName ?: "11.2.0"
    val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
    name to code
} catch (_: Throwable) {
    "11.2.0" to 44L
}

private fun postConfigOverHttps(cfg: AetherConfig, includeFallback: Boolean = true): Long? {
    val candidates = syncCandidateUrls(cfg)
    if (candidates.isEmpty() || cfg.psk.isBlank()) return null
    val patchStr = cfg.toSyncPatchJson(includeFallback = includeFallback)
    val payload = patchStr.toByteArray(Charsets.UTF_8)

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

// ---------------------------------------------------------------------------
// ROOT 3-TAB CALM APPLICATION SHELL
// ---------------------------------------------------------------------------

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

    var activeTab by remember { mutableStateOf(AppTab.HOME) }
    var settingsRoute by remember { mutableStateOf<SettingsRoute>(SettingsRoute.Root) }
    var updateState by remember { mutableStateOf<UpdateUiState>(UpdateUiState.Idle) }
    var showUpdateDialog by remember { mutableStateOf(false) }

    var cfg by remember { mutableStateOf(initial) }
    val latestCfg by rememberUpdatedState(cfg)

    var telemetry by remember { mutableStateOf(LiveTelemetry()) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var syncJob by remember { mutableStateOf<Job?>(null) }
    var pendingReconnect by remember { mutableStateOf(false) }
    var pullGen by remember { mutableIntStateOf(0) }
    var floatingSave by remember { mutableStateOf<FloatingSaveState?>(null) }
    var hubPulling by remember { mutableStateOf(false) }

    val (curAppVersion, _) = remember { appVersionInfo(context) }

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
                    val runningNow = try { Aethermobile.isRunning() } catch (_: Throwable) { false }
                    var pushed = false
                    if (runningNow) {
                        pushed = try {
                            Aethermobile.pushConfigJSON(stamped.toSyncPatchJson(includeFallback = includeFallback))
                            true
                        } catch (_: Throwable) {
                            false
                        }
                    }
                    val ts = postConfigOverHttps(stamped, includeFallback = includeFallback)
                    if (ts != null) {
                        serverUpdatedAt = ts
                        true
                    } else {
                        if (pushed && shouldReconnect) delay(260L)
                        pushed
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
                if (synced) "Saved & synced with server" else "Saved locally",
                Toast.LENGTH_SHORT
            ).show()

            if (shouldReconnect) {
                pendingReconnect = false
                val stillRunning = withContext(Dispatchers.IO) {
                    try { Aethermobile.isRunning() } catch (_: Throwable) { false }
                }
                if (stillRunning || AetherVpnService.isConnecting) {
                    reconnectTunnel(latestCfg)
                }
            }
        }
    }

    fun pullFromServer(onDone: () -> Unit = {}) {
        scope.launch {
            try {
                val current = latestCfg
                if (current.psk.isBlank()) {
                    Toast.makeText(context, "Set your Access Key first", Toast.LENGTH_SHORT).show()
                    return@launch
                }
                if (syncCandidateUrls(current).isEmpty()) {
                    Toast.makeText(context, "Add a server first", Toast.LENGTH_SHORT).show()
                    return@launch
                }
                val raw = withContext(Dispatchers.IO) {
                    var inTunnel: String? = null
                    val isRunNow = try { Aethermobile.isRunning() } catch (_: Throwable) { false }
                    if (isRunNow) {
                        inTunnel = try { Aethermobile.pullConfigSync(4000L).takeIf { it.isNotBlank() } } catch (_: Throwable) { null }
                    }
                    inTunnel ?: fetchSyncOverHttps(current)
                }
                if (!raw.isNullOrBlank()) {
                    val (merged, needsReconnect) = latestCfg.mergeFromServerSync(raw, force = true)
                    cfg = merged
                    onSave(merged)
                    pullGen++
                    floatingSave = null
                    Toast.makeText(context, "Pulled settings from server", Toast.LENGTH_SHORT).show()
                    if (needsReconnect && telemetry.running) {
                        reconnectTunnel(merged)
                    }
                } else {
                    Toast.makeText(context, "Could not reach server (check URL & Access Key)", Toast.LENGTH_SHORT).show()
                }
            } finally {
                onDone()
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
            Toast.makeText(context, "Imported aether:// configuration", Toast.LENGTH_SHORT).show()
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
        scope.launch {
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
                Toast.makeText(context, "Verified update ready to install", Toast.LENGTH_SHORT).show()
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

    LaunchedEffect(Unit) {
        AetherUpdateManager.cleanupOldApks(context)
        if (AetherUpdateManager.shouldAutoCheck(context)) {
            val res = AetherUpdateManager.checkForUpdate(context, curAppVersion)
            if (res is UpdateUiState.Available) updateState = res
        }
    }

    // Layered Back Navigation: Settings sub-page → Settings Root → Home → exit
    BackHandler(enabled = activeTab != AppTab.HOME || settingsRoute != SettingsRoute.Root) {
        if (activeTab == AppTab.SETTINGS && settingsRoute != SettingsRoute.Root) {
            settingsRoute = SettingsRoute.Root
            floatingSave = null
        } else {
            activeTab = AppTab.HOME
            settingsRoute = SettingsRoute.Root
            floatingSave = null
        }
    }

    // 1-second calm telemetry & live bidirectional server sync loop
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
                    try { Aethermobile.isRunning() } catch (_: Throwable) { false }
                }
                errorText = AetherVpnService.lastError

                if (isRun) {
                    val nowMs = SystemClock.elapsedRealtime()
                    val svcStart = AetherVpnService.connectedSinceElapsedMs
                    if (svcStart > 0L) startElapsedMs = svcStart
                    else if (startElapsedMs == 0L) startElapsedMs = nowMs

                    try {
                        val statsRaw = withContext(Dispatchers.IO) { Aethermobile.getStatsJSON() }
                        val j = JSONObject(statsRaw)
                        val tx = j.optLong("tx_bytes")
                        val rx = j.optLong("rx_bytes")
                        val dtSec = if (prevElapsedMs > 0L) (nowMs - prevElapsedMs) / 1000.0 else 0.0
                        if (dtSec > 0.15 && rx >= prevRx && tx >= prevTx) {
                            val rawDown = ((rx - prevRx) * 8.0) / (dtSec * 1_000_000.0)
                            val rawUp = ((tx - prevTx) * 8.0) / (dtSec * 1_000_000.0)
                            smoothDown = if (smoothDown == 0.0) rawDown else (smoothDown * 0.45 + rawDown * 0.55)
                            smoothUp = if (smoothUp == 0.0) rawUp else (smoothUp * 0.45 + rawUp * 0.55)
                        }
                        prevTx = tx
                        prevRx = rx
                        prevElapsedMs = nowMs

                        telemetry = LiveTelemetry(
                            running = true,
                            connecting = false,
                            endpoint = j.optString("endpoint", "Connected"),
                            carriers = j.optInt("carriers"),
                            streams = j.optInt("streams"),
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
                            echAccepted = j.optBoolean("ech_accepted", false),
                            fakeIpActive = j.optBoolean("fake_ip_active", false),
                            handshakeMs = j.optLong("handshake_ms", 0L)
                        )
                    } catch (_: Throwable) {
                        telemetry = telemetry.copy(running = true, connecting = false)
                    }

                    val seq = withContext(Dispatchers.IO) {
                        try { Aethermobile.getSyncedConfigSeq() } catch (_: Throwable) { 0L }
                    }
                    if (seq > lastSyncSeq) {
                        lastSyncSeq = seq
                        val current = latestCfg
                        if (current.autoSync) {
                            val rawSync = withContext(Dispatchers.IO) {
                                try { Aethermobile.getSyncedConfigJSON() } catch (_: Throwable) { "" }
                            }
                            if (rawSync.isNotBlank()) {
                                val (merged, needsReconnect) = current.mergeFromServerSync(rawSync)
                                if (!merged.sameEffectiveSettings(current)) {
                                    cfg = merged
                                    onSave(merged)
                                    pullGen++
                                    floatingSave = null
                                    Toast.makeText(context, "Synced settings from server", Toast.LENGTH_SHORT).show()
                                    if (needsReconnect) reconnectTunnel(merged)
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
                    telemetry = LiveTelemetry(running = false, connecting = isConnectingNow)
                }

                delay(if (isConnectingNow && !isRun) 250L else 1000L)
            }
        }
    }

    var wasRunningPrev by remember { mutableStateOf(false) }
    LaunchedEffect(telemetry.running) {
        if (telemetry.running && !wasRunningPrev) {
            triggerCalmHaptic(context, connected = true)
        } else if (!telemetry.running && wasRunningPrev) {
            triggerCalmHaptic(context, connected = false)
        }
        wasRunningPrev = telemetry.running
    }

    val dynPrimary = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && cfg.accentTheme.equals("dynamic", true)) {
        dynamicDarkColorScheme(context).primary
    } else null
    val dynSecondary = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && cfg.accentTheme.equals("dynamic", true)) {
        dynamicDarkColorScheme(context).tertiary
    } else null
    val targetPalette = remember(cfg.accentTheme, cfg.amoledBlack, dynPrimary, dynSecondary) {
        buildCalmPalette(cfg.accentTheme, cfg.amoledBlack, dynPrimary, dynSecondary)
    }

    val animBg by animateColorAsState(targetPalette.bg, tween(220), label = "calmBg")
    val animCard by animateColorAsState(targetPalette.card, tween(220), label = "calmCard")
    val animElevated by animateColorAsState(targetPalette.elevated, tween(220), label = "calmElev")
    val animRecessed by animateColorAsState(targetPalette.recessed, tween(220), label = "calmRec")
    val animBorder by animateColorAsState(targetPalette.border, tween(220), label = "calmBorder")
    val animAccent by animateColorAsState(targetPalette.accent, tween(220), label = "calmAcc")
    val animAccentSoft by animateColorAsState(targetPalette.accentSoft, tween(220), label = "calmAccSoft")
    val animAccentBright by animateColorAsState(targetPalette.accentBright, tween(220), label = "calmAccBrt")

    val livePalette = targetPalette.copy(
        bg = animBg,
        card = animCard,
        elevated = animElevated,
        recessed = animRecessed,
        border = animBorder,
        accent = animAccent,
        accentSoft = animAccentSoft,
        accentBright = animAccentBright
    )

    val colorScheme = darkColorScheme(
        primary = livePalette.accent,
        onPrimary = livePalette.onAccent,
        secondary = livePalette.accentBright,
        background = livePalette.bg,
        onBackground = livePalette.textPrimary,
        surface = livePalette.card,
        onSurface = livePalette.textPrimary,
        surfaceVariant = livePalette.elevated,
        onSurfaceVariant = livePalette.textSecondary,
        outline = livePalette.border,
        error = livePalette.danger,
        onError = livePalette.textPrimary
    )

    val hasUpdateBadge = updateState is UpdateUiState.Available || updateState is UpdateUiState.ReadyToInstall

    CompositionLocalProvider(LocalCalmPalette provides livePalette) {
        MaterialTheme(colorScheme = colorScheme) {
            Scaffold(
                containerColor = livePalette.bg,
                contentWindowInsets = WindowInsets(0, 0, 0, 0),
                bottomBar = {
                    Column(modifier = Modifier.background(livePalette.bg)) {
                        val curFloating = floatingSave
                        CalmSaveBar(
                            visible = curFloating != null && activeTab != AppTab.HOME,
                            label = curFloating?.label ?: "",
                            isLiveOnly = curFloating?.isLiveOnly ?: true,
                            onApply = { curFloating?.onApply?.invoke() }
                        )
                        CalmBottomBar(
                            selectedTab = activeTab,
                            onSelect = { nextTab ->
                                activeTab = nextTab
                                settingsRoute = SettingsRoute.Root
                                floatingSave = null
                            },
                            hasUpdateBadge = hasUpdateBadge
                        )
                    }
                }
            ) { innerPad ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPad)
                        .background(livePalette.bg)
                ) {
                    AnimatedContent(
                        targetState = activeTab,
                        transitionSpec = { fadeIn(tween(150)) togetherWith fadeOut(tween(120)) },
                        label = "calmMainTab"
                    ) { curTab ->
                        when (curTab) {
                            AppTab.HOME -> CalmHomeScreen(
                                cfg = cfg,
                                telemetry = telemetry,
                                updateState = updateState,
                                errorText = errorText,
                                onDismissError = {
                                    AetherVpnService.lastError = null
                                    errorText = null
                                },
                                onOpenUpdateDialog = { showUpdateDialog = true },
                                onToggleConnect = {
                                    if (telemetry.running || telemetry.connecting) {
                                        onDisconnect()
                                    } else if (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank()) {
                                        Toast.makeText(context, "Add a server first", Toast.LENGTH_SHORT).show()
                                        activeTab = AppTab.SERVERS
                                    } else {
                                        onConnect(cfg)
                                    }
                                },
                                onOpenServers = { activeTab = AppTab.SERVERS },
                                onQuickFastest = { onDone ->
                                    val nodes = cfg.savedNodes
                                    if (nodes.size < 2) {
                                        Toast.makeText(context, "Add 2 or more servers first", Toast.LENGTH_SHORT).show()
                                        onDone()
                                    } else {
                                        scope.launch {
                                            val bestPair = withContext(Dispatchers.IO) {
                                                val req = JSONArray()
                                                nodes.forEach { n ->
                                                    val isPaas = n.url.contains("railway.app", true) || n.url.contains("onrender.com", true)
                                                    val useIp = if (!isPaas) n.cfCleanIp.ifBlank { cfg.cfCleanIp }.trim() else ""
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
                                                runCatching {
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
                                                }
                                                bestNode?.let { it to bestMs }
                                            }
                                            if (bestPair != null) {
                                                val (best, ms) = bestPair
                                                val changed = !best.url.trim().equals(cfg.primaryUrl.trim(), ignoreCase = true)
                                                val updated = if (changed) cfg.copy(primaryUrl = best.url, fallbackUrl = cfg.primaryUrl) else cfg
                                                cfg = updated
                                                onSave(updated)
                                                Toast.makeText(context, "Fastest: ${best.name} ($ms ms)", Toast.LENGTH_SHORT).show()
                                                if (changed && telemetry.running) reconnectTunnel(updated)
                                            } else {
                                                Toast.makeText(context, "No reachable servers right now", Toast.LENGTH_SHORT).show()
                                            }
                                            onDone()
                                        }
                                    }
                                }
                            )

                            AppTab.SERVERS -> NodesFleetScreen(
                                cfg = cfg,
                                pullGen = pullGen,
                                onSaveAndSync = { updated ->
                                    val reconnect = updated.toCoreJson() != cfg.toCoreJson()
                                    syncToRailway(updated, reconnectIfNeeded = reconnect)
                                },
                                onImportUri = { importShareUriFromClipboard() },
                                onFloatingChange = { lbl, liveOnly, act ->
                                    floatingSave = if (lbl != null && act != null) {
                                        FloatingSaveState(lbl, liveOnly, act)
                                    } else null
                                }
                            )

                            AppTab.SETTINGS -> CalmSettingsScreen(
                                route = settingsRoute,
                                onNavigate = { nextRoute ->
                                    floatingSave = null
                                    settingsRoute = nextRoute
                                },
                                cfg = cfg,
                                pullGen = pullGen,
                                running = telemetry.running,
                                currentVersion = curAppVersion,
                                updateState = updateState,
                                pulling = hubPulling,
                                onSyncConfig = { updated, reconnect ->
                                    syncToRailway(updated, reconnectIfNeeded = reconnect)
                                },
                                onSaveLocalConfig = { updated, reconnect ->
                                    cfg = updated
                                    onSave(updated)
                                    if (reconnect && telemetry.running) {
                                        reconnectTunnel(updated)
                                    }
                                },
                                onToggleAutoSync = { enabled ->
                                    val updated = cfg.copy(autoSync = enabled)
                                    cfg = updated
                                    onSave(updated)
                                    if (telemetry.running) {
                                        scope.launch(Dispatchers.IO) {
                                            try { Aethermobile.pushConfigJSON("{\"auto_sync\":$enabled}") } catch (_: Throwable) {}
                                        }
                                    }
                                },
                                onToggleFakeIp = { enabled ->
                                    if (telemetry.running) {
                                        scope.launch(Dispatchers.IO) {
                                            try { Aethermobile.setFakeIP(enabled) } catch (_: Throwable) {}
                                        }
                                    }
                                },
                                onPullSync = {
                                    if (!hubPulling) {
                                        hubPulling = true
                                        pullFromServer { hubPulling = false }
                                    }
                                },
                                onPushSync = { syncToRailway(latestCfg, reconnectIfNeeded = false) },
                                onImportUri = { importShareUriFromClipboard() },
                                onCopyUri = { copyShareUriToClipboard() },
                                onCheckUpdates = { triggerManualUpdateCheck(openDialogOnResult = true) },
                                onOpenUpdateDialog = { showUpdateDialog = true },
                                onFloatingSave = { floatingSave = it }
                            )
                        }
                    }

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
