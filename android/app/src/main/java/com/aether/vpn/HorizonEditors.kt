package com.aether.vpn

import aethermobile.Aethermobile
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.os.PowerManager
import android.provider.Settings
import android.util.LruCache
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.compose.ui.platform.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.util.Locale

private val horizonAppIconCache = LruCache<String, ImageBitmap>(128)

private data class HorizonInstalledApp(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val icon: ImageBitmap?
)

private fun horizonNormalizePath(path: String): String {
    val trimmed = path.trim().trimEnd('/')
    if (trimmed.isEmpty() || trimmed.equals("/health", ignoreCase = true)) return "/ws/sync"
    return if (trimmed.startsWith("/")) trimmed else "/$trimmed"
}

private fun horizonClassifyRules(raw: String): Pair<String, String> {
    val domains = mutableListOf<String>()
    val cidrs = mutableListOf<String>()
    val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$")
    val ipv6Regex = Regex("^[0-9a-fA-F:]+(/\\d{1,3})?$")
    raw.split(",", "\n", ";", " ").map { it.trim() }.filter { it.isNotEmpty() }.forEach { rawTok ->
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

private fun horizonCombineRules(domains: String, cidrs: String): String =
    listOf(domains.trim(), cidrs.trim()).filter { it.isNotEmpty() }.joinToString(", ")

private fun horizonDnsResolverLabel(preset: String): String = when (preset.trim().lowercase(Locale.US)) {
    "adguard_doh" -> "AdGuard DoH"
    "adguard_doq" -> "AdGuard DoQ"
    "cloudflare_doh" -> "Cloudflare DoH"
    "quad9_doh" -> "Quad9 DoH"
    "cloudflare" -> "Cloudflare UDP"
    "google" -> "Google UDP"
    "custom" -> "Custom"
    else -> "AdGuard DNS"
}

private fun horizonAdblockLabel(preset: String): String = when (preset.trim().lowercase(Locale.US)) {
    "off" -> "Off"
    "hagezi_light" -> "HaGeZi Light"
    "hagezi_pro" -> "HaGeZi Pro"
    "oisd_small" -> "OISD Small"
    "oisd_big" -> "OISD Big"
    else -> "HaGeZi Light"
}

private fun horizonCipherLabel(cipher: String): String = when (cipher.trim().lowercase(Locale.US)) {
    "aes-256-gcm" -> "AES-256-GCM"
    "aes-128-gcm" -> "AES-128-GCM"
    "chacha20-poly1305" -> "ChaCha20-Poly1305"
    "none" -> "TLS-only (no inner AEAD)"
    else -> "XChaCha20-Poly1305"
}

private fun horizonFingerprintLabel(fp: String): String = when (fp.trim().lowercase(Locale.US)) {
    "firefox" -> "Firefox"
    "safari" -> "Safari"
    "ios" -> "iOS"
    "randomized" -> "Randomized"
    else -> "Chrome"
}

private fun horizonUaLabel(ua: String): String = when (ua.trim().lowercase(Locale.US)) {
    "chrome" -> "Chrome"
    "firefox" -> "Firefox"
    "safari" -> "Safari"
    "ios" -> "iOS"
    "api_sdk" -> "API SDK"
    else -> "Match TLS persona"
}

// ---------------------------------------------------------------------------
// 1. PROTOCOL & TRANSPORT EDITOR
// ---------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonProtocolEditor(
    cfg: AetherConfig,
    display: AetherDisplayState,
    pullGen: Int,
    reducedMotion: Boolean,
    onApplyAndSync: (AetherConfig) -> Unit,
    onToggleGamingMode: () -> Unit,
    onOpenAppQuic: () -> Unit,
    onDirtySaveChange: (label: String?, onApply: (() -> Unit)?) -> Unit,
    initialExpandAdvanced: Boolean = false
) {
    val hc = LocalHorizonColors.current
    val isConnected = display.phase == ConnectionPhase.CONNECTED ||
        display.phase == ConnectionPhase.CONNECTING ||
        display.phase == ConnectionPhase.RECONNECTING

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

    var showProtocolSheet by remember { mutableStateOf(false) }
    var showAdvanced by remember(initialExpandAdvanced) { mutableStateOf(initialExpandAdvanced) }
    var showPresets by remember { mutableStateOf(false) }
    var showCompatDetails by remember { mutableStateOf(display.compatibility.notices.isNotEmpty()) }

    val engines = remember { resolveProtocolEngineCatalog() }
    val currentEngineSpec = remember(selectedTransport) {
        val norm = normalizeTransport(selectedTransport)
        engines.firstOrNull { it.key == norm } ?: engines.first()
    }
    val policyCap = remember(cfg, selectedTransport, selectedOuterPolicy, selectedAlpnMode) {
        resolveTransportPolicyCapability(
            cfg = cfg,
            overrideTransport = selectedTransport,
            overrideOuterPolicy = selectedOuterPolicy,
            overrideAlpnMode = selectedAlpnMode
        )
    }

    fun buildConfig(): AetherConfig {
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
        return next.copy(protocolProfile = inferProtocolProfileInternal(next))
    }

    fun applyLiveKnob(transform: (AetherConfig) -> AetherConfig) {
        val next = transform(cfg)
        onApplyAndSync(next.copy(protocolProfile = inferProtocolProfileInternal(next)))
    }

    val reconnectFieldsChanged = !selectedTransport.equals(cfg.transport.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedOuterPolicy.equals(cfg.outerPolicy.trim(), ignoreCase = true) ||
        !selectedAlpnMode.equals(cfg.alpnMode.ifBlank { "auto" }, ignoreCase = true) ||
        selectedCarriers != cfg.carriers.coerceIn(1, 8) ||
        zeroRtt != cfg.zeroRtt ||
        directZeroCopy != cfg.directZeroCopy

    val isDirty = reconnectFieldsChanged ||
        !selectedWindow.equals(cfg.windowProfile.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedStriped.equals(cfg.stripedMode.ifBlank { "smart" }, ignoreCase = true) ||
        selectedConnRotate != cfg.connRotateSec ||
        selectedPingSec != initialPingSec ||
        idlePower != cfg.idlePower ||
        redundantCtrl != cfg.redundantCtrl ||
        !selectedFecMode.equals(cfg.fecMode.ifBlank { "auto" }, ignoreCase = true) ||
        autoHealIp != cfg.autoHealIp ||
        shadowProbe != cfg.shadowProbe ||
        h2CwndReuse != cfg.h2CwndReuse

    val saveVerb = resolveSaveBarActionLabel(isConnected = isConnected, requiresReconnect = reconnectFieldsChanged)

    LaunchedEffect(
        isDirty, saveVerb, selectedTransport, selectedOuterPolicy, selectedAlpnMode, selectedCarriers,
        selectedWindow, selectedStriped, selectedConnRotate, selectedPingSec, idlePower,
        redundantCtrl, selectedFecMode, zeroRtt, autoHealIp, shadowProbe, h2CwndReuse, directZeroCopy, cfg
    ) {
        if (isDirty) {
            onDirtySaveChange(saveVerb) { onApplyAndSync(buildConfig()) }
        } else {
            onDirtySaveChange(null, null)
        }
    }
    DisposableEffect(Unit) { onDispose { onDirtySaveChange(null, null) } }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        // 1. Tunnel Protocol row
        HorizonSectionLabel("Tunnel")
        HorizonGroupedSurface {
            HorizonListRow(
                title = "Protocol",
                subtitle = currentEngineSpec.summary,
                value = currentEngineSpec.name,
                leading = { HorizonIconRoutes(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                onClick = { showProtocolSheet = true }
            )
        }

        // 2. Connection preference (ALPN / outer HTTP policy) directly below
        HorizonSectionLabel("Connection preference")
        if (policyCap.incompatibleNotice != null) {
            HorizonNoticeCard(
                title = "Saved preference does not match ${currentEngineSpec.name}",
                body = policyCap.incompatibleNotice,
                accent = hc.workingAccent,
                primaryLabel = policyCap.suggestedFixKind?.let { "Switch to ${it.label}" },
                onPrimary = policyCap.suggestedFixKind?.let { fix ->
                    {
                        val (nextOuter, nextAlpn) = connectionPreferenceToFields(fix)
                        selectedOuterPolicy = nextOuter
                        selectedAlpnMode = nextAlpn
                    }
                }
            )
        }

        HorizonGroupedSurface {
            if (policyCap.isFixedTransport) {
                HorizonListRow(
                    title = policyCap.policyShortLabel,
                    subtitle = policyCap.fixedSummary ?: "Fixed outer transport for ${currentEngineSpec.name}.",
                    showChevron = false,
                    onClick = null
                )
            } else {
                policyCap.options.forEachIndexed { idx, opt ->
                    HorizonRadioRow(
                        title = opt.label,
                        subtitle = opt.description,
                        selected = policyCap.effectiveKind == opt.kind,
                        enabled = opt.enabled,
                        disabledNote = opt.disabledReason,
                        onClick = {
                            val (nextOuter, nextAlpn) = connectionPreferenceToFields(opt.kind)
                            selectedOuterPolicy = nextOuter
                            selectedAlpnMode = nextAlpn
                        }
                    )
                    if (idx < policyCap.options.lastIndex) {
                        HorizonInsetDivider()
                    }
                }
            }
        }

        // Plain clarification + direct shortcut to App QUIC (DNS & ad blocking)
        Column(
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = "This controls the tunnel. App QUIC is separate.",
                fontSize = 13.5.sp,
                lineHeight = 19.sp,
                color = hc.textSecondary
            )
            Text(
                text = "Open App QUIC settings",
                fontSize = 14.sp,
                lineHeight = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.navAccent,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(role = Role.Button, onClick = onOpenAppQuic)
                    .padding(vertical = 6.dp)
            )
        }

        // Compatibility summary (expandable)
        HorizonGroupedSurface {
            HorizonExpandableContainer(reducedMotion = reducedMotion) {
                HorizonListRow(
                    title = "Active path & compatibility",
                    subtitle = if (showCompatDetails) null else display.compatibility.activeNowRow,
                    value = if (showCompatDetails) "Hide" else "Details",
                    valueColor = hc.navAccent,
                    showChevron = false,
                    onClick = { showCompatDetails = !showCompatDetails }
                )
                if (showCompatDetails) {
                    HorizonInsetDivider()
                    Column(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        HorizonDetailKeyValue("Selected", display.compatibility.selectedRow)
                        HorizonDetailKeyValue("Active now", display.compatibility.activeNowRow)
                        HorizonDetailKeyValue("Status", display.compatibility.appliesAfterReconnectRow)
                        display.compatibility.notices.forEach { notice ->
                            val col = when (notice.severity) {
                                NoticeSeverity.ERROR -> hc.errorAccent
                                NoticeSeverity.WARNING -> hc.workingAccent
                                NoticeSeverity.INFO -> hc.connectedAccent
                            }
                            Text(
                                text = "${notice.title} — ${notice.detail}",
                                fontSize = 13.sp,
                                lineHeight = 19.sp,
                                color = col,
                                modifier = Modifier.padding(top = 4.dp)
                            )
                        }
                    }
                }
            }
        }

        // 3. Optional Advanced section (Paths, Connection lifetime, Transfer, Engine & recovery)
        HorizonSectionLabel("Advanced")
        HorizonGroupedSurface {
            HorizonExpandableContainer(reducedMotion = reducedMotion) {
                HorizonListRow(
                    title = "Advanced transport tuning",
                    subtitle = "Paths, connection lifetime, transfer windows, QoS, and recovery",
                    value = if (showAdvanced) "Hide" else "Show",
                    valueColor = hc.navAccent,
                    showChevron = false,
                    onClick = { showAdvanced = !showAdvanced }
                )
            }
        }

        if (showAdvanced) {
            // Quick presets (1-tap protocol profiles)
            HorizonGroupedSurface {
                HorizonExpandableContainer(reducedMotion = reducedMotion) {
                    HorizonListRow(
                        title = "Quick protocol profiles",
                        subtitle = "Apply a matched transport and tuning bundle",
                        value = if (showPresets) "Hide" else humanTransportName(cfg.protocolProfile.ifBlank { "auto" }),
                        valueColor = hc.navAccent,
                        showChevron = false,
                        onClick = { showPresets = !showPresets }
                    )
                    if (showPresets) {
                        val presets = listOf(
                            Triple("spectra", "Spectra", "Adaptive edge or direct server routing with UDP datagrams where supported."),
                            Triple("quanta", "Quanta", "Independent HTTP/3 or HTTP/2 streams without shared-stream blocking."),
                            Triple("strata", "Strata", "Multi-path swarm separating interactive and bulk traffic."),
                            Triple("phantom", "PHANTOM", "Fixed-size cell transport with cross-path recovery."),
                            Triple("mux", "Smart auto", "Automatic transport selection with adaptive windows."),
                            Triple("fast", "Fast WebSocket", "Single-layer TLS transport over WebSocket."),
                            Triple("ghost", "Strict stealth", "Vortex with strict TLS splitting and randomized persona.")
                        )
                        presets.forEach { (key, title, desc) ->
                            HorizonInsetDivider()
                            HorizonRadioRow(
                                title = title,
                                subtitle = desc,
                                selected = cfg.protocolProfile.equals(key, ignoreCase = true),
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
                }
            }

            // Paths
            HorizonSectionLabel("Paths")
            HorizonPaddedSurface {
                Text(
                    text = "Parallel carriers ($selectedCarriers)",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    color = hc.textPrimary
                )
                Text(
                    text = "Number of concurrent transport lanes opened to your server.",
                    fontSize = 13.sp,
                    color = hc.textSecondary
                )
                HorizonSegmentedPill(
                    options = listOf("1" to "1", "2" to "2", "3" to "3", "4" to "4", "6" to "6", "8" to "8"),
                    selectedKey = selectedCarriers.toString(),
                    onSelect = { selectedCarriers = it.toIntOrNull()?.coerceIn(1, 8) ?: 4 }
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Stream striping (applies live)",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    color = hc.textPrimary
                )
                HorizonSegmentedPill(
                    options = listOf("smart" to "Smart", "pinned" to "Pinned", "striped" to "Striped"),
                    selectedKey = selectedStriped,
                    onSelect = {
                        selectedStriped = it
                        applyLiveKnob { c -> c.copy(stripedMode = it) }
                    }
                )
            }

            // Connection lifetime
            HorizonSectionLabel("Connection lifetime")
            HorizonPaddedSurface {
                Text(
                    text = "Auto-rotate connections (applies live)",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    color = hc.textPrimary
                )
                Text(
                    text = "Refreshes long-lived connections before retiring the old lane.",
                    fontSize = 13.sp,
                    color = hc.textSecondary
                )
                HorizonSegmentedPill(
                    options = listOf("0" to "Off", "75" to "75s", "180" to "3m", "300" to "5m"),
                    selectedKey = selectedConnRotate.toString(),
                    onSelect = {
                        val sec = it.toIntOrNull() ?: 0
                        selectedConnRotate = sec
                        applyLiveKnob { c -> c.copy(connRotateSec = sec) }
                    }
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Keepalive ping interval (applies live)",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    color = hc.textPrimary
                )
                HorizonSegmentedPill(
                    options = listOf("10" to "10s", "15" to "15s", "30" to "30s", "60" to "60s"),
                    selectedKey = selectedPingSec.toString(),
                    onSelect = {
                        val sec = it.toIntOrNull() ?: 15
                        selectedPingSec = sec
                        applyLiveKnob { c -> c.copy(pingIntervalSec = sec) }
                    }
                )
            }

            // Transfer
            HorizonSectionLabel("Transfer")
            HorizonPaddedSurface {
                Text(
                    text = "Chunk & flow window (applies live)",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    color = hc.textPrimary
                )
                Text(
                    text = "Auto adjusts chunk sizes and windows from live network conditions.",
                    fontSize = 13.sp,
                    color = hc.textSecondary
                )
                HorizonSegmentedPill(
                    options = listOf("auto" to "Auto", "max" to "Max", "balanced" to "Balanced", "gaming" to "Gaming"),
                    selectedKey = selectedWindow,
                    onSelect = {
                        selectedWindow = it
                        applyLiveKnob { c -> c.copy(windowProfile = it) }
                    }
                )
            }

            // Engine & recovery
            HorizonSectionLabel("Engine & recovery")
            HorizonGroupedSurface {
                HorizonSwitchRow(
                    title = "Gaming low-latency QoS",
                    subtitle = "Prioritizes interactive traffic and anti-bufferbloat pacing (applies live).",
                    checked = cfg.gamingMode,
                    onCheckedChange = { onToggleGamingMode() }
                )
                HorizonInsetDivider()
                Column(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Adaptive error recovery (XOR-FEC · live)",
                        fontSize = 15.5.sp,
                        fontWeight = FontWeight.Medium,
                        color = hc.textPrimary
                    )
                    HorizonSegmentedPill(
                        options = listOf("auto" to "Auto", "always" to "Always", "off" to "Off"),
                        selectedKey = selectedFecMode,
                        onSelect = {
                            selectedFecMode = it
                            applyLiveKnob { c -> c.copy(fecMode = it) }
                        }
                    )
                }
                val isSpectraEngine = normalizeTransport(selectedTransport) == "spectra"
                if (isSpectraEngine || directZeroCopy) {
                    HorizonInsetDivider()
                    HorizonSwitchRow(
                        title = "Spectra direct zero-copy",
                        subtitle = if (isSpectraEngine) {
                            "Direct server only: avoids double encryption after TLS handshake (edge keeps full inner encryption). Reconnects."
                        } else {
                            "Saved value is inactive while using ${currentEngineSpec.name}; applies only when Spectra is active."
                        },
                        checked = directZeroCopy,
                        onCheckedChange = { directZeroCopy = it }
                    )
                }
                HorizonInsetDivider()
                HorizonSwitchRow(
                    title = "0-RTT resumption tickets",
                    subtitle = "Reuses session tickets to shorten reconnect setup (requires reconnect).",
                    checked = zeroRtt,
                    onCheckedChange = { zeroRtt = it }
                )
                HorizonInsetDivider()
                HorizonSwitchRow(
                    title = "Clean-IP auto-heal",
                    subtitle = "Re-probes Cloudflare edge IPs if latency stalls (applies live).",
                    checked = autoHealIp,
                    onCheckedChange = {
                        autoHealIp = it
                        applyLiveKnob { c -> c.copy(autoHealIp = it) }
                    }
                )
                HorizonInsetDivider()
                HorizonSwitchRow(
                    title = "Adaptive shadow probe",
                    subtitle = "Spectra & Quanta: tests the idle HTTP/3 or HTTP/2 path with a tiny background transfer instead of risking a live download (applies live).",
                    checked = shadowProbe,
                    onCheckedChange = {
                        shadowProbe = it
                        applyLiveKnob { c -> c.copy(shadowProbe = it) }
                    }
                )
                HorizonInsetDivider()
                HorizonSwitchRow(
                    title = "HTTP/2 CWND lane reuse",
                    subtitle = "Spectra & Quanta: reuses the warm idle HTTP/2 lane after clean downloads to skip cold slow-start on sequential files (applies live).",
                    checked = h2CwndReuse,
                    onCheckedChange = {
                        h2CwndReuse = it
                        applyLiveKnob { c -> c.copy(h2CwndReuse = it) }
                    }
                )
                HorizonInsetDivider()
                HorizonSwitchRow(
                    title = "Redundant express lane",
                    subtitle = "Mirrors control and DNS frames across two lanes to reduce mobile stalls (applies live).",
                    checked = redundantCtrl,
                    onCheckedChange = {
                        redundantCtrl = it
                        applyLiveKnob { c -> c.copy(redundantCtrl = it) }
                    }
                )
                HorizonInsetDivider()
                HorizonSwitchRow(
                    title = "Idle power mode",
                    subtitle = "Scales down to 1 lane after 60 seconds idle to reduce battery drain (applies live).",
                    checked = idlePower,
                    onCheckedChange = {
                        idlePower = it
                        applyLiveKnob { c -> c.copy(idlePower = it) }
                    }
                )
            }
        }
    }

    // Native bottom sheet listing EVERY engine supported in this build
    if (showProtocolSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        var expandedDetailsKey by remember { mutableStateOf<String?>(null) }
        ModalBottomSheet(
            onDismissRequest = { showProtocolSheet = false },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = HorizonSpacing.SheetRadius, topEnd = HorizonSpacing.SheetRadius),
            containerColor = hc.background,
            contentColor = hc.textPrimary,
            scrimColor = Color(0x94030716),
            contentWindowInsets = { WindowInsets(0, 0, 0, 0) }
        ) {
            SyncModalSystemBars(isDark = hc.isDark, navBarColor = hc.background)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = HorizonSpacing.OuterMargin)
                    .padding(bottom = 28.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                HorizonSheetHeader(title = "Choose protocol", onClose = { showProtocolSheet = false })
                Text(
                    text = "Select the transport engine used for your tunnel. Your saved connection preference is preserved unless you change it.",
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp,
                    color = hc.textSecondary
                )
                HorizonGroupedSurface {
                    engines.forEachIndexed { idx, spec ->
                        val isSel = normalizeTransport(selectedTransport) == spec.key
                        val showMore = expandedDetailsKey == spec.key
                        Column {
                            HorizonRadioRow(
                                title = spec.name,
                                subtitle = spec.summary,
                                selected = isSel,
                                onClick = {
                                    selectedTransport = spec.key
                                    showProtocolSheet = false
                                }
                            )
                            Text(
                                text = if (showMore) spec.details else "Learn more",
                                fontSize = 12.5.sp,
                                lineHeight = 18.sp,
                                color = if (showMore) hc.textSecondary else hc.navAccent,
                                modifier = Modifier
                                    .clickable {
                                        expandedDetailsKey = if (showMore) null else spec.key
                                    }
                                    .padding(start = 16.dp, end = 16.dp, bottom = 10.dp)
                            )
                        }
                        if (idx < engines.lastIndex) {
                            HorizonInsetDivider()
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. APPS & ROUTING EDITOR
// ---------------------------------------------------------------------------

@Composable
fun HorizonAppsRoutingEditor(
    cfg: AetherConfig,
    display: AetherDisplayState,
    running: Boolean,
    reducedMotion: Boolean,
    onUpdateBypass: (AetherConfig) -> Unit,
    onReconnectNow: (AetherConfig) -> Unit,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var searchQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }
    var showRulesEditor by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(true) }
    var installedApps by remember { mutableStateOf<List<HorizonInstalledApp>>(emptyList()) }

    var directRulesDraft by remember(cfg.directDomains, cfg.directCidrs) {
        mutableStateOf(horizonCombineRules(cfg.directDomains, cfg.directCidrs))
    }
    var proxyRulesDraft by remember(cfg.proxyDomains, cfg.proxyCidrs) {
        mutableStateOf(horizonCombineRules(cfg.proxyDomains, cfg.proxyCidrs))
    }
    var blockRulesDraft by remember(cfg.blockDomains, cfg.blockCidrs) {
        mutableStateOf(horizonCombineRules(cfg.blockDomains, cfg.blockCidrs))
    }

    val bypassedSet = remember(cfg.bypassApps) { cfg.bypassSet() }
    val isIncludeMode = cfg.splitAppMode.equals("include", ignoreCase = true)
    // Track explicit "All apps" vs "Exclude selected" choice while preserving real persisted fields
    var forceExcludePicker by remember(cfg.splitAppMode) { mutableStateOf(false) }
    val selectedModeKey = when {
        isIncludeMode -> "include"
        bypassedSet.isNotEmpty() || forceExcludePicker -> "exclude"
        else -> "all"
    }

    var dirtyWhileConnected by remember(cfg.bypassApps, cfg.bypassLan, cfg.splitAppMode, running) {
        mutableStateOf(
            running && (
                (AetherVpnService.appliedBypassApps != null && AetherVpnService.appliedBypassApps != cfg.bypassApps) ||
                (AetherVpnService.appliedSplitAppMode != null && AetherVpnService.appliedSplitAppMode != cfg.splitAppMode) ||
                (AetherVpnService.appliedBypassLan != null && AetherVpnService.appliedBypassLan != cfg.bypassLan)
            )
        )
    }

    val activeRulesCount = remember(
        cfg.directDomains, cfg.proxyDomains, cfg.blockDomains,
        cfg.directCidrs, cfg.proxyCidrs, cfg.blockCidrs
    ) {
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
                    HorizonInstalledApp(
                        packageName = appInfo.packageName,
                        label = label,
                        isSystem = isSys,
                        icon = horizonAppIconCache.get(appInfo.packageName)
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
                compareByDescending<HorizonInstalledApp> { it.packageName in bypassedSet }
                    .thenBy { it.label.lowercase(Locale.US) }
                    .thenBy { it.packageName }
            )
    }

    val navBottomPad = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 104.dp + navBottomPad),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item(key = "scope_header") {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = display.trafficScopeSummary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                    color = hc.textSecondary
                )

                // Three-choice mode selector matching actual supported modes
                HorizonGroupedSurface {
                    HorizonRadioRow(
                        title = "All apps",
                        subtitle = "Route every supported app through Aether.",
                        selected = selectedModeKey == "all",
                        onClick = {
                            forceExcludePicker = false
                            if (cfg.splitAppMode != "exclude" || cfg.bypassApps.isNotEmpty()) {
                                onUpdateBypass(cfg.copy(splitAppMode = "exclude", bypassApps = ""))
                                if (running) dirtyWhileConnected = true
                            }
                        }
                    )
                    HorizonInsetDivider()
                    HorizonRadioRow(
                        title = "Exclude selected apps",
                        subtitle = "Selected apps bypass Aether and connect directly.",
                        selected = selectedModeKey == "exclude",
                        onClick = {
                            forceExcludePicker = true
                            if (isIncludeMode) {
                                onUpdateBypass(cfg.copy(splitAppMode = "exclude"))
                                if (running) dirtyWhileConnected = true
                            }
                        }
                    )
                    HorizonInsetDivider()
                    HorizonRadioRow(
                        title = "Include only selected apps",
                        subtitle = "Only the apps you pick use Aether.",
                        selected = selectedModeKey == "include",
                        onClick = {
                            forceExcludePicker = false
                            if (!isIncludeMode) {
                                onUpdateBypass(cfg.copy(splitAppMode = "include"))
                                if (running) dirtyWhileConnected = true
                            }
                        }
                    )
                }

                if (isIncludeMode && bypassedSet.isEmpty()) {
                    HorizonNoticeCard(
                        title = "Select at least one installed app",
                        body = "Include-only mode needs at least one selected app before connecting or reconnecting.",
                        accent = hc.workingAccent
                    )
                }

                if (running && dirtyWhileConnected && !(isIncludeMode && bypassedSet.isEmpty())) {
                    HorizonNoticeCard(
                        title = "Saved · reconnect to apply",
                        body = "App and local network changes take effect after reconnecting the tunnel.",
                        accent = hc.workingAccent,
                        primaryLabel = "Reconnect",
                        onPrimary = {
                            dirtyWhileConnected = false
                            onReconnectNow(cfg)
                        }
                    )
                }

                // Separate LAN and domain/CIDR exceptions from app selection
                HorizonSectionLabel("Local network & domain rules")
                HorizonGroupedSurface {
                    HorizonSwitchRow(
                        title = "Bypass local network (LAN)",
                        subtitle = "Keep local Wi-Fi devices, printers, and routers direct.",
                        checked = cfg.bypassLan,
                        onCheckedChange = { checked ->
                            onUpdateBypass(cfg.copy(bypassLan = checked))
                            if (running) dirtyWhileConnected = true
                        }
                    )
                    HorizonInsetDivider()
                    HorizonExpandableContainer(reducedMotion = reducedMotion) {
                        HorizonListRow(
                            title = "Domain & CIDR split rules",
                            subtitle = if (activeRulesCount > 0) {
                                "$activeRulesCount active rules · applies live"
                            } else {
                                "Bypass, force proxy, or block specific domains and IP ranges"
                            },
                            value = if (showRulesEditor) "Hide" else "Edit",
                            valueColor = hc.navAccent,
                            showChevron = false,
                            onClick = { showRulesEditor = !showRulesEditor }
                        )
                        if (showRulesEditor) {
                            HorizonInsetDivider()
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                HorizonInlineTextField(
                                    value = directRulesDraft,
                                    onValueChange = { directRulesDraft = it },
                                    label = "Direct / bypass (domains or CIDRs)",
                                    placeholder = "mybank.com, 192.168.50.0/24",
                                    singleLine = false
                                )
                                HorizonInlineTextField(
                                    value = proxyRulesDraft,
                                    onValueChange = { proxyRulesDraft = it },
                                    label = "Force proxy (overrides direct)",
                                    placeholder = "api.example.com, 10.10.0.0/16",
                                    singleLine = false
                                )
                                HorizonInlineTextField(
                                    value = blockRulesDraft,
                                    onValueChange = { blockRulesDraft = it },
                                    label = "Block locally (overrides all)",
                                    placeholder = "telemetry.example.com",
                                    singleLine = false
                                )
                                HorizonPrimaryButton(
                                    label = if (running) "Apply rules now" else "Save rules",
                                    reducedMotion = reducedMotion,
                                    onClick = {
                                        val (dd, dc) = horizonClassifyRules(directRulesDraft)
                                        val (pd, pc) = horizonClassifyRules(proxyRulesDraft)
                                        val (bd, bc) = horizonClassifyRules(blockRulesDraft)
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
                                                    fun toArr(s: String) = JSONArray(
                                                        s.split(",", "\n", ";", " ").map { it.trim() }.filter { it.isNotEmpty() }
                                                    )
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
                                                    if (applied) "Split rules applied" else "Split rules saved (reconnect to apply)",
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
                    }
                }
            }
        }

        if (selectedModeKey != "all") {
            item(key = "app_search_bar") {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    HorizonSectionLabel(
                        text = if (isIncludeMode) "Selected apps (${bypassedSet.size} included)" else "Selected apps (${bypassedSet.size} excluded)",
                        trailing = if (bypassedSet.isNotEmpty()) {
                            {
                                Text(
                                    text = "Clear all",
                                    fontSize = 13.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = hc.navAccent,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable(role = Role.Button) {
                                            onUpdateBypass(cfg.copy(bypassApps = ""))
                                            if (running) dirtyWhileConnected = true
                                        }
                                        .padding(horizontal = 4.dp, vertical = 4.dp)
                                )
                            }
                        } else null
                    )
                    HorizonSearchField(
                        query = searchQuery,
                        onQueryChange = { searchQuery = it },
                        placeholder = "Search apps or package name"
                    )
                    HorizonGroupedSurface {
                        HorizonSwitchRow(
                            title = "Show system apps",
                            checked = showSystemApps,
                            onCheckedChange = { showSystemApps = it }
                        )
                    }
                }
            }

            if (loading) {
                item(key = "apps_loading") {
                    Text(
                        text = "Loading installed apps…",
                        fontSize = 14.sp,
                        color = hc.textSecondary,
                        modifier = Modifier.padding(vertical = 16.dp)
                    )
                }
            } else if (filteredApps.isEmpty()) {
                item(key = "apps_empty") {
                    Column(
                        modifier = Modifier.padding(vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "No matching apps found.",
                            fontSize = 14.sp,
                            color = hc.textSecondary
                        )
                        if (searchQuery.isNotEmpty()) {
                            Text(
                                text = "Clear search",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = hc.navAccent,
                                modifier = Modifier.clickable { searchQuery = "" }
                            )
                        }
                    }
                }
            } else {
                items(filteredApps, key = { it.packageName }) { app ->
                    val isChecked = app.packageName in bypassedSet
                    HorizonAppPickerRow(
                        app = app,
                        checked = isChecked,
                        isIncludeMode = isIncludeMode,
                        onToggle = {
                            val next = bypassedSet.toMutableSet()
                            if (isChecked) next.remove(app.packageName) else next.add(app.packageName)
                            onUpdateBypass(cfg.copy(bypassApps = next.sorted().joinToString(",")))
                            if (running) dirtyWhileConnected = true
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun HorizonAppPickerRow(
    app: HorizonInstalledApp,
    checked: Boolean,
    isIncludeMode: Boolean,
    onToggle: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    val lazyIcon by produceState<ImageBitmap?>(
        initialValue = app.icon ?: horizonAppIconCache.get(app.packageName),
        key1 = app.packageName
    ) {
        if (value == null) {
            value = withContext(Dispatchers.IO) {
                horizonAppIconCache.get(app.packageName) ?: try {
                    val drawable = context.packageManager.getApplicationIcon(app.packageName)
                    val bmp = Bitmap.createBitmap(72, 72, Bitmap.Config.ARGB_8888)
                    val c = AndroidCanvas(bmp)
                    drawable.setBounds(0, 0, 72, 72)
                    drawable.draw(c)
                    bmp.asImageBitmap().also { horizonAppIconCache.put(app.packageName, it) }
                } catch (_: Throwable) {
                    null
                }
            }
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 60.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(hc.surface)
            .semantics {
                stateDescription = when {
                    checked && isIncludeMode -> "Included in Aether"
                    checked -> "Bypassing Aether"
                    isIncludeMode -> "Not using Aether"
                    else -> "Using Aether"
                }
            }
            .clickable(role = Role.Checkbox, onClick = onToggle)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (lazyIcon != null) {
            Image(
                bitmap = lazyIcon!!,
                contentDescription = null,
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
            )
        } else {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(hc.iconTileBg),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = app.label.firstOrNull()?.uppercaseChar()?.toString() ?: "A",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = hc.textPrimary
                )
            }
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = app.label,
                fontSize = 15.sp,
                lineHeight = 20.sp,
                fontWeight = FontWeight.Medium,
                color = hc.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = app.packageName,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                color = hc.textSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Box(
            modifier = Modifier
                .size(22.dp)
                .clip(RoundedCornerShape(7.dp))
                .background(if (checked) hc.navAccent else Color.Transparent)
                .border(
                    width = 1.5.dp,
                    color = if (checked) hc.navAccent else hc.textMuted,
                    shape = RoundedCornerShape(7.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            if (checked) {
                HorizonIconCheck(color = hc.background, modifier = Modifier.size(14.dp))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. DNS & AD BLOCKING EDITOR
// ---------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonDnsAdblockEditor(
    cfg: AetherConfig,
    display: AetherDisplayState,
    pullGen: Int,
    reducedMotion: Boolean,
    onSyncToRailway: (AetherConfig) -> Unit,
    onPullFromRailway: (onDone: () -> Unit) -> Unit,
    onDirtySaveChange: (label: String?, onApply: (() -> Unit)?) -> Unit,
    initialExpandCustomLists: Boolean = false
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    val isConnected = display.phase == ConnectionPhase.CONNECTED

    var selectedDns by remember(cfg.dnsPreset, pullGen) { mutableStateOf(cfg.dnsPreset.ifBlank { "adguard" }) }
    var customDns by remember(cfg.customDns, pullGen) { mutableStateOf(cfg.customDns) }
    var selectedQuic by remember(cfg.quicMode, pullGen) { mutableStateOf(cfg.quicMode.ifBlank { "auto" }) }
    var blockDot by remember(cfg.blockDot, pullGen) { mutableStateOf(cfg.blockDot) }
    var selectedAdblockPreset by remember(cfg.adblockPreset, pullGen) { mutableStateOf(cfg.adblockPreset.ifBlank { "hagezi_light" }) }
    var adblockCustomUrls by remember(cfg.adblockCustomUrls, pullGen) { mutableStateOf(cfg.adblockCustomUrls) }
    var adblockSni by remember(cfg.adblockSni, pullGen) { mutableStateOf(cfg.adblockSni) }
    var adblockBlock by remember(cfg.adblockBlock, pullGen) { mutableStateOf(cfg.adblockBlock) }
    var adblockAllow by remember(cfg.adblockAllow, pullGen) { mutableStateOf(cfg.adblockAllow) }
    var filterAaaa by remember(cfg.filterAaaa, pullGen) { mutableStateOf(cfg.filterAaaa) }
    var fakeIp by remember(cfg.fakeIp, pullGen) { mutableStateOf(cfg.fakeIp) }
    var autoConnectBoot by remember(cfg.autoConnectBoot, pullGen) { mutableStateOf(cfg.autoConnectBoot) }
    var autoSync by remember(cfg.autoSync, pullGen) { mutableStateOf(cfg.autoSync) }

    var showResolverSheet by remember { mutableStateOf(false) }
    var showAdblockSheet by remember { mutableStateOf(false) }
    var showCustomLists by remember(initialExpandCustomLists) {
        mutableStateOf(
            initialExpandCustomLists ||
                cfg.adblockCustomUrls.isNotBlank() ||
                cfg.adblockBlock.isNotBlank() ||
                cfg.adblockAllow.isNotBlank()
        )
    }
    var pulling by remember { mutableStateOf(false) }

    fun buildConfig(): AetherConfig = cfg.copy(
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

    val saveVerb = resolveSaveBarActionLabel(isConnected = isConnected, requiresReconnect = false)

    LaunchedEffect(
        isDirty, saveVerb, selectedDns, customDns, selectedQuic, blockDot,
        selectedAdblockPreset, adblockCustomUrls, adblockSni, adblockBlock, adblockAllow,
        filterAaaa, fakeIp, autoConnectBoot, autoSync, cfg
    ) {
        if (isDirty) {
            onDirtySaveChange(saveVerb) { onSyncToRailway(buildConfig()) }
        } else {
            onDirtySaveChange(null, null)
        }
    }
    DisposableEffect(Unit) { onDispose { onDirtySaveChange(null, null) } }

    val dnsResolvers = listOf(
        Triple("adguard", "AdGuard DNS (UDP)", "94.140.14.14 · Blocks ads and trackers."),
        Triple("adguard_doh", "AdGuard DoH", "Encrypted DNS over HTTPS with ad blocking."),
        Triple("adguard_doq", "AdGuard DoQ", "Encrypted DNS over QUIC with ad blocking."),
        Triple("cloudflare_doh", "Cloudflare DoH", "Encrypted DNS over HTTPS via 1.1.1.1."),
        Triple("quad9_doh", "Quad9 DoH", "Encrypted DNS over HTTPS with threat filtering."),
        Triple("cloudflare", "Cloudflare (UDP)", "1.1.1.1 recursive resolver."),
        Triple("google", "Google (UDP)", "8.8.8.8 recursive resolver."),
        Triple("custom", "Custom upstream", "Specify https://, tls://, quic://, or IP:port upstreams.")
    )
    val adblockPresets = listOf(
        Triple("hagezi_light", "HaGeZi Light", "Balanced everyday ad and tracker blocking."),
        Triple("hagezi_pro", "HaGeZi Pro", "Broader tracker and telemetry filtering."),
        Triple("oisd_small", "OISD Small", "Compact blocklist with low breakage."),
        Triple("oisd_big", "OISD Big", "Comprehensive blocklist for ads and trackers."),
        Triple("off", "Off", "Disable server-side blocklists.")
    )
    val quicOptions = listOf(
        Triple("auto", "Auto", "Use native datagrams when available; fall back to TCP/443 otherwise."),
        Triple("full", "Full QUIC", "Tunnel app UDP/443 traffic directly."),
        Triple("force_tcp", "Force TCP", "Block app UDP/443 so apps use TCP instead."),
        Triple("dns_only", "DNS only", "Only route DNS over UDP; other UDP stays disabled.")
    )

    // Battery exemption refreshed on ON_RESUME
    val lifecycleOwner = LocalLifecycleOwner.current
    fun readBatteryExempt(): Boolean = try {
        val pm = context.getSystemService(PowerManager::class.java)
        pm?.isIgnoringBatteryOptimizations(context.packageName) == true
    } catch (_: Throwable) {
        false
    }
    var batteryExempt by remember { mutableStateOf(readBatteryExempt()) }
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, ev ->
            if (ev == Lifecycle.Event.ON_RESUME) {
                batteryExempt = readBatteryExempt()
            }
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        // 1. DNS resolver
        HorizonSectionLabel("DNS resolver")
        HorizonGroupedSurface {
            HorizonListRow(
                title = "Upstream resolver",
                value = horizonDnsResolverLabel(selectedDns),
                leading = { HorizonIconGlobe(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                onClick = { showResolverSheet = true }
            )
            if (selectedDns.equals("custom", ignoreCase = true)) {
                HorizonInsetDivider()
                Column(modifier = Modifier.padding(16.dp)) {
                    HorizonInlineTextField(
                        value = customDns,
                        onValueChange = { customDns = it },
                        label = "Custom DNS servers",
                        placeholder = "https://1.1.1.1/dns-query, tls://9.9.9.9:853"
                    )
                }
            }
        }

        // 2. Server-side ad blocking (configuration separate from measured server status)
        HorizonSectionLabel("Server-side ad blocking")
        HorizonGroupedSurface {
            HorizonListRow(
                title = "Blocklist preset",
                subtitle = "Runs on your server so filter lists do not use phone memory.",
                value = horizonAdblockLabel(selectedAdblockPreset),
                leading = { HorizonIconShield(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                onClick = { showAdblockSheet = true }
            )
            HorizonInsetDivider()
            HorizonListRow(
                title = "Server list status",
                subtitle = if (display.serverSyncFailed) {
                    "Last sync failed · existing server list remains active if previously loaded."
                } else {
                    "Measured from last server sync."
                },
                value = when {
                    selectedAdblockPreset.equals("off", ignoreCase = true) -> "Off"
                    cfg.adblockDomainsCount > 0 -> "${"%,d".format(cfg.adblockDomainsCount)} rules · ${"%,d".format(cfg.adblockBlockedCount.coerceAtLeast(0L))} blocked"
                    else -> "Not yet synced"
                },
                valueColor = if (display.serverSyncFailed) hc.workingAccent else hc.textSecondary,
                showChevron = false,
                onClick = null
            )
            HorizonInsetDivider()
            HorizonSwitchRow(
                title = "Local DNS & SNI ad blocking",
                subtitle = "Blocks matching ad domains locally on-device and drops matching TLS SNI on the exit server.",
                checked = adblockSni,
                onCheckedChange = { adblockSni = it }
            )
            if (!selectedAdblockPreset.equals("off", ignoreCase = true) || adblockSni) {
                HorizonInsetDivider()
                HorizonExpandableContainer(reducedMotion = reducedMotion) {
                    HorizonListRow(
                        title = "Custom lists & overrides",
                        subtitle = "Filter URLs, blocklist, and allowlist domains",
                        value = if (showCustomLists) "Hide" else "Edit",
                        valueColor = hc.navAccent,
                        showChevron = false,
                        onClick = { showCustomLists = !showCustomLists }
                    )
                    if (showCustomLists) {
                        HorizonInsetDivider()
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            HorizonInlineTextField(
                                value = adblockCustomUrls,
                                onValueChange = { adblockCustomUrls = it },
                                label = "Custom HTTPS filter list URLs",
                                placeholder = "https://example.com/blocklist.txt",
                                singleLine = false
                            )
                            HorizonInlineTextField(
                                value = adblockBlock,
                                onValueChange = { adblockBlock = it },
                                label = "Custom blocklist domains",
                                placeholder = "ads.example.com, tracker.net",
                                singleLine = false
                            )
                            HorizonInlineTextField(
                                value = adblockAllow,
                                onValueChange = { adblockAllow = it },
                                label = "Custom allowlist domains",
                                placeholder = "safe.example.com",
                                singleLine = false
                            )
                        }
                    }
                }
            }
        }

        // 3. App QUIC (distinct from Tunnel HTTP/3)
        HorizonSectionLabel("App QUIC (tunneled apps)")
        HorizonGroupedSurface {
            quicOptions.forEachIndexed { idx, (key, title, desc) ->
                HorizonRadioRow(
                    title = title,
                    subtitle = desc,
                    selected = selectedQuic.equals(key, ignoreCase = true),
                    onClick = {
                        selectedQuic = key
                        onSyncToRailway(cfg.copy(quicMode = key))
                    }
                )
                if (idx < quicOptions.lastIndex) {
                    HorizonInsetDivider()
                }
            }
        }
        Text(
            text = "Controls UDP/443 traffic from apps inside the tunnel (applies live). Tunnel HTTP/3 is configured under Protocol & transport.",
            fontSize = 13.sp,
            lineHeight = 19.sp,
            color = hc.textSecondary,
            modifier = Modifier.padding(horizontal = 4.dp)
        )

        // 4. Advanced DNS & device behavior
        HorizonSectionLabel("Advanced DNS & device")
        HorizonGroupedSurface {
            HorizonSwitchRow(
                title = "FakeIP local DNS",
                subtitle = "Answers DNS queries locally on-device so new connections avoid waiting for remote DNS resolution.",
                checked = fakeIp,
                onCheckedChange = { fakeIp = it }
            )
            HorizonInsetDivider()
            HorizonSwitchRow(
                title = "Block DNS-over-TLS (port 853)",
                subtitle = "Prevents apps from bypassing tunnel DNS via port 853.",
                checked = blockDot,
                onCheckedChange = { blockDot = it }
            )
            HorizonInsetDivider()
            HorizonSwitchRow(
                title = "Filter IPv6 (AAAA)",
                subtitle = "Avoids IPv6 DNS timeouts on IPv4-only servers.",
                checked = filterAaaa,
                onCheckedChange = { filterAaaa = it }
            )
            HorizonInsetDivider()
            HorizonSwitchRow(
                title = "Auto-connect on boot",
                subtitle = "Start Aether automatically after device restart.",
                checked = autoConnectBoot,
                onCheckedChange = { autoConnectBoot = it }
            )
            HorizonInsetDivider()
            HorizonSwitchRow(
                title = "Auto-sync with server",
                subtitle = "Apply configuration updates pushed from your server dashboard.",
                checked = autoSync,
                onCheckedChange = { autoSync = it }
            )
            HorizonInsetDivider()
            HorizonListRow(
                title = "Android kill switch",
                subtitle = "Configure Always-On VPN and Block connections without VPN",
                value = "Open",
                valueColor = hc.navAccent,
                onClick = {
                    try {
                        context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                    } catch (_: Throwable) {
                        Toast.makeText(context, "Open Android Settings → Network → VPN", Toast.LENGTH_LONG).show()
                    }
                }
            )
            HorizonInsetDivider()
            HorizonListRow(
                title = "Unrestricted battery",
                subtitle = if (batteryExempt) {
                    "Battery optimization is disabled for Aether."
                } else {
                    "Recommended to keep the VPN running during Doze sleep."
                },
                value = if (batteryExempt) "Exempt" else "Open",
                valueColor = if (batteryExempt) hc.connectedAccent else hc.workingAccent,
                onClick = {
                    try {
                        context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                    } catch (_: Throwable) {
                        Toast.makeText(context, "Set Aether battery mode to Unrestricted in Android Settings", Toast.LENGTH_LONG).show()
                    }
                }
            )
            HorizonInsetDivider()
            HorizonListRow(
                title = if (pulling) "Pulling settings from server…" else "Pull settings from server",
                subtitle = "Refresh server-synced DNS, adblock, and protocol settings.",
                enabled = !pulling,
                onClick = {
                    pulling = true
                    onPullFromRailway { pulling = false }
                }
            )
        }
    }

    if (showResolverSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showResolverSheet = false },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = HorizonSpacing.SheetRadius, topEnd = HorizonSpacing.SheetRadius),
            containerColor = hc.background,
            contentColor = hc.textPrimary,
            scrimColor = Color(0x94030716),
            contentWindowInsets = { WindowInsets(0, 0, 0, 0) }
        ) {
            SyncModalSystemBars(isDark = hc.isDark, navBarColor = hc.background)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = HorizonSpacing.OuterMargin)
                    .padding(bottom = 28.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                HorizonSheetHeader(title = "DNS resolver", onClose = { showResolverSheet = false })
                HorizonGroupedSurface {
                    dnsResolvers.forEachIndexed { idx, (key, title, desc) ->
                        HorizonRadioRow(
                            title = title,
                            subtitle = desc,
                            selected = selectedDns.equals(key, ignoreCase = true),
                            onClick = {
                                selectedDns = key
                                showResolverSheet = false
                            }
                        )
                        if (idx < dnsResolvers.lastIndex) HorizonInsetDivider()
                    }
                }
            }
        }
    }

    if (showAdblockSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showAdblockSheet = false },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = HorizonSpacing.SheetRadius, topEnd = HorizonSpacing.SheetRadius),
            containerColor = hc.background,
            contentColor = hc.textPrimary,
            scrimColor = Color(0x94030716),
            contentWindowInsets = { WindowInsets(0, 0, 0, 0) }
        ) {
            SyncModalSystemBars(isDark = hc.isDark, navBarColor = hc.background)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = HorizonSpacing.OuterMargin)
                    .padding(bottom = 28.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                HorizonSheetHeader(title = "Server-side ad blocking", onClose = { showAdblockSheet = false })
                HorizonGroupedSurface {
                    adblockPresets.forEachIndexed { idx, (key, title, desc) ->
                        HorizonRadioRow(
                            title = title,
                            subtitle = desc,
                            selected = selectedAdblockPreset.equals(key, ignoreCase = true),
                            onClick = {
                                selectedAdblockPreset = key
                                adblockSni = !key.equals("off", ignoreCase = true)
                                showAdblockSheet = false
                            }
                        )
                        if (idx < adblockPresets.lastIndex) HorizonInsetDivider()
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 4. ENCRYPTION & PRIVACY EDITOR (No duplicate ALPN control!)
// ---------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonEncryptionEditor(
    cfg: AetherConfig,
    display: AetherDisplayState,
    pullGen: Int,
    reducedMotion: Boolean,
    onApplyAndSync: (AetherConfig) -> Unit,
    onDirtySaveChange: (label: String?, onApply: (() -> Unit)?) -> Unit,
    initialExpandAdvancedHeaders: Boolean = false
) {
    val hc = LocalHorizonColors.current
    val scope = rememberCoroutineScope()
    val isConnected = display.phase == ConnectionPhase.CONNECTED ||
        display.phase == ConnectionPhase.CONNECTING ||
        display.phase == ConnectionPhase.RECONNECTING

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

    var selectedFingerprint by remember(cfg.fingerprint, pullGen) { mutableStateOf(cfg.fingerprint.ifBlank { "chrome" }) }
    var selectedUa by remember(cfg.uaProfile, pullGen) { mutableStateOf(cfg.uaProfile.ifBlank { "auto" }) }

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

    val initialPathMode = remember(cfg.totpPaths, cfg.rotatePaths, pullGen) {
        when {
            cfg.totpPaths -> "totp"
            cfg.rotatePaths -> "rotate"
            else -> "fixed"
        }
    }
    var selectedPathMode by remember(initialPathMode, pullGen) { mutableStateOf(initialPathMode) }
    var customPathDraft by remember(cfg.customPath, pullGen) { mutableStateOf(horizonNormalizePath(cfg.customPath)) }

    var sniHostDraft by remember(cfg.sniHost, pullGen) { mutableStateOf(cfg.sniHost) }
    var hostHeaderDraft by remember(cfg.hostHeader, pullGen) { mutableStateOf(cfg.hostHeader) }
    var customRefererDraft by remember(cfg.customReferer, pullGen) { mutableStateOf(cfg.customReferer) }
    val hasAdvancedHeaders = sniHostDraft.isNotBlank() ||
        hostHeaderDraft.isNotBlank() ||
        customRefererDraft.isNotBlank() ||
        !selectedUa.equals("auto", ignoreCase = true)

    var showAdvancedHeaders by remember(pullGen, initialExpandAdvancedHeaders) {
        mutableStateOf(initialExpandAdvancedHeaders || hasAdvancedHeaders)
    }
    var showCipherSheet by remember { mutableStateOf(false) }
    var showPresetPreview by remember { mutableStateOf(false) }

    fun shapeToFields(shape: String): Pair<String, String> = when (shape) {
        "off" -> "off" to "off"
        "https" -> "balanced" to "https"
        "video" -> "balanced" to "video"
        "phantom" -> "stealth" to "phantom"
        else -> "balanced" to "off"
    }

    fun buildConfig(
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
        val (effPad, effMorph) = if (overrideShape == initialShape) {
            cfg.paddingMode.ifBlank { "balanced" } to cfg.morphMode.ifBlank { "off" }
        } else {
            shapeToFields(overrideShape)
        }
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
            rotatePaths = overridePathMode == "rotate",
            totpPaths = overridePathMode == "totp",
            customPath = horizonNormalizePath(customPathDraft),
            sniHost = sniHostDraft.trim(),
            hostHeader = hostHeaderDraft.trim()
        )
        return next.copy(protocolProfile = inferProtocolProfileInternal(next))
    }

    fun applyLiveStealth(transform: (AetherConfig) -> AetherConfig) {
        val next = transform(cfg)
        onApplyAndSync(next.copy(protocolProfile = inferProtocolProfileInternal(next)))
    }

    val activePreset = when {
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
    val reconnectChanged = !selectedCipher.equals(cfg.cipher.ifBlank { "xchacha20-poly1305" }, ignoreCase = true) ||
        !selectedPqLevel.equals(initialPqLevel, ignoreCase = true) ||
        !selectedFingerprint.equals(cfg.fingerprint.ifBlank { "chrome" }, ignoreCase = true) ||
        !selectedUa.equals(cfg.uaProfile.ifBlank { "auto" }, ignoreCase = true) ||
        selectedFragment != initialTlsShield ||
        (if (selectedFragment == "balanced" || selectedFragment == "strict") selectedFragDelay else 0) !=
        (if (initialTlsShield == "balanced" || initialTlsShield == "strict") initialFragDelay else 0) ||
        echEnabled != cfg.echEnabled ||
        !echDomainDraft.trim().ifBlank { "auto" }.equals(cfg.echDomain.ifBlank { "auto" }, ignoreCase = true) ||
        wireMask != cfg.wireMask ||
        selectedPathMode != initialPathMode ||
        horizonNormalizePath(customPathDraft) != horizonNormalizePath(cfg.customPath) ||
        sniHostDraft.trim() != cfg.sniHost.trim() ||
        hostHeaderDraft.trim() != cfg.hostHeader.trim() ||
        customRefererDraft.trim() != cfg.customReferer.trim()

    val isDirty = reconnectChanged ||
        selectedRekeyMin != initialRekeyMin ||
        selectedShape != initialShape ||
        !selectedChaff.equals(cfg.chaffMode.ifBlank { "off" }, ignoreCase = true)

    val saveVerb = resolveSaveBarActionLabel(isConnected = isConnected, requiresReconnect = reconnectChanged)

    LaunchedEffect(
        isDirty, saveVerb, selectedCipher, selectedPqLevel, selectedRekeyMin, selectedFingerprint, selectedUa,
        selectedFragment, selectedFragDelay, echEnabled, echDomainDraft, selectedShape, wireMask, selectedChaff,
        selectedPathMode, customPathDraft, sniHostDraft, hostHeaderDraft, customRefererDraft, cfg
    ) {
        if (isDirty) {
            onDirtySaveChange(saveVerb) { onApplyAndSync(buildConfig()) }
        } else {
            onDirtySaveChange(null, null)
        }
    }
    DisposableEffect(Unit) { onDispose { onDirtySaveChange(null, null) } }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        // 1. Preset selector with preview of what it changes
        HorizonSectionLabel("Privacy preset")
        HorizonPaddedSurface {
            HorizonSegmentedPill(
                options = listOf("fast" to "Fast", "balanced" to "Balanced", "max" to "Max stealth"),
                selectedKey = activePreset,
                onSelect = { presetKey ->
                    when (presetKey) {
                        "fast" -> {
                            selectedPqLevel = "768"; selectedRekeyMin = 10; selectedFingerprint = "chrome"
                            selectedUa = "auto"; selectedFragment = "off"; selectedFragDelay = 0
                            echEnabled = false; selectedShape = "off"; wireMask = false
                            selectedChaff = "off"; selectedPathMode = "fixed"
                            onApplyAndSync(buildConfig(
                                overridePq = "768", overrideRekey = 10, overrideFp = "chrome",
                                overrideUa = "auto", overrideFrag = "off", overrideFragDelay = 0,
                                overrideEch = false, overrideShape = "off", overrideWireMask = false,
                                overrideChaff = "off", overridePathMode = "fixed"
                            ))
                        }
                        "balanced" -> {
                            selectedPqLevel = "768"; selectedRekeyMin = 10; selectedFingerprint = "chrome"
                            selectedUa = "auto"; selectedFragment = "record"; selectedFragDelay = 0
                            echEnabled = false; selectedShape = "balanced"; wireMask = true
                            selectedChaff = "off"; selectedPathMode = "totp"
                            onApplyAndSync(buildConfig(
                                overridePq = "768", overrideRekey = 10, overrideFp = "chrome",
                                overrideUa = "auto", overrideFrag = "record", overrideFragDelay = 0,
                                overrideEch = false, overrideShape = "balanced", overrideWireMask = true,
                                overrideChaff = "off", overridePathMode = "totp"
                            ))
                        }
                        "max" -> {
                            selectedPqLevel = "1024"; selectedRekeyMin = 5; selectedFingerprint = "randomized"
                            selectedUa = "auto"; selectedFragment = "strict"; selectedFragDelay = 5
                            echEnabled = true; selectedShape = "phantom"; wireMask = true
                            selectedChaff = "light"; selectedPathMode = "totp"
                            onApplyAndSync(buildConfig(
                                overridePq = "1024", overrideRekey = 5, overrideFp = "randomized",
                                overrideUa = "auto", overrideFrag = "strict", overrideFragDelay = 5,
                                overrideEch = true, overrideShape = "phantom", overrideWireMask = true,
                                overrideChaff = "light", overridePathMode = "totp"
                            ))
                        }
                    }
                }
            )
            Text(
                text = when (activePreset) {
                    "fast" -> "Fast: ML-KEM-768, standard TLS, fixed path, shaping off."
                    "balanced" -> "Balanced: ML-KEM-768, SNI record split, wire masking, balanced shaping, TOTP 5m paths."
                    "max" -> "Max stealth: ML-KEM-1024, ECH, strict TLS split (5 ms), wire masking, PHANTOM shaping, light cover traffic, TOTP 5m."
                    else -> "Custom combination of encryption, TLS, and traffic shaping settings."
                },
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = hc.textSecondary
            )
            HorizonExpandableContainer(reducedMotion = reducedMotion) {
                Text(
                    text = if (showPresetPreview) "Hide preset details" else "Compare presets",
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = hc.navAccent,
                    modifier = Modifier.clickable { showPresetPreview = !showPresetPreview }
                )
                if (showPresetPreview) {
                    Column(
                        modifier = Modifier.padding(top = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        HorizonDetailKeyValue("Fast", "ML-KEM-768 · Standard TLS · Fixed path · No padding")
                        HorizonDetailKeyValue("Balanced", "ML-KEM-768 · SNI split · Wire mask · Balanced pad · TOTP")
                        HorizonDetailKeyValue("Max stealth", "ML-KEM-1024 · ECH · Strict split · PHANTOM · Light chaff")
                    }
                }
            }
        }

        // 2. Encryption
        HorizonSectionLabel("Encryption")
        HorizonGroupedSurface {
            HorizonListRow(
                title = "Cipher",
                subtitle = if (selectedCipher.equals("none", ignoreCase = true)) {
                    "Relies on outer TLS 1.3 only without inner AEAD."
                } else {
                    "Authenticated encryption for tunnel frames."
                },
                value = horizonCipherLabel(selectedCipher),
                valueBelowLabel = LocalBloomAdaptiveControls.current,
                leading = { HorizonIconLock(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                onClick = { showCipherSheet = true }
            )
            HorizonInsetDivider()
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Post-quantum key exchange", fontSize = 15.5.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
                HorizonSegmentedPill(
                    options = listOf("768" to "ML-KEM-768", "1024" to "ML-KEM-1024", "off" to "Off"),
                    selectedKey = selectedPqLevel,
                    onSelect = { selectedPqLevel = it }
                )
            }
            HorizonInsetDivider()
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Forward-secret rekey interval (live)", fontSize = 15.5.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
                HorizonSegmentedPill(
                    options = listOf("-1" to "Off", "2" to "2m", "5" to "5m", "10" to "10m", "30" to "30m"),
                    selectedKey = selectedRekeyMin.toString(),
                    onSelect = {
                        val min = it.toIntOrNull() ?: -1
                        selectedRekeyMin = min
                        applyLiveStealth { c -> c.copy(rekeyIntervalMin = min) }
                    }
                )
            }
        }

        // 3. TLS
        HorizonSectionLabel("TLS")
        HorizonGroupedSurface {
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Browser fingerprint persona", fontSize = 15.5.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
                Text(
                    text = "Matches TLS ClientHello and HTTP headers to the same browser profile.",
                    fontSize = 13.sp,
                    color = hc.textSecondary
                )
                HorizonSegmentedPill(
                    options = listOf("chrome" to "Chrome", "firefox" to "Firefox", "safari" to "Safari"),
                    selectedKey = selectedFingerprint,
                    onSelect = { selectedFingerprint = it }
                )
                HorizonSegmentedPill(
                    options = listOf("ios" to "iOS", "randomized" to "Randomized"),
                    selectedKey = selectedFingerprint,
                    onSelect = { selectedFingerprint = it }
                )
            }
            HorizonInsetDivider()
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("TLS ClientHello shield", fontSize = 15.5.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
                HorizonSegmentedPill(
                    options = listOf("off" to "Off", "record" to "SNI split", "balanced" to "Balanced", "strict" to "Strict"),
                    selectedKey = selectedFragment,
                    onSelect = { selectedFragment = it }
                )
                if (selectedFragment == "balanced" || selectedFragment == "strict") {
                    Text("Fragment delay", fontSize = 13.5.sp, color = hc.textSecondary)
                    HorizonSegmentedPill(
                        options = listOf("0" to "0 ms", "5" to "5 ms", "20" to "20 ms"),
                        selectedKey = selectedFragDelay.toString(),
                        onSelect = { selectedFragDelay = it.toIntOrNull() ?: 0 }
                    )
                }
            }
            HorizonInsetDivider()
            HorizonSwitchRow(
                title = "TLS 1.3 ECH (Encrypted SNI)",
                subtitle = "Encrypts the real SNI when supported by the public ECH domain.",
                checked = echEnabled,
                onCheckedChange = { echEnabled = it }
            )
            if (echEnabled) {
                Column(
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    HorizonSegmentedPill(
                        options = listOf("auto" to "Auto", "cloudflare-ech.com" to "cf-ech.com", "crypto.cloudflare.com" to "crypto.cf"),
                        selectedKey = echDomainDraft.trim(),
                        onSelect = { echDomainDraft = it }
                    )
                    HorizonInlineTextField(
                        value = echDomainDraft,
                        onValueChange = { echDomainDraft = it },
                        label = "Public ECH domain",
                        placeholder = "auto or ECH-enabled domain"
                    )
                    HorizonSecondaryButton(
                        label = if (probingEch) "Checking ECH DNS record…" else "Test ECH domain",
                        reducedMotion = reducedMotion,
                        enabled = !probingEch,
                        onClick = {
                            probingEch = true
                            val target = echDomainDraft.trim().ifBlank { "auto" }
                            echProbeHint = "Fetching DNS HTTPS record for $target…"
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
                                        "Verified · ${j.optString("domain")} → ${j.optString("public_name")} (${j.optLong("rtt_ms")} ms)"
                                    } else {
                                        "Failed: ${j.optString("error", "no ECH record")}"
                                    }
                                } catch (_: Exception) {
                                    "Could not parse ECH check response"
                                }
                                probingEch = false
                            }
                        }
                    )
                    if (!echProbeHint.isNullOrBlank()) {
                        Text(
                            text = echProbeHint!!,
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            color = if (echProbeHint!!.startsWith("Verified")) hc.connectedAccent else hc.textSecondary
                        )
                    }
                }
            }
        }

        // 4. Traffic shaping & endpoint camouflage
        HorizonSectionLabel("Traffic shaping")
        HorizonGroupedSurface {
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Packet shaping (live)", fontSize = 15.5.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
                HorizonSegmentedPill(
                    options = listOf("off" to "Off", "balanced" to "Balanced", "https" to "HTTPS"),
                    selectedKey = selectedShape,
                    onSelect = {
                        selectedShape = it
                        val (pad, morph) = shapeToFields(it)
                        applyLiveStealth { c -> c.copy(paddingMode = pad, morphMode = morph) }
                    }
                )
                HorizonSegmentedPill(
                    options = listOf("video" to "Video", "phantom" to "PHANTOM"),
                    selectedKey = selectedShape,
                    onSelect = {
                        selectedShape = it
                        val (pad, morph) = shapeToFields(it)
                        applyLiveStealth { c -> c.copy(paddingMode = pad, morphMode = morph) }
                    }
                )
            }
            HorizonInsetDivider()
            HorizonSwitchRow(
                title = "PSK wire masking",
                subtitle = "Masks outer frame headers with PSK-derived keystream (requires reconnect).",
                checked = wireMask,
                onCheckedChange = { wireMask = it }
            )
            HorizonInsetDivider()
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Cover traffic (live)", fontSize = 15.5.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
                HorizonSegmentedPill(
                    options = listOf("off" to "Off", "light" to "Light", "heavy" to "Heavy"),
                    selectedKey = selectedChaff,
                    onSelect = {
                        selectedChaff = it
                        applyLiveStealth { c -> c.copy(chaffMode = it) }
                    }
                )
            }
            HorizonInsetDivider()
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Endpoint path rotation", fontSize = 15.5.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
                HorizonSegmentedPill(
                    options = listOf("fixed" to "Fixed", "rotate" to "Rotate", "totp" to "TOTP 5m"),
                    selectedKey = selectedPathMode,
                    onSelect = { selectedPathMode = it }
                )
                if (selectedPathMode == "fixed") {
                    HorizonInlineTextField(
                        value = customPathDraft,
                        onValueChange = { customPathDraft = it },
                        label = "Endpoint path",
                        placeholder = "/ws/sync"
                    )
                } else {
                    Text(
                        text = if (selectedPathMode == "totp") {
                            "Rotates paths every 5 minutes using HMAC-SHA256 with your access key."
                        } else {
                            "Cycles across 9 HTTPS paths on parallel lanes."
                        },
                        fontSize = 13.sp,
                        color = hc.textSecondary
                    )
                }
            }
        }

        // 5. Advanced headers (SNI, Host, Referer, User-Agent — NEVER ALPN!)
        HorizonSectionLabel("Advanced headers")
        HorizonGroupedSurface {
            HorizonExpandableContainer(reducedMotion = reducedMotion) {
                HorizonListRow(
                    title = "Custom headers & domain fronting",
                    subtitle = if (showAdvancedHeaders) null else "Optional TLS SNI, HTTP Host, Referer, and User-Agent override",
                    value = if (showAdvancedHeaders) "Hide" else if (hasAdvancedHeaders) "Active" else "Show",
                    valueColor = hc.navAccent,
                    showChevron = false,
                    onClick = { showAdvancedHeaders = !showAdvancedHeaders }
                )
                if (showAdvancedHeaders) {
                    HorizonInsetDivider()
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        HorizonInlineTextField(
                            value = sniHostDraft,
                            onValueChange = { sniHostDraft = it },
                            label = "Custom TLS SNI",
                            placeholder = "Leave blank to use URL host"
                        )
                        HorizonInlineTextField(
                            value = hostHeaderDraft,
                            onValueChange = { hostHeaderDraft = it },
                            label = "Custom HTTP Host header",
                            placeholder = "Leave blank to use URL host"
                        )
                        HorizonInlineTextField(
                            value = customRefererDraft,
                            onValueChange = { customRefererDraft = it },
                            label = "Custom Referer / Origin",
                            placeholder = "https://cdn.example.com/"
                        )
                        Text(
                            text = "User-Agent (${horizonUaLabel(selectedUa)})",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium,
                            color = hc.textPrimary
                        )
                        HorizonSegmentedPill(
                            options = listOf("auto" to "TLS lock", "chrome" to "Chrome", "firefox" to "Firefox"),
                            selectedKey = selectedUa,
                            onSelect = { selectedUa = it }
                        )
                        HorizonSegmentedPill(
                            options = listOf("safari" to "Safari", "ios" to "iOS", "api_sdk" to "API SDK"),
                            selectedKey = selectedUa,
                            onSelect = { selectedUa = it }
                        )
                    }
                }
            }
        }
    }

    if (showCipherSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val ciphers = listOf(
            Triple("xchacha20-poly1305", "XChaCha20-Poly1305", "Default authenticated stream cipher."),
            Triple("aes-256-gcm", "AES-256-GCM", "256-bit AES using ARMv8 hardware crypto."),
            Triple("aes-128-gcm", "AES-128-GCM", "128-bit AES hardware AEAD."),
            Triple("chacha20-poly1305", "ChaCha20-Poly1305", "Standard RFC 8439 stream AEAD."),
            Triple("none", "TLS-only (no inner AEAD)", "Disables inner encryption and relies only on outer TLS 1.3.")
        )
        ModalBottomSheet(
            onDismissRequest = { showCipherSheet = false },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = HorizonSpacing.SheetRadius, topEnd = HorizonSpacing.SheetRadius),
            containerColor = hc.background,
            contentColor = hc.textPrimary,
            scrimColor = Color(0x94030716),
            contentWindowInsets = { WindowInsets(0, 0, 0, 0) }
        ) {
            SyncModalSystemBars(isDark = hc.isDark, navBarColor = hc.background)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = HorizonSpacing.OuterMargin)
                    .padding(bottom = 28.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                HorizonSheetHeader(title = "Encryption cipher", onClose = { showCipherSheet = false })
                HorizonGroupedSurface {
                    ciphers.forEachIndexed { idx, (key, title, desc) ->
                        HorizonRadioRow(
                            title = title,
                            subtitle = desc,
                            selected = selectedCipher.equals(key, ignoreCase = true),
                            onClick = {
                                selectedCipher = key
                                showCipherSheet = false
                            }
                        )
                        if (idx < ciphers.lastIndex) HorizonInsetDivider()
                    }
                }
            }
        }
    }
}

private fun inferProtocolProfileInternal(c: AetherConfig): String = when {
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
