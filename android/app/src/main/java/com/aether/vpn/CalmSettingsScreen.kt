package com.aether.vpn

import aethermobile.Aethermobile
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.os.Build
import android.provider.Settings
import android.util.LruCache
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.Locale

sealed class SettingsRoute {
    data object Root : SettingsRoute()
    data object Preset : SettingsRoute()
    data object Dns : SettingsRoute()
    data object SplitApps : SettingsRoute()
    data object SyncBackup : SettingsRoute()
    data object Appearance : SettingsRoute()
    data object AdvProtocol : SettingsRoute()
    data object AdvStealth : SettingsRoute()
    data object AdvDiagnostics : SettingsRoute()
    data object AdvAccessKey : SettingsRoute()
}

private data class CalmAppItem(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val icon: ImageBitmap?
)

private val calmAppIconCache = LruCache<String, ImageBitmap>(96)

@Composable
internal fun CalmSettingsScreen(
    route: SettingsRoute,
    onNavigate: (SettingsRoute) -> Unit,
    cfg: AetherConfig,
    pullGen: Int,
    running: Boolean,
    currentVersion: String,
    updateState: UpdateUiState,
    pulling: Boolean,
    onSyncConfig: (AetherConfig, reconnectIfNeeded: Boolean) -> Unit,
    onSaveLocalConfig: (AetherConfig, reconnectIfNeeded: Boolean) -> Unit,
    onToggleAutoSync: (Boolean) -> Unit,
    onToggleFakeIp: (Boolean) -> Unit,
    onPullSync: () -> Unit,
    onPushSync: () -> Unit,
    onImportUri: () -> Unit,
    onCopyUri: () -> Unit,
    onCheckUpdates: () -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    AnimatedContent(
        targetState = route,
        transitionSpec = { fadeIn(tween(150)) togetherWith fadeOut(tween(120)) },
        label = "settingsRouteAnim"
    ) { curRoute ->
        when (curRoute) {
            SettingsRoute.Root -> SettingsRootPage(
                cfg = cfg,
                currentVersion = currentVersion,
                updateState = updateState,
                onNavigate = onNavigate,
                onToggleBoot = { checked -> onSaveLocalConfig(cfg.copy(autoConnectBoot = checked), false) },
                onCheckUpdates = onCheckUpdates,
                onOpenUpdateDialog = onOpenUpdateDialog
            )
            SettingsRoute.Preset -> PresetSubPage(
                cfg = cfg,
                onBack = { onNavigate(SettingsRoute.Root) },
                onSelectPreset = { profile ->
                    val next = cfg.withProtocolProfile(profile)
                    onSyncConfig(next, true)
                }
            )
            SettingsRoute.Dns -> DnsSubPage(
                cfg = cfg,
                pullGen = pullGen,
                onBack = { onNavigate(SettingsRoute.Root) },
                onApply = { updated ->
                    if (updated.fakeIp != cfg.fakeIp) onToggleFakeIp(updated.fakeIp)
                    onSyncConfig(updated, false)
                },
                onFloatingSave = onFloatingSave
            )
            SettingsRoute.SplitApps -> SplitAppsSubPage(
                cfg = cfg,
                running = running,
                onBack = { onNavigate(SettingsRoute.Root) },
                onUpdateBypass = { updated -> onSaveLocalConfig(updated, false) },
                onReconnectNow = { updated -> onSaveLocalConfig(updated, true) }
            )
            SettingsRoute.SyncBackup -> SyncBackupSubPage(
                cfg = cfg,
                pulling = pulling,
                onBack = { onNavigate(SettingsRoute.Root) },
                onToggleAutoSync = onToggleAutoSync,
                onPullSync = onPullSync,
                onPushSync = onPushSync,
                onImportUri = onImportUri,
                onCopyUri = onCopyUri
            )
            SettingsRoute.Appearance -> AppearanceSubPage(
                cfg = cfg,
                onBack = { onNavigate(SettingsRoute.Root) },
                onUpdateAppearance = { updated -> onSaveLocalConfig(updated, false) }
            )
            SettingsRoute.AdvProtocol -> AdvProtocolSubPage(
                cfg = cfg,
                pullGen = pullGen,
                onBack = { onNavigate(SettingsRoute.Root) },
                onApply = { updated, reconnect -> onSyncConfig(updated, reconnect) },
                onFloatingSave = onFloatingSave
            )
            SettingsRoute.AdvStealth -> AdvStealthSubPage(
                cfg = cfg,
                pullGen = pullGen,
                onBack = { onNavigate(SettingsRoute.Root) },
                onApply = { updated, reconnect -> onSyncConfig(updated, reconnect) },
                onFloatingSave = onFloatingSave
            )
            SettingsRoute.AdvDiagnostics -> AdvDiagnosticsSubPage(
                cfg = cfg,
                running = running,
                onBack = { onNavigate(SettingsRoute.Root) },
                onSelectTransport = { tr ->
                    val next = cfg.copy(transport = tr)
                    onSyncConfig(next.copy(protocolProfile = inferProtocolProfile(next)), true)
                }
            )
            SettingsRoute.AdvAccessKey -> AdvAccessKeySubPage(
                cfg = cfg,
                onBack = { onNavigate(SettingsRoute.Root) },
                onSaveKey = { updated, pskChanged -> onSaveLocalConfig(updated, pskChanged) }
            )
        }
    }
}

// ---------------------------------------------------------------------------
// SETTINGS ROOT
// ---------------------------------------------------------------------------

@Composable
private fun SettingsRootPage(
    cfg: AetherConfig,
    currentVersion: String,
    updateState: UpdateUiState,
    onNavigate: (SettingsRoute) -> Unit,
    onToggleBoot: (Boolean) -> Unit,
    onCheckUpdates: () -> Unit,
    onOpenUpdateDialog: () -> Unit
) {
    val p = LocalCalmPalette.current
    val context = LocalContext.current
    val bypassedCount = remember(cfg.bypassApps) { cfg.bypassSet().size }
    val lockdownOn = AetherVpnService.systemLockdownEnabled

    val updateValue = when (updateState) {
        is UpdateUiState.Checking -> "Checking…"
        is UpdateUiState.Available -> "v${updateState.release.versionName} available"
        is UpdateUiState.ReadyToInstall -> "Ready to install"
        is UpdateUiState.Downloading -> "Downloading…"
        else -> "v$currentVersion"
    }
    val updateColor = when (updateState) {
        is UpdateUiState.Available, is UpdateUiState.ReadyToInstall -> p.connecting
        else -> p.textSecondary
    }

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Settings")

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            CalmSectionGroup(title = "Connection") {
                CalmSettingRow(
                    title = "Connection Preset",
                    subtitle = "One-tap protocol & stealth profile",
                    value = protocolProfileLabel(cfg.protocolProfile),
                    onClick = { onNavigate(SettingsRoute.Preset) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "DNS & Ad Blocking",
                    subtitle = "Resolver, Fake-IP, and tracker filters",
                    value = dnsLabel(cfg.dnsPreset),
                    onClick = { onNavigate(SettingsRoute.Dns) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Split Tunneling",
                    subtitle = "Choose apps that bypass the VPN",
                    value = if (bypassedCount == 0) "All apps" else "$bypassedCount bypassed",
                    onClick = { onNavigate(SettingsRoute.SplitApps) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Kill Switch",
                    subtitle = "Always-on VPN & block without VPN in Android",
                    value = if (lockdownOn) "Active" else "System",
                    valueColor = if (lockdownOn) p.connected else p.textSecondary,
                    onClick = {
                        try {
                            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                        } catch (_: Throwable) {
                            Toast.makeText(
                                context,
                                "Open Android Settings → Network → VPN to enable Always-on & Block without VPN",
                                Toast.LENGTH_LONG
                            ).show()
                        }
                    }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "Connect on boot",
                    subtitle = "Start AetherVPN automatically after restart",
                    checked = cfg.autoConnectBoot,
                    onCheckedChange = onToggleBoot
                )
            }

            CalmSectionGroup(title = "Sync & Appearance") {
                CalmSettingRow(
                    title = "Sync & Backup",
                    subtitle = "Railway cloud sync and aether:// links",
                    value = if (cfg.autoSync) "Auto on" else "Manual",
                    onClick = { onNavigate(SettingsRoute.SyncBackup) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Appearance",
                    subtitle = if (cfg.amoledBlack) "Pure Black surface" else "Soft Slate surface",
                    value = calmAccentName(cfg.accentTheme),
                    onClick = { onNavigate(SettingsRoute.Appearance) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "App Updates",
                    subtitle = "Signed releases with SHA-256 verification",
                    value = updateValue,
                    valueColor = updateColor,
                    onClick = {
                        if (updateState is UpdateUiState.Available || updateState is UpdateUiState.ReadyToInstall) {
                            onOpenUpdateDialog()
                        } else {
                            onCheckUpdates()
                        }
                    }
                )
            }

            CalmSectionGroup(title = "Advanced") {
                CalmSettingRow(
                    title = "Protocol & Multi-Path",
                    subtitle = "All 16 transports, carriers, FEC & 0-RTT",
                    value = "${transportLabel(cfg.transport)} · ${cfg.carriers}×",
                    onClick = { onNavigate(SettingsRoute.AdvProtocol) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Stealth & Encryption",
                    subtitle = "Cipher, Post-Quantum, ECH & TLS spoofing",
                    value = "${shortCipherName(cfg.cipher)} · ${pqLevelLabel(cfg.pqLevel, cfg.pqEnabled)}",
                    onClick = { onNavigate(SettingsRoute.AdvStealth) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Diagnostics",
                    subtitle = "Speed test, transport probe & live traffic",
                    onClick = { onNavigate(SettingsRoute.AdvDiagnostics) }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Access Key",
                    subtitle = "Pre-shared authentication key",
                    value = if (cfg.psk.isNotBlank()) "Configured" else "Not set",
                    valueColor = if (cfg.psk.isNotBlank()) p.connected else p.connecting,
                    onClick = { onNavigate(SettingsRoute.AdvAccessKey) }
                )
            }

            Spacer(Modifier.height(24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 1: CONNECTION PRESET
// ---------------------------------------------------------------------------

@Composable
private fun PresetSubPage(
    cfg: AetherConfig,
    onBack: () -> Unit,
    onSelectPreset: (String) -> Unit
) {
    val active = cfg.protocolProfile.ifBlank { "mux" }
    val presets = listOf(
        Triple("phantom", "PHANTOM v5 (Recommended)", "Multi-path swarm with Post-Quantum encryption, 0-RTT, XOR-FEC, and rotating paths."),
        Triple("mux", "Balanced (Aether-Mux)", "Automatic transport selection with Chrome TLS fingerprint and balanced padding."),
        Triple("fast", "Maximum Speed (Aether-Fast)", "WebSocket with zero double-encryption over uTLS 1.3 for top raw throughput."),
        Triple("ghost", "Heavy Stealth (Aether-Ghost)", "XHTTP with randomized uTLS, strict TLS fragmentation, and stealth padding.")
    )

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Connection Preset", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            CalmSectionGroup(
                footer = "Choosing a preset updates your protocol and stealth defaults immediately and syncs them with your server."
            ) {
                presets.forEachIndexed { idx, (key, title, desc) ->
                    if (idx > 0) CalmRowDivider()
                    CalmRadioRow(
                        title = title,
                        subtitle = desc,
                        selected = active.equals(key, ignoreCase = true),
                        onClick = { onSelectPreset(key) }
                    )
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 2: DNS & AD BLOCKING
// ---------------------------------------------------------------------------

@Composable
private fun DnsSubPage(
    cfg: AetherConfig,
    pullGen: Int,
    onBack: () -> Unit,
    onApply: (AetherConfig) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val p = LocalCalmPalette.current
    var selectedDns by remember(cfg.dnsPreset, pullGen) { mutableStateOf(cfg.dnsPreset.ifBlank { "adguard" }) }
    var customDns by remember(cfg.customDns, pullGen) { mutableStateOf(cfg.customDns) }
    var selectedQuic by remember(cfg.quicMode, pullGen) { mutableStateOf(cfg.quicMode.ifBlank { "full" }) }
    var fakeIp by remember(cfg.fakeIp, pullGen) { mutableStateOf(cfg.fakeIp) }
    var blockDot by remember(cfg.blockDot, pullGen) { mutableStateOf(cfg.blockDot) }
    var filterAaaa by remember(cfg.filterAaaa, pullGen) { mutableStateOf(cfg.filterAaaa) }
    var adblockSni by remember(cfg.adblockSni, pullGen) { mutableStateOf(cfg.adblockSni) }
    var adblockBlock by remember(cfg.adblockBlock, pullGen) { mutableStateOf(cfg.adblockBlock) }
    var adblockAllow by remember(cfg.adblockAllow, pullGen) { mutableStateOf(cfg.adblockAllow) }

    val isDirty = !selectedDns.equals(cfg.dnsPreset.ifBlank { "adguard" }, ignoreCase = true) ||
        customDns.trim() != cfg.customDns.trim() ||
        !selectedQuic.equals(cfg.quicMode.ifBlank { "full" }, ignoreCase = true) ||
        fakeIp != cfg.fakeIp ||
        blockDot != cfg.blockDot ||
        filterAaaa != cfg.filterAaaa ||
        adblockSni != cfg.adblockSni ||
        adblockBlock.trim() != cfg.adblockBlock.trim() ||
        adblockAllow.trim() != cfg.adblockAllow.trim()

    LaunchedEffect(isDirty, selectedDns, customDns, selectedQuic, fakeIp, blockDot, filterAaaa, adblockSni, adblockBlock, adblockAllow, cfg) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState("Apply DNS changes", isLiveOnly = true) {
                    onApply(
                        cfg.copy(
                            dnsPreset = selectedDns,
                            customDns = customDns.trim(),
                            quicMode = selectedQuic,
                            fakeIp = fakeIp,
                            blockDot = blockDot,
                            filterAaaa = filterAaaa,
                            adblockSni = adblockSni,
                            adblockBlock = adblockBlock.trim(),
                            adblockAllow = adblockAllow.trim()
                        )
                    )
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    val dnsPresets = listOf(
        Triple("adguard", "AdGuard DNS", "Blocks ads & trackers over UDP"),
        Triple("adguard_doh", "AdGuard DoH", "Encrypted DNS-over-HTTPS with ad blocking"),
        Triple("cloudflare_doh", "Cloudflare DoH", "Encrypted 1.1.1.1 DNS-over-HTTPS"),
        Triple("quad9_doh", "Quad9 DoH", "Encrypted malware-blocking resolver"),
        Triple("cloudflare", "Cloudflare", "Fast 1.1.1.1 UDP resolver"),
        Triple("google", "Google", "Global 8.8.8.8 UDP resolver"),
        Triple("custom", "Custom", "Enter your own https://, tls://, or IP:port server")
    )

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "DNS & Ad Blocking", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            CalmSectionGroup(title = "DNS Provider") {
                dnsPresets.forEachIndexed { idx, (key, title, desc) ->
                    if (idx > 0) CalmRowDivider()
                    CalmRadioRow(
                        title = title,
                        subtitle = desc,
                        selected = selectedDns.equals(key, ignoreCase = true),
                        onClick = { selectedDns = key }
                    )
                }
                if (selectedDns.equals("custom", ignoreCase = true)) {
                    CalmRowDivider()
                    Box(modifier = Modifier.padding(16.dp)) {
                        CalmTextField(
                            value = customDns,
                            onValueChange = { customDns = it },
                            label = "Custom DNS upstream",
                            placeholder = "https://1.1.1.1/dns-query or 9.9.9.9:53",
                            monospace = true
                        )
                    }
                }
            }

            CalmSectionGroup(title = "Protection & Speed") {
                CalmToggleRow(
                    title = "Fake-IP instant DNS",
                    subtitle = "Answers DNS locally (<1 ms) for faster page loads",
                    checked = fakeIp,
                    onCheckedChange = { fakeIp = it }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "Block DNS-over-TLS (Port 853)",
                    subtitle = "Prevent apps from bypassing tunnel DNS",
                    checked = blockDot,
                    onCheckedChange = { blockDot = it }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "Filter IPv6 (AAAA)",
                    subtitle = "Avoid IPv6 blackholes on IPv4-only networks",
                    checked = filterAaaa,
                    onCheckedChange = { filterAaaa = it }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "Server SNI Ad Blocking",
                    subtitle = "Drop ad and tracker TLS handshakes on the exit server",
                    checked = adblockSni,
                    onCheckedChange = { adblockSni = it }
                )
                if (adblockSni) {
                    CalmRowDivider()
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        CalmTextField(
                            value = adblockBlock,
                            onValueChange = { adblockBlock = it },
                            label = "Custom blocked domains",
                            placeholder = "ads.example.com, tracker.net",
                            singleLine = false
                        )
                        CalmTextField(
                            value = adblockAllow,
                            onValueChange = { adblockAllow = it },
                            label = "Custom allowlist domains",
                            placeholder = "safe.example.com",
                            singleLine = false
                        )
                    }
                }
            }

            CalmSectionGroup(
                title = "UDP / QUIC Policy",
                footer = "Changes here apply live without dropping your active connection."
            ) {
                Box(modifier = Modifier.padding(14.dp)) {
                    CalmChipRow(
                        options = listOf("full" to "Full UDP", "force_tcp" to "Force TCP", "dns_only" to "DNS Only"),
                        selectedKey = selectedQuic,
                        onSelect = { selectedQuic = it }
                    )
                }
            }

            Spacer(Modifier.height(if (isDirty) 84.dp else 24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 3: SPLIT TUNNELING (120 FPS LAZY COLUMN)
// ---------------------------------------------------------------------------

@Composable
private fun SplitAppsSubPage(
    cfg: AetherConfig,
    running: Boolean,
    onBack: () -> Unit,
    onUpdateBypass: (AetherConfig) -> Unit,
    onReconnectNow: (AetherConfig) -> Unit
) {
    val p = LocalCalmPalette.current
    val context = LocalContext.current
    var searchQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(true) }
    var installedApps by remember { mutableStateOf<List<CalmAppItem>>(emptyList()) }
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
            val rawApps = try { pm.getInstalledApplications(0) } catch (_: Throwable) { emptyList() }
            rawApps
                .asSequence()
                .filter { it.packageName != selfPkg }
                .map { appInfo ->
                    val label = try {
                        pm.getApplicationLabel(appInfo)?.toString()?.ifBlank { appInfo.packageName } ?: appInfo.packageName
                    } catch (_: Throwable) {
                        appInfo.packageName
                    }
                    val isSys = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                        (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                    CalmAppItem(
                        packageName = appInfo.packageName,
                        label = label,
                        isSystem = isSys,
                        icon = calmAppIconCache.get(appInfo.packageName)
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
                compareByDescending<CalmAppItem> { it.packageName in bypassedSet }
                    .thenBy { it.label.lowercase(Locale.US) }
            )
    }

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(
            title = "Split Tunneling",
            onBack = onBack,
            trailing = {
                Text(
                    text = if (showSystemApps) "Hide system" else "Show system",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = p.accentBright,
                    maxLines = 1,
                    softWrap = false,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { showSystemApps = !showSystemApps }
                        .padding(horizontal = 6.dp, vertical = 4.dp)
                )
            }
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            CalmSectionGroup {
                CalmToggleRow(
                    title = "Bypass local network (LAN)",
                    subtitle = "Keep local Wi-Fi devices and printers direct",
                    checked = cfg.bypassLan,
                    onCheckedChange = { checked ->
                        onUpdateBypass(cfg.copy(bypassLan = checked))
                        if (running) dirtyWhileConnected = true
                    }
                )
            }

            if (running && dirtyWhileConnected) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.connecting)
                        .clickable {
                            dirtyWhileConnected = false
                            onReconnectNow(cfg)
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Reconnect to apply app changes",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFF1A1102),
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            CalmTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                label = "Search apps",
                placeholder = "App name or package",
                trailing = if (searchQuery.isNotEmpty()) {
                    {
                        TextButton(onClick = { searchQuery = "" }) {
                            Text("Clear", fontSize = 12.5.sp, color = p.accentBright)
                        }
                    }
                } else null
            )

            if (loading) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    contentAlignment = Alignment.Center
                ) {
                    CircularProgressIndicator(color = p.accentBright, strokeWidth = 2.5.dp, modifier = Modifier.size(28.dp))
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .clip(RoundedCornerShape(18.dp))
                        .background(p.card)
                        .border(1.dp, p.border, RoundedCornerShape(18.dp)),
                    contentPadding = PaddingValues(vertical = 4.dp)
                ) {
                    items(filteredApps, key = { it.packageName }) { app ->
                        val excluded = app.packageName in bypassedSet
                        CalmAppBypassRow(
                            app = app,
                            excluded = excluded,
                            onToggle = {
                                val nextSet = bypassedSet.toMutableSet()
                                if (excluded) nextSet.remove(app.packageName) else nextSet.add(app.packageName)
                                onUpdateBypass(cfg.copy(bypassApps = nextSet.sorted().joinToString(",")))
                                if (running) dirtyWhileConnected = true
                            }
                        )
                        CalmRowDivider()
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun CalmAppBypassRow(
    app: CalmAppItem,
    excluded: Boolean,
    onToggle: () -> Unit
) {
    val p = LocalCalmPalette.current
    val context = LocalContext.current
    val lazyIcon by produceState<ImageBitmap?>(initialValue = app.icon ?: calmAppIconCache.get(app.packageName), key1 = app.packageName) {
        if (value == null) {
            value = withContext(Dispatchers.IO) {
                calmAppIconCache.get(app.packageName) ?: try {
                    val drawable = context.packageManager.getApplicationIcon(app.packageName)
                    val bmp = Bitmap.createBitmap(72, 72, Bitmap.Config.ARGB_8888)
                    val c = AndroidCanvas(bmp)
                    drawable.setBounds(0, 0, 72, 72)
                    drawable.draw(c)
                    bmp.asImageBitmap().also { calmAppIconCache.put(app.packageName, it) }
                } catch (_: Throwable) {
                    null
                }
            }
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onToggle() }
            .padding(horizontal = 16.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (lazyIcon != null) {
            Image(
                bitmap = lazyIcon!!,
                contentDescription = app.label,
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(9.dp))
            )
        } else {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(9.dp))
                    .background(p.recessed),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = app.label.take(1).uppercase(Locale.US),
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = p.textSecondary
                )
            }
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(
                text = app.label,
                fontSize = 14.5.sp,
                fontWeight = FontWeight.Medium,
                color = p.textPrimary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = if (excluded) "Bypassing VPN · ${app.packageName}" else app.packageName,
                fontSize = 12.sp,
                color = if (excluded) p.accentBright else p.textMuted,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
        Switch(
            checked = excluded,
            onCheckedChange = { onToggle() },
            colors = SwitchDefaults.colors(
                checkedThumbColor = p.onAccent,
                checkedTrackColor = p.accent,
                uncheckedThumbColor = p.textSecondary,
                uncheckedTrackColor = p.recessed,
                uncheckedBorderColor = p.border
            )
        )
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 4: SYNC & BACKUP (SINGLE CANONICAL PLACE FOR SYNC & SHARE!)
// ---------------------------------------------------------------------------

@Composable
private fun SyncBackupSubPage(
    cfg: AetherConfig,
    pulling: Boolean,
    onBack: () -> Unit,
    onToggleAutoSync: (Boolean) -> Unit,
    onPullSync: () -> Unit,
    onPushSync: () -> Unit,
    onImportUri: () -> Unit,
    onCopyUri: () -> Unit
) {
    val p = LocalCalmPalette.current
    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Sync & Backup", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            CalmSectionGroup(
                title = "Railway Cloud Sync",
                footer = "When Auto-Sync is enabled, settings changed on the server dashboard update your phone automatically."
            ) {
                CalmToggleRow(
                    title = "Auto-sync with server",
                    subtitle = "Apply live configuration updates pushed from Railway",
                    checked = cfg.autoSync,
                    onCheckedChange = onToggleAutoSync
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Pull settings from server",
                    subtitle = "Fetch the latest server configuration now",
                    value = if (pulling) "Pulling…" else null,
                    valueColor = p.accentBright,
                    showChevron = !pulling,
                    onClick = { if (!pulling) onPullSync() }
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Push settings to server",
                    subtitle = "Upload your current phone settings to Railway",
                    onClick = onPushSync
                )
            }

            CalmSectionGroup(
                title = "Share & Transfer",
                footer = "Share links include your saved servers, key, and protocol settings for 1-tap setup on another device."
            ) {
                CalmSettingRow(
                    title = "Import aether:// from clipboard",
                    subtitle = "Load servers and settings from a copied share link",
                    onClick = onImportUri
                )
                CalmRowDivider()
                CalmSettingRow(
                    title = "Copy aether:// share link",
                    subtitle = "Copy your current setup to the clipboard",
                    onClick = onCopyUri
                )
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 5: APPEARANCE
// ---------------------------------------------------------------------------

@Composable
private fun AppearanceSubPage(
    cfg: AetherConfig,
    onBack: () -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit
) {
    val accents = buildList {
        add(Triple("violet", "Proton Violet", "Calm royal violet on soft charcoal-slate (default)"))
        add(Triple("emerald", "Calm Sage", "Gentle muted emerald accent"))
        add(Triple("ocean", "Ocean Blue", "Soft sky-blue accent"))
        add(Triple("slate", "Mist Slate", "Minimal neutral monochrome accent"))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            add(Triple("dynamic", "Wallpaper Dynamic", "Matches your Android Material You wallpaper"))
        }
    }
    val activeAccent = when (cfg.accentTheme.lowercase(Locale.US)) {
        "emerald" -> "emerald"
        "ocean", "cyan" -> "ocean"
        "slate", "titanium", "monochrome" -> "slate"
        "dynamic" -> "dynamic"
        else -> "violet"
    }

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Appearance", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            CalmSectionGroup(title = "Accent Color") {
                accents.forEachIndexed { idx, (key, title, desc) ->
                    if (idx > 0) CalmRowDivider()
                    CalmRadioRow(
                        title = title,
                        subtitle = desc,
                        selected = activeAccent == key,
                        onClick = { onUpdateAppearance(cfg.copy(accentTheme = key)) }
                    )
                }
            }

            CalmSectionGroup(
                title = "Background Surface",
                footer = "Soft Slate is designed for calm readability in dark rooms. Pure Black uses true #000000 pixels on OLED screens."
            ) {
                CalmToggleRow(
                    title = "Pure Black (AMOLED)",
                    subtitle = "Switch background from Soft Slate to true black",
                    checked = cfg.amoledBlack,
                    onCheckedChange = { onUpdateAppearance(cfg.copy(amoledBlack = it)) }
                )
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 6: ADVANCED — PROTOCOL & MULTI-PATH (ALL 16 TRANSPORTS + PHANTOM v5)
// ---------------------------------------------------------------------------

@Composable
private fun AdvProtocolSubPage(
    cfg: AetherConfig,
    pullGen: Int,
    onBack: () -> Unit,
    onApply: (AetherConfig, reconnectIfNeeded: Boolean) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val p = LocalCalmPalette.current
    var selectedTransport by remember(cfg.transport, pullGen) { mutableStateOf(cfg.transport.ifBlank { "auto" }) }
    var selectedMediaProfile by remember(cfg.mediaProfile, pullGen) { mutableStateOf(cfg.mediaProfile.ifBlank { "cdn_video" }) }
    var selectedCarriers by remember(cfg.carriers, pullGen) { mutableIntStateOf(cfg.carriers.coerceIn(1, 8)) }
    var selectedWindow by remember(cfg.windowProfile, pullGen) { mutableStateOf(cfg.windowProfile.ifBlank { "max" }) }
    var selectedStriped by remember(cfg.stripedMode, pullGen) { mutableStateOf(cfg.stripedMode.ifBlank { "pinned" }) }
    var selectedFec by remember(cfg.fecMode, pullGen) { mutableStateOf(cfg.fecMode.ifBlank { "auto" }) }
    var totpPaths by remember(cfg.totpPaths, pullGen) { mutableStateOf(cfg.totpPaths) }
    var zeroRtt by remember(cfg.zeroRtt, pullGen) { mutableStateOf(cfg.zeroRtt) }
    var asymmetricSwarm by remember(cfg.asymmetricSwarm, pullGen) { mutableStateOf(cfg.asymmetricSwarm) }
    var redundantCtrl by remember(cfg.redundantCtrl, pullGen) { mutableStateOf(cfg.redundantCtrl) }
    var connRotateSec by remember(cfg.connRotateSec, pullGen) { mutableIntStateOf(cfg.connRotateSec) }
    var pingIntervalSec by remember(cfg.pingIntervalSec, pullGen) { mutableIntStateOf(if (cfg.pingIntervalSec in listOf(10, 15, 30, 60)) cfg.pingIntervalSec else 15) }
    var idlePower by remember(cfg.idlePower, pullGen) { mutableStateOf(cfg.idlePower) }

    val isDirty = !selectedTransport.equals(cfg.transport.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedMediaProfile.equals(cfg.mediaProfile.ifBlank { "cdn_video" }, ignoreCase = true) ||
        selectedCarriers != cfg.carriers.coerceIn(1, 8) ||
        !selectedWindow.equals(cfg.windowProfile.ifBlank { "max" }, ignoreCase = true) ||
        !selectedStriped.equals(cfg.stripedMode.ifBlank { "pinned" }, ignoreCase = true) ||
        !selectedFec.equals(cfg.fecMode.ifBlank { "auto" }, ignoreCase = true) ||
        totpPaths != cfg.totpPaths ||
        zeroRtt != cfg.zeroRtt ||
        asymmetricSwarm != cfg.asymmetricSwarm ||
        redundantCtrl != cfg.redundantCtrl ||
        connRotateSec != cfg.connRotateSec ||
        pingIntervalSec != cfg.pingIntervalSec ||
        idlePower != cfg.idlePower

    val needsReconnect = !selectedTransport.equals(cfg.transport.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedMediaProfile.equals(cfg.mediaProfile.ifBlank { "cdn_video" }, ignoreCase = true) ||
        selectedCarriers != cfg.carriers.coerceIn(1, 8) ||
        totpPaths != cfg.totpPaths ||
        zeroRtt != cfg.zeroRtt

    LaunchedEffect(
        isDirty, needsReconnect, selectedTransport, selectedMediaProfile, selectedCarriers,
        selectedWindow, selectedStriped, selectedFec, totpPaths, zeroRtt, asymmetricSwarm,
        redundantCtrl, connRotateSec, pingIntervalSec, idlePower, cfg
    ) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState(
                    label = if (needsReconnect) "Apply & reconnect" else "Apply live changes",
                    isLiveOnly = !needsReconnect
                ) {
                    val next = cfg.copy(
                        transport = selectedTransport,
                        mediaProfile = selectedMediaProfile,
                        carriers = selectedCarriers.coerceIn(1, 8),
                        windowProfile = selectedWindow,
                        stripedMode = selectedStriped,
                        fecMode = selectedFec,
                        totpPaths = totpPaths,
                        zeroRtt = zeroRtt,
                        asymmetricSwarm = asymmetricSwarm,
                        redundantCtrl = redundantCtrl,
                        connRotateSec = connRotateSec,
                        pingIntervalSec = pingIntervalSec,
                        idlePower = idlePower
                    )
                    onApply(next.copy(protocolProfile = inferProtocolProfile(next)), needsReconnect)
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    val recommendedTransports = listOf(
        Triple("phantom", "PHANTOM v5", "Adaptive H3 + WS + Media + XHTTP swarm with SACK & FEC"),
        Triple("auto", "Auto", "Automatic fallback cascade across healthy transports"),
        Triple("ws", "WebSocket", "Fastest full-duplex stream over Railway and Cloudflare")
    )
    val cdnTransports = listOf(
        Triple("media", "Aether-Media", "Chunked fMP4 / WebM / RTC video streaming camouflage"),
        Triple("range", "Aether-Range", "Stateless HTTP 206 byte-range CDN bursts"),
        Triple("asset", "Aether-Asset", "RIFF WebP / WASM static asset pipeline"),
        Triple("pulse", "Aether-Pulse", "Overlapping short stateless HTTP/2 bursts")
    )
    val quicTransports = listOf(
        Triple("h3", "HTTP/3 (QUIC)", "UDP 443 QUIC with 0-RTT and ECH support"),
        Triple("quic", "QUIC Multi-Stream", "Multi-stream QUIC tuned for 4G/5G roaming"),
        Triple("hybrid", "Aether-Hybrid", "Combined WS + H3/RPC + Media + Range multi-path")
    )
    val httpTransports = listOf(
        Triple("xhttp", "XHTTP", "Dual-stack HTTP/2 + HTTP/1.1 split streams"),
        Triple("grpc", "gRPC", "Framed HTTP/2 gRPC streams"),
        Triple("h2", "HTTP/2", "Raw binary HTTP/2 full-duplex channels"),
        Triple("rpc", "Aether-RPC", "Cloud API Protobuf-framed HTTP/2"),
        Triple("wsh2", "Aether-WS-H2", "RFC 6455 WebSocket frames inside HTTP/2"),
        Triple("doh", "Aether-DoH", "RFC 8484 DNS-over-HTTPS message tunnel")
    )

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Protocol & Multi-Path", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            CalmSectionGroup(title = "Recommended Transports") {
                recommendedTransports.forEachIndexed { i, (key, title, desc) ->
                    if (i > 0) CalmRowDivider()
                    CalmRadioRow(title, desc, selectedTransport.equals(key, true)) { selectedTransport = key }
                }
            }

            CalmCollapsibleSection(
                title = "More Transports (13 protocols)",
                summary = if (recommendedTransports.none { it.first.equals(selectedTransport, true) }) {
                    "Selected: ${transportLabel(selectedTransport)}"
                } else {
                    "CDN, QUIC, XHTTP, gRPC, HTTP/2 & DoH"
                },
                initiallyExpanded = recommendedTransports.none { it.first.equals(selectedTransport, true) }
            ) {
                listOf(
                    "CDN & Media" to cdnTransports,
                    "QUIC & Hybrid" to quicTransports,
                    "HTTP & Stealth" to httpTransports
                ).forEach { (groupTitle, items) ->
                    Text(groupTitle, fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(p.recessed)
                            .border(1.dp, p.border, RoundedCornerShape(14.dp))
                    ) {
                        items.forEachIndexed { idx, (key, title, desc) ->
                            if (idx > 0) CalmRowDivider()
                            CalmRadioRow(title, desc, selectedTransport.equals(key, true)) { selectedTransport = key }
                        }
                    }
                }
            }

            if (selectedTransport.equals("media", ignoreCase = true)) {
                CalmSectionGroup(title = "Aether-Media Persona") {
                    listOf(
                        Triple("cdn_video", "CDN Video", "fMP4 / ISO segments"),
                        Triple("google_video", "Google Video", "DASH media chunks"),
                        Triple("video_call", "Video Call", "WebM real-time frames"),
                        Triple("live_stream", "Live Stream", "HLS MPEG-TS segments")
                    ).forEachIndexed { i, (k, t, d) ->
                        if (i > 0) CalmRowDivider()
                        CalmRadioRow(t, d, selectedMediaProfile.equals(k, true)) { selectedMediaProfile = k }
                    }
                }
            }

            CalmSectionGroup(title = "Multi-Path & Throughput") {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Parallel Carriers ($selectedCarriers×)", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("1" to "1×", "2" to "2×", "4" to "4×", "6" to "6×", "8" to "8×"),
                        selectedKey = selectedCarriers.toString(),
                        onSelect = { selectedCarriers = it.toIntOrNull() ?: 4 }
                    )
                    Text("Window Profile", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("max" to "Max", "auto" to "Auto", "balanced" to "Balanced", "gaming" to "Gaming"),
                        selectedKey = selectedWindow,
                        onSelect = { selectedWindow = it }
                    )
                    Text("Single-Stream Striping", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("pinned" to "Pinned", "smart" to "Smart", "striped" to "Striped"),
                        selectedKey = selectedStriped,
                        onSelect = { selectedStriped = it }
                    )
                }
            }

            CalmSectionGroup(title = "PHANTOM v5 Resilience") {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Cross-Carrier XOR-FEC", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("auto" to "Auto", "off" to "Off", "always" to "Always"),
                        selectedKey = selectedFec,
                        onSelect = { selectedFec = it }
                    )
                }
                CalmRowDivider()
                CalmToggleRow(
                    title = "0-RTT resumption tickets",
                    subtitle = "Instant reconnects across Wi-Fi and mobile hops",
                    checked = zeroRtt,
                    onCheckedChange = { zeroRtt = it }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "Asymmetric UL/DL swarm",
                    subtitle = "Split upload and download across separate carriers",
                    checked = asymmetricSwarm,
                    onCheckedChange = { asymmetricSwarm = it }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "TOTP rotating paths",
                    subtitle = "Rotate URL camouflage paths every 5 minutes",
                    checked = totpPaths,
                    onCheckedChange = { totpPaths = it }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "Redundant control frames",
                    subtitle = "Mirror tiny DNS and control frames on 2 carriers",
                    checked = redundantCtrl,
                    onCheckedChange = { redundantCtrl = it }
                )
            }

            CalmCollapsibleSection(
                title = "Rotation, Keepalive & Battery",
                summary = "Rotate ${connRotateLabel(connRotateSec)} · Ping ${pingIntervalSec}s · ${if (idlePower) "Idle save on" else "Always ready"}"
            ) {
                Text("Seamless Carrier Rotation", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                CalmChipRow(
                    options = listOf("0" to "Off", "75" to "75s", "180" to "3m", "300" to "5m"),
                    selectedKey = connRotateSec.toString(),
                    onSelect = { connRotateSec = it.toIntOrNull() ?: 0 }
                )
                Text("Keepalive Ping Interval", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                CalmChipRow(
                    options = listOf("10" to "10s", "15" to "15s", "30" to "30s", "60" to "60s"),
                    selectedKey = pingIntervalSec.toString(),
                    onSelect = { pingIntervalSec = it.toIntOrNull() ?: 15 }
                )
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.recessed)
                        .border(1.dp, p.border, RoundedCornerShape(14.dp))
                ) {
                    CalmToggleRow(
                        title = "Idle power saver",
                        subtitle = "Scale down to 1 carrier when idle for 60s",
                        checked = idlePower,
                        onCheckedChange = { idlePower = it }
                    )
                }
            }

            Spacer(Modifier.height(if (isDirty) 84.dp else 24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 7: ADVANCED — STEALTH & ENCRYPTION
// ---------------------------------------------------------------------------

@Composable
private fun AdvStealthSubPage(
    cfg: AetherConfig,
    pullGen: Int,
    onBack: () -> Unit,
    onApply: (AetherConfig, reconnectIfNeeded: Boolean) -> Unit,
    onFloatingSave: (FloatingSaveState?) -> Unit
) {
    val p = LocalCalmPalette.current
    val scope = rememberCoroutineScope()
    val initialPqLevel = when {
        !cfg.pqEnabled || cfg.pqLevel.equals("off", ignoreCase = true) -> "off"
        cfg.pqLevel.equals("1024", ignoreCase = true) -> "1024"
        else -> "768"
    }

    var selectedCipher by remember(cfg.cipher, pullGen) { mutableStateOf(cfg.cipher.ifBlank { "xchacha20-poly1305" }) }
    var selectedPqLevel by remember(cfg.pqLevel, cfg.pqEnabled, pullGen) { mutableStateOf(initialPqLevel) }
    var echEnabled by remember(cfg.echEnabled, pullGen) { mutableStateOf(cfg.echEnabled) }
    var echDomain by remember(cfg.echDomain, pullGen) { mutableStateOf(cfg.echDomain.ifBlank { "auto" }) }
    var probingEch by remember { mutableStateOf(false) }
    var echProbeHint by remember { mutableStateOf<String?>(null) }
    var selectedFp by remember(cfg.fingerprint, pullGen) { mutableStateOf(cfg.fingerprint.ifBlank { "chrome" }) }
    var selectedFragment by remember(cfg.fragmentMode, pullGen) { mutableStateOf(cfg.fragmentMode.ifBlank { "off" }) }
    var selectedFragDelay by remember(cfg.fragDelayMs, pullGen) { mutableIntStateOf(if (cfg.fragDelayMs in listOf(0, 5, 20)) cfg.fragDelayMs else 0) }
    var recordSplit by remember(cfg.recordSplit, pullGen) { mutableStateOf(cfg.recordSplit) }
    var wireMask by remember(cfg.wireMask, pullGen) { mutableStateOf(cfg.wireMask) }
    var selectedPadding by remember(cfg.paddingMode, pullGen) { mutableStateOf(cfg.paddingMode.ifBlank { "balanced" }) }
    var selectedMorph by remember(cfg.morphMode, pullGen) { mutableStateOf(cfg.morphMode.ifBlank { "off" }) }
    var selectedChaff by remember(cfg.chaffMode, pullGen) { mutableStateOf(cfg.chaffMode.ifBlank { "off" }) }
    var selectedAlpn by remember(cfg.alpnMode, pullGen) { mutableStateOf(cfg.alpnMode.ifBlank { "auto" }) }
    var selectedUa by remember(cfg.uaProfile, pullGen) { mutableStateOf(cfg.uaProfile.ifBlank { "auto" }) }
    var rekeyMin by remember(cfg.rekeyIntervalMin, pullGen) { mutableIntStateOf(cfg.rekeyIntervalMin) }
    var rotatePaths by remember(cfg.rotatePaths, pullGen) { mutableStateOf(cfg.rotatePaths) }
    var customPath by remember(cfg.customPath, pullGen) { mutableStateOf(normalizedPath(cfg.customPath)) }
    var sniHost by remember(cfg.sniHost, pullGen) { mutableStateOf(cfg.sniHost) }
    var hostHeader by remember(cfg.hostHeader, pullGen) { mutableStateOf(cfg.hostHeader) }
    var customReferer by remember(cfg.customReferer, pullGen) { mutableStateOf(cfg.customReferer) }

    val isDirty = !selectedCipher.equals(cfg.cipher.ifBlank { "xchacha20-poly1305" }, true) ||
        !selectedPqLevel.equals(initialPqLevel, true) ||
        echEnabled != cfg.echEnabled ||
        !echDomain.trim().ifBlank { "auto" }.equals(cfg.echDomain.ifBlank { "auto" }, true) ||
        !selectedFp.equals(cfg.fingerprint.ifBlank { "chrome" }, true) ||
        !selectedFragment.equals(cfg.fragmentMode.ifBlank { "off" }, true) ||
        selectedFragDelay != cfg.fragDelayMs ||
        recordSplit != cfg.recordSplit ||
        wireMask != cfg.wireMask ||
        !selectedPadding.equals(cfg.paddingMode.ifBlank { "balanced" }, true) ||
        !selectedMorph.equals(cfg.morphMode.ifBlank { "off" }, true) ||
        !selectedChaff.equals(cfg.chaffMode.ifBlank { "off" }, true) ||
        !selectedAlpn.equals(cfg.alpnMode.ifBlank { "auto" }, true) ||
        !selectedUa.equals(cfg.uaProfile.ifBlank { "auto" }, true) ||
        rekeyMin != cfg.rekeyIntervalMin ||
        rotatePaths != cfg.rotatePaths ||
        normalizedPath(customPath) != normalizedPath(cfg.customPath) ||
        sniHost.trim() != cfg.sniHost.trim() ||
        hostHeader.trim() != cfg.hostHeader.trim() ||
        customReferer.trim() != cfg.customReferer.trim()

    val needsReconnect = !selectedCipher.equals(cfg.cipher.ifBlank { "xchacha20-poly1305" }, true) ||
        !selectedPqLevel.equals(initialPqLevel, true) ||
        echEnabled != cfg.echEnabled ||
        !echDomain.trim().ifBlank { "auto" }.equals(cfg.echDomain.ifBlank { "auto" }, true) ||
        !selectedFp.equals(cfg.fingerprint.ifBlank { "chrome" }, true) ||
        !selectedFragment.equals(cfg.fragmentMode.ifBlank { "off" }, true) ||
        selectedFragDelay != cfg.fragDelayMs ||
        recordSplit != cfg.recordSplit ||
        wireMask != cfg.wireMask ||
        !selectedAlpn.equals(cfg.alpnMode.ifBlank { "auto" }, true) ||
        !selectedUa.equals(cfg.uaProfile.ifBlank { "auto" }, true) ||
        rotatePaths != cfg.rotatePaths ||
        normalizedPath(customPath) != normalizedPath(cfg.customPath) ||
        sniHost.trim() != cfg.sniHost.trim() ||
        hostHeader.trim() != cfg.hostHeader.trim() ||
        customReferer.trim() != cfg.customReferer.trim()

    LaunchedEffect(
        isDirty, needsReconnect, selectedCipher, selectedPqLevel, echEnabled, echDomain,
        selectedFp, selectedFragment, selectedFragDelay, recordSplit, wireMask, selectedPadding,
        selectedMorph, selectedChaff, selectedAlpn, selectedUa, rekeyMin, rotatePaths,
        customPath, sniHost, hostHeader, customReferer, cfg
    ) {
        onFloatingSave(
            if (isDirty) {
                FloatingSaveState(
                    label = if (needsReconnect) "Apply & reconnect" else "Apply live changes",
                    isLiveOnly = !needsReconnect
                ) {
                    val next = cfg.copy(
                        cipher = selectedCipher,
                        pqEnabled = !selectedPqLevel.equals("off", true),
                        pqLevel = selectedPqLevel,
                        echEnabled = echEnabled,
                        echDomain = echDomain.trim().ifBlank { "auto" },
                        fingerprint = selectedFp,
                        fragmentMode = selectedFragment,
                        fragDelayMs = selectedFragDelay,
                        recordSplit = recordSplit,
                        wireMask = wireMask,
                        paddingMode = selectedPadding,
                        morphMode = selectedMorph,
                        chaffMode = selectedChaff,
                        alpnMode = selectedAlpn,
                        uaProfile = selectedUa,
                        rekeyIntervalMin = rekeyMin,
                        rotatePaths = rotatePaths,
                        customPath = normalizedPath(customPath),
                        sniHost = sniHost.trim(),
                        hostHeader = hostHeader.trim(),
                        customReferer = customReferer.trim()
                    )
                    onApply(next.copy(protocolProfile = inferProtocolProfile(next)), needsReconnect)
                }
            } else null
        )
    }
    DisposableEffect(Unit) { onDispose { onFloatingSave(null) } }

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Stealth & Encryption", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            CalmSectionGroup(title = "Cipher") {
                listOf(
                    Triple("xchacha20-poly1305", "XChaCha20-Poly1305", "Default balanced ARM64 AEAD"),
                    Triple("aes-256-gcm", "AES-256-GCM", "Hardware-accelerated 256-bit AEAD"),
                    Triple("aes-128-gcm", "AES-128-GCM", "Low-latency hardware AEAD"),
                    Triple("chacha20-poly1305", "ChaCha20-Poly1305", "Standard RFC 8439 stream AEAD"),
                    Triple("none", "TLS-Only (Zero Double-Encrypt)", "Relies on outer uTLS 1.3 for maximum speed")
                ).forEachIndexed { idx, (k, t, d) ->
                    if (idx > 0) CalmRowDivider()
                    CalmRadioRow(t, d, selectedCipher.equals(k, true)) { selectedCipher = k }
                }
            }

            CalmSectionGroup(title = "Post-Quantum & ECH") {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("ML-KEM Post-Quantum Handshake", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("768" to "ML-KEM-768", "1024" to "ML-KEM-1024", "off" to "Off"),
                        selectedKey = selectedPqLevel,
                        onSelect = { selectedPqLevel = it }
                    )
                }
                CalmRowDivider()
                CalmToggleRow(
                    title = "Encrypted Client Hello (ECH)",
                    subtitle = "Hide the real SNI hostname inside TLS 1.3 ECH",
                    checked = echEnabled,
                    onCheckedChange = { echEnabled = it }
                )
                if (echEnabled) {
                    CalmRowDivider()
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        CalmTextField(
                            value = echDomain,
                            onValueChange = { echDomain = it },
                            label = "Public ECH domain",
                            placeholder = "auto, cloudflare-ech.com, steamdb.info",
                            monospace = true
                        )
                        CalmChipRow(
                            options = listOf("auto" to "Auto", "cloudflare-ech.com" to "cf-ech", "steamdb.info" to "steamdb"),
                            selectedKey = echDomain.trim().lowercase(Locale.US),
                            onSelect = { echDomain = it }
                        )
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(40.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(p.accentSoft)
                                .border(1.dp, p.accent.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
                                .clickable(enabled = !probingEch) {
                                    probingEch = true
                                    val target = echDomain.trim().ifBlank { "auto" }
                                    echProbeHint = "Testing ECH HTTPS record for $target…"
                                    scope.launch {
                                        val raw = withContext(Dispatchers.IO) {
                                            try { Aethermobile.probeECHDomain(target) } catch (t: Throwable) { "{\"ok\":false,\"error\":\"${t.message}\"}" }
                                        }
                                        echProbeHint = try {
                                            val j = JSONObject(raw)
                                            if (j.optBoolean("ok", false)) {
                                                "Ready · ${j.optString("domain")} → ${j.optString("public_name")} (${j.optLong("rtt_ms")} ms)"
                                            } else {
                                                "Failed: ${j.optString("error", "no ECH record")}"
                                            }
                                        } catch (_: Exception) {
                                            "Could not parse ECH test result"
                                        }
                                        probingEch = false
                                    }
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (probingEch) "Testing ECH…" else "Test ECH domain live",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = p.accentBright
                            )
                        }
                        if (!echProbeHint.isNullOrBlank()) {
                            Text(echProbeHint!!, fontSize = 12.5.sp, color = p.textSecondary)
                        }
                    }
                }
            }

            CalmSectionGroup(title = "Anti-DPI & Traffic Shaping") {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("TLS Fingerprint (uTLS)", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("chrome" to "Chrome", "firefox" to "Firefox", "safari" to "Safari", "ios" to "iOS", "randomized" to "Random"),
                        selectedKey = selectedFp,
                        onSelect = { selectedFp = it }
                    )
                    Text("TLS ClientHello Fragmentation", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("off" to "Off", "balanced" to "Balanced", "record" to "SNI Split", "strict" to "Strict"),
                        selectedKey = selectedFragment,
                        onSelect = { selectedFragment = it }
                    )
                    if (!selectedFragment.equals("off", true)) {
                        Text("Fragment Delay", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                        CalmChipRow(
                            options = listOf("0" to "0 ms", "5" to "5 ms", "20" to "20 ms"),
                            selectedKey = selectedFragDelay.toString(),
                            onSelect = { selectedFragDelay = it.toIntOrNull() ?: 0 }
                        )
                    }
                    Text("Anti-DPI Padding", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("off" to "Off", "balanced" to "Balanced", "stealth" to "Stealth"),
                        selectedKey = selectedPadding,
                        onSelect = { selectedPadding = it }
                    )
                    Text("Traffic Morphing", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("off" to "Off", "https" to "HTTPS", "video" to "Video", "phantom" to "PHANTOM"),
                        selectedKey = selectedMorph,
                        onSelect = { selectedMorph = it }
                    )
                    Text("Background Chaff", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                    CalmChipRow(
                        options = listOf("off" to "Off", "light" to "Light", "heavy" to "Heavy"),
                        selectedKey = selectedChaff,
                        onSelect = { selectedChaff = it }
                    )
                }
                CalmRowDivider()
                CalmToggleRow(
                    title = "SNI record splitting",
                    subtitle = "Split the TLS ClientHello record across the SNI hostname",
                    checked = recordSplit,
                    onCheckedChange = { recordSplit = it }
                )
                CalmRowDivider()
                CalmToggleRow(
                    title = "Outer wire masking",
                    subtitle = "Apply PSK-derived ChaCha20 masking to outer frames",
                    checked = wireMask,
                    onCheckedChange = { wireMask = it }
                )
            }

            CalmCollapsibleSection(
                title = "Headers, ALPN, Rekey & Custom Paths",
                summary = "ALPN ${alpnModeLabel(selectedAlpn)} · Rekey ${rekeyLabel(rekeyMin)} · ${normalizedPath(customPath)}"
            ) {
                Text("ALPN Negotiation", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                CalmChipRow(
                    options = listOf("auto" to "Auto", "http/1.1" to "HTTP/1.1", "h2" to "H2", "h3" to "H3"),
                    selectedKey = selectedAlpn,
                    onSelect = { selectedAlpn = it }
                )
                Text("Live AEAD Rekey Interval", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                CalmChipRow(
                    options = listOf("-1" to "Off", "2" to "2m", "5" to "5m", "10" to "10m", "30" to "30m"),
                    selectedKey = rekeyMin.toString(),
                    onSelect = { rekeyMin = it.toIntOrNull() ?: 10 }
                )
                Text("HTTP User-Agent Persona", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                CalmChipRow(
                    options = listOf("auto" to "Auto", "chrome" to "Chrome", "safari" to "Safari", "random" to "Random"),
                    selectedKey = selectedUa,
                    onSelect = { selectedUa = it }
                )
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.recessed)
                        .border(1.dp, p.border, RoundedCornerShape(14.dp))
                ) {
                    CalmToggleRow(
                        title = "Rotate camouflage paths",
                        subtitle = "Cycle realistic HTTPS endpoints across carriers",
                        checked = rotatePaths,
                        onCheckedChange = { rotatePaths = it }
                    )
                }
                CalmTextField(customPath, { customPath = it }, "Custom tunnel path", "/ws/sync", monospace = true)
                CalmTextField(sniHost, { sniHost = it }, "Custom TLS SNI (optional)", "Leave blank to use server host", monospace = true)
                CalmTextField(hostHeader, { hostHeader = it }, "Custom HTTP Host header (optional)", "Leave blank to use server host", monospace = true)
                CalmTextField(customReferer, { customReferer = it }, "Custom Referer / Origin (optional)", "https://example.com", monospace = true)
            }

            Spacer(Modifier.height(if (isDirty) 84.dp else 24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 8: ADVANCED — DIAGNOSTICS
// ---------------------------------------------------------------------------

@Composable
private fun AdvDiagnosticsSubPage(
    cfg: AetherConfig,
    running: Boolean,
    onBack: () -> Unit,
    onSelectTransport: (String) -> Unit
) {
    val p = LocalCalmPalette.current
    val context = LocalContext.current
    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Diagnostics", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            DiagnosticsSubScreen(
                cfg = cfg,
                isRunning = running,
                palette = DiagPalette(
                    accent = p.accent,
                    accentBright = p.accentBright,
                    card = p.card,
                    recessed = p.recessed,
                    border = p.border,
                    textPrimary = p.textPrimary,
                    textSecondary = p.textSecondary,
                    textDim = p.textMuted,
                    onAccent = p.onAccent,
                    amber = p.connecting,
                    rose = p.danger
                ),
                onSelectTransport = { tr ->
                    onSelectTransport(tr)
                    Toast.makeText(context, "Switched transport to ${transportLabel(tr)}", Toast.LENGTH_SHORT).show()
                }
            )
            Spacer(Modifier.height(24.dp))
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-PAGE 9: ADVANCED — ACCESS KEY (PSK)
// ---------------------------------------------------------------------------

@Composable
private fun AdvAccessKeySubPage(
    cfg: AetherConfig,
    onBack: () -> Unit,
    onSaveKey: (AetherConfig, pskChanged: Boolean) -> Unit
) {
    val p = LocalCalmPalette.current
    val context = LocalContext.current
    var pskDraft by remember(cfg.psk) { mutableStateOf(cfg.psk) }
    var reveal by remember { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(title = "Access Key", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            CalmSectionGroup(
                footer = "Your pre-shared key authenticates this device with your AetherVPN server and encrypts cloud sync requests."
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    CalmTextField(
                        value = pskDraft,
                        onValueChange = { pskDraft = it },
                        label = "Pre-shared key (AETHER_PSK)",
                        placeholder = "Paste your server access key",
                        isPassword = !reveal,
                        monospace = true,
                        trailing = {
                            TextButton(onClick = { reveal = !reveal }) {
                                Text(if (reveal) "Hide" else "Show", fontSize = 12.5.sp, color = p.accentBright)
                            }
                        }
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(44.dp)
                                .clip(RoundedCornerShape(13.dp))
                                .background(p.recessed)
                                .border(1.dp, p.border, RoundedCornerShape(13.dp))
                                .clickable {
                                    if (pskDraft.isBlank()) {
                                        Toast.makeText(context, "Access key is empty", Toast.LENGTH_SHORT).show()
                                    } else {
                                        val cm = context.getSystemService(ClipboardManager::class.java)
                                        cm?.setPrimaryClip(ClipData.newPlainText("AETHER_PSK", pskDraft.trim()))
                                        Toast.makeText(context, "Copied access key", Toast.LENGTH_SHORT).show()
                                    }
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            Text("Copy key", fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = p.textPrimary)
                        }
                        Box(
                            modifier = Modifier
                                .weight(1.2f)
                                .height(44.dp)
                                .clip(RoundedCornerShape(13.dp))
                                .background(p.accent)
                                .clickable {
                                    val changed = pskDraft.trim() != cfg.psk.trim()
                                    onSaveKey(cfg.copy(psk = pskDraft.trim()), changed)
                                    Toast.makeText(context, "Access key saved", Toast.LENGTH_SHORT).show()
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            Text("Save key", fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = p.onAccent)
                        }
                    }
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}
