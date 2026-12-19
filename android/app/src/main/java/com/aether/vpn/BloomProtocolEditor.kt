package com.aether.vpn

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale

fun bloomStripingShortLabel(mode: String): String = when (mode.trim().lowercase(Locale.US)) {
    "striped" -> "Striped"
    "pinned" -> "Pinned"
    else -> "Smart"
}

/**
 * Shared inline Performance & recovery controls matching HTML controls(0).
 * Used by both Settings -> Performance (expandable) and Protocol -> Advanced (expandable)
 * so both views expose identical supported controls with zero duplicated logic.
 */
@Composable
fun BloomPerformanceControlsBody(
    carriers: Int,
    stripedMode: String,
    connRotateSec: Int,
    pingIntervalSec: Int,
    windowProfile: String,
    gamingMode: Boolean,
    fecMode: String,
    idlePower: Boolean,
    zeroRtt: Boolean,
    redundantCtrl: Boolean,
    autoHealIp: Boolean,
    shadowProbe: Boolean,
    h2CwndReuse: Boolean,
    directZeroCopy: Boolean,
    showDirectZeroCopy: Boolean,
    directZeroCopyInactiveNote: String?,
    onSelectCarriers: (Int) -> Unit,
    onSelectStriped: (String) -> Unit,
    onSelectConnRotate: (Int) -> Unit,
    onSelectPingSec: (Int) -> Unit,
    onSelectWindow: (String) -> Unit,
    onToggleGaming: () -> Unit,
    onSelectFec: (String) -> Unit,
    onToggleIdlePower: (Boolean) -> Unit,
    onToggleZeroRtt: (Boolean) -> Unit,
    onToggleRedundantCtrl: (Boolean) -> Unit,
    onToggleAutoHealIp: (Boolean) -> Unit,
    onToggleShadowProbe: (Boolean) -> Unit,
    onToggleH2CwndReuse: (Boolean) -> Unit,
    onToggleDirectZeroCopy: (Boolean) -> Unit,
    reconnectActionsFooter: (@Composable () -> Unit)? = null
) {
    val bc = LocalBloomColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(19.dp))
            .background(bc.base)
    ) {
        // Live controls group — single group-level timing explanation
        Text(
            text = "Live controls apply immediately without reconnecting.",
            fontSize = 12.sp,
            lineHeight = 17.sp,
            color = bc.sub,
            modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 4.dp)
        )
        BloomSwitchRow(
            title = "Adaptive shadow probe",
            subtitle = "Spectra & Quanta · Test alternate path in background.",
            checked = shadowProbe,
            onCheckedChange = onToggleShadowProbe
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "H2 CWND reuse",
            subtitle = "Reuse a warm HTTP/2 lane after clean downloads.",
            checked = h2CwndReuse,
            onCheckedChange = onToggleH2CwndReuse
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomInlineChipGroup(
            title = "Stream striping",
            options = listOf("smart" to "Smart", "striped" to "Striped", "pinned" to "Pinned"),
            selectedKey = stripedMode.ifBlank { "smart" },
            onSelect = onSelectStriped
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomInlineChipGroup(
            title = "Connection rotation",
            options = listOf("0" to "Off", "75" to "75s", "180" to "3 min", "300" to "5 min"),
            selectedKey = connRotateSec.toString(),
            onSelect = { onSelectConnRotate(it.toIntOrNull() ?: 0) }
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomInlineChipGroup(
            title = "Keepalive",
            options = listOf("10" to "10s", "15" to "15s", "30" to "30s", "60" to "60s"),
            selectedKey = (if (pingIntervalSec in listOf(10, 15, 30, 60)) pingIntervalSec else 15).toString(),
            onSelect = { onSelectPingSec(it.toIntOrNull() ?: 15) }
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomInlineChipGroup(
            title = "Flow window",
            options = listOf("auto" to "Auto", "balanced" to "Balanced", "max" to "Max", "gaming" to "Gaming"),
            selectedKey = windowProfile.ifBlank { "auto" },
            onSelect = onSelectWindow
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "Gaming priority",
            subtitle = "Anti-bufferbloat pacing for interactive traffic.",
            checked = gamingMode,
            onCheckedChange = { onToggleGaming() }
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomInlineChipGroup(
            title = "XOR-FEC",
            options = listOf("auto" to "Auto", "always" to "Always", "off" to "Off"),
            selectedKey = fecMode.ifBlank { "auto" },
            onSelect = onSelectFec
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "Idle power mode",
            subtitle = "Scale down to 1 lane after 60s idle.",
            checked = idlePower,
            onCheckedChange = onToggleIdlePower
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "Redundant express lane",
            subtitle = "Mirror control and DNS frames across two lanes.",
            checked = redundantCtrl,
            onCheckedChange = onToggleRedundantCtrl
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "Clean IP auto-heal",
            subtitle = "Re-probe Cloudflare edge IPs if latency stalls.",
            checked = autoHealIp,
            onCheckedChange = onToggleAutoHealIp
        )

        // Reconnect-scoped group — single group-level timing explanation
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        Text(
            text = "Takes effect on next connection or after Apply.",
            fontSize = 12.sp,
            lineHeight = 17.sp,
            color = bc.sub,
            modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 2.dp)
        )
        BloomInlineChipGroup(
            title = "Parallel carriers",
            subtitle = "Configured target (${formatBloomLaneCount(carriers)}). Not active stream count.",
            options = listOf("1" to "1", "2" to "2", "3" to "3", "4" to "4", "6" to "6", "8" to "8"),
            selectedKey = carriers.coerceIn(1, 8).toString(),
            onSelect = { onSelectCarriers(it.toIntOrNull()?.coerceIn(1, 8) ?: 4) }
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "0-RTT tickets",
            subtitle = "Reuse TLS resumption tickets for faster reconnects.",
            checked = zeroRtt,
            onCheckedChange = onToggleZeroRtt
        )
        if (showDirectZeroCopy) {
            BloomHairline(Modifier.padding(horizontal = 16.dp))
            BloomSwitchRow(
                title = "Spectra direct zero-copy",
                subtitle = directZeroCopyInactiveNote ?: "Direct server only: avoids inner AEAD after TLS.",
                checked = directZeroCopy,
                onCheckedChange = onToggleDirectZeroCopy
            )
        }
        if (reconnectActionsFooter != null) {
            BloomHairline(Modifier.padding(horizontal = 16.dp))
            Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                reconnectActionsFooter()
            }
        }
    }
}

/**
 * Bloom-specific Protocol & transport editor matching HTML protocol():
 * 1. Actual last transfer or selected protocol summary card
 * 2. Tunnel protocol picker (modal sheet with all real supported engines)
 * 3. Supported outer transport preference rows (App QUIC kept explicitly separate)
 * 4. Inline Apply / Apply & reconnect + Cancel (or Done) action row
 * 5. Collapsed Advanced group exposing the same inline Performance controls & quick profiles
 *
 * Uses a single draft state shared across Transport and Advanced — never duplicated across screens.
 */
@Composable
fun BloomProtocolEditor(
    cfg: AetherConfig,
    display: AetherDisplayState,
    pullGen: Int,
    reducedMotion: Boolean,
    initialExpandAdvanced: Boolean = false,
    onApplyAndSync: (AetherConfig) -> Unit,
    onToggleGamingMode: () -> Unit,
    onOpenAppQuic: () -> Unit,
    onDone: () -> Unit,
    onDirtySaveChange: (label: String?, onApply: (() -> Unit)?) -> Unit
) {
    val bc = LocalBloomColors.current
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
        return next.copy(protocolProfile = inferProtocolProfile(next))
    }

    fun resetDraftToSaved() {
        selectedTransport = cfg.transport.ifBlank { "auto" }
        selectedOuterPolicy = cfg.outerPolicy.trim().lowercase(Locale.US)
        selectedAlpnMode = cfg.alpnMode.ifBlank { "auto" }
        selectedCarriers = cfg.carriers.coerceIn(1, 8)
        selectedWindow = cfg.windowProfile.ifBlank { "auto" }
        selectedStriped = cfg.stripedMode.ifBlank { "smart" }
        selectedConnRotate = cfg.connRotateSec
        selectedPingSec = initialPingSec
        idlePower = cfg.idlePower
        redundantCtrl = cfg.redundantCtrl
        selectedFecMode = cfg.fecMode.ifBlank { "auto" }
        zeroRtt = cfg.zeroRtt
        autoHealIp = cfg.autoHealIp
        shadowProbe = cfg.shadowProbe
        h2CwndReuse = cfg.h2CwndReuse
        directZeroCopy = cfg.directZeroCopy
    }

    fun applyLiveKnob(transform: (AetherConfig) -> AetherConfig) {
        val next = transform(cfg)
        onApplyAndSync(next.copy(protocolProfile = inferProtocolProfile(next)))
    }

    val reconnectFieldsChanged = !selectedTransport.equals(cfg.transport.ifBlank { "auto" }, ignoreCase = true) ||
        !selectedOuterPolicy.equals(cfg.outerPolicy.trim().lowercase(Locale.US), ignoreCase = true) ||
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

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        // 1. Actual last transfer or selected protocol summary card (HTML .snapshot)
        BloomCardSurface(contentPadding = PaddingValues(18.dp)) {
            Text(
                text = if (display.phase == ConnectionPhase.CONNECTED) "Latest transfer" else "Selected protocol",
                fontSize = 12.5.sp,
                color = bc.sub
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = if (display.phase == ConnectionPhase.CONNECTED) {
                    display.liveTransport.primaryWording
                } else {
                    "${currentEngineSpec.name} · ${policyCap.policyShortLabel}"
                },
                fontFamily = BloomFrauncesFontFamily,
                fontSize = 24.sp,
                lineHeight = 29.sp,
                letterSpacing = (-0.6).sp,
                color = bc.fg
            )
            if (display.phase == ConnectionPhase.CONNECTED) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Preference: ${humanTransportName(cfg.transport)} · ${display.policyCapability.policyShortLabel}",
                    fontSize = 12.5.sp,
                    color = bc.sub
                )
            }
        }

        if (policyCap.incompatibleNotice != null) {
            Spacer(Modifier.height(4.dp))
            HorizonNoticeCard(
                title = "Saved preference does not match ${currentEngineSpec.name}",
                body = policyCap.incompatibleNotice,
                accent = bc.warningAccent,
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

        // 2. Tunnel protocol picker
        BloomSectionHeading("Tunnel protocol")
        BloomCardSurface {
            BloomInlineLineRow(
                title = currentEngineSpec.name,
                subtitle = currentEngineSpec.summary,
                leading = { HorizonIconTune(bc.btn, modifier = Modifier.size(20.dp)) },
                onClick = { showProtocolSheet = true },
                horizontalPadding = 16.dp
            )
        }

        // 3. Supported transport options
        BloomSectionHeading("Transport")
        BloomCardSurface {
            if (policyCap.isFixedTransport) {
                BloomInlineLineRow(
                    title = policyCap.policyShortLabel,
                    subtitle = policyCap.fixedSummary ?: "Fixed outer transport for ${currentEngineSpec.name}.",
                    horizontalPadding = 16.dp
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
                        BloomHairline(Modifier.padding(horizontal = 16.dp))
                    }
                }
            }
        }

        // Keep App QUIC explicitly separate
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 2.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Tunnel only · App QUIC is separate.",
                fontSize = 12.5.sp,
                color = bc.sub,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = "App QUIC ›",
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = bc.btn,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(role = Role.Button, onClick = onOpenAppQuic)
                    .padding(horizontal = 8.dp, vertical = 6.dp)
            )
        }

        // 4. Inline Apply / Cancel (or Done) matching HTML protocol()
        Spacer(Modifier.height(6.dp))
        if (isDirty) {
            BloomPrimaryPillButton(
                label = saveVerb,
                onClick = { onApplyAndSync(buildConfig()) },
                reducedMotion = reducedMotion
            )
            Spacer(Modifier.height(6.dp))
            BloomSecondaryPillButton(
                label = "Cancel",
                onClick = { resetDraftToSaved() },
                reducedMotion = reducedMotion
            )
        } else {
            BloomSecondaryPillButton(
                label = "Done",
                onClick = onDone,
                reducedMotion = reducedMotion
            )
        }

        // 5. Collapsed Advanced group (HTML expandable(0))
        BloomSectionHeading("Advanced")
        BloomExpandablePanel(reducedMotion = reducedMotion) {
            BloomCardSurface {
                BloomInlineLineRow(
                    title = "Performance & recovery",
                    subtitle = "${formatBloomLaneCount(selectedCarriers)} · ${bloomStripingShortLabel(selectedStriped)}",
                    leading = { HorizonIconActivity(bc.btn, modifier = Modifier.size(20.dp)) },
                    trailing = {
                        if (showAdvanced) {
                            BloomIconMinus(bc.sub, modifier = Modifier.size(18.dp))
                        } else {
                            HorizonIconPlus(bc.sub, modifier = Modifier.size(18.dp))
                        }
                    },
                    onClick = { showAdvanced = !showAdvanced },
                    horizontalPadding = 16.dp
                )
            }

            if (showAdvanced) {
                Spacer(Modifier.height(10.dp))
                val isSpectraEngine = normalizeTransport(selectedTransport) == "spectra"
                BloomPerformanceControlsBody(
                    carriers = selectedCarriers,
                    stripedMode = selectedStriped,
                    connRotateSec = selectedConnRotate,
                    pingIntervalSec = selectedPingSec,
                    windowProfile = selectedWindow,
                    gamingMode = cfg.gamingMode,
                    fecMode = selectedFecMode,
                    idlePower = idlePower,
                    zeroRtt = zeroRtt,
                    redundantCtrl = redundantCtrl,
                    autoHealIp = autoHealIp,
                    shadowProbe = shadowProbe,
                    h2CwndReuse = h2CwndReuse,
                    directZeroCopy = directZeroCopy,
                    showDirectZeroCopy = isSpectraEngine || directZeroCopy,
                    directZeroCopyInactiveNote = if (!isSpectraEngine) {
                        "Inactive while ${currentEngineSpec.name} is selected; applies only to Spectra."
                    } else null,
                    onSelectCarriers = { selectedCarriers = it },
                    onSelectStriped = {
                        selectedStriped = it
                        applyLiveKnob { c -> c.copy(stripedMode = it) }
                    },
                    onSelectConnRotate = {
                        selectedConnRotate = it
                        applyLiveKnob { c -> c.copy(connRotateSec = it) }
                    },
                    onSelectPingSec = {
                        selectedPingSec = it
                        applyLiveKnob { c -> c.copy(pingIntervalSec = it) }
                    },
                    onSelectWindow = {
                        selectedWindow = it
                        applyLiveKnob { c -> c.copy(windowProfile = it) }
                    },
                    onToggleGaming = onToggleGamingMode,
                    onSelectFec = {
                        selectedFecMode = it
                        applyLiveKnob { c -> c.copy(fecMode = it) }
                    },
                    onToggleIdlePower = {
                        idlePower = it
                        applyLiveKnob { c -> c.copy(idlePower = it) }
                    },
                    onToggleZeroRtt = { zeroRtt = it },
                    onToggleRedundantCtrl = {
                        redundantCtrl = it
                        applyLiveKnob { c -> c.copy(redundantCtrl = it) }
                    },
                    onToggleAutoHealIp = {
                        autoHealIp = it
                        applyLiveKnob { c -> c.copy(autoHealIp = it) }
                    },
                    onToggleShadowProbe = {
                        shadowProbe = it
                        applyLiveKnob { c -> c.copy(shadowProbe = it) }
                    },
                    onToggleH2CwndReuse = {
                        h2CwndReuse = it
                        applyLiveKnob { c -> c.copy(h2CwndReuse = it) }
                    },
                    onToggleDirectZeroCopy = { directZeroCopy = it }
                )

                Spacer(Modifier.height(10.dp))
                BloomCardSurface {
                    BloomInlineLineRow(
                        title = "Quick protocol profiles",
                        subtitle = "Apply a matched transport bundle",
                        value = if (showPresets) "Hide" else humanTransportName(cfg.protocolProfile.ifBlank { "auto" }),
                        valueColor = bc.btn,
                        trailing = {
                            if (showPresets) BloomIconMinus(bc.sub, modifier = Modifier.size(16.dp))
                            else HorizonIconPlus(bc.sub, modifier = Modifier.size(16.dp))
                        },
                        onClick = { showPresets = !showPresets },
                        horizontalPadding = 16.dp
                    )
                    if (showPresets) {
                        val presets = listOf(
                            Triple("spectra", "Spectra", "Adaptive edge or direct routing with UDP datagrams where supported."),
                            Triple("quanta", "Quanta", "Independent HTTP/3 or HTTP/2 streams without shared-stream blocking."),
                            Triple("strata", "Strata", "Multi-path swarm separating interactive and bulk traffic."),
                            Triple("phantom", "PHANTOM", "Fixed-size cell transport with cross-path recovery."),
                            Triple("mux", "Smart auto", "Automatic transport selection with adaptive windows."),
                            Triple("fast", "Fast WebSocket", "Single-layer TLS transport over WebSocket."),
                            Triple("ghost", "Strict stealth", "Vortex with strict TLS splitting and randomized persona.")
                        )
                        presets.forEach { (key, title, desc) ->
                            BloomHairline(Modifier.padding(horizontal = 16.dp))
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

                Spacer(Modifier.height(10.dp))
                BloomCardSurface {
                    BloomInlineLineRow(
                        title = "Active path & compatibility",
                        subtitle = if (showCompatDetails) null else display.compatibility.activeNowRow,
                        value = if (showCompatDetails) "Hide" else "Details",
                        valueColor = bc.btn,
                        trailing = {
                            if (showCompatDetails) BloomIconMinus(bc.sub, modifier = Modifier.size(16.dp))
                            else HorizonIconPlus(bc.sub, modifier = Modifier.size(16.dp))
                        },
                        onClick = { showCompatDetails = !showCompatDetails },
                        horizontalPadding = 16.dp
                    )
                    if (showCompatDetails) {
                        BloomHairline(Modifier.padding(horizontal = 16.dp))
                        Column(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            HorizonDetailKeyValue("Selected", display.compatibility.selectedRow)
                            HorizonDetailKeyValue("Active now", display.compatibility.activeNowRow)
                            HorizonDetailKeyValue("Status", display.compatibility.appliesAfterReconnectRow)
                            display.compatibility.notices.forEach { notice ->
                                val col = when (notice.severity) {
                                    NoticeSeverity.ERROR -> bc.errorAccent
                                    NoticeSeverity.WARNING -> bc.warningAccent
                                    NoticeSeverity.INFO -> bc.connectedDot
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
        }
    }

    // Native Bloom protocol picker bottom sheet
    if (showProtocolSheet) {
        var expandedDetailsKey by remember { mutableStateOf<String?>(null) }
        BloomModalBottomSheet(onDismissRequest = { showProtocolSheet = false }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
                    .padding(bottom = 28.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Choose protocol",
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 26.sp,
                        color = bc.fg
                    )
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .background(bc.base)
                            .semantics { contentDescription = "Close" }
                            .clickable(role = Role.Button) { showProtocolSheet = false },
                        contentAlignment = Alignment.Center
                    ) {
                        HorizonIconClose(color = bc.fg, modifier = Modifier.size(18.dp))
                    }
                }
                Text(
                    text = "Saved transport preference stays intact unless you change it.",
                    fontSize = 13.sp,
                    color = bc.sub
                )
                BloomCardSurface {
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
                                text = if (showMore) "Hide details" else "Technical details",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = bc.btn,
                                modifier = Modifier
                                    .padding(start = 16.dp, bottom = 10.dp)
                                    .clickable { expandedDetailsKey = if (showMore) null else spec.key }
                            )
                            if (showMore) {
                                Text(
                                    text = spec.details,
                                    fontSize = 12.5.sp,
                                    lineHeight = 18.sp,
                                    color = bc.sub,
                                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp)
                                )
                            }
                        }
                        if (idx < engines.lastIndex) {
                            BloomHairline(Modifier.padding(horizontal = 16.dp))
                        }
                    }
                }
            }
        }
    }
}
