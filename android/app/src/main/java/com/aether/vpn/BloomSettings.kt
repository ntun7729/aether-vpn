package com.aether.vpn

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale

@Composable
fun BloomSettingsScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    updateState: UpdateUiState,
    updateAvailableTag: String?,
    appVersionName: String,
    appVersionCode: Long,
    isNight: Boolean,
    twoPane: Boolean,
    reducedMotion: Boolean,
    predictiveBackProgress: Float,
    selectedDetail: HorizonSettingsDestination?,
    expandDetailAdvanced: Boolean,
    expandPerformanceSignal: Int,
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    backParentLabel: String,
    listScrollState: androidx.compose.foundation.ScrollState,
    detailScrollState: androidx.compose.foundation.ScrollState,
    onSelectDetail: (HorizonSettingsDestination, Boolean) -> Unit,
    onBackFromDetail: () -> Unit,
    onOpenQuickControls: () -> Unit,
    onOpenScenePicker: (ServerNode) -> Unit,
    onApplyPerformanceLive: (AetherConfig) -> Unit,
    onApplyPerformanceReconnect: (AetherConfig) -> Unit,
    onToggleGamingMode: () -> Unit,
    onRetrySync: () -> Unit,
    onOpenImport: () -> Unit,
    onSaveKey: (AetherConfig) -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit,
    onCheckUpdates: () -> Unit,
    onStartUpdateDownload: (AetherReleaseInfo) -> Unit,
    onInstallVerifiedApk: (java.io.File) -> Unit,
    protocolContent: @Composable (expandAdvanced: Boolean) -> Unit,
    appsRoutingContent: @Composable () -> Unit,
    dnsContent: @Composable (expandCustomLists: Boolean) -> Unit,
    encryptionContent: @Composable (expandAdvancedHeaders: Boolean) -> Unit
) {
    val bc = LocalBloomColors.current
    val layoutDirection = LocalLayoutDirection.current
    val density = LocalDensity.current

    var expandQuickPerformance by remember { mutableStateOf(false) }
    LaunchedEffect(expandPerformanceSignal) {
        if (expandPerformanceSignal > 0) {
            expandQuickPerformance = true
        }
    }
    var perfDraftCarriers by remember(cfg.carriers, expandQuickPerformance) {
        mutableIntStateOf(cfg.carriers.coerceIn(1, 8))
    }
    var perfDraftZeroRtt by remember(cfg.zeroRtt, expandQuickPerformance) {
        mutableStateOf(cfg.zeroRtt)
    }
    var perfDraftDirectZeroCopy by remember(cfg.directZeroCopy, expandQuickPerformance) {
        mutableStateOf(cfg.directZeroCopy)
    }
    val perfReconnectDirty = perfDraftCarriers != cfg.carriers.coerceIn(1, 8) ||
        perfDraftZeroRtt != cfg.zeroRtt ||
        perfDraftDirectZeroCopy != cfg.directZeroCopy
    val isSessionActive = display.phase == ConnectionPhase.CONNECTED ||
        display.phase == ConnectionPhase.CONNECTING ||
        display.phase == ConnectionPhase.RECONNECTING
    val searchHits = remember(searchQuery) { searchBloomSettings(searchQuery) }

    fun summaryFor(dest: HorizonSettingsDestination): String? = when (dest) {
        HorizonSettingsDestination.PROTOCOL ->
            "${humanTransportName(cfg.transport)} · ${display.policyCapability.policyShortLabel}"
        HorizonSettingsDestination.APPS_ROUTING ->
            resolveCompactAppScopeSummary(cfg.splitAppMode, cfg.bypassApps)
        HorizonSettingsDestination.DNS_ADBLOCK -> when (cfg.dnsPreset.trim().lowercase(Locale.US)) {
            "adguard_doh" -> "AdGuard DoH"
            "adguard_doq" -> "AdGuard DoQ"
            "cloudflare_doh" -> "Cloudflare DoH"
            "quad9_doh" -> "Quad9 DoH"
            "cloudflare" -> "Cloudflare"
            "google" -> "Google"
            "custom" -> "Custom"
            else -> "AdGuard"
        }
        HorizonSettingsDestination.ENCRYPTION -> resolveEncryptionPresetLabel(cfg)
        HorizonSettingsDestination.ACCESS_KEYS -> "Masked · Profiles & keys"
        HorizonSettingsDestination.APPEARANCE -> {
            val iface = when (cfg.resolvedUiStyle()) {
                "horizon" -> "Horizon"
                "legacy" -> "Legacy"
                else -> "Bloom"
            }
            val themeLbl = when {
                cfg.bloomScheduleTheme -> "6 pm–6 am"
                cfg.themeMode.equals("light", true) -> "Light"
                cfg.themeMode.equals("dark", true) -> "Dark"
                else -> "System"
            }
            "$iface · $themeLbl"
        }
        HorizonSettingsDestination.UPDATES ->
            if (!updateAvailableTag.isNullOrBlank()) "Update $updateAvailableTag" else "v$appVersionName (Build $appVersionCode)"
    }

    @Composable
    fun DestinationIcon(dest: HorizonSettingsDestination, tint: Color) {
        val m = Modifier.size(20.dp)
        when (dest) {
            HorizonSettingsDestination.PROTOCOL -> HorizonIconTune(tint, m)
            HorizonSettingsDestination.APPS_ROUTING -> HorizonIconApps(tint, m)
            HorizonSettingsDestination.DNS_ADBLOCK -> HorizonIconShield(tint, m)
            HorizonSettingsDestination.ENCRYPTION -> HorizonIconLock(tint, m)
            HorizonSettingsDestination.ACCESS_KEYS -> HorizonIconKey(tint, m)
            HorizonSettingsDestination.APPEARANCE -> HorizonIconSun(tint, m)
            HorizonSettingsDestination.UPDATES -> HorizonIconArrowUp(tint, m)
        }
    }

    val settingsList: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod.statusBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            BloomEditorialTitle(
                title = "Settings",
                trailing = {
                    Box(
                        modifier = Modifier
                            .size(46.dp)
                            .clip(CircleShape)
                            .background(bc.base)
                            .semantics {
                                contentDescription = "Quick controls"
                                role = Role.Button
                            }
                            .clickable(onClick = onOpenQuickControls),
                        contentAlignment = Alignment.Center
                    ) {
                        BloomIconSliders(color = bc.fg, modifier = Modifier.size(20.dp))
                    }
                }
            )

            BloomSearchField(
                query = searchQuery,
                onQueryChange = onSearchQueryChange,
                placeholder = "Search settings & controls"
            )

            if (display.serverSyncFailed) {
                Spacer(Modifier.height(8.dp))
                HorizonNoticeCard(
                    title = "Saved on this phone. Sync failed.",
                    body = "Retry syncing your preferences to your server.",
                    accent = bc.warningAccent,
                    primaryLabel = "Retry",
                    onPrimary = onRetrySync
                )
            }

            if (searchQuery.isNotBlank()) {
                Spacer(Modifier.height(6.dp))
                if (searchHits.isEmpty()) {
                    Column(
                        modifier = Modifier.padding(vertical = 18.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "No settings match \"$searchQuery\".",
                            fontSize = 14.sp,
                            color = bc.sub
                        )
                        Text(
                            text = "Clear search",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = bc.btn,
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .clickable(role = Role.Button) { onSearchQueryChange("") }
                                .padding(vertical = 6.dp)
                        )
                    }
                } else {
                    BloomSectionHeading("Matches (${searchHits.size})")
                    BloomCardSurface {
                        searchHits.forEachIndexed { idx, hit ->
                            BloomInlineLineRow(
                                title = hit.title,
                                subtitle = hit.sectionLabel,
                                leading = { DestinationIcon(hit.destination, bc.btn) },
                                onClick = { onSelectDetail(hit.destination, hit.expandAdvanced) },
                                horizontalPadding = 16.dp
                            )
                            if (idx < searchHits.lastIndex) {
                                BloomHairline(Modifier.padding(horizontal = 16.dp))
                            }
                        }
                    }
                }
            } else {
                // Group 1: Connection
                BloomSectionHeading("Connection")
                BloomInlineLineRow(
                    title = "Protocol & transport",
                    subtitle = summaryFor(HorizonSettingsDestination.PROTOCOL),
                    leading = { DestinationIcon(HorizonSettingsDestination.PROTOCOL, bc.btn) },
                    onClick = { onSelectDetail(HorizonSettingsDestination.PROTOCOL, false) }
                )
                BloomHairline()

                // Collapsible 250ms inline Performance controls matching HTML controls(0)
                BloomExpandablePanel(reducedMotion = reducedMotion) {
                    BloomInlineLineRow(
                        title = "Performance & recovery",
                        subtitle = "${formatBloomLaneCount(cfg.carriers)} · ${bloomStripingShortLabel(cfg.stripedMode)}",
                        leading = { HorizonIconActivity(bc.btn, modifier = Modifier.size(20.dp)) },
                        trailing = {
                            if (expandQuickPerformance) {
                                BloomIconMinus(bc.sub, modifier = Modifier.size(18.dp))
                            } else {
                                HorizonIconPlus(bc.sub, modifier = Modifier.size(18.dp))
                            }
                        },
                        onClick = { expandQuickPerformance = !expandQuickPerformance }
                    )
                    if (expandQuickPerformance) {
                        val isSpectraEngine = normalizeTransport(cfg.transport) == "spectra"
                        Box(modifier = Modifier.padding(bottom = 12.dp)) {
                            BloomPerformanceControlsBody(
                                carriers = perfDraftCarriers,
                                stripedMode = cfg.stripedMode,
                                connRotateSec = cfg.connRotateSec,
                                pingIntervalSec = cfg.pingIntervalSec,
                                windowProfile = cfg.windowProfile,
                                gamingMode = cfg.gamingMode,
                                fecMode = cfg.fecMode,
                                idlePower = cfg.idlePower,
                                zeroRtt = perfDraftZeroRtt,
                                redundantCtrl = cfg.redundantCtrl,
                                autoHealIp = cfg.autoHealIp,
                                shadowProbe = cfg.shadowProbe,
                                h2CwndReuse = cfg.h2CwndReuse,
                                directZeroCopy = perfDraftDirectZeroCopy,
                                showDirectZeroCopy = isSpectraEngine || cfg.directZeroCopy,
                                directZeroCopyInactiveNote = if (!isSpectraEngine) {
                                    "Inactive while ${humanTransportName(cfg.transport)} is selected; applies only to Spectra."
                                } else null,
                                onSelectCarriers = { perfDraftCarriers = it },
                                onSelectStriped = { onApplyPerformanceLive(cfg.copy(stripedMode = it)) },
                                onSelectConnRotate = { onApplyPerformanceLive(cfg.copy(connRotateSec = it)) },
                                onSelectPingSec = { onApplyPerformanceLive(cfg.copy(pingIntervalSec = it)) },
                                onSelectWindow = { onApplyPerformanceLive(cfg.copy(windowProfile = it)) },
                                onToggleGaming = onToggleGamingMode,
                                onSelectFec = { onApplyPerformanceLive(cfg.copy(fecMode = it)) },
                                onToggleIdlePower = { onApplyPerformanceLive(cfg.copy(idlePower = it)) },
                                onToggleZeroRtt = { perfDraftZeroRtt = it },
                                onToggleRedundantCtrl = { onApplyPerformanceLive(cfg.copy(redundantCtrl = it)) },
                                onToggleAutoHealIp = { onApplyPerformanceLive(cfg.copy(autoHealIp = it)) },
                                onToggleShadowProbe = { onApplyPerformanceLive(cfg.copy(shadowProbe = it)) },
                                onToggleH2CwndReuse = { onApplyPerformanceLive(cfg.copy(h2CwndReuse = it)) },
                                onToggleDirectZeroCopy = { perfDraftDirectZeroCopy = it },
                                reconnectActionsFooter = if (perfReconnectDirty) {
                                    {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                                        ) {
                                            BloomSecondaryPillButton(
                                                label = "Cancel",
                                                onClick = {
                                                    perfDraftCarriers = cfg.carriers.coerceIn(1, 8)
                                                    perfDraftZeroRtt = cfg.zeroRtt
                                                    perfDraftDirectZeroCopy = cfg.directZeroCopy
                                                },
                                                reducedMotion = reducedMotion,
                                                modifier = Modifier.weight(1f)
                                            )
                                            BloomPrimaryPillButton(
                                                label = resolveSaveBarActionLabel(
                                                    isConnected = isSessionActive,
                                                    requiresReconnect = true
                                                ),
                                                onClick = {
                                                    val next = cfg.copy(
                                                        carriers = perfDraftCarriers.coerceIn(1, 8),
                                                        zeroRtt = perfDraftZeroRtt,
                                                        directZeroCopy = perfDraftDirectZeroCopy
                                                    )
                                                    onApplyPerformanceReconnect(
                                                        next.copy(protocolProfile = inferProtocolProfile(next))
                                                    )
                                                },
                                                reducedMotion = reducedMotion,
                                                modifier = Modifier.weight(1.35f)
                                            )
                                        }
                                    }
                                } else null
                            )
                        }
                    }
                }
                BloomHairline()

                BloomInlineLineRow(
                    title = "Apps & routing",
                    subtitle = summaryFor(HorizonSettingsDestination.APPS_ROUTING),
                    leading = { DestinationIcon(HorizonSettingsDestination.APPS_ROUTING, bc.btn) },
                    onClick = { onSelectDetail(HorizonSettingsDestination.APPS_ROUTING, false) }
                )

                // Group 2: Privacy & device
                BloomSectionHeading("Privacy & device")
                BloomInlineLineRow(
                    title = "DNS, App QUIC & ad blocking",
                    subtitle = "${summaryFor(HorizonSettingsDestination.DNS_ADBLOCK)} · App QUIC ${cfg.quicMode.uppercase(Locale.US)}",
                    leading = { DestinationIcon(HorizonSettingsDestination.DNS_ADBLOCK, bc.btn) },
                    onClick = { onSelectDetail(HorizonSettingsDestination.DNS_ADBLOCK, false) }
                )
                BloomHairline()
                BloomInlineLineRow(
                    title = "Encryption & stealth",
                    subtitle = summaryFor(HorizonSettingsDestination.ENCRYPTION),
                    leading = { DestinationIcon(HorizonSettingsDestination.ENCRYPTION, bc.btn) },
                    onClick = { onSelectDetail(HorizonSettingsDestination.ENCRYPTION, false) }
                )

                // Group 3: Aether
                BloomSectionHeading("Aether")
                BloomInlineLineRow(
                    title = "Access keys & diagnostics",
                    subtitle = summaryFor(HorizonSettingsDestination.ACCESS_KEYS),
                    leading = { DestinationIcon(HorizonSettingsDestination.ACCESS_KEYS, bc.btn) },
                    onClick = { onSelectDetail(HorizonSettingsDestination.ACCESS_KEYS, false) }
                )
                BloomHairline()
                BloomInlineLineRow(
                    title = "Appearance & interface",
                    subtitle = summaryFor(HorizonSettingsDestination.APPEARANCE),
                    leading = { DestinationIcon(HorizonSettingsDestination.APPEARANCE, bc.btn) },
                    onClick = { onSelectDetail(HorizonSettingsDestination.APPEARANCE, false) }
                )
                BloomHairline()
                BloomInlineLineRow(
                    title = "Updates & notices",
                    subtitle = summaryFor(HorizonSettingsDestination.UPDATES),
                    valueColor = if (!updateAvailableTag.isNullOrBlank()) bc.btn else bc.sub,
                    leading = { DestinationIcon(HorizonSettingsDestination.UPDATES, bc.btn) },
                    onClick = { onSelectDetail(HorizonSettingsDestination.UPDATES, false) }
                )
            }
        }
    }

    val detailPane: @Composable (HorizonSettingsDestination, Modifier) -> Unit = { dest, mod ->
        Column(modifier = mod.statusBarsPadding()) {
            if (!twoPane) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp, bottom = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .background(bc.base)
                            .semantics {
                                contentDescription = "Back to $backParentLabel"
                                role = Role.Button
                            }
                            .clickable(onClick = onBackFromDetail),
                        contentAlignment = Alignment.Center
                    ) {
                        BloomIconChevronLeft(color = bc.fg, modifier = Modifier.size(20.dp))
                    }
                    Text(
                        text = dest.title,
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 26.sp,
                        letterSpacing = (-0.8).sp,
                        color = bc.fg,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                }
            } else {
                BloomEditorialTitle(title = dest.title)
            }

            if (dest == HorizonSettingsDestination.APPS_ROUTING) {
                Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    appsRoutingContent()
                }
            } else {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(detailScrollState)
                        .padding(bottom = 104.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    when (dest) {
                        HorizonSettingsDestination.PROTOCOL -> protocolContent(expandDetailAdvanced)
                        HorizonSettingsDestination.DNS_ADBLOCK -> dnsContent(expandDetailAdvanced)
                        HorizonSettingsDestination.ENCRYPTION -> encryptionContent(expandDetailAdvanced)
                        HorizonSettingsDestination.ACCESS_KEYS -> BloomAccessKeysPanel(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            appVersion = "v$appVersionName ($appVersionCode)",
                            reducedMotion = reducedMotion,
                            onOpenImport = onOpenImport,
                            onSaveKey = onSaveKey
                        )
                        HorizonSettingsDestination.APPEARANCE -> BloomAppearancePanel(
                            cfg = cfg,
                            isNight = isNight,
                            onOpenScenePicker = onOpenScenePicker,
                            onUpdateAppearance = onUpdateAppearance
                        )
                        HorizonSettingsDestination.UPDATES -> BloomUpdatesPanel(
                            updateState = updateState,
                            appVersionName = appVersionName,
                            appVersionCode = appVersionCode,
                            reducedMotion = reducedMotion,
                            onCheckUpdates = onCheckUpdates,
                            onStartDownload = onStartUpdateDownload,
                            onInstallVerified = onInstallVerifiedApk
                        )
                        HorizonSettingsDestination.APPS_ROUTING -> Unit
                    }
                }
            }
        }
    }

    if (twoPane) {
        val effectiveDetail = selectedDetail ?: HorizonSettingsDestination.PROTOCOL
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = BloomSpacing.PaperHorizontalPadding),
            horizontalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            settingsList(
                Modifier
                    .widthIn(min = 280.dp, max = 360.dp)
                    .fillMaxHeight()
                    .verticalScroll(listScrollState)
                    .padding(bottom = 28.dp)
            )
            detailPane(
                effectiveDetail,
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
            )
        }
    } else {
        val slidePx = with(density) { 18.dp.roundToPx() }
        val dirSign = if (layoutDirection == LayoutDirection.Rtl) -1 else 1
        AnimatedContent(
            targetState = selectedDetail,
            transitionSpec = {
                if (reducedMotion) {
                    fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                } else if (targetState != null) {
                    (fadeIn(tween(220, easing = HorizonMotion.StandardEasing)) +
                        slideInHorizontally(tween(220, easing = HorizonMotion.StandardEasing)) { dirSign * slidePx }) togetherWith
                        fadeOut(tween(200, easing = HorizonMotion.StandardEasing))
                } else {
                    fadeIn(tween(180, easing = HorizonMotion.StandardEasing)) togetherWith
                        (fadeOut(tween(180, easing = HorizonMotion.StandardEasing)) +
                            slideOutHorizontally(tween(180, easing = HorizonMotion.StandardEasing)) { dirSign * slidePx })
                }
            },
            label = "bloomSettingsDetail"
        ) { dest ->
            if (dest != null) {
                val backScale = (1f - predictiveBackProgress * 0.04f).coerceIn(0.95f, 1f)
                val backShift = dirSign * predictiveBackProgress * slidePx * 1.4f
                detailPane(
                    dest,
                    Modifier
                        .fillMaxSize()
                        .graphicsLayer {
                            scaleX = backScale
                            scaleY = backScale
                            translationX = backShift
                        }
                        .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
                )
            } else {
                settingsList(
                    Modifier
                        .fillMaxSize()
                        .verticalScroll(listScrollState)
                        .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
                        .padding(bottom = 28.dp)
                )
            }
        }
    }
}

@Composable
private fun BloomAppearancePanel(
    cfg: AetherConfig,
    isNight: Boolean,
    onOpenScenePicker: (ServerNode) -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit
) {
    val bc = LocalBloomColors.current
    val savedRoutes = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl, cfg.primaryNodeId, cfg.fallbackNodeId) {
        dedupeBloomSavedRoutes(cfg)
    }
    val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
    val activeNode = remember(savedRoutes, activeUrl, cfg.primaryNodeId) {
        findSavedNodeForRoute(savedRoutes, activeUrl, cfg.primaryNodeId) ?: savedRoutes.firstOrNull()
    }
    val coverResolution = remember(activeNode, cfg.routeArtOverrides) {
        resolveBloomSceneCover(
            node = activeNode,
            overrides = cfg.routeArtOverrideMap(),
            hasProfile = activeNode != null
        )
    }

    // Static miniature Bloom scene preview using the exact same resolver as Home & Routes
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(126.dp)
            .clip(RoundedCornerShape(20.dp))
            .let { m ->
                if (activeNode != null) m.clickable(role = Role.Button) { onOpenScenePicker(activeNode) } else m
            }
    ) {
        BloomRouteThumbnail(
            city = coverResolution.city,
            isNight = isNight,
            modifier = Modifier.fillMaxSize()
        )
        Box(
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(12.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(bc.paper.copy(alpha = 0.92f))
                .padding(horizontal = 10.dp, vertical = 5.dp)
        ) {
            val prefix = activeNode?.name?.ifBlank { "Primary" } ?: "No profile"
            Text(
                text = "$prefix · ${coverResolution.summaryLabel()}",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = bc.fg,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }

    BloomSectionHeading("Scenery")
    BloomCardSurface {
        BloomInlineLineRow(
            title = "Home cover artwork",
            subtitle = if (activeNode != null) {
                "${coverResolution.summaryLabel()} · Artwork only. Your route stays the same."
            } else {
                "Add a route to choose a decorative city scene."
            },
            leading = { BloomIconPalette(bc.btn, modifier = Modifier.size(20.dp)) },
            value = if (activeNode != null) "Choose" else null,
            valueColor = bc.btn,
            onClick = activeNode?.let { node -> { onOpenScenePicker(node) } },
            horizontalPadding = 16.dp
        )
    }

    BloomSectionHeading("Interface")
    BloomCardSurface(contentPadding = PaddingValues(16.dp)) {
        Text(
            text = "Device-local only. Switch between Bloom, Horizon, and Legacy anytime without restarting the VPN.",
            fontSize = 13.sp,
            lineHeight = 19.sp,
            color = bc.sub
        )
        Spacer(Modifier.height(10.dp))
        BloomSegmentedControl(
            options = listOf("bloom" to "Bloom", "horizon" to "Horizon", "legacy" to "Legacy"),
            selectedKey = cfg.resolvedUiStyle(),
            onSelect = { onUpdateAppearance(cfg.withUiStyle(it)) }
        )
    }

    BloomSectionHeading("Color theme")
    BloomCardSurface(contentPadding = PaddingValues(16.dp)) {
        BloomSegmentedControl(
            options = listOf("system" to "System", "light" to "Light", "dark" to "Dark"),
            selectedKey = cfg.themeMode.lowercase(Locale.US),
            onSelect = {
                onUpdateAppearance(cfg.copy(themeMode = it, bloomScheduleTheme = false))
            }
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = if (cfg.bloomScheduleTheme) {
                "Optional 6 pm – 6 am schedule is currently overriding the System / Light / Dark setting below."
            } else {
                "System follows Android's device dark theme."
            },
            fontSize = 12.5.sp,
            lineHeight = 18.sp,
            color = bc.sub
        )
    }

    BloomSectionHeading("Schedule & display")
    BloomCardSurface {
        BloomSwitchRow(
            title = "Day / Night schedule (6 pm – 6 am)",
            subtitle = "Optional time-based Night theme from 18:00 to 06:00 local time (separate from Android System theme).",
            checked = cfg.bloomScheduleTheme,
            onCheckedChange = { onUpdateAppearance(cfg.copy(bloomScheduleTheme = it)) }
        )
        if (isNight) {
            BloomHairline(Modifier.padding(horizontal = 16.dp))
            BloomSwitchRow(
                title = "AMOLED pure black",
                subtitle = "Use true #000000 surfaces in Night mode.",
                checked = cfg.amoledBlack,
                onCheckedChange = { onUpdateAppearance(cfg.copy(amoledBlack = it)) }
            )
        }
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "Animate scenery",
            subtitle = "Gentle clouds, birds, and water reflections on Home while visible.",
            checked = cfg.bloomSceneryMotion,
            onCheckedChange = { onUpdateAppearance(cfg.copy(bloomSceneryMotion = it)) }
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomSwitchRow(
            title = "Reduce motion",
            subtitle = "Turn off page transitions, press scale, and scenery loops (static art stays visible).",
            checked = cfg.reducedMotion,
            onCheckedChange = { onUpdateAppearance(cfg.copy(reducedMotion = it)) }
        )
    }
}

@Composable
private fun BloomAccessKeysPanel(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    appVersion: String,
    reducedMotion: Boolean,
    onOpenImport: () -> Unit,
    onSaveKey: (AetherConfig) -> Unit
) {
    val bc = LocalBloomColors.current
    val context = LocalContext.current
    var pskDraft by remember(cfg.psk) { mutableStateOf(cfg.psk) }
    var showSecret by remember { mutableStateOf(false) }
    var keyError by remember { mutableStateOf<String?>(null) }
    var showReplaceConfirm by remember { mutableStateOf(false) }
    var showDiagnosticPreview by remember { mutableStateOf(false) }
    var showShareConfirm by remember { mutableStateOf(false) }

    val isConnected = display.phase == ConnectionPhase.CONNECTED ||
        display.phase == ConnectionPhase.CONNECTING ||
        display.phase == ConnectionPhase.RECONNECTING

    BloomSectionHeading("Access key")
    BloomCardSurface(contentPadding = PaddingValues(16.dp)) {
        HorizonInlineTextField(
            value = pskDraft,
            onValueChange = {
                pskDraft = it
                keyError = null
            },
            label = "Server access key (AETHER_PSK)",
            placeholder = "Enter access key",
            errorText = keyError,
            visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                TextButton(onClick = { showSecret = !showSecret }) {
                    Text(if (showSecret) "Hide" else "Show", color = bc.btn, fontWeight = FontWeight.SemiBold)
                }
            }
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = "Masked by default. Replacing the key while connected reconnects your session.",
            fontSize = 12.5.sp,
            lineHeight = 18.sp,
            color = bc.sub
        )
        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            BloomSecondaryPillButton(
                label = "Copy key",
                enabled = cfg.psk.isNotBlank(),
                reducedMotion = reducedMotion,
                onClick = {
                    val cm = context.getSystemService(ClipboardManager::class.java)
                    cm?.setPrimaryClip(ClipData.newPlainText("Aether Access Key", cfg.psk))
                    Toast.makeText(context, "Access key copied", Toast.LENGTH_SHORT).show()
                },
                modifier = Modifier.weight(1f)
            )
            BloomPrimaryPillButton(
                label = "Save key",
                enabled = pskDraft.trim() != cfg.psk.trim() || cfg.psk.isBlank(),
                reducedMotion = reducedMotion,
                onClick = {
                    val trimmed = pskDraft.trim()
                    if (trimmed.isEmpty()) {
                        keyError = "Access key cannot be empty."
                    } else if (cfg.psk.isNotBlank() && trimmed != cfg.psk.trim()) {
                        showReplaceConfirm = true
                    } else {
                        onSaveKey(cfg.copy(psk = trimmed))
                    }
                },
                modifier = Modifier.weight(1f)
            )
        }
    }

    BloomSectionHeading("Profiles & export")
    BloomCardSurface {
        BloomInlineLineRow(
            title = "Import connection",
            subtitle = "Paste an aether:// link and inspect before saving",
            leading = { HorizonIconPlus(bc.btn, modifier = Modifier.size(20.dp)) },
            onClick = onOpenImport,
            horizontalPadding = 16.dp
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomInlineLineRow(
            title = "Share with credentials",
            subtitle = "Includes your access key · requires explicit confirmation",
            leading = { HorizonIconKey(bc.warningAccent, modifier = Modifier.size(20.dp)) },
            onClick = { showShareConfirm = true },
            horizontalPadding = 16.dp
        )
        BloomHairline(Modifier.padding(horizontal = 16.dp))
        BloomInlineLineRow(
            title = "Preview redacted diagnostics",
            subtitle = "Copy diagnostic status without keys or visited domains",
            leading = { HorizonIconInfo(bc.btn, modifier = Modifier.size(20.dp)) },
            onClick = { showDiagnosticPreview = true },
            horizontalPadding = 16.dp
        )
    }

    if (showReplaceConfirm) {
        AlertDialog(
            onDismissRequest = { showReplaceConfirm = false },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = { Text("Replace access key?", fontFamily = BloomFrauncesFontFamily, fontSize = 22.sp) },
            text = {
                Text(
                    if (isConnected) "Replacing the access key will reconnect your active tunnel."
                    else "Replace the saved access key with the new value?"
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showReplaceConfirm = false
                        onSaveKey(cfg.copy(psk = pskDraft.trim()))
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = bc.btn, contentColor = bc.btnText)
                ) {
                    Text(if (isConnected) "Replace & reconnect" else "Replace", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showReplaceConfirm = false }) { Text("Cancel", color = bc.sub) }
            }
        )
    }

    if (showShareConfirm) {
        AlertDialog(
            onDismissRequest = { showShareConfirm = false },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = { Text("Copy link with secret key?", fontFamily = BloomFrauncesFontFamily, fontSize = 22.sp) },
            text = {
                Text("This aether:// link includes your AETHER_PSK access key and saved routes. Anyone with it can connect to your server.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        val uri = cfg.toShareUri()
                        val cm = context.getSystemService(ClipboardManager::class.java)
                        cm?.setPrimaryClip(ClipData.newPlainText("Aether Share URI", uri))
                        Toast.makeText(context, "Copied aether:// link with credentials", Toast.LENGTH_SHORT).show()
                        showShareConfirm = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = bc.warningAccent, contentColor = Color.White)
                ) {
                    Text("Copy with credentials", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showShareConfirm = false }) { Text("Cancel", color = bc.sub) }
            }
        )
    }

    if (showDiagnosticPreview) {
        val redacted = remember(cfg, telemetry, display, appVersion) {
            buildRedactedDiagnosticsExport(cfg, telemetry, display, appVersion)
        }
        AlertDialog(
            onDismissRequest = { showDiagnosticPreview = false },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = { Text("Redacted diagnostics", fontFamily = BloomFrauncesFontFamily, fontSize = 22.sp) },
            text = {
                Text(
                    text = redacted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = bc.fg,
                    modifier = Modifier.verticalScroll(rememberScrollState())
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val cm = context.getSystemService(ClipboardManager::class.java)
                        cm?.setPrimaryClip(ClipData.newPlainText("Aether Diagnostics", redacted))
                        Toast.makeText(context, "Copied redacted diagnostics", Toast.LENGTH_SHORT).show()
                        showDiagnosticPreview = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = bc.btn, contentColor = bc.btnText)
                ) {
                    Text("Copy report", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDiagnosticPreview = false }) { Text("Close", color = bc.sub) }
            }
        )
    }
}

@Composable
private fun BloomUpdatesPanel(
    updateState: UpdateUiState,
    appVersionName: String,
    appVersionCode: Long,
    reducedMotion: Boolean,
    onCheckUpdates: () -> Unit,
    onStartDownload: (AetherReleaseInfo) -> Unit,
    onInstallVerified: (java.io.File) -> Unit
) {
    val bc = LocalBloomColors.current
    val context = LocalContext.current
    var showNotices by remember { mutableStateOf(false) }

    BloomCardSurface(contentPadding = PaddingValues(20.dp)) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                BloomLogoMark(color = bc.btn, modifier = Modifier.size(24.dp))
                Text(
                    text = "Aether",
                    fontFamily = BloomFrauncesFontFamily,
                    fontSize = 24.sp,
                    color = bc.fg
                )
            }
            Text(
                text = "v$appVersionName · Build $appVersionCode",
                fontFamily = BloomFrauncesFontFamily,
                fontSize = 28.sp,
                color = bc.fg
            )
            Text(
                text = "Signed releases verified via SHA-256",
                fontSize = 13.sp,
                color = bc.sub
            )
        }
        Spacer(Modifier.height(16.dp))
        BloomHairline()
        Spacer(Modifier.height(14.dp))

        when (val st = updateState) {
            is UpdateUiState.Idle -> {
                BloomPrimaryPillButton(
                    label = "Check for updates",
                    onClick = onCheckUpdates,
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Checking -> {
                Text("Checking GitHub Releases…", fontSize = 14.sp, color = bc.fg)
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = bc.btn, trackColor = bc.line)
            }
            is UpdateUiState.UpToDate -> {
                Text("You're up to date (v${st.currentVersion}).", fontSize = 14.sp, color = bc.connectedDot)
                Spacer(Modifier.height(10.dp))
                BloomSecondaryPillButton(
                    label = "Check again",
                    onClick = onCheckUpdates,
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Available -> {
                Text(
                    text = "Update ${st.release.tagName} available",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = bc.btn
                )
                if (st.release.changelog.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = st.release.changelog.replace("###", "").replace("##", "").replace("**", "").take(500),
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = bc.sub
                    )
                }
                Spacer(Modifier.height(12.dp))
                BloomPrimaryPillButton(
                    label = "Download & verify ${st.release.tagName}",
                    onClick = { onStartDownload(st.release) },
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Downloading -> {
                val pct = if (st.totalBytes > 0L) (st.downloadedBytes.toFloat() / st.totalBytes.toFloat()).coerceIn(0f, 1f) else 0f
                Text("Downloading ${st.release.tagName} (${(pct * 100).toInt()}%)…", fontSize = 14.sp, color = bc.fg)
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(progress = { pct }, modifier = Modifier.fillMaxWidth(), color = bc.btn, trackColor = bc.line)
                Spacer(Modifier.height(6.dp))
                Text("Install unlocks only after SHA-256 verification succeeds.", fontSize = 12.5.sp, color = bc.sub)
            }
            is UpdateUiState.Verifying -> {
                Text("Verifying SHA-256 digest…", fontSize = 14.sp, color = bc.warningAccent)
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = bc.warningAccent, trackColor = bc.line)
            }
            is UpdateUiState.ReadyToInstall -> {
                Text("${st.release.tagName} verified (SHA-256)", fontSize = 15.5.sp, fontWeight = FontWeight.SemiBold, color = bc.connectedDot)
                Text(
                    text = "Digest: ${st.verifiedSha256.take(16)}…",
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = bc.sub
                )
                Spacer(Modifier.height(10.dp))
                BloomPrimaryPillButton(
                    label = if (st.needsUnknownSourcesPerm) "Grant install permission" else "Install ${st.release.tagName}",
                    onClick = { onInstallVerified(st.apkFile) },
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Error -> {
                Text("Update failed", fontSize = 15.5.sp, fontWeight = FontWeight.SemiBold, color = bc.errorAccent)
                Text(st.message, fontSize = 13.5.sp, color = bc.sub)
                Spacer(Modifier.height(10.dp))
                BloomPrimaryPillButton(
                    label = "Retry",
                    onClick = onCheckUpdates,
                    reducedMotion = reducedMotion
                )
            }
        }
    }

    BloomSectionHeading("Open-source notices")
    BloomCardSurface {
        BloomInlineLineRow(
            title = "Font & third-party licenses",
            subtitle = "Fraunces (SIL Open Font License 1.1)",
            leading = { HorizonIconInfo(bc.btn, modifier = Modifier.size(20.dp)) },
            onClick = { showNotices = true },
            horizontalPadding = 16.dp
        )
    }

    if (showNotices) {
        val noticeText = remember {
            try {
                context.assets.open("THIRD_PARTY_NOTICES.txt").bufferedReader(Charsets.UTF_8).use { it.readText() }
            } catch (_: Throwable) {
                "Fraunces — Copyright 2018 The Fraunces Project Authors, licensed under SIL Open Font License 1.1."
            }
        }
        AlertDialog(
            onDismissRequest = { showNotices = false },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = { Text("Third-party notices", fontFamily = BloomFrauncesFontFamily, fontSize = 22.sp) },
            text = {
                Text(
                    text = noticeText,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                    color = bc.fg,
                    modifier = Modifier
                        .heightIn(max = 360.dp)
                        .verticalScroll(rememberScrollState())
                )
            },
            confirmButton = {
                TextButton(onClick = { showNotices = false }) {
                    Text("Close", color = bc.btn, fontWeight = FontWeight.SemiBold)
                }
            }
        )
    }
}
