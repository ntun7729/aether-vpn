package com.aether.vpn

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.SubcomposeLayout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs

private const val BLOOM_ROUTE_PROBE_FRESH_MS = 10L * 60L * 1000L

@Composable
fun BloomHomeScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    routeProbesByUrl: Map<String, RouteProbeEntry>,
    pendingSwitchTargetAlias: String?,
    previousServerNode: ServerNode?,
    isNight: Boolean,
    reducedMotion: Boolean,
    isVisibleOnScreen: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    onToggleDayNightQuick: () -> Unit,
    onOpenQuickControls: () -> Unit,
    onOpenScenePicker: (ServerNode) -> Unit,
    onPrimaryAction: () -> Unit,
    onOpenImport: () -> Unit,
    onOpenManualSetup: () -> Unit,
    onOpenRoutes: () -> Unit,
    onOpenConnectionDetails: () -> Unit,
    onOpenProtocol: () -> Unit,
    onOpenActivityDirection: (isDownload: Boolean) -> Unit,
    onSwitchServerConfirmed: (ServerNode) -> Unit,
    onReconnectNow: () -> Unit,
    onDismissPendingReconnect: () -> Unit,
    onRetrySync: () -> Unit,
    onReturnToPreviousServer: (ServerNode) -> Unit
) {
    val bc = LocalBloomColors.current
    val density = LocalDensity.current
    val largeFont = density.fontScale >= 1.35f

    val isConnected = display.phase == ConnectionPhase.CONNECTED
    val isNoProfile = display.phase == ConnectionPhase.NO_PROFILE
    val isBusy = display.phase == ConnectionPhase.CONNECTING ||
        display.phase == ConnectionPhase.RECONNECTING ||
        display.phase == ConnectionPhase.DISCONNECTING

    val savedRoutes = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl, cfg.primaryNodeId, cfg.fallbackNodeId) {
        dedupeBloomSavedRoutes(cfg)
    }
    val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
    val activeNode = remember(savedRoutes, activeUrl, cfg.primaryNodeId) {
        findSavedNodeForRoute(savedRoutes, activeUrl, cfg.primaryNodeId) ?: savedRoutes.firstOrNull()
    }
    val activeRouteKey = activeNode?.let { stableBloomRouteKey(it) }.orEmpty()
    val artOverrides = remember(cfg.routeArtOverrides) { cfg.routeArtOverrideMap() }

    var previewState by remember { mutableStateOf(BloomRoutePreviewState()) }
    var pendingConfirmSwitchNode by remember { mutableStateOf<ServerNode?>(null) }

    LaunchedEffect(savedRoutes, activeRouteKey, isBusy) {
        previewState = reconcileBloomRoutePreview(
            current = previewState,
            routes = savedRoutes,
            activeRouteKey = activeRouteKey,
            isBusy = isBusy
        )
    }

    val isPreviewing = previewState.isPreviewing(activeRouteKey)
    val shownNode = if (isPreviewing) {
        savedRoutes.firstOrNull { stableBloomRouteKey(it) == previewState.previewRouteId } ?: activeNode
    } else {
        activeNode
    }
    val shownIndex = shownNode?.let { sn ->
        savedRoutes.indexOfFirst { stableBloomRouteKey(it) == stableBloomRouteKey(sn) }.coerceAtLeast(0)
    } ?: 0

    val shownCityArt = remember(shownNode, artOverrides, display.routeAlias, isNoProfile) {
        resolveBloomCityArtForNode(
            node = shownNode,
            overrides = artOverrides,
            fallbackAlias = display.routeAlias,
            hasProfile = !isNoProfile && shownNode != null
        )
    }

    val shownTitle = when {
        isNoProfile -> "Welcome"
        isPreviewing && shownNode != null -> shownNode.name.ifBlank { resolveSafeRouteHostSummary(shownNode.url) }
        else -> {
            val disambig = activeNode?.let { resolveRouteDisambiguator(it, savedRoutes) }
            if (!disambig.isNullOrBlank()) "${display.routeAlias} ($disambig)" else display.routeAlias
        }
    }

    val nowMs = System.currentTimeMillis()
    val measuredRttText = remember(shownNode, isPreviewing, isConnected, telemetry.rttMs, routeProbesByUrl, display.phase) {
        if (display.phase == ConnectionPhase.OFFLINE || isNoProfile) return@remember null
        if (!isPreviewing && isConnected && telemetry.rttMs > 0L) {
            return@remember "${telemetry.rttMs} ms"
        }
        val probe = shownNode?.url?.trim()?.let { routeProbesByUrl[it] } ?: return@remember null
        val ms = probe.rttMs ?: return@remember null
        if (probe.failed || (nowMs - probe.sampledAtMs) > BLOOM_ROUTE_PROBE_FRESH_MS) null else "$ms ms"
    }

    val statusDotColor = when (display.phase) {
        ConnectionPhase.CONNECTED -> bc.connectedDot
        ConnectionPhase.CONNECTING,
        ConnectionPhase.RECONNECTING,
        ConnectionPhase.OFFLINE,
        ConnectionPhase.DISCONNECTING -> bc.warningAccent
        ConnectionPhase.FAILED -> bc.errorAccent
        ConnectionPhase.DISCONNECTED,
        ConnectionPhase.NO_PROFILE -> bc.sub
    }
    val statusSecondaryText = when (display.phase) {
        ConnectionPhase.NO_PROFILE -> "Add a profile"
        ConnectionPhase.DISCONNECTED ->
            if (display.subtitle.contains("declined", ignoreCase = true)) display.subtitle else "Tap to connect"
        ConnectionPhase.CONNECTING ->
            if (!pendingSwitchTargetAlias.isNullOrBlank()) "Switching to $pendingSwitchTargetAlias…" else "Opening route"
        ConnectionPhase.CONNECTED ->
            display.elapsedSec?.let { formatHorizonDuration(it) } ?: "Checking…"
        ConnectionPhase.RECONNECTING ->
            if (!pendingSwitchTargetAlias.isNullOrBlank()) "Switching to $pendingSwitchTargetAlias…" else display.subtitle
        ConnectionPhase.OFFLINE -> "Waiting for network"
        ConnectionPhase.FAILED -> display.sanitizedError ?: "Server unreachable"
        ConnectionPhase.DISCONNECTING -> "Closing tunnel…"
    }

    val transportTruthLine = remember(isConnected, display.liveTransport, display.policyCapability, display.usingFallbackLabel, cfg.transport) {
        if (isConnected) {
            val base = if (display.usingFallbackLabel != null) {
                "${display.usingFallbackLabel} · ${display.liveTransport.primaryWording}"
            } else {
                display.liveTransport.primaryWording
            }
            val prefShort = display.policyCapability.policyShortLabel
            if (prefShort.isNotBlank() && !base.contains(prefShort, ignoreCase = true)) {
                "$base · $prefShort"
            } else {
                base
            }
        } else {
            "${humanTransportName(cfg.transport)} · ${display.policyCapability.policyShortLabel}"
        }
    }

    val showPager = !isNoProfile && savedRoutes.size > 1 && !isBusy

    val artPanel: @Composable (Modifier) -> Unit = { artMod ->
        var dragAccum by remember { mutableFloatStateOf(0f) }
        Box(
            modifier = artMod
                .background(bloomSkyBaseColor(shownCityArt, isNight))
                .pointerInput(showPager, savedRoutes, activeRouteKey, previewState) {
                    if (!showPager) return@pointerInput
                    detectHorizontalDragGestures(
                        onDragStart = { dragAccum = 0f },
                        onHorizontalDrag = { _, dragAmount -> dragAccum += dragAmount },
                        onDragCancel = { dragAccum = 0f },
                        onDragEnd = {
                            if (abs(dragAccum) >= 48f) {
                                val delta = if (dragAccum < 0f) 1 else -1
                                previewState = stepBloomRoutePreview(
                                    current = previewState,
                                    routes = savedRoutes,
                                    activeRouteKey = activeRouteKey,
                                    delta = delta,
                                    isBusy = isBusy
                                )
                            }
                            dragAccum = 0f
                        }
                    )
                }
        ) {
            BloomHeroScene(
                city = shownCityArt,
                isNight = isNight,
                isOfflineDimmed = false,
                animateScenery = cfg.bloomSceneryMotion,
                reducedMotion = reducedMotion,
                isVisibleOnScreen = isVisibleOnScreen,
                modifier = Modifier.fillMaxSize()
            )

            // Gentle top scrim preserves crisp contrast behind the header wordmark and buttons
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(104.dp)
                    .align(Alignment.TopCenter)
                    .background(
                        Brush.verticalGradient(
                            colors = if (isNight) {
                                listOf(Color(0x520B1429), Color.Transparent)
                            } else {
                                listOf(Color(0x28FFF6EB), Color.Transparent)
                            }
                        )
                    )
            )

            // Masthead directly over sky (respects real Android status bar insets)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(start = 22.dp, end = 16.dp, top = 8.dp, bottom = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(9.dp)
                ) {
                    BloomLogoMark(color = bc.mastFg, modifier = Modifier.size(26.dp))
                    Text(
                        text = "Aether",
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 26.sp,
                        letterSpacing = (-0.9).sp,
                        color = bc.mastFg
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clip(CircleShape)
                            .background(bc.mastButtonBg)
                            .semantics {
                                contentDescription = if (isNight) "Switch to day theme" else "Switch to night theme"
                                role = Role.Button
                            }
                            .clickable(onClick = onToggleDayNightQuick),
                        contentAlignment = Alignment.Center
                    ) {
                        if (isNight) {
                            HorizonIconSun(color = bc.mastFg, modifier = Modifier.size(20.dp))
                        } else {
                            BloomIconMoon(color = bc.mastFg, modifier = Modifier.size(20.dp))
                        }
                    }
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clip(CircleShape)
                            .background(bc.mastButtonBg)
                            .semantics {
                                contentDescription = "Quick controls"
                                role = Role.Button
                            }
                            .clickable(onClick = onOpenQuickControls),
                        contentAlignment = Alignment.Center
                    ) {
                        BloomIconSliders(color = bc.mastFg, modifier = Modifier.size(20.dp))
                    }
                }
            }

            // Floating `< · dots · >` destination pager (hidden when <= 1 saved route or busy)
            if (showPager) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .align(Alignment.BottomCenter)
                        .padding(start = 10.dp, end = 10.dp, bottom = 36.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clip(CircleShape)
                            .background(Color(0x66172622))
                            .semantics {
                                contentDescription = "Previous saved route"
                                role = Role.Button
                            }
                            .clickable {
                                previewState = stepBloomRoutePreview(
                                    current = previewState,
                                    routes = savedRoutes,
                                    activeRouteKey = activeRouteKey,
                                    delta = -1,
                                    isBusy = isBusy
                                )
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        BloomIconChevronLeft(color = Color.White, modifier = Modifier.size(20.dp))
                    }

                    val dotCount = savedRoutes.size.coerceAtMost(8)
                    val activeDot = shownIndex.coerceIn(0, (dotCount - 1).coerceAtLeast(0))
                    Row(
                        modifier = Modifier
                            .clip(RoundedCornerShape(20.dp))
                            .background(Color(0x66122E27))
                            .padding(horizontal = 11.dp, vertical = 7.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        for (i in 0 until dotCount) {
                            val isHot = i == activeDot
                            Box(
                                modifier = Modifier
                                    .width(if (isHot) 17.dp else 6.dp)
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(5.dp))
                                    .background(if (isHot) Color.White else Color(0x87FFFFFF))
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clip(CircleShape)
                            .background(Color(0x66172622))
                            .semantics {
                                contentDescription = "Next saved route"
                                role = Role.Button
                            }
                            .clickable {
                                previewState = stepBloomRoutePreview(
                                    current = previewState,
                                    routes = savedRoutes,
                                    activeRouteKey = activeRouteKey,
                                    delta = 1,
                                    isBusy = isBusy
                                )
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        HorizonIconChevronRight(color = Color.White, modifier = Modifier.size(20.dp))
                    }
                }
            } else if (!isNoProfile && shownNode != null) {
                // Single-route labeled palette shortcut over the open artwork edge (preview/save decorative cover only)
                Row(
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(end = 16.dp, bottom = 38.dp)
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(24.dp))
                        .background(if (isNight) Color(0x9410211C) else Color(0xC8FFF8EE))
                        .semantics {
                            contentDescription = "Choose scene artwork"
                            role = Role.Button
                        }
                        .clickable { onOpenScenePicker(shownNode) }
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    BloomIconPalette(color = bc.mastFg, modifier = Modifier.size(16.dp))
                    Text(
                        text = "Scene",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = bc.mastFg,
                        maxLines = 1
                    )
                }
            }
        }
    }

    val paperPanel: @Composable (Modifier) -> Unit = { paperMod ->
        Column(
            modifier = paperMod
                .clip(RoundedCornerShape(topStart = BloomSpacing.PaperTopRadius, topEnd = BloomSpacing.PaperTopRadius))
                .background(bc.paper)
                .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
                .padding(top = 15.dp, bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            // Top status / preview-cancel row + measured latency
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (isPreviewing) {
                    Text(
                        text = "← Back to ${display.routeAlias}",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = bc.btn,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .clickable(role = Role.Button) { previewState = BloomRoutePreviewState() }
                            .padding(vertical = 8.dp)
                    )
                } else {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .semantics { liveRegion = LiveRegionMode.Polite }
                            .clickable(role = Role.Button, onClick = onOpenConnectionDetails)
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(statusDotColor)
                        )
                        Text(
                            text = if (isNoProfile) "Set up Aether" else display.headline,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = bc.btn,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = statusSecondaryText,
                            fontSize = 13.sp,
                            color = bc.sub,
                            style = TextStyle(fontFeatureSettings = "tnum"),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        HorizonIconChevronRight(color = bc.sub, modifier = Modifier.size(13.dp))
                    }
                }

                if (!measuredRttText.isNullOrBlank()) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        modifier = Modifier.padding(start = 8.dp)
                    ) {
                        HorizonIconSignal(color = bc.sub, modifier = Modifier.size(15.dp))
                        Text(
                            text = measuredRttText,
                            fontSize = 13.sp,
                            color = bc.sub,
                            style = TextStyle(fontFeatureSettings = "tnum"),
                            maxLines = 1
                        )
                    }
                }
            }

            // Editorial Fraunces route title -> Routes
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .clickable(enabled = !isNoProfile, role = Role.Button, onClick = onOpenRoutes)
                    .padding(vertical = 2.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = shownTitle,
                    fontFamily = BloomFrauncesFontFamily,
                    fontSize = if (largeFont) 34.sp else 42.sp,
                    lineHeight = if (largeFont) 38.sp else 46.sp,
                    letterSpacing = (-1.4).sp,
                    color = bc.fg,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (!isNoProfile) {
                    Spacer(Modifier.width(10.dp))
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(bc.base),
                        contentAlignment = Alignment.Center
                    ) {
                        BloomIconChevronsUpDown(color = bc.fg, modifier = Modifier.size(18.dp))
                    }
                }
            }

            // Transport truth + preference link (or preview subtitle)
            if (isNoProfile) {
                Text(
                    text = "Import an aether:// connection link or add your server to get started.",
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                    color = bc.sub,
                    modifier = Modifier.padding(top = 4.dp, bottom = 12.dp)
                )
            } else if (isPreviewing && shownNode != null) {
                val safeHost = remember(shownNode.url) { resolveSafeRouteHostSummary(shownNode.url) }
                Text(
                    text = "Preview · $safeHost",
                    fontSize = 14.sp,
                    color = bc.sub,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(vertical = 6.dp)
                )
            } else {
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(role = Role.Button, onClick = onOpenProtocol)
                        .padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Text(
                        text = transportTruthLine,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = if (display.liveTransport.hasConfirmedH3FailureFallback) bc.warningAccent else bc.sub,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    HorizonIconChevronRight(color = bc.sub, modifier = Modifier.size(14.dp))
                }
            }

            // Recovery / Pending reconnect / Sync failure notices (shown only when needed)
            if (previousServerNode != null &&
                (display.phase == ConnectionPhase.FAILED || display.usingFallbackLabel != null)
            ) {
                Spacer(Modifier.height(4.dp))
                HorizonNoticeCard(
                    title = display.usingFallbackLabel ?: "Couldn't verify ${display.routeAlias}",
                    body = if (display.usingFallbackLabel != null) {
                        "Connected via fallback so your session stayed active. You can restore ${previousServerNode.name} anytime."
                    } else {
                        display.sanitizedError ?: "You can restore ${previousServerNode.name} or retry."
                    },
                    accent = if (display.usingFallbackLabel != null) bc.warningAccent else bc.errorAccent,
                    primaryLabel = "Return to ${previousServerNode.name}",
                    onPrimary = { onReturnToPreviousServer(previousServerNode) },
                    secondaryLabel = "Retry",
                    onSecondary = onReconnectNow
                )
            }

            if (display.hasPendingConfigChanges && isConnected) {
                Spacer(Modifier.height(4.dp))
                HorizonNoticeCard(
                    title = "Settings changed",
                    body = display.pendingChangesDetail.ifBlank { "Reconnect to apply your saved changes." },
                    accent = bc.warningAccent,
                    primaryLabel = "Reconnect now",
                    onPrimary = onReconnectNow,
                    secondaryLabel = "Later",
                    onSecondary = onDismissPendingReconnect
                )
            }

            if (display.serverSyncFailed) {
                Spacer(Modifier.height(4.dp))
                HorizonNoticeCard(
                    title = "Saved on this phone. Sync failed.",
                    body = "Retry syncing preferences to your server.",
                    accent = bc.warningAccent,
                    primaryLabel = "Retry",
                    onPrimary = onRetrySync
                )
            }

            // Isolated live Download / Upload rate strip with mini sparklines
            if (!isNoProfile) {
                Spacer(Modifier.height(4.dp))
                BloomHairline()
                BloomHomeRatesStrip(
                    downRateText = display.downRateText,
                    upRateText = display.upRateText,
                    downHistory = display.downHistory60,
                    upHistory = display.upHistory60,
                    isConnected = isConnected,
                    onOpenDownload = { onOpenActivityDirection(true) },
                    onOpenUpload = { onOpenActivityDirection(false) }
                )
            }

            // Full-width 54 dp primary action pill
            Spacer(Modifier.height(4.dp))
            if (isNoProfile) {
                BloomPrimaryPillButton(
                    label = "Import connection",
                    onClick = onOpenImport,
                    reducedMotion = reducedMotion
                )
                Spacer(Modifier.height(6.dp))
                BloomSecondaryPillButton(
                    label = "Add server manually",
                    onClick = onOpenManualSetup,
                    reducedMotion = reducedMotion
                )
            } else if (isPreviewing && shownNode != null) {
                val actionVerb = if (isConnected || isBusy) {
                    "Switch to ${shownNode.name}"
                } else {
                    "Select ${shownNode.name}"
                }
                BloomPrimaryPillButton(
                    label = actionVerb,
                    enabled = !isBusy,
                    reducedMotion = reducedMotion,
                    leading = { HorizonIconRoutes(color = bc.btnText, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        if (isConnected) {
                            pendingConfirmSwitchNode = shownNode
                        } else {
                            previewState = BloomRoutePreviewState()
                            onSwitchServerConfirmed(shownNode)
                        }
                    }
                )
            } else {
                val ctaLabel = when (display.phase) {
                    ConnectionPhase.OFFLINE -> "Stop retrying"
                    else -> display.primaryActionLabel
                }
                BloomPrimaryPillButton(
                    label = ctaLabel,
                    enabled = display.primaryActionEnabled,
                    reducedMotion = reducedMotion,
                    leading = { BloomIconPower(color = bc.btnText, modifier = Modifier.size(20.dp)) },
                    onClick = onPrimaryAction
                )
            }
        }
    }

    // Responsive layout: measure the lower paper panel and available space after bottom navigation,
    // drawing the scene cleanly to the panel top plus 28 dp overlap so landmarks stay visible.
    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(bc.paper)
    ) {
        val viewportHeight = maxHeight
        val isWide = maxWidth >= 640.dp && maxWidth > viewportHeight
        val forceScroll = largeFont ||
            display.hasPendingConfigChanges ||
            display.serverSyncFailed ||
            (previousServerNode != null && (display.phase == ConnectionPhase.FAILED || display.usingFallbackLabel != null))

        if (isWide) {
            Row(modifier = Modifier.fillMaxSize()) {
                artPanel(
                    Modifier
                        .weight(1.05f)
                        .fillMaxHeight()
                )
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .verticalScroll(scrollState)
                        .statusBarsPadding()
                ) {
                    paperPanel(Modifier.fillMaxWidth())
                }
            }
        } else {
            SubcomposeLayout(modifier = Modifier.fillMaxSize()) { constraints ->
                val availH = constraints.maxHeight
                val loose = constraints.copy(minHeight = 0, maxHeight = Constraints.Infinity)
                val paperPlaceables = subcompose("bloomPaperMeasure") {
                    paperPanel(Modifier.fillMaxWidth())
                }.map { it.measure(loose) }
                val paperHeightPx = paperPlaceables.maxOfOrNull { it.height } ?: 0

                val geom = computeBloomPortraitHomeGeometry(
                    availableHeightDp = availH.toDp().value,
                    paperHeightDp = paperHeightPx.toDp().value,
                    overlapDp = 28f,
                    minVisibleArtDp = 210f,
                    forceScroll = forceScroll
                )

                if (geom.needsScroll) {
                    val scrollArtDp = geom.artHeightDp.dp
                    val scrollPaperTopDp = geom.paperTopDp.dp
                    val scrollPlaceables = subcompose("bloomHomeScroll") {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .verticalScroll(scrollState)
                        ) {
                            Box(modifier = Modifier.fillMaxWidth()) {
                                artPanel(
                                    Modifier
                                        .fillMaxWidth()
                                        .height(scrollArtDp)
                                )
                                paperPanel(
                                    Modifier
                                        .fillMaxWidth()
                                        .padding(top = scrollPaperTopDp)
                                )
                            }
                        }
                    }.map { it.measure(constraints) }
                    layout(constraints.maxWidth, availH) {
                        scrollPlaceables.forEach { it.placeRelative(0, 0) }
                    }
                } else {
                    val artHeightPx = geom.artHeightDp.dp.roundToPx().coerceIn(1, availH)
                    val paperTopPx = geom.paperTopDp.dp.roundToPx().coerceIn(0, availH)
                    val artConstraints = constraints.copy(minHeight = artHeightPx, maxHeight = artHeightPx)
                    val artPlaceables = subcompose("bloomHomeArt") {
                        artPanel(Modifier.fillMaxSize())
                    }.map { it.measure(artConstraints) }
                    layout(constraints.maxWidth, availH) {
                        artPlaceables.forEach { it.placeRelative(0, 0) }
                        paperPlaceables.forEach { it.placeRelative(0, paperTopPx) }
                    }
                }
            }
        }
    }

    // Explicit switch confirmation before mutating an active connection
    val confirmNode = pendingConfirmSwitchNode
    if (confirmNode != null) {
        AlertDialog(
            onDismissRequest = { pendingConfirmSwitchNode = null },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = {
                Text(
                    text = "Switch to ${confirmNode.name}?",
                    fontFamily = BloomFrauncesFontFamily,
                    fontSize = 23.sp
                )
            },
            text = {
                Text(
                    text = "Your connection will briefly reconnect to ${confirmNode.name}. If it fails, ${display.routeAlias} stays saved for recovery."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingConfirmSwitchNode = null
                        previewState = BloomRoutePreviewState()
                        onSwitchServerConfirmed(confirmNode)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = bc.btn,
                        contentColor = bc.btnText
                    )
                ) {
                    Text("Switch route", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingConfirmSwitchNode = null }) {
                    Text("Cancel", color = bc.sub)
                }
            }
        )
    }
}

/**
 * Isolated rate strip sub-composable so 1 Hz live throughput counters never trigger
 * recomposition of [BloomHeroScene].
 */
@Composable
private fun BloomHomeRatesStrip(
    downRateText: String,
    upRateText: String,
    downHistory: List<Float>,
    upHistory: List<Float>,
    isConnected: Boolean,
    onOpenDownload: () -> Unit,
    onOpenUpload: () -> Unit
) {
    val bc = LocalBloomColors.current
    val stack = LocalDensity.current.fontScale >= 1.50f

    if (stack) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            BloomHomeSingleRateCell(
                label = "Download",
                valueText = downRateText,
                history = downHistory,
                isDownload = true,
                isConnected = isConnected,
                accentColor = bc.btn,
                onClick = onOpenDownload,
                modifier = Modifier.fillMaxWidth()
            )
            BloomHairline()
            BloomHomeSingleRateCell(
                label = "Upload",
                valueText = upRateText,
                history = upHistory,
                isDownload = false,
                isConnected = isConnected,
                accentColor = bc.uploadAccent,
                onClick = onOpenUpload,
                modifier = Modifier.fillMaxWidth()
            )
        }
    } else {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BloomHomeSingleRateCell(
                label = "Download",
                valueText = downRateText,
                history = downHistory,
                isDownload = true,
                isConnected = isConnected,
                accentColor = bc.btn,
                onClick = onOpenDownload,
                modifier = Modifier
                    .weight(1f)
                    .padding(end = 12.dp)
            )
            Box(
                modifier = Modifier
                    .width(1.dp)
                    .height(42.dp)
                    .background(bc.line)
            )
            BloomHomeSingleRateCell(
                label = "Upload",
                valueText = upRateText,
                history = upHistory,
                isDownload = false,
                isConnected = isConnected,
                accentColor = bc.uploadAccent,
                onClick = onOpenUpload,
                modifier = Modifier
                    .weight(1f)
                    .padding(start = 14.dp)
            )
        }
    }
}

@Composable
private fun BloomHomeSingleRateCell(
    label: String,
    valueText: String,
    history: List<Float>,
    isDownload: Boolean,
    isConnected: Boolean,
    accentColor: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    Row(
        modifier = modifier
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(10.dp))
            .semantics(mergeDescendants = true) {
                contentDescription = "$label $valueText megabits per second. Open Activity."
                role = Role.Button
            }
            .clickable(onClick = onClick)
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.Bottom,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (isDownload) {
                    BloomIconArrowDown(color = accentColor, modifier = Modifier.size(15.dp))
                } else {
                    HorizonIconArrowUp(color = accentColor, modifier = Modifier.size(15.dp))
                }
                Text(
                    text = label,
                    fontSize = 12.sp,
                    color = bc.sub,
                    maxLines = 1
                )
            }
            Row(
                verticalAlignment = Alignment.Bottom,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = valueText,
                    fontSize = 21.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.7).sp,
                    color = bc.fg,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 1
                )
                Text(
                    text = "Mbps",
                    fontSize = 10.5.sp,
                    color = bc.sub,
                    modifier = Modifier.padding(bottom = 2.dp)
                )
            }
        }

        if (isConnected && history.size >= 2) {
            BloomMiniSparkline(
                samples = history.takeLast(32),
                color = accentColor,
                modifier = Modifier
                    .width(46.dp)
                    .height(22.dp)
                    .padding(bottom = 3.dp)
            )
        }
    }
}

@Composable
private fun BloomMiniSparkline(
    samples: List<Float>,
    color: Color,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (samples.size < 2 || w <= 1f || h <= 1f) return@Canvas
        val maxVal = (samples.maxOrNull() ?: 0f).coerceAtLeast(1f) * 1.15f
        val stepX = w / (samples.size - 1)
        val path = Path()
        samples.forEachIndexed { idx, v ->
            val safe = if (v.isFinite() && v >= 0f) v else 0f
            val x = idx * stepX
            val y = h - ((safe / maxVal).coerceIn(0f, 1f) * (h - 3f)) - 1.5f
            if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        drawPath(
            path = path,
            color = color,
            style = Stroke(width = 1.9.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}
