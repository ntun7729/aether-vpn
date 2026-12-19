package com.aether.vpn

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

private fun formatSheetBytes(bytes: Long): String = when {
    bytes >= 1_000_000_000L -> String.format(Locale.US, "%.2f GB", bytes / 1e9)
    bytes >= 1_000_000L -> String.format(Locale.US, "%.1f MB", bytes / 1e6)
    bytes >= 1_000L -> String.format(Locale.US, "%.0f KB", bytes / 1e3)
    else -> "$bytes B"
}

private fun formatClockTime(timestampMs: Long): String {
    if (timestampMs <= 0L) return ""
    return try {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(timestampMs))
    } catch (_: Throwable) {
        ""
    }
}

/**
 * The single unified Connection details sheet opened from Home's info button or Activity.
 * Leads with route and status, then Using now, Preference, Traffic scope, Last route test,
 * Connected for, and an inline expandable "Why this path?" evidence breakdown.
 * Keeps all network secrets (PSK, credentials, raw URLs) strictly out of its content.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonConnectionDetailsSheet(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    lastTimelineEvent: SessionTimelineEvent?,
    activeRouteProbe: RouteProbeEntry? = null,
    reducedMotion: Boolean = false,
    onDismiss: () -> Unit,
    onEditProtocol: () -> Unit,
    onOpenRoutes: () -> Unit = {},
    onOpenAppsRouting: () -> Unit = {},
    onOpenActivity: () -> Unit = {}
) {
    val hc = LocalHorizonColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val live = display.liveTransport
    val isConnected = display.phase == ConnectionPhase.CONNECTED
    val nowMs = System.currentTimeMillis()
    var expandWhyPath by remember { mutableStateOf(live.hasConfirmedH3FailureFallback) }

    val lastRouteTestText = when {
        activeRouteProbe == null -> "Not tested"
        activeRouteProbe.failed -> "Timed out · ${formatRelativeTimeAgo(activeRouteProbe.sampledAtMs, nowMs)}"
        activeRouteProbe.rttMs != null -> "${activeRouteProbe.rttMs} ms · ${formatRelativeTimeAgo(activeRouteProbe.sampledAtMs, nowMs)}"
        else -> "Not tested"
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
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
            HorizonSheetHeader(title = "Connection details", onClose = onDismiss)

            Text(
                text = "${display.routeAlias} · ${display.headline}",
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = hc.textSecondary
            )

            HorizonGroupedSurface {
                HorizonListRow(
                    title = "Using now",
                    subtitle = if (isConnected && live.controlTransportLabel.isNotBlank()) {
                        "Control channel: ${live.controlTransportLabel}"
                    } else null,
                    value = if (isConnected) live.primaryWording else "—",
                    leading = { HorizonIconActivity(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        onDismiss()
                        onOpenActivity()
                    }
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Preference",
                    subtitle = live.policySecondaryLine,
                    value = "${humanTransportName(cfg.transport)} · ${display.policyCapability.policyShortLabel}",
                    leading = { HorizonIconTune(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        onDismiss()
                        onEditProtocol()
                    }
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Traffic scope",
                    value = display.trafficScopeSummary,
                    leading = { HorizonIconApps(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        onDismiss()
                        onOpenAppsRouting()
                    }
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Last route test",
                    value = lastRouteTestText,
                    leading = { HorizonIconSignal(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        onDismiss()
                        onOpenRoutes()
                    }
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Connected for",
                    subtitle = if (isConnected && (telemetry.rxBytes > 0L || telemetry.txBytes > 0L)) {
                        "${formatSheetBytes(telemetry.rxBytes)} received · ${formatSheetBytes(telemetry.txBytes)} sent"
                    } else null,
                    value = display.elapsedSec?.let { formatHorizonDuration(it) } ?: "Not connected",
                    showChevron = false,
                    onClick = null
                )
            }

            // Expandable "Why this path?" inline disclosure
            HorizonGroupedSurface {
                HorizonExpandableContainer(reducedMotion = reducedMotion) {
                    HorizonListRow(
                        title = "Why this path?",
                        subtitle = if (!expandWhyPath) {
                            live.fallbackExplanation ?: "Fallback evidence, active data streams, and split legs"
                        } else null,
                        value = if (expandWhyPath) "Hide" else "Show",
                        valueColor = hc.navAccent,
                        showChevron = false,
                        onClick = { expandWhyPath = !expandWhyPath }
                    )
                    if (expandWhyPath) {
                        HorizonInsetDivider()
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            val explanation = live.fallbackExplanation
                                ?: display.compatibility.whyThisConnectionSummary
                            Text(
                                text = explanation,
                                fontSize = 13.5.sp,
                                lineHeight = 20.sp,
                                color = if (live.hasConfirmedH3FailureFallback) hc.workingAccent else hc.textSecondary
                            )
                            if (isConnected && live.controlTransportLabel.isNotBlank()) {
                                HorizonDetailKeyValue("Control channel", live.controlTransportLabel)
                            }
                            if (isConnected && (live.activeH3Streams > 0 || live.activeH2Streams > 0)) {
                                val streamSummary = buildString {
                                    if (live.activeH3Streams > 0) append("${live.activeH3Streams} HTTP/3")
                                    if (live.activeH3Streams > 0 && live.activeH2Streams > 0) append(" · ")
                                    if (live.activeH2Streams > 0) append("${live.activeH2Streams} HTTP/2")
                                }
                                HorizonDetailKeyValue("Active data streams", streamSummary)
                            }
                            val totalShadowProbes = telemetry.shadowProbesStartedH3 + telemetry.shadowProbesStartedH2
                            if (isConnected && totalShadowProbes > 0L) {
                                val probeSummary = buildString {
                                    append("${telemetry.shadowProbesSucceeded}/$totalShadowProbes ok")
                                    append(" (${telemetry.shadowProbesStartedH3} H3 · ${telemetry.shadowProbesStartedH2} H2)")
                                    if (telemetry.shadowProbeBytesRx > 0L) {
                                        append(" · ${(telemetry.shadowProbeBytesRx / 1024L).coerceAtLeast(1L)} KB")
                                    }
                                    if (telemetry.shadowProbesTimedOut > 0L) {
                                        append(" · ${telemetry.shadowProbesTimedOut} timeout")
                                    }
                                    if (telemetry.shadowProbesUnsupported > 0L) {
                                        append(" · unsupported")
                                    }
                                }
                                HorizonDetailKeyValue("Shadow probes", probeSummary)
                            }
                            if (isConnected && telemetry.realityActive) {
                                HorizonDetailKeyValue("Outer framing", "REALITY TLS 1.3")
                            }
                            if (isConnected && telemetry.rttMs > 0L) {
                                val rttStr = if (telemetry.jitterMs > 0L) {
                                    "${telemetry.rttMs} ms (${telemetry.jitterMs} ms jitter)"
                                } else {
                                    "${telemetry.rttMs} ms"
                                }
                                HorizonDetailKeyValue("Live tunnel RTT", rttStr)
                            }
                            if (isConnected) {
                                HorizonDetailKeyValue(
                                    "App QUIC",
                                    if (telemetry.effectiveAppQuicMode.isNotBlank()) {
                                        humanAppQuicMode(telemetry.effectiveAppQuicMode)
                                    } else {
                                        if (telemetry.nativeDatagramsActive) "Native QUIC datagrams" else "Unavailable"
                                    }
                                )
                            }
                            if (isConnected && telemetry.udpSendErrors.isNotEmpty()) {
                                val summary = telemetry.udpSendErrors.entries.joinToString(", ") { "${it.key}: ${it.value}" }
                                HorizonDetailKeyValue("UDP send status", summary)
                            }
                            if (live.splitUploadStatus != null || live.splitDownloadStatus != null) {
                                HorizonDetailKeyValue("Split upload leg", live.splitUploadStatus ?: "Waiting")
                                HorizonDetailKeyValue("Split download leg", live.splitDownloadStatus ?: "Waiting")
                            }
                            if (lastTimelineEvent != null) {
                                val age = formatRelativeTimeAgo(lastTimelineEvent.timestampMs, nowMs)
                                val changeText = if (age.isNotEmpty()) "${lastTimelineEvent.title} · $age" else lastTimelineEvent.title
                                HorizonDetailKeyValue("Last change", changeText)
                            }
                        }
                    }
                }
            }

            if (display.hasPendingConfigChanges) {
                Text(
                    text = "Saved · reconnect to apply pending changes.",
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = hc.workingAccent
                )
            }

            HorizonPrimaryButton(
                label = "Edit protocol & transport",
                onClick = {
                    onDismiss()
                    onEditProtocol()
                },
                reducedMotion = reducedMotion
            )
        }
    }
}

/**
 * Native draggable bottom sheet for inspecting, switching, pinning, editing, or deleting a route.
 * Keeps active, selected, and pending states distinct and protects the last usable profile.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonRouteDetailSheet(
    targetNode: ServerNode,
    allNodes: List<ServerNode>,
    isActiveRoute: Boolean,
    isSessionActive: Boolean,
    isPinned: Boolean,
    currentRouteAlias: String,
    trafficScopeSummary: String,
    probeEntry: RouteProbeEntry?,
    canDelete: Boolean,
    reducedMotion: Boolean,
    onConfirmSwitchOrSelect: () -> Unit,
    onTogglePin: () -> Unit,
    onEditRoute: () -> Unit,
    onDeleteRoute: () -> Unit,
    onOpenConnectionDetails: () -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var showDeleteConfirm by remember { mutableStateOf(false) }
    val nowMs = System.currentTimeMillis()
    val safeHost = remember(targetNode.url) { resolveSafeRouteHostSummary(targetNode.url) }
    val stableThumbKey = targetNode.id.ifBlank { canonicalRouteUrl(targetNode.url) }
    val testSummary = when {
        probeEntry == null -> "Not tested"
        probeEntry.failed -> "Timed out · ${formatRelativeTimeAgo(probeEntry.sampledAtMs, nowMs)}"
        probeEntry.rttMs != null -> "${probeEntry.rttMs} ms · ${formatRelativeTimeAgo(probeEntry.sampledAtMs, nowMs)}"
        else -> "Not tested"
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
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
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                HorizonRouteThumbnail(stableKey = stableThumbKey, size = 46.dp)
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = targetNode.name,
                        fontSize = 22.sp,
                        lineHeight = 28.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = (-0.5).sp,
                        color = hc.textPrimary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = when {
                            isActiveRoute && isSessionActive -> "Connected route"
                            isActiveRoute -> "Selected for next connection"
                            else -> "Last test · $testSummary"
                        },
                        fontSize = 13.5.sp,
                        color = if (isActiveRoute && isSessionActive) hc.connectedAccent else hc.textSecondary
                    )
                }
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .semantics { contentDescription = "Close" }
                        .clickable(role = Role.Button, onClick = onDismiss),
                    contentAlignment = Alignment.Center
                ) {
                    HorizonIconClose(color = hc.textSecondary, modifier = Modifier.size(20.dp))
                }
            }

            if (!isActiveRoute) {
                Text(
                    text = if (isSessionActive) {
                        "If ${targetNode.name} doesn't respond, Aether will keep $currentRouteAlias available for recovery."
                    } else {
                        "Use this route the next time you connect."
                    },
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                    color = hc.textSecondary
                )
            }

            HorizonPaddedSurface {
                HorizonDetailKeyValue("Last route test", testSummary)
                if (safeHost.isNotBlank()) {
                    HorizonDetailKeyValue("Host", safeHost)
                }
                HorizonDetailKeyValue(
                    "Route protocol",
                    if (targetNode.transport.isNotBlank()) humanTransportName(targetNode.transport) else "Use app default"
                )
                if (targetNode.cfCleanIp.isNotBlank()) {
                    HorizonDetailKeyValue("Clean edge IP", "Configured")
                }
                HorizonDetailKeyValue("Traffic scope", trafficScopeSummary)
            }

            if (!isActiveRoute) {
                HorizonPrimaryButton(
                    label = if (isSessionActive) "Switch route" else "Select for next connection",
                    onClick = onConfirmSwitchOrSelect,
                    reducedMotion = reducedMotion
                )
            } else {
                HorizonPrimaryButton(
                    label = "Connection details",
                    onClick = {
                        onDismiss()
                        onOpenConnectionDetails()
                    },
                    reducedMotion = reducedMotion
                )
            }

            HorizonGroupedSurface {
                HorizonListRow(
                    title = if (isPinned) "Unpin route" else "Pin route",
                    subtitle = if (isPinned) "Remove from pinned routes" else "Keep near the top of Routes",
                    leading = {
                        HorizonIconPin(
                            color = if (isPinned) hc.navAccent else hc.textSecondary,
                            filled = isPinned,
                            modifier = Modifier.size(20.dp)
                        )
                    },
                    showChevron = false,
                    onClick = {
                        onTogglePin()
                        onDismiss()
                    }
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Manage route settings",
                    subtitle = "Edit server URL, split domains, or clean IP",
                    leading = { HorizonIconTune(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        onDismiss()
                        onEditRoute()
                    }
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Delete route",
                    subtitle = if (!canDelete) {
                        "At least one usable route is required"
                    } else if (isActiveRoute && isSessionActive) {
                        "Replaces the active route using your remaining saved routes"
                    } else {
                        "Remove from saved routes"
                    },
                    leading = {
                        HorizonIconTrash(
                            color = if (canDelete) hc.errorAccent else hc.textMuted,
                            modifier = Modifier.size(20.dp)
                        )
                    },
                    enabled = canDelete,
                    showChevron = false,
                    onClick = if (canDelete) {
                        { showDeleteConfirm = true }
                    } else null
                )
            }
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = {
                Text(
                    text = if (isActiveRoute) "Delete active route?" else "Delete ${targetNode.name}?",
                    fontWeight = FontWeight.SemiBold
                )
            },
            text = {
                Text(
                    text = if (isActiveRoute && isSessionActive) {
                        "${targetNode.name} is carrying your active connection. Deleting it will switch to another saved route and reconnect."
                    } else if (isActiveRoute) {
                        "${targetNode.name} is selected for your next connection. Deleting it will select another saved route instead."
                    } else {
                        "Remove ${targetNode.name} from your saved routes? You can re-add or import it anytime."
                    }
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteConfirm = false
                        onDeleteRoute()
                        onDismiss()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.errorAccent,
                        contentColor = hc.errorOnAccent
                    )
                ) {
                    Text("Delete", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text("Cancel", color = hc.textPrimary)
                }
            }
        )
    }
}

/**
 * Interactive Activity transfer graph:
 * - Paired Download (mint, solid + subtle area tint) and Upload (periwinkle, dashed)
 * - Shared labeled Y scale and readable time endpoints (60s ago / 5m ago -> Now)
 * - Breaks line through missing-data gaps; never invents points
 * - Tap or drag to inspect nearest real timestamp; Back clears inspection first
 * - Accessible text alternative (never announces every rate tick)
 */
@Composable
fun HorizonScrubbableTransferCard(
    display: AetherDisplayState,
    sessionHistory: List<ThroughputHistoryPoint>,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    val fontScale = LocalDensity.current.fontScale
    val stackMetrics = fontScale >= 1.50f
    val connected = display.phase == ConnectionPhase.CONNECTED
    val dlColor = hc.connectedAccent
    val ulColor = hc.uploadSeries

    val fullSeries: List<ThroughputHistoryPoint> = remember(
        sessionHistory, display.downHistory60, display.upHistory60, display.historySamples, connected
    ) {
        if (sessionHistory.size >= 2) {
            sessionHistory
        } else if (connected && display.historySamples >= 2) {
            val n = minOf(display.historySamples, display.downHistory60.size, display.upHistory60.size)
            val now = System.currentTimeMillis()
            List(n) { idx ->
                ThroughputHistoryPoint(
                    timestampMs = now - (n - 1 - idx) * 1000L,
                    downMbps = display.downHistory60[idx],
                    upMbps = display.upHistory60[idx]
                )
            }
        } else {
            emptyList()
        }
    }

    val hasLongRange = fullSeries.size > 60
    var useLongRange by remember { mutableStateOf(false) }
    val activeWindow = remember(fullSeries, useLongRange, hasLongRange) {
        if (useLongRange && hasLongRange) fullSeries.takeLast(300) else fullSeries.takeLast(60)
    }
    var scrubIndex by remember(useLongRange) { mutableStateOf<Int?>(null) }
    val safeScrubIdx = scrubIndex?.takeIf { it in activeWindow.indices }
    val inspectedPoint = safeScrubIdx?.let { activeWindow[it] }

    // Pressing Back clears inspection first before leaving Activity!
    BackHandler(enabled = safeScrubIdx != null) {
        scrubIndex = null
    }

    val shownDown = if (inspectedPoint != null) {
        formatHorizonRateMbps(inspectedPoint.downMbps?.toDouble())
    } else {
        display.downRateText
    }
    val shownUp = if (inspectedPoint != null) {
        formatHorizonRateMbps(inspectedPoint.upMbps?.toDouble())
    } else {
        display.upRateText
    }

    val inspectedAgeText = remember(inspectedPoint, activeWindow) {
        val pt = inspectedPoint ?: return@remember null
        val lastTs = activeWindow.lastOrNull()?.timestampMs ?: pt.timestampMs
        val deltaSec = ((lastTs - pt.timestampMs) / 1000L).coerceAtLeast(0L)
        val clock = formatClockTime(pt.timestampMs)
        when {
            deltaSec == 0L -> if (clock.isNotEmpty()) "Now · $clock" else "Now"
            clock.isNotEmpty() -> "-${deltaSec}s · $clock"
            else -> "-${deltaSec}s"
        }
    }

    val maxScaleMbps = remember(activeWindow) {
        val maxD = activeWindow.mapNotNull { it.downMbps }.maxOrNull() ?: 0f
        val maxU = activeWindow.mapNotNull { it.upMbps }.maxOrNull() ?: 0f
        maxOf(maxD, maxU, 1f) * 1.15f
    }

    val windowStartLabel = remember(activeWindow, useLongRange, hasLongRange) {
        if (activeWindow.size < 2) {
            if (useLongRange && hasLongRange) "5m ago" else "60s ago"
        } else {
            val spanSec = ((activeWindow.last().timestampMs - activeWindow.first().timestampMs) / 1000L).coerceAtLeast(1L)
            if (spanSec >= 90L) "${spanSec / 60}m ago" else "${spanSec}s ago"
        }
    }

    val chartAccessibilityDesc = if (inspectedPoint != null && inspectedAgeText != null) {
        "Inspected sample $inspectedAgeText. Download $shownDown Mbps, upload $shownUp Mbps. Press Back or tap again to return to live view."
    } else if (connected && activeWindow.size >= 2) {
        "Traffic chart over $windowStartLabel to now. Download ${display.downRateText} Mbps, upload ${display.upRateText} Mbps. Tap or drag to inspect samples."
    } else {
        "Traffic chart unavailable while disconnected."
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Paired Download / Upload columns matching Home typography & vertical divider
        HorizonRatePairBlock(
            downText = shownDown,
            upText = shownUp,
            connected = connected || inspectedPoint != null,
            stackMetrics = stackMetrics
        )

        if (activeWindow.size >= 2) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = inspectedAgeText ?: "Peak ${formatHorizonRateMbps(maxScaleMbps.toDouble())} Mbps",
                        fontSize = 12.sp,
                        color = if (inspectedAgeText != null) hc.navAccent else hc.textSecondary,
                        style = TextStyle(fontFeatureSettings = "tnum")
                    )
                    if (hasLongRange) {
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            RangeTextToggle(
                                label = "1m",
                                selected = !useLongRange,
                                onClick = {
                                    useLongRange = false
                                    scrubIndex = null
                                }
                            )
                            RangeTextToggle(
                                label = "5m",
                                selected = useLongRange,
                                onClick = {
                                    useLongRange = true
                                    scrubIndex = null
                                }
                            )
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(126.dp)
                        .semantics { contentDescription = chartAccessibilityDesc }
                        .pointerInput(activeWindow.size) {
                            detectTapGestures(
                                onTap = { offset ->
                                    val frac = (offset.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                                    val idx = (frac * (activeWindow.size - 1)).roundToInt().coerceIn(0, activeWindow.lastIndex)
                                    scrubIndex = if (scrubIndex == idx) null else idx
                                }
                            )
                        }
                        .pointerInput(activeWindow.size) {
                            detectHorizontalDragGestures(
                                onDragEnd = { scrubIndex = null },
                                onDragCancel = { scrubIndex = null },
                                onHorizontalDrag = { change, _ ->
                                    val frac = (change.position.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                                    scrubIndex = (frac * (activeWindow.size - 1)).roundToInt().coerceIn(0, activeWindow.lastIndex)
                                }
                            )
                        }
                ) {
                    Canvas(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(126.dp)
                            .clearAndSetSemantics {}
                    ) {
                        val w = size.width
                        val h = size.height
                        if (w <= 1f || h <= 1f) return@Canvas

                        // Dashed horizontal guides (exact preview feel)
                        val dashGuide = PathEffect.dashPathEffect(floatArrayOf(8f, 10f))
                        val guideStroke = 1.dp.toPx()
                        for (frac in listOf(0.20f, 0.52f, 0.84f)) {
                            val y = h * frac
                            drawLine(
                                color = hc.divider,
                                start = Offset(0f, y),
                                end = Offset(w, y),
                                strokeWidth = guideStroke,
                                pathEffect = dashGuide
                            )
                        }

                        // Downsample gently for rendering without inventing points
                        val stride = if (activeWindow.size > 120) 2 else 1
                        val count = activeWindow.size
                        val stepX = w / (count - 1).coerceAtLeast(1)
                        val topPad = h * 0.12f
                        val bottomY = h * 0.94f
                        val usableH = bottomY - topPad

                        // Restrained vertical area tint on Download ONLY, respecting gaps
                        val areaBrush = Brush.verticalGradient(
                            colors = listOf(dlColor.copy(alpha = 0.28f), dlColor.copy(alpha = 0f)),
                            startY = topPad,
                            endY = bottomY
                        )
                        var dlLine = Path()
                        var dlFill = Path()
                        var segStartX = 0f
                        var prevX = 0f
                        var inDl = false

                        fun flushDl() {
                            if (inDl) {
                                dlFill.lineTo(prevX, bottomY)
                                dlFill.lineTo(segStartX, bottomY)
                                dlFill.close()
                                drawPath(path = dlFill, brush = areaBrush)
                                drawPath(
                                    path = dlLine,
                                    color = dlColor,
                                    style = Stroke(width = 2.1.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                                )
                                dlLine = Path()
                                dlFill = Path()
                                inDl = false
                            }
                        }

                        var idx = 0
                        while (idx < count) {
                            val v = activeWindow[idx].downMbps
                            if (v == null || !v.isFinite() || v < 0f) {
                                flushDl()
                            } else {
                                val x = idx * stepX
                                val y = topPad + usableH * (1f - (v / maxScaleMbps).coerceIn(0f, 1f))
                                if (!inDl) {
                                    dlLine.moveTo(x, y)
                                    dlFill.moveTo(x, y)
                                    segStartX = x
                                    inDl = true
                                } else {
                                    dlLine.lineTo(x, y)
                                    dlFill.lineTo(x, y)
                                }
                                prevX = x
                            }
                            idx = if (idx < count - 1 && idx + stride >= count) count - 1 else idx + stride
                        }
                        flushDl()

                        // Upload line (periwinkle, dashed stroke pattern to differentiate without relying on color alone)
                        var ulLine = Path()
                        var inUl = false
                        val ulStroke = Stroke(
                            width = 1.9.dp.toPx(),
                            cap = StrokeCap.Round,
                            join = StrokeJoin.Round,
                            pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 7f))
                        )
                        idx = 0
                        while (idx < count) {
                            val v = activeWindow[idx].upMbps
                            if (v == null || !v.isFinite() || v < 0f) {
                                if (inUl) {
                                    drawPath(path = ulLine, color = ulColor, style = ulStroke)
                                    ulLine = Path()
                                    inUl = false
                                }
                            } else {
                                val x = idx * stepX
                                val y = topPad + usableH * (1f - (v / maxScaleMbps).coerceIn(0f, 1f))
                                if (!inUl) {
                                    ulLine.moveTo(x, y)
                                    inUl = true
                                } else {
                                    ulLine.lineTo(x, y)
                                }
                            }
                            idx = if (idx < count - 1 && idx + stride >= count) count - 1 else idx + stride
                        }
                        if (inUl) {
                            drawPath(path = ulLine, color = ulColor, style = ulStroke)
                        }

                        // Inspection crosshair
                        if (safeScrubIdx != null) {
                            val cx = safeScrubIdx * stepX
                            drawLine(
                                color = hc.textSecondary.copy(alpha = 0.7f),
                                start = Offset(cx, 0f),
                                end = Offset(cx, bottomY),
                                strokeWidth = 1.2.dp.toPx()
                            )
                            val pt = activeWindow[safeScrubIdx]
                            pt.downMbps?.let { dv ->
                                val cy = topPad + usableH * (1f - (dv / maxScaleMbps).coerceIn(0f, 1f))
                                drawCircle(color = dlColor, radius = 4.5.dp.toPx(), center = Offset(cx, cy))
                            }
                            pt.upMbps?.let { uv ->
                                val cy = topPad + usableH * (1f - (uv / maxScaleMbps).coerceIn(0f, 1f))
                                drawCircle(color = ulColor, radius = 4.0.dp.toPx(), center = Offset(cx, cy))
                            }
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(text = windowStartLabel, fontSize = 12.sp, color = hc.textSecondary)
                    Text(
                        text = if (inspectedAgeText != null) "Tap again to resume live" else "Now",
                        fontSize = 12.sp,
                        color = hc.textSecondary
                    )
                }
            }
        } else {
            Text(
                text = if (connected) "Collecting samples…" else "Connect to see live traffic.",
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = hc.textSecondary
            )
        }
    }
}

/**
 * Shared two-column Download / Upload display used identically on Home and Activity.
 * Differentiates direction with arrow icons, labels, and tabular numeric widths.
 */
@Composable
fun HorizonRatePairBlock(
    downText: String,
    upText: String,
    connected: Boolean,
    stackMetrics: Boolean,
    onClick: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    val desc = "Download $downText megabits per second, Upload $upText megabits per second"
    val baseMod = modifier
        .fillMaxWidth()
        .semantics(mergeDescendants = true) { contentDescription = desc }
        .let { m ->
            if (onClick != null) m.clip(RoundedCornerShape(14.dp)).clickable(role = Role.Button, onClick = onClick) else m
        }

    if (stackMetrics) {
        Column(
            modifier = baseMod.padding(vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            HorizonSingleRateColumn(
                label = "Download",
                valueText = downText,
                isDownload = true,
                connected = connected,
                centered = false
            )
            HorizonSingleRateColumn(
                label = "Upload",
                valueText = upText,
                isDownload = false,
                connected = connected,
                centered = false
            )
        }
    } else {
        Row(
            modifier = baseMod.padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.Center) {
                HorizonSingleRateColumn(
                    label = "Download",
                    valueText = downText,
                    isDownload = true,
                    connected = connected,
                    centered = true
                )
            }
            Box(
                modifier = Modifier
                    .width(1.dp)
                    .height(44.dp)
                    .background(hc.divider)
            )
            Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.Center) {
                HorizonSingleRateColumn(
                    label = "Upload",
                    valueText = upText,
                    isDownload = false,
                    connected = connected,
                    centered = true
                )
            }
        }
    }
}

@Composable
private fun HorizonSingleRateColumn(
    label: String,
    valueText: String,
    isDownload: Boolean,
    connected: Boolean,
    centered: Boolean
) {
    val hc = LocalHorizonColors.current
    val arrowColor = if (isDownload) hc.connectedAccent else hc.uploadSeries
    Column(
        horizontalAlignment = if (centered) Alignment.CenterHorizontally else Alignment.Start,
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            if (isDownload) {
                HorizonIconArrowDown(color = arrowColor, modifier = Modifier.size(15.dp))
            } else {
                HorizonIconArrowUp(color = arrowColor, modifier = Modifier.size(15.dp))
            }
            Text(
                text = label,
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = hc.textSecondary
            )
        }
        Row(
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = valueText,
                fontSize = 26.sp,
                lineHeight = 32.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = (-0.7).sp,
                color = if (connected) hc.textPrimary else hc.textSecondary,
                style = TextStyle(fontFeatureSettings = "tnum"),
                maxLines = 1
            )
            Text(
                text = "Mbps",
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = hc.textSecondary,
                modifier = Modifier.padding(bottom = 4.dp),
                maxLines = 1
            )
        }
    }
}

/**
 * Short, privacy-preserving session events list (newest first, deduplicated).
 * Never shows visited domains, raw IP logs, or credentials.
 */
@Composable
fun HorizonSessionTimelinePanel(
    events: List<SessionTimelineEvent>
) {
    val hc = LocalHorizonColors.current
    if (events.isEmpty()) {
        Text(
            text = "No active session events yet.",
            fontSize = 14.sp,
            lineHeight = 20.sp,
            color = hc.textSecondary,
            modifier = Modifier.padding(vertical = 4.dp)
        )
        return
    }
    Column(modifier = Modifier.fillMaxWidth()) {
        events.take(8).forEach { ev ->
            val dotColor = when (ev.kind) {
                TimelineEventKind.CONNECTED, TimelineEventKind.RESTORED -> hc.connectedAccent
                TimelineEventKind.NETWORK_CHANGED, TimelineEventKind.FALLBACK -> hc.workingAccent
                TimelineEventKind.DISCONNECTED -> hc.textMuted
            }
            val timeStr = formatClockTime(ev.timestampMs)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(dotColor)
                )
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = ev.title,
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        fontWeight = FontWeight.Medium,
                        color = hc.textPrimary
                    )
                    if (ev.detail.isNotBlank()) {
                        Text(
                            text = ev.detail,
                            fontSize = 12.5.sp,
                            lineHeight = 18.sp,
                            color = hc.textSecondary
                        )
                    }
                }
                if (timeStr.isNotEmpty()) {
                    Text(
                        text = timeStr,
                        fontSize = 12.sp,
                        color = hc.textSecondary,
                        style = TextStyle(fontFeatureSettings = "tnum")
                    )
                }
            }
        }
    }
}

/**
 * Cropped live lake landscape preview inside Settings -> Appearance matching preview line 78.
 */
@Composable
fun HorizonAppearanceLivePreview(
    themeMode: String,
    accentTheme: String,
    amoledBlack: Boolean,
    reducedMotion: Boolean
) {
    val previewDark = resolveHorizonDarkMode(themeMode)
    val previewColors = remember(previewDark, accentTheme, amoledBlack) {
        buildHorizonColors(
            isDark = previewDark,
            accentKey = accentTheme,
            amoledBlack = amoledBlack
        )
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(172.dp)
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(previewColors.background)
    ) {
        HorizonLakeScene(
            phase = ConnectionPhase.CONNECTED,
            isDark = previewColors.isDark,
            pageBackground = previewColors.background,
            reducedMotion = reducedMotion,
            modifier = Modifier
                .fillMaxWidth()
                .height(260.dp)
                .align(Alignment.BottomCenter)
        )
    }
}

@Composable
private fun RangeTextToggle(
    label: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Text(
        text = label,
        fontSize = 13.sp,
        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
        color = if (selected) hc.navAccent else hc.textSecondary,
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(role = Role.Tab, onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 4.dp)
    )
}
