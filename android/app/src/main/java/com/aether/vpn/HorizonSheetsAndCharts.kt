package com.aether.vpn

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Native draggable bottom sheet titled "Connection details" showing preference, live transport,
 * route, independent split legs, session duration, last change, and link to edit protocol.
 * Keeps all network secrets (PSK, credentials, URLs) strictly out of its content.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonConnectionDetailsSheet(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    lastTimelineEvent: SessionTimelineEvent?,
    onDismiss: () -> Unit,
    onEditProtocol: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val live = display.liveTransport
    val isConnected = display.phase == ConnectionPhase.CONNECTED
    val nowMs = System.currentTimeMillis()

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = hc.surface,
        contentColor = hc.textPrimary,
        scrimColor = Color.Black.copy(alpha = 0.50f)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = HorizonSpacing.OuterMargin)
                .padding(bottom = 24.dp)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Connection details",
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.textPrimary
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
                    .background(hc.surfaceRecessed)
                    .border(1.dp, hc.border.copy(alpha = 0.7f), RoundedCornerShape(HorizonSpacing.CardRadius))
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                SheetDetailRow("Preference", "${humanTransportName(cfg.transport)} · ${display.policyCapability.policyShortLabel}")
                SheetDetailRow("Policy behavior", live.policySecondaryLine)
                HorizontalDivider(color = hc.border.copy(alpha = 0.65f))
                SheetDetailRow("Current transport", live.primaryWording)
                if (isConnected && live.controlTransportLabel.isNotBlank()) {
                    SheetDetailRow("Control channel", live.controlTransportLabel)
                }
                if (isConnected && (live.activeH3Streams > 0 || live.activeH2Streams > 0)) {
                    val streamSummary = buildString {
                        if (live.activeH3Streams > 0) append("${live.activeH3Streams} HTTP/3")
                        if (live.activeH3Streams > 0 && live.activeH2Streams > 0) append(" · ")
                        if (live.activeH2Streams > 0) append("${live.activeH2Streams} HTTP/2")
                    }
                    SheetDetailRow("Active data streams", streamSummary)
                }
                if (isConnected && telemetry.realityActive) {
                    SheetDetailRow("Outer framing", "REALITY TLS 1.3")
                }
                HorizontalDivider(color = hc.border.copy(alpha = 0.65f))
                SheetDetailRow(
                    "Route",
                    if (isConnected && display.routeRttText.isNotBlank()) {
                        "${display.routeAlias} · Live RTT ${display.routeRttText}"
                    } else {
                        display.routeAlias
                    }
                )
                if (live.splitUploadStatus != null || live.splitDownloadStatus != null) {
                    SheetDetailRow("Split upload leg", live.splitUploadStatus ?: "Waiting")
                    SheetDetailRow("Split download leg", live.splitDownloadStatus ?: "Waiting")
                }
                SheetDetailRow(
                    "Session duration",
                    display.elapsedSec?.let { formatHorizonDuration(it) } ?: "Not connected"
                )
                if (lastTimelineEvent != null) {
                    val age = formatRelativeTimeAgo(lastTimelineEvent.timestampMs, nowMs)
                    val changeText = if (age.isNotEmpty()) "${lastTimelineEvent.title} · $age" else lastTimelineEvent.title
                    SheetDetailRow("Last change", changeText)
                }
            }

            if (isConnected && !live.fallbackExplanation.isNullOrBlank()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(
                            if (live.hasConfirmedH3FailureFallback) hc.workingAccent.copy(alpha = 0.12f)
                            else hc.surfaceElevated
                        )
                        .border(
                            1.dp,
                            if (live.hasConfirmedH3FailureFallback) hc.workingAccent.copy(alpha = 0.45f) else hc.border,
                            RoundedCornerShape(14.dp)
                        )
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = if (live.hasConfirmedH3FailureFallback) "Fallback note" else "Transport note",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (live.hasConfirmedH3FailureFallback) hc.workingAccent else hc.connectedAccent
                    )
                    Text(
                        text = live.fallbackExplanation,
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        color = hc.textPrimary
                    )
                }
            }

            if (display.hasPendingConfigChanges) {
                Text(
                    text = "Saved · reconnect to apply pending configuration changes.",
                    fontSize = 13.sp,
                    color = hc.workingAccent
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Text("Close", color = hc.textPrimary)
                }
                Button(
                    onClick = {
                        onDismiss()
                        onEditProtocol()
                    },
                    modifier = Modifier
                        .weight(1.35f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.connectedAccent,
                        contentColor = hc.connectedOnAccent
                    )
                ) {
                    Text("Edit protocol", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

/**
 * Native draggable bottom sheet previewing a route switch before disconnecting the current session.
 * Shows proposed route, current route, and active traffic scope. Preserves rollback until verified.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonRouteSwitchPreviewSheet(
    targetNode: ServerNode,
    currentRouteAlias: String,
    trafficScopeSummary: String,
    probeSummary: String?,
    onConfirmSwitch: () -> Unit,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = hc.surface,
        contentColor = hc.textPrimary,
        scrimColor = Color.Black.copy(alpha = 0.50f)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = HorizonSpacing.OuterMargin)
                .padding(bottom = 24.dp)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Switch to ${targetNode.name}?",
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.textPrimary
            )
            Text(
                text = "The tunnel will reconnect. Calls and downloads may pause. Your current route stays saved for rollback until the new route verifies.",
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = hc.textSecondary
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
                    .background(hc.surfaceRecessed)
                    .border(1.dp, hc.border.copy(alpha = 0.7f), RoundedCornerShape(HorizonSpacing.CardRadius))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                SheetDetailRow("Proposed route", targetNode.name)
                if (!probeSummary.isNullOrBlank()) {
                    SheetDetailRow("Last probe", probeSummary)
                }
                SheetDetailRow("Current route", currentRouteAlias)
                SheetDetailRow("Traffic scope", trafficScopeSummary)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Text("Keep current", color = hc.textPrimary)
                }
                Button(
                    onClick = onConfirmSwitch,
                    modifier = Modifier
                        .weight(1.3f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.connectedAccent,
                        contentColor = hc.connectedOnAccent
                    )
                ) {
                    Text("Switch and reconnect", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

/**
 * Native draggable bottom sheet for Activity -> "Why this connection?".
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HorizonWhyConnectionSheet(
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    onDismiss: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = hc.surface,
        contentColor = hc.textPrimary,
        scrimColor = Color.Black.copy(alpha = 0.50f)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = HorizonSpacing.OuterMargin)
                .padding(bottom = 24.dp)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Why this connection?",
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.textPrimary
            )
            Text(
                text = display.liveTransport.fallbackExplanation
                    ?: display.compatibility.whyThisConnectionSummary,
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = hc.textPrimary
            )
            HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
            SheetDetailRow("Selected", display.compatibility.selectedRow)
            SheetDetailRow("Preference", display.liveTransport.policySecondaryLine)
            SheetDetailRow("Live transport", display.liveTransport.primaryWording)
            SheetDetailRow(
                "Native app datagrams",
                if (telemetry.nativeDatagramsActive) "Active" else "Unavailable"
            )
            TextButton(
                onClick = onDismiss,
                modifier = Modifier
                    .align(Alignment.End)
                    .heightIn(min = HorizonSpacing.MinTouchTarget)
            ) {
                Text("Close", color = hc.navAccent, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

/**
 * Interactive transfer graph for Activity with:
 * - 1m / 5m range toggle shown ONLY when real samples exist
 * - Explicit gap rendering for missing/reconnecting data (never invents flat lines)
 * - Scrub-to-inspect touch cursor with exact time offset and ↓/↑ Mbps readout
 * - Accessible summary label (never announces every rate tick)
 */
@Composable
fun HorizonScrubbableTransferCard(
    display: AetherDisplayState,
    sessionHistory: List<ThroughputHistoryPoint>,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    val fontScale = LocalDensity.current.fontScale
    val stackMetrics = fontScale >= 1.45f
    val connected = display.phase == ConnectionPhase.CONNECTED
    val dlColor = hc.connectedAccent
    val ulColor = hc.uploadSeries

    // Build real series: prefer buffered sessionHistory (up to 300s) with explicit gaps; fallback to 60s core history
    val fullSeries: List<ThroughputHistoryPoint> = remember(sessionHistory, display.downHistory60, display.upHistory60, display.historySamples, connected) {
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
    var scrubIndex by remember(activeWindow.size, useLongRange) { mutableStateOf<Int?>(null) }
    val inspectedPoint = scrubIndex?.let { idx -> activeWindow.getOrNull(idx) }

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
        if (deltaSec == 0L) "Now" else "-${deltaSec}s"
    }

    val chartAccessibilityDesc = if (connected && activeWindow.size >= 2) {
        "Live transfer graph. Download ${display.downRateText} megabits per second, upload ${display.upRateText} megabits per second. Drag across chart to inspect earlier samples."
    } else {
        "Transfer graph unavailable while disconnected."
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .border(1.dp, hc.border.copy(alpha = 0.65f), RoundedCornerShape(HorizonSpacing.CardRadius))
            .padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = if (inspectedAgeText != null) "Sample $inspectedAgeText" else "Live transfer",
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (inspectedAgeText != null) hc.navAccent else hc.textSecondary
            )
            if (activeWindow.size >= 2) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    RangeChip(
                        label = "1m",
                        selected = !useLongRange || !hasLongRange,
                        enabled = true,
                        onClick = {
                            useLongRange = false
                            scrubIndex = null
                        }
                    )
                    if (hasLongRange) {
                        RangeChip(
                            label = "5m",
                            selected = useLongRange,
                            enabled = true,
                            onClick = {
                                useLongRange = true
                                scrubIndex = null
                            }
                        )
                    }
                }
            }
        }

        if (stackMetrics) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                CompactRateDisplay("↓ Download", shownDown, dlColor)
                CompactRateDisplay("↑ Upload", shownUp, ulColor)
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Box(modifier = Modifier.weight(1f)) {
                    CompactRateDisplay("↓ Download", shownDown, dlColor)
                }
                Box(modifier = Modifier.weight(1f)) {
                    CompactRateDisplay("↑ Upload", shownUp, ulColor)
                }
            }
        }

        if (activeWindow.size >= 2) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(92.dp)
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
                        .height(92.dp)
                        .clearAndSetSemantics {}
                ) {
                    val w = size.width
                    val h = size.height
                    if (w <= 1f || h <= 1f) return@Canvas

                    val guideStroke = 1.dp.toPx()
                    for (frac in listOf(0.18f, 0.52f, 0.86f)) {
                        val y = h * frac
                        drawLine(hc.border.copy(alpha = 0.65f), Offset(0f, y), Offset(w, y), strokeWidth = guideStroke)
                    }

                    val count = activeWindow.size
                    val maxDown = activeWindow.mapNotNull { it.downMbps }.maxOrNull() ?: 0f
                    val maxUp = activeWindow.mapNotNull { it.upMbps }.maxOrNull() ?: 0f
                    val maxVal = maxOf(maxDown, maxUp, 1f) * 1.15f
                    val stepX = w / (count - 1).coerceAtLeast(1)
                    val topPad = h * 0.12f
                    val usableH = h * 0.74f

                    fun drawSeriesWithGaps(
                        selector: (ThroughputHistoryPoint) -> Float?,
                        color: Color,
                        stroke: Stroke
                    ) {
                        var segment = Path()
                        var inSegment = false
                        activeWindow.forEachIndexed { idx, pt ->
                            val v = selector(pt)
                            if (v == null || !v.isFinite() || v < 0f) {
                                if (inSegment) {
                                    drawPath(path = segment, color = color, style = stroke)
                                    segment = Path()
                                    inSegment = false
                                }
                            } else {
                                val x = idx * stepX
                                val y = topPad + usableH * (1f - (v / maxVal).coerceIn(0f, 1f))
                                if (!inSegment) {
                                    segment.moveTo(x, y)
                                    inSegment = true
                                } else {
                                    segment.lineTo(x, y)
                                }
                            }
                        }
                        if (inSegment) {
                            drawPath(path = segment, color = color, style = stroke)
                        }
                    }

                    drawSeriesWithGaps(
                        selector = { it.downMbps },
                        color = dlColor,
                        stroke = Stroke(width = 2.2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                    )
                    drawSeriesWithGaps(
                        selector = { it.upMbps },
                        color = ulColor,
                        stroke = Stroke(
                            width = 1.8.dp.toPx(),
                            cap = StrokeCap.Round,
                            join = StrokeJoin.Round,
                            pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 6f))
                        )
                    )

                    val sIdx = scrubIndex
                    if (sIdx != null && sIdx in activeWindow.indices) {
                        val cx = sIdx * stepX
                        drawLine(
                            color = hc.textSecondary.copy(alpha = 0.75f),
                            start = Offset(cx, 0f),
                            end = Offset(cx, h),
                            strokeWidth = 1.2.dp.toPx()
                        )
                        val pt = activeWindow[sIdx]
                        pt.downMbps?.let { dv ->
                            val cy = topPad + usableH * (1f - (dv / maxVal).coerceIn(0f, 1f))
                            drawCircle(color = dlColor, radius = 4.2.dp.toPx(), center = Offset(cx, cy))
                        }
                        pt.upMbps?.let { uv ->
                            val cy = topPad + usableH * (1f - (uv / maxVal).coerceIn(0f, 1f))
                            drawCircle(color = ulColor, radius = 3.8.dp.toPx(), center = Offset(cx, cy))
                        }
                    }
                }
            }
            Text(
                text = if (inspectedAgeText != null) "Tap or release to return to live view." else "Touch and drag the graph to inspect samples.",
                fontSize = 12.sp,
                color = hc.textMuted
            )
        } else {
            Text(
                text = if (connected) "Collecting live transfer samples…" else "Rates appear after connection.",
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = hc.textSecondary
            )
        }
    }
}

/**
 * Short, privacy-preserving session timeline of confirmed events (Connected, Network changed,
 * Fallback, Restored, Disconnected). Zero domains, addresses, access keys, or payloads.
 */
@Composable
fun HorizonSessionTimelinePanel(
    events: List<SessionTimelineEvent>
) {
    val hc = LocalHorizonColors.current
    val nowMs = System.currentTimeMillis()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .border(1.dp, hc.border.copy(alpha = 0.65f), RoundedCornerShape(HorizonSpacing.CardRadius))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(
            text = "Session timeline",
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            color = hc.textPrimary
        )
        if (events.isEmpty()) {
            Text(
                text = "Confirmed session events will appear here after you connect.",
                fontSize = 13.sp,
                color = hc.textSecondary
            )
        } else {
            events.take(8).forEachIndexed { idx, ev ->
                val dotColor = when (ev.kind) {
                    TimelineEventKind.CONNECTED, TimelineEventKind.RESTORED -> hc.connectedAccent
                    TimelineEventKind.NETWORK_CHANGED, TimelineEventKind.FALLBACK -> hc.workingAccent
                    TimelineEventKind.DISCONNECTED -> hc.textMuted
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Box(
                        modifier = Modifier
                            .padding(top = 6.dp)
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(dotColor)
                    )
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = ev.title,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Medium,
                                color = hc.textPrimary
                            )
                            Text(
                                text = formatRelativeTimeAgo(ev.timestampMs, nowMs),
                                fontSize = 12.sp,
                                color = hc.textMuted,
                                style = TextStyle(fontFeatureSettings = "tnum")
                            )
                        }
                        if (ev.detail.isNotBlank()) {
                            Text(
                                text = ev.detail,
                                fontSize = 12.5.sp,
                                lineHeight = 17.sp,
                                color = hc.textSecondary
                            )
                        }
                    }
                }
                if (idx < minOf(events.size, 8) - 1) {
                    HorizontalDivider(color = hc.border.copy(alpha = 0.5f))
                }
            }
        }
    }
}

/**
 * Small live preview inside Settings -> Appearance reflecting theme, accent, AMOLED black,
 * and reduced motion without touching persistence.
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
            .height(132.dp)
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(previewColors.background)
            .border(1.dp, previewColors.border, RoundedCornerShape(HorizonSpacing.CardRadius))
    ) {
        HorizonLandscapeCanvas(
            tintColor = previewColors.connectedAccent,
            isDark = previewColors.isDark,
            reducedMotion = reducedMotion,
            phase = ConnectionPhase.CONNECTED,
            modifier = Modifier.matchParentSize()
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "Connected · 12 min",
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                color = previewColors.textPrimary
            )
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(previewColors.connectedAccent)
                    .padding(horizontal = 20.dp, vertical = 7.dp)
            ) {
                Text(
                    text = "Disconnect",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = previewColors.connectedOnAccent
                )
            }
            Text(
                text = if (reducedMotion) "Reduced motion active" else "Smooth horizon transitions",
                fontSize = 11.5.sp,
                color = previewColors.textSecondary
            )
        }
    }
}

@Composable
private fun RangeChip(
    label: String,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) hc.navPill else hc.surfaceRecessed)
            .border(1.dp, if (selected) hc.navAccent else hc.border, RoundedCornerShape(10.dp))
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = if (selected) hc.navAccent else hc.textSecondary
        )
    }
}

@Composable
private fun CompactRateDisplay(label: String, rateText: String, valueColor: Color) {
    val hc = LocalHorizonColors.current
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            fontSize = 12.5.sp,
            color = hc.textSecondary
        )
        Row(
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = rateText,
                fontSize = 22.sp,
                lineHeight = 28.sp,
                fontWeight = FontWeight.SemiBold,
                color = valueColor,
                style = TextStyle(fontFeatureSettings = "tnum")
            )
            Text(
                text = "Mbps",
                fontSize = 13.sp,
                color = hc.textSecondary,
                modifier = Modifier.padding(bottom = 2.dp)
            )
        }
    }
}

@Composable
private fun SheetDetailRow(label: String, value: String) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            fontSize = 13.sp,
            color = hc.textSecondary,
            modifier = Modifier.padding(end = 12.dp)
        )
        Text(
            text = value,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            color = hc.textPrimary,
            textAlign = TextAlign.End,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false)
        )
    }
}
