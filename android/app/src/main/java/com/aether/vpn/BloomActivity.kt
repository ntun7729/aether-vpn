package com.aether.vpn

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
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
import androidx.compose.runtime.LaunchedEffect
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
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

private fun bloomFormatClock(tsMs: Long): String {
    if (tsMs <= 0L) return ""
    return try {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(tsMs))
    } catch (_: Throwable) {
        ""
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BloomActivityScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    sessionHistory: List<ThroughputHistoryPoint>,
    timelineEvents: List<SessionTimelineEvent>,
    liveCarriers: List<HomeCarrierPulse>,
    diagState: DiagSessionState,
    appVersion: String,
    initialDirectionIsDownload: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    onOpenConnectionDetails: () -> Unit,
    onOpenProtocol: () -> Unit,
    onOpenRouting: () -> Unit,
    onRunSpeedTest: () -> Unit,
    onCancelSpeedTest: () -> Unit,
    onRunSecurityCheck: () -> Unit,
    onRunBenchmark: () -> Unit,
    onSelectTransport: (String) -> Unit
) {
    val bc = LocalBloomColors.current
    val context = LocalContext.current
    val isConnected = display.phase == ConnectionPhase.CONNECTED

    var isDownload by remember { mutableStateOf(initialDirectionIsDownload) }
    LaunchedEffect(initialDirectionIsDownload) {
        isDownload = initialDirectionIsDownload
    }
    var selectedRange by remember { mutableStateOf(BloomActivityRange.ONE_MIN) }
    var scrubIndex by remember(selectedRange, isDownload) { mutableStateOf<Int?>(null) }

    var showDiagnosticsSheet by remember { mutableStateOf(false) }
    var showDiagnosticPreview by remember { mutableStateOf(false) }
    var showSpeedDataConfirm by remember { mutableStateOf(false) }
    var pendingSuggestedTransport by remember { mutableStateOf<String?>(null) }

    // Combine real bounded sessionHistory with core 60s history only when sessionHistory is not yet populated
    val effectiveHistory = remember(sessionHistory, display.downHistory60, display.upHistory60, display.historySamples, isConnected) {
        if (sessionHistory.size >= 2) {
            sessionHistory
        } else if (isConnected && display.historySamples >= 2) {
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
            sessionHistory
        }
    }

    val chartWindow = remember(effectiveHistory, selectedRange, isDownload) {
        sliceBloomActivityWindow(effectiveHistory, selectedRange, isDownload)
    }
    val safeScrubIdx = scrubIndex?.takeIf { it in chartWindow.points.indices }
    val scrubbedPoint = safeScrubIdx?.let { chartWindow.points[it] }

    BackHandler(enabled = safeScrubIdx != null) {
        scrubIndex = null
    }

    val traceColor = if (isDownload) bc.scopeTraceDown else bc.scopeTraceUp
    val shownReadingText = when {
        scrubbedPoint != null -> {
            val v = if (isDownload) scrubbedPoint.downMbps else scrubbedPoint.upMbps
            formatHorizonRateMbps(v?.toDouble())
        }
        isDownload -> display.downRateText
        else -> display.upRateText
    }
    val momentText = remember(scrubbedPoint, chartWindow.points, isConnected) {
        val pt = scrubbedPoint ?: return@remember if (isConnected) "Now" else "Offline"
        val lastTs = chartWindow.points.lastOrNull()?.timestampMs ?: pt.timestampMs
        val ageSec = ((lastTs - pt.timestampMs) / 1000L).coerceAtLeast(0L)
        val clk = bloomFormatClock(pt.timestampMs)
        when {
            ageSec == 0L -> if (clk.isNotEmpty()) "Now · $clk" else "Now"
            clk.isNotEmpty() -> "-${ageSec}s · $clk"
            else -> "-${ageSec}s"
        }
    }
    val spanStartLabel = remember(chartWindow, selectedRange) {
        if (chartWindow.spanSeconds <= 0L) {
            "—"
        } else if (chartWindow.spanSeconds >= 90L) {
            "-${chartWindow.spanSeconds / 60} min"
        } else {
            "-${chartWindow.spanSeconds}s"
        }
    }
    val maxScaleMbps = remember(chartWindow.points, isDownload) {
        val peak = chartWindow.points.mapNotNull { if (isDownload) it.downMbps else it.upMbps }
            .filter { it.isFinite() && it >= 0f }
            .maxOrNull() ?: 0f
        maxOf(peak, 1f) * 1.15f
    }

    val chartAccessibilityDesc = when {
        scrubbedPoint != null -> "${if (isDownload) "Download" else "Upload"} at $momentText: $shownReadingText megabits per second. Press Back or tap again to return to live view."
        !isConnected -> "Traffic graph inactive while disconnected."
        chartWindow.insufficientHistory -> "Collecting traffic samples. Currently ${chartWindow.validSampleCount} real sample."
        else -> "${if (isDownload) "Download" else "Upload"} graph over $spanStartLabel to now. Current $shownReadingText megabits per second. Tap or drag to inspect."
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(scrollState)
            .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        BloomEditorialTitle(
            title = "Activity",
            trailing = {
                Box(
                    modifier = Modifier
                        .size(46.dp)
                        .clip(CircleShape)
                        .background(bc.base)
                        .semantics {
                            contentDescription = "Open diagnostics"
                            role = Role.Button
                        }
                        .clickable { showDiagnosticsSheet = true },
                    contentAlignment = Alignment.Center
                ) {
                    HorizonIconInfo(color = bc.fg, modifier = Modifier.size(20.dp))
                }
            }
        )

        // Dark botanical scope card (#142922) matching Bloom 2.0 Activity graph
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(BloomSpacing.ScopeRadius))
                .background(bc.scopeBg)
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (isDownload) "DOWNLOAD" else "UPLOAD",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.1.sp,
                    color = bc.scopeSub
                )
                Text(
                    text = momentText,
                    fontSize = 12.5.sp,
                    color = if (scrubbedPoint != null) traceColor else bc.scopeSub,
                    style = TextStyle(fontFeatureSettings = "tnum")
                )
            }

            Row(
                verticalAlignment = Alignment.Bottom,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = shownReadingText,
                    fontSize = 44.sp,
                    lineHeight = 48.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-1.8).sp,
                    color = bc.scopeFg,
                    style = TextStyle(fontFeatureSettings = "tnum"),
                    maxLines = 1
                )
                Text(
                    text = "Mbps",
                    fontSize = 15.sp,
                    color = bc.scopeSub,
                    modifier = Modifier.padding(bottom = 8.dp)
                )
            }

            // Filled line graph with honest empty/insufficient/gap rendering
            if (!isConnected && chartWindow.insufficientHistory) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(148.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(bc.scopeBase.copy(alpha = 0.55f))
                        .padding(16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Connect to see live tunnel throughput.",
                        fontSize = 13.5.sp,
                        color = bc.scopeSub
                    )
                }
            } else if (chartWindow.insufficientHistory) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(148.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(bc.scopeBase.copy(alpha = 0.55f))
                        .padding(16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Collecting real samples (${chartWindow.validSampleCount}/2)…",
                        fontSize = 13.5.sp,
                        color = bc.scopeSub
                    )
                }
            } else {
                val pts = chartWindow.points
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(158.dp)
                        .semantics { contentDescription = chartAccessibilityDesc }
                        .pointerInput(pts.size) {
                            detectTapGestures(
                                onTap = { offset ->
                                    val frac = (offset.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                                    val idx = (frac * (pts.size - 1)).roundToInt().coerceIn(0, pts.lastIndex)
                                    scrubIndex = if (scrubIndex == idx) null else idx
                                }
                            )
                        }
                        .pointerInput(pts.size) {
                            detectHorizontalDragGestures(
                                onDragEnd = { scrubIndex = null },
                                onDragCancel = { scrubIndex = null },
                                onHorizontalDrag = { change, _ ->
                                    val frac = (change.position.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                                    scrubIndex = (frac * (pts.size - 1)).roundToInt().coerceIn(0, pts.lastIndex)
                                }
                            )
                        }
                ) {
                    Canvas(
                        modifier = Modifier
                            .fillMaxSize()
                            .clearAndSetSemantics {}
                    ) {
                        val w = size.width
                        val h = size.height
                        if (w <= 1f || h <= 1f || pts.size < 2) return@Canvas

                        // Subtle horizontal grid lines
                        val gridColor = Color(0x22FFFFFF)
                        val gridStroke = 1.dp.toPx()
                        listOf(0.22f, 0.50f, 0.78f).forEach { frac ->
                            val y = h * frac
                            drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = gridStroke)
                        }

                        val topPad = h * 0.08f
                        val bottomY = h * 0.96f
                        val usableH = bottomY - topPad
                        val stride = when {
                            pts.size > 360 -> 4
                            pts.size > 140 -> 2
                            else -> 1
                        }
                        val stepX = w / (pts.size - 1).coerceAtLeast(1)
                        val fillBrush = Brush.verticalGradient(
                            colors = listOf(traceColor.copy(alpha = 0.40f), traceColor.copy(alpha = 0.01f)),
                            startY = topPad,
                            endY = bottomY
                        )

                        var linePath = Path()
                        var fillPath = Path()
                        var segStartX = 0f
                        var prevX = 0f
                        var inSeg = false

                        fun flushSegment() {
                            if (inSeg) {
                                fillPath.lineTo(prevX, bottomY)
                                fillPath.lineTo(segStartX, bottomY)
                                fillPath.close()
                                drawPath(path = fillPath, brush = fillBrush)
                                drawPath(
                                    path = linePath,
                                    color = traceColor,
                                    style = Stroke(width = 2.1.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                                )
                                linePath = Path()
                                fillPath = Path()
                                inSeg = false
                            }
                        }

                        var idx = 0
                        while (idx < pts.size) {
                            val rawV = if (isDownload) pts[idx].downMbps else pts[idx].upMbps
                            if (rawV == null || !rawV.isFinite() || rawV < 0f) {
                                flushSegment()
                            } else {
                                val x = idx * stepX
                                val y = topPad + usableH * (1f - (rawV / maxScaleMbps).coerceIn(0f, 1f))
                                if (!inSeg) {
                                    linePath.moveTo(x, y)
                                    fillPath.moveTo(x, y)
                                    segStartX = x
                                    inSeg = true
                                } else {
                                    linePath.lineTo(x, y)
                                    fillPath.lineTo(x, y)
                                }
                                prevX = x
                            }
                            idx = if (idx < pts.size - 1 && idx + stride >= pts.size) pts.size - 1 else idx + stride
                        }
                        flushSegment()

                        // Touch scrub indicator
                        if (safeScrubIdx != null) {
                            val cx = safeScrubIdx * stepX
                            drawLine(
                                color = Color.White.copy(alpha = 0.85f),
                                start = Offset(cx, 0f),
                                end = Offset(cx, bottomY),
                                strokeWidth = 1.2.dp.toPx()
                            )
                            val ptV = if (isDownload) pts[safeScrubIdx].downMbps else pts[safeScrubIdx].upMbps
                            if (ptV != null && ptV.isFinite() && ptV >= 0f) {
                                val cy = topPad + usableH * (1f - (ptV / maxScaleMbps).coerceIn(0f, 1f))
                                drawCircle(color = traceColor, radius = 4.5.dp.toPx(), center = Offset(cx, cy))
                            }
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = if (chartWindow.hasGaps) "$spanStartLabel · gaps shown" else spanStartLabel,
                    fontSize = 12.sp,
                    color = bc.scopeSub
                )
                Text(
                    text = if (scrubbedPoint != null) "Tap again for live" else "Now",
                    fontSize = 12.sp,
                    color = bc.scopeSub
                )
            }

            // 1 min / 5 min / 15 min selector inside dark scope
            BloomSegmentedControl(
                options = BloomActivityRange.entries.map { it.name to it.label },
                selectedKey = selectedRange.name,
                onSelect = { key ->
                    BloomActivityRange.entries.firstOrNull { it.name == key }?.let {
                        selectedRange = it
                        scrubIndex = null
                    }
                },
                containerColor = bc.scopeBase,
                selectedBgColor = bc.scopeTile,
                selectedTextColor = bc.scopeFg,
                unselectedTextColor = bc.scopeSub
            )
        }

        // Download / Upload direction selector
        BloomSegmentedControl(
            options = listOf("down" to "Download", "up" to "Upload"),
            selectedKey = if (isDownload) "down" else "up",
            onSelect = {
                isDownload = it == "down"
                scrubIndex = null
            }
        )

        // Connection summary rows
        BloomSectionHeading("Connection")
        BloomCardSurface {
            val rttPart = if (isConnected && telemetry.rttMs > 0L) " · ${telemetry.rttMs} ms" else ""
            BloomInlineLineRow(
                title = display.routeAlias,
                subtitle = "${display.headline}$rttPart",
                leading = { HorizonIconRoutes(bc.btn, modifier = Modifier.size(20.dp)) },
                onClick = onOpenConnectionDetails,
                horizontalPadding = 16.dp
            )
            BloomHairline(Modifier.padding(horizontal = 16.dp))
            BloomInlineLineRow(
                title = "Latest transfer",
                subtitle = if (isConnected) {
                    val ctrl = display.liveTransport.controlTransportLabel
                    if (ctrl.isNotBlank()) "${display.liveTransport.primaryWording} · Control: $ctrl"
                    else display.liveTransport.primaryWording
                } else {
                    "No active transfer"
                },
                leading = { HorizonIconTune(bc.btn, modifier = Modifier.size(20.dp)) },
                onClick = onOpenProtocol,
                horizontalPadding = 16.dp
            )
            BloomHairline(Modifier.padding(horizontal = 16.dp))
            BloomInlineLineRow(
                title = "Traffic routing",
                value = display.trafficScopeSummary,
                leading = { HorizonIconApps(bc.btn, modifier = Modifier.size(20.dp)) },
                onClick = onOpenRouting,
                horizontalPadding = 16.dp
            )
            BloomHairline(Modifier.padding(horizontal = 16.dp))
            BloomInlineLineRow(
                title = "Diagnostics & stream inspector",
                subtitle = "Speed test, leak check, protocol benchmark, actual per-stream transport & redacted report",
                leading = { HorizonIconActivity(bc.btn, modifier = Modifier.size(20.dp)) },
                onClick = { showDiagnosticsSheet = true },
                horizontalPadding = 16.dp
            )
        }

        // Session events
        BloomSectionHeading("Session events")
        BloomCardSurface(contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp)) {
            if (timelineEvents.isEmpty()) {
                Text(
                    text = "No session events recorded yet.",
                    fontSize = 13.5.sp,
                    color = bc.sub,
                    modifier = Modifier.padding(vertical = 12.dp)
                )
            } else {
                val nowMs = System.currentTimeMillis()
                timelineEvents.take(10).forEachIndexed { idx, ev ->
                    val age = formatRelativeTimeAgo(ev.timestampMs, nowMs)
                    BloomInlineLineRow(
                        title = ev.title,
                        subtitle = ev.detail.ifBlank { null },
                        value = age.ifBlank { null },
                        horizontalPadding = 0.dp
                    )
                    if (idx < minOf(timelineEvents.size, 10) - 1) {
                        BloomHairline()
                    }
                }
            }
        }
    }

    // Bloom-styled Diagnostics modal sheet (no extra polling loop when closed!)
    if (showDiagnosticsSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showDiagnosticsSheet = false },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = BloomSpacing.SheetRadius, topEnd = BloomSpacing.SheetRadius),
            containerColor = bc.paper,
            contentColor = bc.fg,
            scrimColor = Color(0x88121311)
        ) {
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
                        text = "Diagnostics",
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 26.sp,
                        color = bc.fg
                    )
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .background(bc.base)
                            .semantics { contentDescription = "Close diagnostics" }
                            .clickable(role = Role.Button) { showDiagnosticsSheet = false },
                        contentAlignment = Alignment.Center
                    ) {
                        HorizonIconClose(color = bc.fg, modifier = Modifier.size(18.dp))
                    }
                }
                Text(
                    text = "Tests only run when you start them and never modify your settings automatically.",
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp,
                    color = bc.sub
                )

                BloomCardSurface {
                    BloomInlineLineRow(
                        title = "Preview redacted diagnostics",
                        subtitle = "Inspect and copy status without credentials or visited domains",
                        leading = { HorizonIconInfo(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = { showDiagnosticPreview = true },
                        horizontalPadding = 16.dp
                    )
                }

                DiagnosticsSubScreen(
                    cfg = cfg,
                    isRunning = isConnected,
                    liveCarriers = liveCarriers,
                    diagState = diagState,
                    palette = DiagPalette(
                        accent = bc.btn,
                        accentBright = if (bc.isNight) bc.btn else bc.connectedDot,
                        card = bc.tile,
                        recessed = bc.base,
                        border = bc.line,
                        textPrimary = bc.fg,
                        textSecondary = bc.sub,
                        textDim = bc.sub.copy(alpha = 0.82f),
                        onAccent = bc.btnText,
                        amber = bc.warningAccent,
                        rose = bc.errorAccent
                    ),
                    onRunSpeedTest = { showSpeedDataConfirm = true },
                    onCancelSpeedTest = onCancelSpeedTest,
                    onRunSecurityCheck = onRunSecurityCheck,
                    onRunBenchmark = onRunBenchmark,
                    onSelectTransport = { suggested -> pendingSuggestedTransport = suggested }
                )
            }
        }
    }

    if (showSpeedDataConfirm) {
        AlertDialog(
            onDismissRequest = { showSpeedDataConfirm = false },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = { Text("Run speed test?", fontFamily = BloomFrauncesFontFamily, fontSize = 22.sp) },
            text = {
                Text("This downloads and uploads sample payloads (typically 20–50 MB) through your active connection. You can cancel anytime.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        showSpeedDataConfirm = false
                        onRunSpeedTest()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = bc.btn, contentColor = bc.btnText)
                ) {
                    Text("Start test", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showSpeedDataConfirm = false }) {
                    Text("Cancel", color = bc.sub)
                }
            }
        )
    }

    val suggestedTr = pendingSuggestedTransport
    if (suggestedTr != null) {
        AlertDialog(
            onDismissRequest = { pendingSuggestedTransport = null },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = {
                Text(
                    "Switch to ${humanTransportName(suggestedTr)}?",
                    fontFamily = BloomFrauncesFontFamily,
                    fontSize = 22.sp
                )
            },
            text = {
                Text("Benchmark results do not change your settings automatically. Confirm to save ${humanTransportName(suggestedTr)} and reconnect.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingSuggestedTransport = null
                        onSelectTransport(suggestedTr)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = bc.btn, contentColor = bc.btnText)
                ) {
                    Text("Apply & reconnect", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingSuggestedTransport = null }) {
                    Text("Cancel", color = bc.sub)
                }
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
                TextButton(onClick = { showDiagnosticPreview = false }) {
                    Text("Close", color = bc.sub)
                }
            }
        )
    }
}
