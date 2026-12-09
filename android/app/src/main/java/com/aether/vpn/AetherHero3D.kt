package com.aether.vpn

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.util.Locale
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.acos
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.sqrt

// Lightweight carrier health snapshot parsed from GetStatsJSON() for Home U3 + U11
data class HomeCarrierPulse(
    val id: Long,
    val transport: String,
    val rttMs: Long,
    val jitterMs: Long,
    val queueLen: Int,
    val degraded: Boolean,
    val txBytes: Long,
    val rxBytes: Long
)


// ---------------------------------------------------------------------------
// U3: 3D MULTI-PATH CARRIER ORBITAL RINGS AROUND HERO DIAL
// ---------------------------------------------------------------------------

@Composable
fun CarrierOrbitalRingsOverlay(
    running: Boolean,
    connecting: Boolean,
    carrierCount: Int,
    carriers: List<HomeCarrierPulse>,
    throughputMbps: Double,
    accent: Color,
    accentBright: Color,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var isResumed by remember(lifecycleOwner) {
        mutableStateOf(lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED))
    }
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, ev ->
            if (ev == Lifecycle.Event.ON_RESUME) isResumed = true
            else if (ev == Lifecycle.Event.ON_PAUSE) isResumed = false
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    val phaseState = remember { mutableFloatStateOf(0f) }
    val safeMbps = if (throughputMbps.isFinite() && throughputMbps >= 0.0) throughputMbps else 0.0
    val latestOrbitalMbps by rememberUpdatedState(safeMbps)
    LaunchedEffect(reducedMotion, isResumed, running, connecting) {
        // Save battery: halt 60-120Hz VSync frame loop when disconnected (orbit dots are hidden when idle)
        if (reducedMotion || !isResumed || (!running && !connecting)) return@LaunchedEffect
        var lastNs = 0L
        while (true) {
            withFrameNanos { ns ->
                if (lastNs != 0L) {
                    val dt = ((ns - lastNs) / 1_000_000_000f).coerceIn(0f, 0.05f)
                    val mult = when {
                        connecting -> 1.85f
                        running -> 0.85f + (latestOrbitalMbps.toFloat() / 65f).coerceIn(0f, 1.8f)
                        else -> 0.22f
                    }
                    phaseState.floatValue = (phaseState.floatValue + dt * mult) % 628.3185f
                }
                lastNs = ns
            }
        }
    }

    val ringTotal = max(1, min(6, if (carriers.isNotEmpty()) carriers.size else carrierCount.coerceIn(1, 6)))
    val latestCarriers by rememberUpdatedState(carriers)
    val latestRunning by rememberUpdatedState(running)
    val latestConnecting by rememberUpdatedState(connecting)

    // Cache static orbital ellipse Paths inside drawWithCache (ZERO per-frame Path allocations!)
    Box(
        modifier = modifier
            .fillMaxSize()
            .drawWithCache {
                val cx = size.width / 2f
                val cy = size.height / 2f
                val baseRx = size.minDimension * 0.485f
                val baseRy = size.minDimension * 0.235f
                val segs = 48

                class OrbitGeom(val path: Path, val rx: Float, val ry: Float, val cosT: Float, val sinT: Float)
                val geoms = List(ringTotal) { i ->
                    val tiltAngle = (i.toFloat() / ringTotal.toFloat()) * PI.toFloat() + 0.32f
                    val cosT = cos(tiltAngle)
                    val sinT = sin(tiltAngle)
                    val rx = baseRx * (0.94f + (i % 3) * 0.03f)
                    val ry = baseRy * (0.85f + (i % 2) * 0.26f)
                    val p = Path()
                    for (s in 0..segs) {
                        val a = (s.toFloat() / segs) * 2f * PI.toFloat()
                        val ex = cos(a) * rx
                        val ey = sin(a) * ry
                        val px = cx + ex * cosT - ey * sinT
                        val py = cy + ex * sinT + ey * cosT
                        if (s == 0) p.moveTo(px, py) else p.lineTo(px, py)
                    }
                    OrbitGeom(p, rx, ry, cosT, sinT)
                }

                onDrawBehind {
                    val isRun = latestRunning
                    val isConn = latestConnecting
                    val cList = latestCarriers
                    val phase = phaseState.floatValue
                    for (i in 0 until ringTotal) {
                        val g = geoms[i]
                        val cInfo = cList.getOrNull(i)
                        val isDegraded = cInfo?.degraded == true || (cInfo != null && cInfo.rttMs > 260L)
                        val ringCol = when {
                            isConn -> Color(0xFFF59E0B)
                            !isRun -> accent.copy(alpha = 0.22f)
                            isDegraded -> Color(0xFFF59E0B)
                            else -> if (i % 2 == 0) accentBright else accent
                        }
                        drawPath(
                            path = g.path,
                            color = ringCol.copy(alpha = if (isRun || isConn) 0.22f else 0.10f),
                            style = Stroke(width = 1.dp.toPx())
                        )
                        if (isRun || isConn) {
                            val speedFactor = if (cInfo != null && cInfo.rttMs > 0) (140f / cInfo.rttMs.coerceIn(25L, 250L)).coerceIn(0.6f, 2.1f) else 1f
                            val theta = phase * (1.25f + i * 0.18f) * speedFactor + i * 1.3f
                            val ex = cos(theta) * g.rx
                            val ey = sin(theta) * g.ry
                            val px = cx + ex * g.cosT - ey * g.sinT
                            val py = cy + ex * g.sinT + ey * g.cosT
                            val zDepth = (sin(theta) + 1f) * 0.5f

                            drawCircle(
                                color = ringCol.copy(alpha = 0.20f + zDepth * 0.30f),
                                radius = (3.8f + zDepth * 2.4f).dp.toPx(),
                                center = Offset(px, py)
                            )
                            drawCircle(
                                color = Color.White.copy(alpha = 0.65f + zDepth * 0.35f),
                                radius = (1.6f + zDepth * 1.1f).dp.toPx(),
                                center = Offset(px, py)
                            )
                        }
                    }
                }
            }
    )
}

// ---------------------------------------------------------------------------
// U6: QUANTUM SHIELD & ENCRYPTION FLOW PIPELINE VISUALIZER
// ---------------------------------------------------------------------------

@Composable
fun QuantumPipelineCard(
    running: Boolean,
    pqLabel: String,
    echActive: Boolean,
    recordSplit: Boolean,
    wireMask: Boolean,
    cipherShort: String,
    activeCarriers: Int,
    exitLabel: String,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    textPrimary: Color,
    textDim: Color,
    tiltState: State<GyroTilt>,
    reducedMotion: Boolean,
    protocolVersion: Int = 5
) {
    val flowPhaseState: State<Float>? = if (!reducedMotion && running) {
        val inf = rememberInfiniteTransition(label = "pipeFlow")
        inf.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(1900, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "pipeP"
        )
    } else null

    LiquidGlassCard(
        cardColor = cardColor,
        borderColor = borderColor,
        accentBright = accentBright,
        highlightAccent = running,
        tiltState = tiltState,
        reducedMotion = reducedMotion,
        cornerRadius = 18.dp,
        contentPadding = 12.dp
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "QUANTUM ENCRYPTION PIPELINE",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.8.sp,
                color = textDim,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = if (running) "VERIFIED v${protocolVersion.coerceAtLeast(1)}" else "STANDBY",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = if (running) accentBright else textDim,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(start = 8.dp)
            )
        }

        // Animated light-packet bus between 4 security hops (draw-phase only!)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(22.dp),
            contentAlignment = Alignment.Center
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val y = size.height / 2f
                val left = 18.dp.toPx()
                val right = size.width - 18.dp.toPx()
                val span = (right - left).coerceAtLeast(1f)

                drawLine(
                    color = if (running) accent.copy(alpha = 0.32f) else borderColor.copy(alpha = 0.8f),
                    start = Offset(left, y),
                    end = Offset(right, y),
                    strokeWidth = 2.dp.toPx(),
                    cap = StrokeCap.Round
                )

                val fp = flowPhaseState?.value ?: 0f
                if (running && !reducedMotion) {
                    for (k in 0..2) {
                        val t = (fp + k * 0.333f) % 1f
                        val x = left + span * t
                        drawCircle(accentBright.copy(alpha = 0.32f), 5.5.dp.toPx(), Offset(x, y))
                        drawCircle(Color.White.copy(alpha = 0.95f), 2.2.dp.toPx(), Offset(x, y))
                    }
                }

                for (nodeIdx in 0..3) {
                    val nx = left + span * (nodeIdx / 3f)
                    val active = running || nodeIdx == 0
                    drawCircle(
                        color = if (active) accent.copy(alpha = 0.25f) else recessedColor,
                        radius = 7.dp.toPx(),
                        center = Offset(nx, y)
                    )
                    drawCircle(
                        color = if (active) accentBright else textDim.copy(alpha = 0.55f),
                        radius = 3.2.dp.toPx(),
                        center = Offset(nx, y)
                    )
                }
            }
        }

        val stealthTag = when {
            echActive -> "ECH TLS1.3"
            recordSplit -> "SNI SPLIT"
            wireMask -> "WIRE MASK"
            else -> "uTLS 1.3"
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            PipelineHopLabel("STEALTH", stealthTag, running && (echActive || recordSplit || wireMask), accentBright, textPrimary, textDim, Modifier.weight(1f))
            PipelineHopLabel("CRYPTO", pqLabel, running, accentBright, textPrimary, textDim, Modifier.weight(1f))
            val muxText = if (running) "${activeCarriers.coerceAtLeast(0)}× POOL" else "${activeCarriers.coerceAtLeast(1)}× POOL"
            PipelineHopLabel("MUX", muxText, running, accentBright, textPrimary, textDim, Modifier.weight(1f))
            PipelineHopLabel("EXIT", exitLabel.take(10), running, accentBright, textPrimary, textDim, Modifier.weight(1f))
        }
    }
}

@Composable
private fun PipelineHopLabel(
    title: String,
    value: String,
    active: Boolean,
    accentBright: Color,
    textPrimary: Color,
    textDim: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = title,
            fontSize = 7.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.5.sp,
            color = textDim,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = value,
            fontSize = 8.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            color = if (active) accentBright else textPrimary.copy(alpha = 0.72f),
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

// ---------------------------------------------------------------------------
// U11: REAL-TIME PER-CARRIER LIVE HEALTH EQUALIZER STRIP ON HOME
// ---------------------------------------------------------------------------

@Composable
fun CarrierHealthStrip(
    running: Boolean,
    carriers: List<HomeCarrierPulse>,
    fallbackCount: Int,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    textPrimary: Color,
    textDim: Color,
    reducedMotion: Boolean,
    onClickOpenDiag: () -> Unit
) {
    val count = if (carriers.isNotEmpty()) carriers.size else fallbackCount.coerceIn(if (running) 0 else 1, 8)
    val pulseState: State<Float>? = if (!reducedMotion && running && count > 0) {
        val inf = rememberInfiniteTransition(label = "eqPulse")
        inf.animateFloat(
            initialValue = 0f,
            targetValue = (2.0 * PI).toFloat(),
            animationSpec = infiniteRepeatable(tween(2400, easing = LinearEasing), RepeatMode.Restart),
            label = "eqP"
        )
    } else null

    val shape = RoundedCornerShape(16.dp)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(cardColor.copy(alpha = 0.80f))
            .border(1.dp, borderColor.copy(alpha = 0.85f), shape)
            .clickable { onClickOpenDiag() }
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = "MULTI-PATH CARRIERS",
                fontSize = 8.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.8.sp,
                color = textDim,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
            val avgRtt = carriers.map { it.rttMs }.filter { it > 0 }.let { if (it.isEmpty()) 0L else it.average().toLong() }
            Text(
                text = if (running) {
                    when {
                        count == 0 -> "0 active · recovering..."
                        avgRtt > 0 -> "$count active · avg ${avgRtt}ms"
                        else -> "$count active · healthy"
                    }
                } else {
                    "$count configured · tap telemetry"
                },
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (running) textPrimary else textDim,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }

        // Animated per-carrier equalizer bars (draw-phase only -> zero 120Hz recompositions!)
        val barCount = count.coerceIn(1, 8)
        val maxBytes = carriers.maxOfOrNull { it.rxBytes + it.txBytes }?.coerceAtLeast(1L) ?: 1L
        Canvas(
            modifier = Modifier
                .width((barCount * 13 - 5).coerceAtLeast(8).dp)
                .height(26.dp)
        ) {
            val pulse = pulseState?.value ?: 0f
            val barW = 8.dp.toPx()
            val gap = 5.dp.toPx()
            val maxH = 22.dp.toPx()
            val radius = 3.dp.toPx()
            for (i in 0 until barCount) {
                val c = carriers.getOrNull(i)
                val degraded = c?.degraded == true || (c != null && c.rttMs > 260L)
                val barCol = when {
                    !running || count == 0 -> borderColor
                    degraded -> Color(0xFFF59E0B)
                    else -> if (i % 2 == 0) accentBright else accent
                }
                val baseRatio = if (!running || count == 0) {
                    0.28f
                } else if (c != null) {
                    val trafficRatio = ((c.rxBytes + c.txBytes).toFloat() / maxBytes.toFloat()).coerceIn(0.28f, 1f)
                    val wave = if (reducedMotion) 0f else (sin(pulse + i * 0.9f) * 0.14f)
                    (trafficRatio + wave).coerceIn(0.24f, 1f)
                } else {
                    (0.55f + sin(pulse + i * 0.85f) * 0.25f).coerceIn(0.25f, 0.95f)
                }
                val bh = maxH * baseRatio
                drawRoundRect(
                    color = barCol,
                    topLeft = Offset(i * (barW + gap), size.height - bh),
                    size = Size(barW, bh),
                    cornerRadius = CornerRadius(radius, radius)
                )
            }
        }
    }
}

private fun formatLiveRatePair(mbps: Double): Pair<String, String> {
    val safe = if (mbps.isFinite() && mbps > 0.0) mbps else 0.0
    return when {
        safe >= 100.0 -> String.format(Locale.US, "%.0f", safe) to "Mbps"
        safe >= 1.0 -> String.format(Locale.US, "%.1f", safe) to "Mbps"
        safe >= 0.001 -> String.format(Locale.US, "%.0f", safe * 1000.0) to "Kbps"
        else -> "0" to "Kbps"
    }
}

// ---------------------------------------------------------------------------
// U10: INTERACTIVE DUAL-STREAM AREA GRAPH WITH TOUCH SCRUBBING & PEAK MARKERS
// ---------------------------------------------------------------------------

@Composable
fun InteractiveThroughputChart(
    running: Boolean,
    downHistory: List<Float>,
    upHistory: List<Float>,
    liveDownMbps: Double,
    liveUpMbps: Double,
    sessionPeakMbps: Double = 0.0,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    textPrimary: Color,
    textDim: Color,
    tiltState: State<GyroTilt>,
    reducedMotion: Boolean
) {
    val safeDown = remember(downHistory) { downHistory.map { if (it.isFinite() && it >= 0f) it else 0f } }
    val safeUp = remember(upHistory) { upHistory.map { if (it.isFinite() && it >= 0f) it else 0f } }
    val peakDown = remember(safeDown) { safeDown.maxOrNull() ?: 0f }
    val peakUp = remember(safeUp) { safeUp.maxOrNull() ?: 0f }
    val safeSessionPeak = if (sessionPeakMbps.isFinite() && sessionPeakMbps > 0.0) sessionPeakMbps else 0.0
    val displayPeakMbps = max(safeSessionPeak, max(peakDown, peakUp).toDouble())

    var scrubIdx by remember { mutableIntStateOf(-1) }
    LaunchedEffect(running) {
        if (!running) scrubIdx = -1
    }

    val displayDown = if (scrubIdx in safeDown.indices) safeDown[scrubIdx].toDouble() else liveDownMbps
    val displayUp = if (scrubIdx in safeUp.indices) safeUp[scrubIdx].toDouble() else liveUpMbps
    val (downNum, downUnit) = formatLiveRatePair(displayDown)
    val (upNum, upUnit) = formatLiveRatePair(displayUp)
    val (peakNum, peakUnit) = formatLiveRatePair(displayPeakMbps)

    // Reusable Skia Path buffers (zero per-frame native Path allocation!)
    val upLinePath = remember { Path() }
    val upFillPath = remember { Path() }
    val downLinePath = remember { Path() }
    val downFillPath = remember { Path() }

    LiquidGlassCard(
        cardColor = cardColor,
        borderColor = borderColor,
        accentBright = accentBright,
        highlightAccent = running,
        tiltState = tiltState,
        reducedMotion = reducedMotion,
        cornerRadius = 20.dp,
        contentPadding = 14.dp
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1f).padding(end = 8.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = if (scrubIdx >= 0) "INSPECTING SAMPLE #${scrubIdx + 1}" else "LIVE DUAL-STREAM TELEMETRY",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.9.sp,
                    color = if (scrubIdx >= 0) accentBright else textDim,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(accentBright))
                        OdometerText(
                            text = "↓ $downNum",
                            color = textPrimary,
                            fontSize = 13.5.sp,
                            reducedMotion = reducedMotion || scrubIdx >= 0
                        )
                        Text(downUnit, fontSize = 9.5.sp, color = textDim, fontFamily = FontFamily.Monospace, maxLines = 1)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFF93C5FD)))
                        OdometerText(
                            text = "↑ $upNum",
                            color = textPrimary.copy(alpha = 0.88f),
                            fontSize = 13.5.sp,
                            reducedMotion = reducedMotion || scrubIdx >= 0
                        )
                        Text(upUnit, fontSize = 9.5.sp, color = textDim, fontFamily = FontFamily.Monospace, maxLines = 1)
                    }
                }
            }

            // Session Peak callout pill
            Column(
                horizontalAlignment = Alignment.End,
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(recessedColor.copy(alpha = 0.85f))
                    .border(1.dp, borderColor, RoundedCornerShape(10.dp))
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(
                    text = "PEAK",
                    fontSize = 7.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = textDim
                )
                Text(
                    text = "$peakNum $peakUnit",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (running) accentBright else textDim,
                    maxLines = 1
                )
            }
        }

        // Scrubbable Dual-Stream Cubic-Bezier Spline Canvas (unified press+drag gesture aligned with Canvas bounds!)
        val chartShape = RoundedCornerShape(14.dp)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(104.dp)
                .clip(chartShape)
                .background(recessedColor.copy(alpha = 0.72f))
                .border(1.dp, borderColor.copy(alpha = 0.65f), chartShape)
        ) {
            Canvas(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 8.dp, vertical = 10.dp)
                    .pointerInput(safeDown.size) {
                        awaitEachGesture {
                            val down = awaitFirstDown(requireUnconsumed = false)
                            fun updateScrub(x: Float) {
                                if (safeDown.isNotEmpty() && size.width > 0) {
                                    val frac = (x / size.width.toFloat()).coerceIn(0f, 1f)
                                    scrubIdx = (frac * (safeDown.size - 1)).roundToInt()
                                }
                            }
                            updateScrub(down.position.x)
                            while (true) {
                                val event = awaitPointerEvent()
                                val change = event.changes.firstOrNull() ?: break
                                if (!change.pressed) break
                                updateScrub(change.position.x)
                                change.consume()
                            }
                            scrubIdx = -1
                        }
                    }
            ) {
                val w = size.width
                val h = size.height
                if (w <= 1f || h <= 1f) return@Canvas
                val maxVal = max(0.15f, max(peakDown, peakUp) * 1.18f)

                for (g in 1..3) {
                    val gy = h * (g / 4f)
                    drawLine(
                        color = borderColor.copy(alpha = 0.45f),
                        start = Offset(0f, gy),
                        end = Offset(w, gy),
                        strokeWidth = 0.8.dp.toPx(),
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f))
                    )
                }

                fun fillSpline(values: List<Float>, line: Path, fill: Path) {
                    line.reset()
                    fill.reset()
                    if (values.size < 2) return
                    val step = w / (values.size - 1).toFloat()
                    var prevX = 0f
                    var prevY = h - (values[0] / maxVal).coerceIn(0f, 1f) * h
                    line.moveTo(prevX, prevY)
                    fill.moveTo(0f, h)
                    fill.lineTo(prevX, prevY)
                    for (i in 1 until values.size) {
                        val x = i * step
                        val y = h - (values[i] / maxVal).coerceIn(0f, 1f) * h
                        val midX = (prevX + x) * 0.5f
                        line.cubicTo(midX, prevY, midX, y, x, y)
                        fill.cubicTo(midX, prevY, midX, y, x, y)
                        prevX = x
                        prevY = y
                    }
                    fill.lineTo(w, h)
                    fill.close()
                }

                fillSpline(safeUp, upLinePath, upFillPath)
                val upCol = Color(0xFF93C5FD)
                drawPath(
                    path = upFillPath,
                    brush = Brush.verticalGradient(listOf(upCol.copy(alpha = 0.16f), Color.Transparent))
                )
                drawPath(
                    path = upLinePath,
                    color = upCol.copy(alpha = if (running) 0.78f else 0.35f),
                    style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )

                fillSpline(safeDown, downLinePath, downFillPath)
                drawPath(
                    path = downFillPath,
                    brush = Brush.verticalGradient(listOf(accent.copy(alpha = if (running) 0.34f else 0.12f), Color.Transparent))
                )
                drawPath(
                    path = downLinePath,
                    color = if (running) accentBright else textDim.copy(alpha = 0.5f),
                    style = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )

                if (safeDown.size >= 2 && peakDown > 0.005f) {
                    val peakIdx = safeDown.indexOfFirst { it == peakDown }
                    if (peakIdx >= 0) {
                        val px = peakIdx * (w / (safeDown.size - 1).toFloat())
                        val py = h - (peakDown / maxVal).coerceIn(0f, 1f) * h
                        drawCircle(accentBright.copy(alpha = 0.30f), 6.5.dp.toPx(), Offset(px, py))
                        drawCircle(Color.White, 2.5.dp.toPx(), Offset(px, py))
                    }
                }

                if (scrubIdx in safeDown.indices && safeDown.size >= 2) {
                    val sx = scrubIdx * (w / (safeDown.size - 1).toFloat())
                    val syDown = h - (safeDown[scrubIdx] / maxVal).coerceIn(0f, 1f) * h
                    drawLine(
                        color = accentBright.copy(alpha = 0.75f),
                        start = Offset(sx, 0f),
                        end = Offset(sx, h),
                        strokeWidth = 1.2.dp.toPx()
                    )
                    drawCircle(accentBright.copy(alpha = 0.35f), 8.dp.toPx(), Offset(sx, syDown))
                    drawCircle(Color.White, 3.2.dp.toPx(), Offset(sx, syDown))
                    if (scrubIdx in safeUp.indices) {
                        val syUp = h - (safeUp[scrubIdx] / maxVal).coerceIn(0f, 1f) * h
                        drawCircle(upCol, 2.8.dp.toPx(), Offset(sx, syUp))
                    }
                }
            }
            Text(
                text = "DRAG GRAPH TO INSPECT",
                fontSize = 7.5.sp,
                fontFamily = FontFamily.Monospace,
                letterSpacing = 0.6.sp,
                color = textDim.copy(alpha = 0.55f),
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            )
        }
    }
}

/**
 * Compact unified Home Telemetry + Carrier Health card engineered for a zero-scroll Home screen.
 * Combines live ↓/↑ odometer rates, scrubbable spline graph, and tappable per-carrier equalizer footer
 * in one sleek frosted card (~164dp total height).
 */
@Composable
fun CompactHomeTelemetryCard(
    running: Boolean,
    downHistory: List<Float>,
    upHistory: List<Float>,
    liveDownMbps: Double,
    liveUpMbps: Double,
    sessionPeakMbps: Double,
    carriers: List<HomeCarrierPulse>,
    fallbackCarrierCount: Int,
    rttMs: Long,
    jitterMs: Long,
    gamingMode: Boolean,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    textPrimary: Color,
    textDim: Color,
    tiltState: State<GyroTilt>,
    reducedMotion: Boolean,
    onClickOpenDiag: () -> Unit
) {
    val safeDown = remember(downHistory) { downHistory.map { if (it.isFinite() && it >= 0f) it else 0f } }
    val safeUp = remember(upHistory) { upHistory.map { if (it.isFinite() && it >= 0f) it else 0f } }
    val peakDown = remember(safeDown) { safeDown.maxOrNull() ?: 0f }
    val peakUp = remember(safeUp) { safeUp.maxOrNull() ?: 0f }
    val safeSessionPeak = if (sessionPeakMbps.isFinite() && sessionPeakMbps > 0.0) sessionPeakMbps else 0.0
    val displayPeakMbps = max(safeSessionPeak, max(peakDown, peakUp).toDouble())

    var scrubIdx by remember { mutableIntStateOf(-1) }
    LaunchedEffect(running) {
        if (!running) scrubIdx = -1
    }

    val displayDown = if (scrubIdx in safeDown.indices) safeDown[scrubIdx].toDouble() else liveDownMbps
    val displayUp = if (scrubIdx in safeUp.indices) safeUp[scrubIdx].toDouble() else liveUpMbps
    val (downNum, downUnit) = formatLiveRatePair(displayDown)
    val (upNum, upUnit) = formatLiveRatePair(displayUp)
    val (peakNum, peakUnit) = formatLiveRatePair(displayPeakMbps)

    val upLinePath = remember { Path() }
    val upFillPath = remember { Path() }
    val downLinePath = remember { Path() }
    val downFillPath = remember { Path() }

    val count = if (carriers.isNotEmpty()) carriers.size else fallbackCarrierCount.coerceIn(if (running) 0 else 1, 8)
    val pulseState: State<Float>? = if (!reducedMotion && running && count > 0) {
        val inf = rememberInfiniteTransition(label = "compactEqPulse")
        inf.animateFloat(
            initialValue = 0f,
            targetValue = (2.0 * PI).toFloat(),
            animationSpec = infiniteRepeatable(tween(2400, easing = LinearEasing), RepeatMode.Restart),
            label = "compactEqP"
        )
    } else null

    LiquidGlassCard(
        cardColor = cardColor,
        borderColor = borderColor,
        accentBright = accentBright,
        highlightAccent = running,
        tiltState = tiltState,
        reducedMotion = reducedMotion,
        cornerRadius = 20.dp,
        contentPadding = 12.dp
    ) {
        // Row 1: Live ↓/↑ speeds + PEAK pill
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f).padding(end = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Box(Modifier.size(6.5.dp).clip(CircleShape).background(accentBright))
                    OdometerText(
                        text = "↓ $downNum",
                        color = textPrimary,
                        fontSize = 13.5.sp,
                        reducedMotion = reducedMotion || scrubIdx >= 0
                    )
                    Text(downUnit, fontSize = 9.5.sp, color = textDim, fontFamily = FontFamily.Monospace, maxLines = 1, softWrap = false)
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Box(Modifier.size(6.5.dp).clip(CircleShape).background(Color(0xFF93C5FD)))
                    OdometerText(
                        text = "↑ $upNum",
                        color = textPrimary.copy(alpha = 0.88f),
                        fontSize = 13.5.sp,
                        reducedMotion = reducedMotion || scrubIdx >= 0
                    )
                    Text(upUnit, fontSize = 9.5.sp, color = textDim, fontFamily = FontFamily.Monospace, maxLines = 1, softWrap = false)
                }
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(recessedColor.copy(alpha = 0.85f))
                    .border(1.dp, borderColor, RoundedCornerShape(8.dp))
                    .padding(horizontal = 7.dp, vertical = 3.dp)
            ) {
                Text(
                    text = if (scrubIdx >= 0) "#${scrubIdx + 1}" else "PEAK",
                    fontSize = 8.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = textDim,
                    maxLines = 1,
                    softWrap = false
                )
                Text(
                    text = "$peakNum $peakUnit",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (running) accentBright else textDim,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }

        // Row 2: Compact 74dp Scrubbable Dual-Stream Spline Graph
        val chartShape = RoundedCornerShape(13.dp)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(74.dp)
                .clip(chartShape)
                .background(recessedColor.copy(alpha = 0.72f))
                .border(1.dp, borderColor.copy(alpha = 0.65f), chartShape)
        ) {
            Canvas(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 8.dp, vertical = 8.dp)
                    .pointerInput(safeDown.size) {
                        awaitEachGesture {
                            val down = awaitFirstDown(requireUnconsumed = false)
                            fun updateScrub(x: Float) {
                                if (safeDown.isNotEmpty() && size.width > 0) {
                                    val frac = (x / size.width.toFloat()).coerceIn(0f, 1f)
                                    scrubIdx = (frac * (safeDown.size - 1)).roundToInt()
                                }
                            }
                            updateScrub(down.position.x)
                            while (true) {
                                val event = awaitPointerEvent()
                                val change = event.changes.firstOrNull() ?: break
                                if (!change.pressed) break
                                updateScrub(change.position.x)
                                change.consume()
                            }
                            scrubIdx = -1
                        }
                    }
            ) {
                val w = size.width
                val h = size.height
                if (w <= 1f || h <= 1f) return@Canvas
                val maxVal = max(0.15f, max(peakDown, peakUp) * 1.18f)

                for (g in 1..2) {
                    val gy = h * (g / 3f)
                    drawLine(
                        color = borderColor.copy(alpha = 0.40f),
                        start = Offset(0f, gy),
                        end = Offset(w, gy),
                        strokeWidth = 0.8.dp.toPx(),
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f))
                    )
                }

                fun fillSpline(values: List<Float>, line: Path, fill: Path) {
                    line.reset()
                    fill.reset()
                    if (values.size < 2) return
                    val step = w / (values.size - 1).toFloat()
                    var prevX = 0f
                    var prevY = h - (values[0] / maxVal).coerceIn(0f, 1f) * h
                    line.moveTo(prevX, prevY)
                    fill.moveTo(0f, h)
                    fill.lineTo(prevX, prevY)
                    for (i in 1 until values.size) {
                        val x = i * step
                        val y = h - (values[i] / maxVal).coerceIn(0f, 1f) * h
                        val midX = (prevX + x) * 0.5f
                        line.cubicTo(midX, prevY, midX, y, x, y)
                        fill.cubicTo(midX, prevY, midX, y, x, y)
                        prevX = x
                        prevY = y
                    }
                    fill.lineTo(w, h)
                    fill.close()
                }

                fillSpline(safeUp, upLinePath, upFillPath)
                val upCol = Color(0xFF93C5FD)
                drawPath(
                    path = upFillPath,
                    brush = Brush.verticalGradient(listOf(upCol.copy(alpha = 0.16f), Color.Transparent))
                )
                drawPath(
                    path = upLinePath,
                    color = upCol.copy(alpha = if (running) 0.78f else 0.35f),
                    style = Stroke(width = 1.5.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )

                fillSpline(safeDown, downLinePath, downFillPath)
                drawPath(
                    path = downFillPath,
                    brush = Brush.verticalGradient(listOf(accent.copy(alpha = if (running) 0.34f else 0.12f), Color.Transparent))
                )
                drawPath(
                    path = downLinePath,
                    color = if (running) accentBright else textDim.copy(alpha = 0.5f),
                    style = Stroke(width = 2.2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )

                if (scrubIdx in safeDown.indices && safeDown.size >= 2) {
                    val sx = scrubIdx * (w / (safeDown.size - 1).toFloat())
                    val syDown = h - (safeDown[scrubIdx] / maxVal).coerceIn(0f, 1f) * h
                    drawLine(
                        color = accentBright.copy(alpha = 0.75f),
                        start = Offset(sx, 0f),
                        end = Offset(sx, h),
                        strokeWidth = 1.2.dp.toPx()
                    )
                    drawCircle(accentBright.copy(alpha = 0.35f), 7.dp.toPx(), Offset(sx, syDown))
                    drawCircle(Color.White, 2.8.dp.toPx(), Offset(sx, syDown))
                }
            }
        }

        // Row 3: Integrated tappable Carrier Health & Diagnostics footer
        val footerShape = RoundedCornerShape(11.dp)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(footerShape)
                .background(recessedColor.copy(alpha = 0.65f))
                .border(1.dp, borderColor.copy(alpha = 0.6f), footerShape)
                .clickable(onClick = onClickOpenDiag)
                .padding(horizontal = 10.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            val avgRtt = carriers.map { it.rttMs }.filter { it > 0 }.let {
                if (it.isNotEmpty()) it.average().toLong() else rttMs
            }
            val statusText = when {
                !running -> "$count lanes ready · Tap for Diagnostics"
                count == 0 -> "Reconnecting carriers..."
                gamingMode && avgRtt > 0 -> "$count lanes · ${avgRtt}ms · Jitter ${jitterMs.coerceAtLeast(0L)}ms"
                avgRtt > 0 -> "$count lanes active · ${avgRtt}ms avg"
                else -> "$count lanes active · healthy"
            }
            Text(
                text = statusText,
                fontSize = 10.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                color = if (running) textPrimary.copy(alpha = 0.90f) else textDim,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f).padding(end = 8.dp)
            )

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val barCount = count.coerceIn(1, 6)
                val maxBytes = carriers.maxOfOrNull { it.rxBytes + it.txBytes }?.coerceAtLeast(1L) ?: 1L
                Canvas(
                    modifier = Modifier
                        .width((barCount * 10 - 4).coerceAtLeast(6).dp)
                        .height(16.dp)
                ) {
                    val pulse = pulseState?.value ?: 0f
                    val barW = 6.dp.toPx()
                    val gap = 4.dp.toPx()
                    val maxH = 14.dp.toPx()
                    val radius = 2.dp.toPx()
                    for (i in 0 until barCount) {
                        val c = carriers.getOrNull(i)
                        val degraded = c?.degraded == true || (c != null && c.rttMs > 260L)
                        val barCol = when {
                            !running || count == 0 -> borderColor
                            degraded -> Color(0xFFF59E0B)
                            else -> if (i % 2 == 0) accentBright else accent
                        }
                        val baseRatio = if (!running || count == 0) {
                            0.32f
                        } else if (c != null) {
                            val trafficRatio = ((c.rxBytes + c.txBytes).toFloat() / maxBytes.toFloat()).coerceIn(0.30f, 1f)
                            val wave = if (reducedMotion) 0f else (sin(pulse + i * 0.9f) * 0.14f)
                            (trafficRatio + wave).coerceIn(0.26f, 1f)
                        } else {
                            (0.55f + sin(pulse + i * 0.85f) * 0.25f).coerceIn(0.28f, 0.95f)
                        }
                        val bh = maxH * baseRatio
                        drawRoundRect(
                            color = barCol,
                            topLeft = Offset(i * (barW + gap), size.height - bh),
                            size = Size(barW, bh),
                            cornerRadius = CornerRadius(radius, radius)
                        )
                    }
                }
                Text(
                    text = "Diag →",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = accentBright,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}
