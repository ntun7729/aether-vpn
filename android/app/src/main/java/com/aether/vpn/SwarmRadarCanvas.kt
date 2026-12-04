package com.aether.vpn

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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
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
import kotlin.math.cos
import kotlin.math.sin

// ---------------------------------------------------------------------------
// PHANTOM v5 SWARM RADAR HERO (3rd Hero Mode — Live Multi-Carrier Constellation)
// ---------------------------------------------------------------------------

@Composable
fun SwarmRadarHero(
    running: Boolean,
    connecting: Boolean,
    protocolVersion: Int,
    pqLabel: String,
    carriers: List<HomeCarrierPulse>,
    plannedCarriers: Int,
    throughputMbps: Double,
    accent: Color,
    accentBright: Color,
    reducedMotion: Boolean,
    onTapToggle: () -> Unit,
    modifier: Modifier = Modifier
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var isResumed by remember { mutableStateOf(true) }
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, ev ->
            when (ev) {
                Lifecycle.Event.ON_RESUME -> isResumed = true
                Lifecycle.Event.ON_PAUSE -> isResumed = false
                else -> {}
            }
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    val animateActive = !reducedMotion && isResumed
    val inf = rememberInfiniteTransition(label = "swarmRadar")
    val sweepDeg by inf.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (running) 3400 else 7200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "radarSweep"
    )
    val packetPhase by inf.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = (1500 - (throughputMbps * 28.0).toInt()).coerceIn(450, 1500),
                easing = LinearEasing
            ),
            repeatMode = RepeatMode.Restart
        ),
        label = "pktFlow"
    )

    val displaySlots = remember(carriers, plannedCarriers, running) {
        if (running && carriers.isNotEmpty()) {
            carriers.take(6)
        } else {
            val defaults = listOf("H3", "WS", "MEDIA", "XHTTP", "H2", "GRPC")
            val cnt = plannedCarriers.coerceIn(1, 6)
            List(cnt) { idx ->
                HomeCarrierPulse(
                    id = idx.toLong() + 1L,
                    transport = defaults[idx % defaults.size],
                    rttMs = 0L,
                    jitterMs = 0L,
                    queueLen = 0,
                    degraded = false,
                    txBytes = 0L,
                    rxBytes = 0L,
                    role = if (cnt >= 4 && idx < 2) "DL" else if (cnt >= 4 && idx == 2) "UL" else "BOTH"
                )
            }
        }
    }

    val primaryGlow = when {
        running -> accentBright
        connecting -> Color(0xFFFBBF24)
        else -> Color(0xFF71717A)
    }

    Box(
        modifier = modifier
            .size(244.dp)
            .clip(CircleShape)
            .clickable { onTapToggle() },
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val cx = size.width / 2f
            val cy = size.height / 2f
            val maxR = size.minDimension * 0.47f

            // Ambient radial backdrop
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        primaryGlow.copy(alpha = if (running) 0.16f else 0.08f),
                        Color(0xFF0A0A0E).copy(alpha = 0.65f),
                        Color.Transparent
                    ),
                    center = Offset(cx, cy),
                    radius = maxR * 1.05f
                ),
                radius = maxR
            )

            // Concentric radar rings
            val ringFracs = listOf(0.38f, 0.66f, 0.94f)
            ringFracs.forEachIndexed { idx, frac ->
                drawCircle(
                    color = primaryGlow.copy(alpha = if (idx == 2) 0.24f else 0.14f),
                    radius = maxR * frac,
                    style = Stroke(width = if (idx == 2) 1.2.dp.toPx() else 0.9.dp.toPx())
                )
            }

            // Crosshair reticle lines
            drawLine(
                color = primaryGlow.copy(alpha = 0.10f),
                start = Offset(cx - maxR * 0.92f, cy),
                end = Offset(cx + maxR * 0.92f, cy),
                strokeWidth = 0.8.dp.toPx()
            )
            drawLine(
                color = primaryGlow.copy(alpha = 0.10f),
                start = Offset(cx, cy - maxR * 0.92f),
                end = Offset(cx, cy + maxR * 0.92f),
                strokeWidth = 0.8.dp.toPx()
            )

            // Live sweeping radar wedge
            if (animateActive) {
                drawArc(
                    brush = Brush.sweepGradient(
                        0.0f to Color.Transparent,
                        0.78f to Color.Transparent,
                        0.96f to primaryGlow.copy(alpha = if (running) 0.28f else 0.14f),
                        1.0f to primaryGlow.copy(alpha = if (running) 0.55f else 0.25f),
                        center = Offset(cx, cy)
                    ),
                    startAngle = sweepDeg - 90f,
                    sweepAngle = 78f,
                    useCenter = true,
                    topLeft = Offset(cx - maxR * 0.94f, cy - maxR * 0.94f),
                    size = Size(maxR * 1.88f, maxR * 1.88f)
                )
            }

            // Orbiting carrier spokes, packet pulses, and satellite nodes
            val orbitR = maxR * 0.72f
            val n = displaySlots.size.coerceAtLeast(1)
            displaySlots.forEachIndexed { idx, c ->
                val baseAngle = (-90.0 + (360.0 / n) * idx + if (animateActive && running) sweepDeg * 0.12 else 0.0) * PI / 180.0
                val sx = cx + (cos(baseAngle) * orbitR).toFloat()
                val sy = cy + (sin(baseAngle) * orbitR).toFloat()

                val nodeColor = when {
                    !running -> Color(0xFF71717A)
                    c.degraded -> Color(0xFFFB7185)
                    c.rttMs in 1L..130L -> accentBright
                    c.rttMs in 131L..280L -> Color(0xFFFBBF24)
                    c.rttMs > 280L -> Color(0xFFFB7185)
                    else -> accentBright
                }

                // Spoke line
                drawLine(
                    color = nodeColor.copy(alpha = if (running) 0.42f else 0.18f),
                    start = Offset(cx, cy),
                    end = Offset(sx, sy),
                    strokeWidth = 1.2.dp.toPx(),
                    cap = StrokeCap.Round
                )

                // Animated packet bead along each active carrier spoke
                if (running && animateActive) {
                    val t = (packetPhase + idx * 0.23f) % 1f
                    val px = cx + (sx - cx) * (1f - t)
                    val py = cy + (sy - cy) * (1f - t)
                    drawCircle(
                        color = nodeColor,
                        radius = 3.2.dp.toPx(),
                        center = Offset(px, py)
                    )
                }

                // Satellite halo + core
                drawCircle(
                    color = nodeColor.copy(alpha = if (running) 0.24f else 0.12f),
                    radius = 12.dp.toPx(),
                    center = Offset(sx, sy)
                )
                drawCircle(
                    color = Color(0xFF0C0D12),
                    radius = 7.dp.toPx(),
                    center = Offset(sx, sy)
                )
                drawCircle(
                    color = nodeColor,
                    radius = 7.dp.toPx(),
                    center = Offset(sx, sy),
                    style = Stroke(width = 1.6.dp.toPx())
                )
            }

            // Central PHANTOM Core Reactor
            val coreR = maxR * 0.36f
            drawCircle(
                brush = Brush.verticalGradient(
                    listOf(Color(0xFF151822), Color(0xFF0A0B0F))
                ),
                radius = coreR,
                center = Offset(cx, cy)
            )
            drawCircle(
                brush = Brush.linearGradient(
                    listOf(primaryGlow, primaryGlow.copy(alpha = 0.25f))
                ),
                radius = coreR,
                center = Offset(cx, cy),
                style = Stroke(width = 2.dp.toPx())
            )
        }

        // Crisp center text readout
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = when {
                    connecting -> "LINKING"
                    running && protocolVersion >= 5 -> "PHANTOM v5"
                    running -> "CONNECTED"
                    else -> "TAP TO ARM"
                },
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.9.sp,
                color = primaryGlow
            )
            Text(
                text = if (running) "${displaySlots.size}× SWARM" else pqLabel,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                color = Color(0xFFF4F4F5)
            )
        }
    }
}

@Composable
fun LiveCarrierTelemetryBars(
    carriers: List<HomeCarrierPulse>,
    accentBright: Color,
    recessedColor: Color,
    borderColor: Color,
    modifier: Modifier = Modifier
) {
    if (carriers.isEmpty()) return
    val maxBytes = carriers.maxOfOrNull { it.txBytes + it.rxBytes }?.coerceAtLeast(1L) ?: 1L

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        carriers.take(6).forEach { c ->
            val healthColor = when {
                c.degraded -> Color(0xFFFB7185)
                c.rttMs in 1L..130L -> accentBright
                c.rttMs in 131L..280L -> Color(0xFFFBBF24)
                c.rttMs > 280L -> Color(0xFFFB7185)
                else -> accentBright
            }
            val loadFrac = ((c.txBytes + c.rxBytes).toFloat() / maxBytes.toFloat()).coerceIn(0.08f, 1f)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(recessedColor.copy(alpha = 0.78f))
                    .border(1.dp, borderColor.copy(alpha = 0.7f), RoundedCornerShape(10.dp))
                    .padding(horizontal = 10.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(healthColor)
                )
                Text(
                    text = c.transport.uppercase(Locale.US).ifBlank { "WS" },
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFFF4F4F5),
                    modifier = Modifier.weight(0.24f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                // Load bar
                Box(
                    modifier = Modifier
                        .weight(0.42f)
                        .height(5.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .background(Color(0xFF1E2028))
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(loadFrac)
                            .height(5.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(healthColor)
                    )
                }
                if (c.role.isNotBlank() && c.role != "BOTH") {
                    Text(
                        text = c.role,
                        fontSize = 8.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = accentBright
                    )
                }
                Text(
                    text = if (c.rttMs > 0L) "${c.rttMs}ms" else "--",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = healthColor
                )
            }
        }
    }
}
