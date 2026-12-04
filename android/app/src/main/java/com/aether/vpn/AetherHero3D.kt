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
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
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
    val rxBytes: Long,
    val role: String = "BOTH"
)

private data class Vec3(val x: Float, val y: Float, val z: Float)

private fun latLonToVec3(latDeg: Float, lonDeg: Float): Vec3 {
    val lat = (latDeg * PI / 180.0)
    val lon = (lonDeg * PI / 180.0)
    val cosLat = cos(lat)
    return Vec3(
        x = (cosLat * sin(lon)).toFloat(),
        y = (-sin(lat)).toFloat(),
        z = (cosLat * cos(lon)).toFloat()
    )
}

private fun rotateVec3(v: Vec3, yaw: Float, pitch: Float): Vec3 {
    val cy = cos(yaw)
    val sy = sin(yaw)
    val x1 = v.x * cy + v.z * sy
    val z1 = -v.x * sy + v.z * cy

    val cp = cos(pitch)
    val sp = sin(pitch)
    val y2 = v.y * cp - z1 * sp
    val z2 = v.y * sp + z1 * cp
    return Vec3(x1, y2, z2)
}

private fun slerpUnit(a: Vec3, b: Vec3, t: Float, lift: Float): Vec3 {
    val dot = (a.x * b.x + a.y * b.y + a.z * b.z).coerceIn(-0.999f, 0.999f)
    val omega = acos(dot)
    val sinO = sin(omega)
    val (ux, uy, uz) = if (sinO < 0.001f) {
        Triple(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t)
    } else {
        val s0 = sin((1f - t) * omega) / sinO
        val s1 = sin(t * omega) / sinO
        Triple(a.x * s0 + b.x * s1, a.y * s0 + b.y * s1, a.z * s0 + b.z * s1)
    }
    val len = sqrt(ux * ux + uy * uy + uz * uz).coerceAtLeast(0.0001f)
    val arcBoost = 1f + sin(t * PI.toFloat()) * lift
    return Vec3(ux / len * arcBoost, uy / len * arcBoost, uz / len * arcBoost)
}

private fun inferExitLatLon(endpoint: String): Pair<Float, Float> {
    val low = endpoint.lowercase(Locale.US)
    return when {
        low.contains("us") || low.contains("west") || low.contains("east") || low.contains("lax") || low.contains("nyc") -> 37.7f to -122.4f
        low.contains("jp") || low.contains("tokyo") || low.contains("nrt") -> 35.68f to 139.76f
        low.contains("eu") || low.contains("de") || low.contains("fra") || low.contains("nl") -> 50.11f to 8.68f
        low.contains("uk") || low.contains("gb") || low.contains("lon") -> 51.50f to -0.12f
        low.contains("hk") -> 22.31f to 114.16f
        low.contains("au") || low.contains("syd") -> -33.86f to 151.20f
        else -> 1.35f to 103.82f // Singapore default (Railway SG / SEA edge)
    }
}

// ---------------------------------------------------------------------------
// U1: INTERACTIVE 3D ROTATING HOLOGRAPHIC GLOBE (TOUCH + INERTIA + GEODESIC ARC)
// ---------------------------------------------------------------------------

@Composable
fun HolographicGlobe3D(
    running: Boolean,
    connecting: Boolean,
    endpointLabel: String,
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
            if (ev == Lifecycle.Event.ON_RESUME) isResumed = true
            else if (ev == Lifecycle.Event.ON_PAUSE) isResumed = false
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    // Precompute Fibonacci-sphere holographic lattice points once (zero GC per frame!)
    val spherePoints = remember {
        val count = 165
        val golden = PI * (3.0 - sqrt(5.0))
        List(count) { i ->
            val y = 1f - (i.toFloat() / (count - 1).toFloat()) * 2f
            val r = sqrt((1f - y * y).coerceAtLeast(0f))
            val theta = (golden * i).toFloat()
            Vec3(cos(theta) * r, y, sin(theta) * r)
        }
    }

    val exitCoords = remember(endpointLabel) { inferExitLatLon(endpointLabel) }
    val originVec = remember { latLonToVec3(16.8f, 96.1f) } // SEA client origin
    val exitVec = remember(exitCoords) { latLonToVec3(exitCoords.first, exitCoords.second) }

    var yaw by remember { mutableFloatStateOf(-1.65f) }
    var pitch by remember { mutableFloatStateOf(0.24f) }
    var velYaw by remember { mutableFloatStateOf(0f) }
    var velPitch by remember { mutableFloatStateOf(0f) }
    var dragging by remember { mutableStateOf(false) }
    var packetPhase by remember { mutableFloatStateOf(0f) }
    val latestOnTapToggle by rememberUpdatedState(onTapToggle)
    val latestThroughputMbps by rememberUpdatedState(throughputMbps)

    LaunchedEffect(reducedMotion, isResumed, running, connecting) {
        if (reducedMotion || !isResumed) return@LaunchedEffect
        var lastNs = 0L
        while (true) {
            withFrameNanos { ns ->
                if (lastNs != 0L) {
                    val dt = ((ns - lastNs) / 1_000_000_000f).coerceIn(0f, 0.05f)
                    val curMbps = latestThroughputMbps.toFloat()
                    if (!dragging) {
                        val baseSpin = when {
                            connecting -> 0.58f
                            running -> 0.28f + (curMbps / 180f).coerceIn(0f, 0.35f)
                            else -> 0.14f
                        }
                        yaw += (baseSpin + velYaw) * dt
                        pitch = (pitch + velPitch * dt).coerceIn(-0.85f, 0.85f)
                        velYaw *= 0.92f
                        velPitch *= 0.92f
                    }
                    val pktSpeed = if (running) 0.55f + (curMbps / 120f).coerceIn(0f, 0.85f) else 0.25f
                    packetPhase = (packetPhase + dt * pktSpeed) % 1f
                }
                lastNs = ns
            }
        }
    }

    val activeColor = when {
        connecting -> Color(0xFFF59E0B)
        running -> accent
        else -> Color(0xFF94A3B8)
    }
    val brightColor = when {
        connecting -> Color(0xFFFBBF24)
        running -> accentBright
        else -> Color(0xFFE4E4E7)
    }

    Box(
        modifier = modifier
            .size(236.dp)
            .pointerInput(Unit) {
                detectTapGestures(onTap = { latestOnTapToggle() })
            }
            .pointerInput(Unit) {
                detectDragGestures(
                    onDragStart = { dragging = true },
                    onDragEnd = { dragging = false },
                    onDragCancel = { dragging = false },
                    onDrag = { change, dragAmount ->
                        change.consume()
                        val dyaw = dragAmount.x * 0.0085f
                        val dpitch = -dragAmount.y * 0.0065f
                        yaw += dyaw
                        pitch = (pitch + dpitch).coerceIn(-0.95f, 0.95f)
                        velYaw = (dyaw * 45f).coerceIn(-4f, 4f)
                        velPitch = (dpitch * 45f).coerceIn(-3f, 3f)
                    }
                )
            },
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val cx = size.width / 2f
            val cy = size.height / 2f
            val radius = size.minDimension * 0.42f
            val fov = 3.2f

            fun project(v: Vec3): Triple<Float, Float, Float> {
                val r = rotateVec3(v, yaw, pitch)
                val scale = fov / (fov - r.z)
                return Triple(cx + r.x * radius * scale, cy + r.y * radius * scale, r.z)
            }

            // Soft holographic atmospheric sphere glow
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        activeColor.copy(alpha = if (running || connecting) 0.22f else 0.09f),
                        activeColor.copy(alpha = 0.04f),
                        Color.Transparent
                    ),
                    center = Offset(cx, cy),
                    radius = (radius * 1.24f).coerceAtLeast(1f)
                ),
                radius = radius * 1.24f,
                center = Offset(cx, cy)
            )

            // Outer rim halo
            drawCircle(
                brush = Brush.sweepGradient(
                    colors = listOf(
                        activeColor.copy(alpha = 0.14f),
                        brightColor.copy(alpha = if (running || connecting) 0.55f else 0.24f),
                        activeColor.copy(alpha = 0.12f),
                        brightColor.copy(alpha = if (running || connecting) 0.40f else 0.18f),
                        activeColor.copy(alpha = 0.14f)
                    ),
                    center = Offset(cx, cy)
                ),
                radius = radius * 1.03f,
                center = Offset(cx, cy),
                style = Stroke(width = 1.4.dp.toPx())
            )

            // Subtle latitude wireframe rings (-30, 0, +30)
            for (latDeg in listOf(-30f, 0f, 30f)) {
                val path = Path()
                var started = false
                for (step in 0..36) {
                    val lon = step * 10f
                    val (px, py, pz) = project(latLonToVec3(latDeg, lon))
                    if (pz > -0.15f) {
                        if (!started) {
                            path.moveTo(px, py)
                            started = true
                        } else {
                            path.lineTo(px, py)
                        }
                    } else {
                        started = false
                    }
                }
                drawPath(
                    path = path,
                    color = activeColor.copy(alpha = if (latDeg == 0f) 0.24f else 0.12f),
                    style = Stroke(width = 0.9.dp.toPx())
                )
            }

            // Fibonacci 3D lattice dots (depth-faded front vs back hemisphere)
            for (pt in spherePoints) {
                val (px, py, pz) = project(pt)
                val depth01 = ((pz + 1f) * 0.5f).coerceIn(0f, 1f)
                val alpha = 0.08f + depth01 * depth01 * (if (running) 0.72f else 0.45f)
                val dotR = (0.85f + depth01 * 1.55f).dp.toPx()
                drawCircle(
                    color = if (depth01 > 0.72f) brightColor.copy(alpha = alpha) else activeColor.copy(alpha = alpha),
                    radius = dotR,
                    center = Offset(px, py)
                )
            }

            // Elevated 3D Geodesic Tunnel Arc (Origin -> Exit Node)
            val arcSteps = 28
            val arcPath = Path()
            var arcStarted = false
            for (i in 0..arcSteps) {
                val t = i.toFloat() / arcSteps
                val p3 = slerpUnit(originVec, exitVec, t, lift = 0.26f)
                val (px, py, _) = project(p3)
                if (!arcStarted) {
                    arcPath.moveTo(px, py)
                    arcStarted = true
                } else {
                    arcPath.lineTo(px, py)
                }
            }
            drawPath(
                path = arcPath,
                color = activeColor.copy(alpha = if (running || connecting) 0.35f else 0.18f),
                style = Stroke(width = 3.2.dp.toPx(), cap = StrokeCap.Round)
            )
            drawPath(
                path = arcPath,
                color = brightColor.copy(alpha = if (running || connecting) 0.92f else 0.45f),
                style = Stroke(width = 1.4.dp.toPx(), cap = StrokeCap.Round)
            )

            // Animated photon packets riding the 3D tunnel arc
            if (running || connecting) {
                for (k in 0..2) {
                    val t = (packetPhase + k * 0.33f) % 1f
                    val (px, py, pz) = project(slerpUnit(originVec, exitVec, t, lift = 0.26f))
                    val vis = if (pz > -0.35f) 1f else 0.35f
                    drawCircle(
                        color = brightColor.copy(alpha = 0.34f * vis),
                        radius = 6.5.dp.toPx(),
                        center = Offset(px, py)
                    )
                    drawCircle(
                        color = Color.White.copy(alpha = 0.95f * vis),
                        radius = 2.6.dp.toPx(),
                        center = Offset(px, py)
                    )
                }
            }

            // Origin & Exit pulsing beacons
            val (ox, oy, oz) = project(originVec)
            val (ex, ey, ez) = project(exitVec)
            if (oz > -0.35f) {
                drawCircle(Color(0xFFE4E4E7).copy(alpha = 0.30f), 6.dp.toPx(), Offset(ox, oy))
                drawCircle(Color.White, 2.5.dp.toPx(), Offset(ox, oy))
            }
            if (ez > -0.35f) {
                val pulseR = if (reducedMotion) 8.dp.toPx() else (6f + packetPhase * 8f).dp.toPx()
                drawCircle(brightColor.copy(alpha = (1f - packetPhase) * 0.5f), pulseR, Offset(ex, ey), style = Stroke(1.4.dp.toPx()))
                drawCircle(brightColor, 3.6.dp.toPx(), Offset(ex, ey))
            }
        }

        // Bottom caption overlay inside globe stage
        Column(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = 6.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(Color.Black.copy(alpha = 0.56f))
                .border(1.dp, activeColor.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
                .padding(horizontal = 10.dp, vertical = 3.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = when {
                    connecting -> "ESTABLISHING ROUTE · TAP TO CANCEL"
                    running -> "DRAG TO SPIN · TAP TO DISCONNECT"
                    else -> "DRAG TO SPIN · TAP TO CONNECT"
                },
                fontSize = 8.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.7.sp,
                color = brightColor
            )
        }
    }
}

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
    var isResumed by remember { mutableStateOf(true) }
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, ev ->
            if (ev == Lifecycle.Event.ON_RESUME) isResumed = true
            else if (ev == Lifecycle.Event.ON_PAUSE) isResumed = false
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    var phase by remember { mutableFloatStateOf(0f) }
    val latestOrbitalMbps by rememberUpdatedState(throughputMbps)
    LaunchedEffect(reducedMotion, isResumed, running, connecting) {
        if (reducedMotion || !isResumed) return@LaunchedEffect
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
                    phase += dt * mult
                }
                lastNs = ns
            }
        }
    }

    val ringTotal = max(1, min(6, if (carriers.isNotEmpty()) carriers.size else carrierCount.coerceIn(1, 6)))
    Canvas(modifier = modifier.fillMaxSize()) {
        val cx = size.width / 2f
        val cy = size.height / 2f
        val baseRx = size.minDimension * 0.485f
        val baseRy = size.minDimension * 0.235f

        for (i in 0 until ringTotal) {
            val cInfo = carriers.getOrNull(i)
            val isDegraded = cInfo?.degraded == true || (cInfo != null && cInfo.rttMs > 260L)
            val ringCol = when {
                connecting -> Color(0xFFF59E0B)
                !running -> accent.copy(alpha = 0.22f)
                isDegraded -> Color(0xFFF59E0B)
                else -> if (i % 2 == 0) accentBright else accent
            }

            // Spread 3D tilt angles evenly across 180 degrees like an atomic gyroscope
            val tiltAngle = (i.toFloat() / ringTotal.toFloat()) * PI.toFloat() + 0.32f
            val cosT = cos(tiltAngle)
            val sinT = sin(tiltAngle)
            val rx = baseRx * (0.94f + (i % 3) * 0.03f)
            val ry = baseRy * (0.85f + (i % 2) * 0.26f)

            val orbitPath = Path()
            val segs = 48
            for (s in 0..segs) {
                val a = (s.toFloat() / segs) * 2f * PI.toFloat()
                val ex = cos(a) * rx
                val ey = sin(a) * ry
                val px = cx + ex * cosT - ey * sinT
                val py = cy + ex * sinT + ey * cosT
                if (s == 0) orbitPath.moveTo(px, py) else orbitPath.lineTo(px, py)
            }
            drawPath(
                path = orbitPath,
                color = ringCol.copy(alpha = if (running || connecting) 0.22f else 0.10f),
                style = Stroke(width = 1.dp.toPx())
            )

            // Orbiting live carrier photon dot
            if (running || connecting) {
                val speedFactor = if (cInfo != null && cInfo.rttMs > 0) (140f / cInfo.rttMs.coerceIn(25L, 250L)).coerceIn(0.6f, 2.1f) else 1f
                val theta = phase * (1.25f + i * 0.18f) * speedFactor + i * 1.3f
                val ex = cos(theta) * rx
                val ey = sin(theta) * ry
                val px = cx + ex * cosT - ey * sinT
                val py = cy + ex * sinT + ey * cosT
                val zDepth = (sin(theta) + 1f) * 0.5f // 0=back, 1=front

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
    tilt: GyroTilt,
    reducedMotion: Boolean
) {
    val flowPhase = if (!reducedMotion && running) {
        val inf = rememberInfiniteTransition(label = "pipeFlow")
        val p by inf.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(1900, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "pipeP"
        )
        p
    } else 0f

    LiquidGlassCard(
        cardColor = cardColor,
        borderColor = borderColor,
        accentBright = accentBright,
        highlightAccent = running,
        tilt = tilt,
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
                letterSpacing = 1.sp,
                color = textDim
            )
            Text(
                text = if (running) "VERIFIED v4" else "STANDBY",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = if (running) accentBright else textDim
            )
        }

        // Animated light-packet bus between 4 security hops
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

                // Base conduit line
                drawLine(
                    color = if (running) accent.copy(alpha = 0.32f) else borderColor.copy(alpha = 0.8f),
                    start = Offset(left, y),
                    end = Offset(right, y),
                    strokeWidth = 2.dp.toPx(),
                    cap = StrokeCap.Round
                )

                // Streaming encrypted packet pulses
                if (running && !reducedMotion) {
                    for (k in 0..2) {
                        val t = (flowPhase + k * 0.333f) % 1f
                        val x = left + span * t
                        drawCircle(accentBright.copy(alpha = 0.32f), 5.5.dp.toPx(), Offset(x, y))
                        drawCircle(Color.White.copy(alpha = 0.95f), 2.2.dp.toPx(), Offset(x, y))
                    }
                }

                // 4 hop nodes along the pipeline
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
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            PipelineHopLabel("STEALTH", stealthTag, running && (echActive || recordSplit || wireMask), accentBright, textPrimary, textDim)
            PipelineHopLabel("CRYPTO", "$pqLabel · $cipherShort", running, accentBright, textPrimary, textDim)
            PipelineHopLabel("MUX", "${activeCarriers.coerceAtLeast(1)}× POOL", running, accentBright, textPrimary, textDim)
            PipelineHopLabel("EXIT", exitLabel.take(10), running, accentBright, textPrimary, textDim)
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
    textDim: Color
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = title,
            fontSize = 7.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.6.sp,
            color = textDim
        )
        Text(
            text = value,
            fontSize = 8.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            color = if (active) accentBright else textPrimary.copy(alpha = 0.72f),
            maxLines = 1,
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
    val count = if (carriers.isNotEmpty()) carriers.size else fallbackCount.coerceIn(1, 8)
    val pulse = if (!reducedMotion && running) {
        val inf = rememberInfiniteTransition(label = "eqPulse")
        val p by inf.animateFloat(
            initialValue = 0f,
            targetValue = (2.0 * PI).toFloat(),
            animationSpec = infiniteRepeatable(tween(2400, easing = LinearEasing), RepeatMode.Restart),
            label = "eqP"
        )
        p
    } else 0f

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
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = "MULTI-PATH CARRIERS",
                fontSize = 8.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.8.sp,
                color = textDim
            )
            val avgRtt = carriers.map { it.rttMs }.filter { it > 0 }.let { if (it.isEmpty()) 0L else it.average().toLong() }
            Text(
                text = if (running) {
                    if (avgRtt > 0) "$count active · avg ${avgRtt}ms" else "$count active · healthy"
                } else {
                    "$count configured · tap telemetry"
                },
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (running) textPrimary else textDim
            )
        }

        // Animated per-carrier equalizer bars
        Row(
            horizontalArrangement = Arrangement.spacedBy(5.dp),
            verticalAlignment = Alignment.Bottom,
            modifier = Modifier.height(26.dp)
        ) {
            val maxBytes = carriers.maxOfOrNull { it.rxBytes + it.txBytes }?.coerceAtLeast(1L) ?: 1L
            for (i in 0 until count.coerceAtMost(8)) {
                val c = carriers.getOrNull(i)
                val degraded = c?.degraded == true || (c != null && c.rttMs > 260L)
                val barCol = when {
                    !running -> borderColor
                    degraded -> Color(0xFFF59E0B)
                    else -> if (i % 2 == 0) accentBright else accent
                }
                val baseRatio = if (!running) {
                    0.28f
                } else if (c != null) {
                    val trafficRatio = ((c.rxBytes + c.txBytes).toFloat() / maxBytes.toFloat()).coerceIn(0.28f, 1f)
                    val wave = if (reducedMotion) 0f else (sin(pulse + i * 0.9f) * 0.14f)
                    (trafficRatio + wave).coerceIn(0.24f, 1f)
                } else {
                    (0.55f + sin(pulse + i * 0.85f) * 0.25f).coerceIn(0.25f, 0.95f)
                }
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Bottom
                ) {
                    Box(
                        modifier = Modifier
                            .width(8.dp)
                            .height((22f * baseRatio).dp)
                            .clip(RoundedCornerShape(topStart = 4.dp, topEnd = 4.dp, bottomStart = 2.dp, bottomEnd = 2.dp))
                            .background(barCol)
                    )
                }
            }
        }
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
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    textPrimary: Color,
    textDim: Color,
    tilt: GyroTilt,
    reducedMotion: Boolean
) {
    val peakDown = remember(downHistory) { downHistory.maxOrNull() ?: 0f }
    val peakUp = remember(upHistory) { upHistory.maxOrNull() ?: 0f }
    var scrubIdx by remember { mutableIntStateOf(-1) }

    val displayDown = if (scrubIdx in downHistory.indices) downHistory[scrubIdx].toDouble() else liveDownMbps
    val displayUp = if (scrubIdx in upHistory.indices) upHistory[scrubIdx].toDouble() else liveUpMbps

    LiquidGlassCard(
        cardColor = cardColor,
        borderColor = borderColor,
        accentBright = accentBright,
        highlightAccent = running,
        tilt = tilt,
        reducedMotion = reducedMotion,
        cornerRadius = 20.dp,
        contentPadding = 14.dp
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = if (scrubIdx >= 0) "INSPECTING SAMPLE #${scrubIdx + 1}" else "LIVE DUAL-STREAM TELEMETRY",
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.9.sp,
                    color = if (scrubIdx >= 0) accentBright else textDim
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(accentBright))
                        OdometerText(
                            text = String.format(Locale.US, "↓ %.1f", displayDown),
                            color = textPrimary,
                            fontSize = 13.5.sp,
                            reducedMotion = reducedMotion || scrubIdx >= 0
                        )
                        Text("Mbps", fontSize = 9.5.sp, color = textDim, fontFamily = FontFamily.Monospace)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFF93C5FD)))
                        OdometerText(
                            text = String.format(Locale.US, "↑ %.1f", displayUp),
                            color = textPrimary.copy(alpha = 0.88f),
                            fontSize = 13.5.sp,
                            reducedMotion = reducedMotion || scrubIdx >= 0
                        )
                        Text("Mbps", fontSize = 9.5.sp, color = textDim, fontFamily = FontFamily.Monospace)
                    }
                }
            }

            // Peak callout pill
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
                    text = String.format(Locale.US, "%.1f Mbps", max(peakDown, peakUp)),
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = if (running) accentBright else textDim
                )
            }
        }

        // Scrubbable Dual-Stream Cubic-Bezier Spline Canvas
        val chartShape = RoundedCornerShape(14.dp)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(104.dp)
                .clip(chartShape)
                .background(recessedColor.copy(alpha = 0.72f))
                .border(1.dp, borderColor.copy(alpha = 0.65f), chartShape)
                .pointerInput(downHistory.size) {
                    detectHorizontalDragGestures(
                        onDragStart = { offset ->
                            if (downHistory.isNotEmpty() && size.width > 0) {
                                val frac = (offset.x / size.width.toFloat()).coerceIn(0f, 1f)
                                scrubIdx = (frac * (downHistory.size - 1)).roundToInt()
                            }
                        },
                        onDragEnd = { scrubIdx = -1 },
                        onDragCancel = { scrubIdx = -1 },
                        onHorizontalDrag = { change, _ ->
                            change.consume()
                            if (downHistory.isNotEmpty() && size.width > 0) {
                                val frac = (change.position.x / size.width.toFloat()).coerceIn(0f, 1f)
                                scrubIdx = (frac * (downHistory.size - 1)).roundToInt()
                            }
                        }
                    )
                }
                .pointerInput(downHistory.size) {
                    detectTapGestures(
                        onPress = { offset ->
                            if (downHistory.isNotEmpty() && size.width > 0) {
                                val frac = (offset.x / size.width.toFloat()).coerceIn(0f, 1f)
                                scrubIdx = (frac * (downHistory.size - 1)).roundToInt()
                            }
                            tryAwaitRelease()
                            scrubIdx = -1
                        }
                    )
                }
        ) {
            Canvas(modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp, vertical = 10.dp)) {
                val w = size.width
                val h = size.height
                val maxVal = max(1.0f, max(peakDown, peakUp) * 1.18f)

                // Subtle horizontal reference gridlines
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

                fun buildSpline(values: List<Float>): Pair<Path, Path> {
                    val line = Path()
                    val fill = Path()
                    if (values.size < 2) return line to fill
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
                    return line to fill
                }

                // Upload secondary spline
                val (upLine, upFill) = buildSpline(upHistory)
                val upCol = Color(0xFF93C5FD)
                drawPath(
                    path = upFill,
                    brush = Brush.verticalGradient(listOf(upCol.copy(alpha = 0.16f), Color.Transparent))
                )
                drawPath(
                    path = upLine,
                    color = upCol.copy(alpha = if (running) 0.78f else 0.35f),
                    style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )

                // Download primary spline
                val (downLine, downFill) = buildSpline(downHistory)
                drawPath(
                    path = downFill,
                    brush = Brush.verticalGradient(listOf(accent.copy(alpha = if (running) 0.34f else 0.12f), Color.Transparent))
                )
                drawPath(
                    path = downLine,
                    color = if (running) accentBright else textDim.copy(alpha = 0.5f),
                    style = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )

                // Peak marker dot on Download curve
                if (downHistory.size >= 2 && peakDown > 0.05f) {
                    val peakIdx = downHistory.indexOfFirst { it == peakDown }
                    if (peakIdx >= 0) {
                        val px = peakIdx * (w / (downHistory.size - 1).toFloat())
                        val py = h - (peakDown / maxVal).coerceIn(0f, 1f) * h
                        drawCircle(accentBright.copy(alpha = 0.30f), 6.5.dp.toPx(), Offset(px, py))
                        drawCircle(Color.White, 2.5.dp.toPx(), Offset(px, py))
                    }
                }

                // Touch-drag scrubbing crosshair
                if (scrubIdx in downHistory.indices && downHistory.size >= 2) {
                    val sx = scrubIdx * (w / (downHistory.size - 1).toFloat())
                    val syDown = h - (downHistory[scrubIdx] / maxVal).coerceIn(0f, 1f) * h
                    drawLine(
                        color = accentBright.copy(alpha = 0.75f),
                        start = Offset(sx, 0f),
                        end = Offset(sx, h),
                        strokeWidth = 1.2.dp.toPx()
                    )
                    drawCircle(accentBright.copy(alpha = 0.35f), 8.dp.toPx(), Offset(sx, syDown))
                    drawCircle(Color.White, 3.2.dp.toPx(), Offset(sx, syDown))
                    if (scrubIdx in upHistory.indices) {
                        val syUp = h - (upHistory[scrubIdx] / maxVal).coerceIn(0f, 1f) * h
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
