package com.aether.vpn

import android.content.Context
import android.graphics.RuntimeShader
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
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
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ShaderBrush
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin

// ---------------------------------------------------------------------------
// U2: GYROSCOPE / GRAVITY 3D PARALLAX SENSOR HOOK (LIFECYCLE-PAUSED)
// ---------------------------------------------------------------------------

data class GyroTilt(val x: Float = 0f, val y: Float = 0f)

@Composable
fun rememberGyroParallax(enabled: Boolean): State<GyroTilt> {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val tiltState = remember { mutableStateOf(GyroTilt()) }

    DisposableEffect(enabled, lifecycleOwner) {
        if (!enabled) {
            tiltState.value = GyroTilt(0f, 0f)
            return@DisposableEffect onDispose {}
        }
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        val sensor = sm?.getDefaultSensor(Sensor.TYPE_GRAVITY)
            ?: sm?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        if (sm == null || sensor == null) {
            return@DisposableEffect onDispose {}
        }

        var smoothX = 0f
        var smoothY = 0f
        var emittedX = 0f
        var emittedY = 0f
        var registered = false

        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                val gx = (event.values.getOrNull(0) ?: 0f) / 9.81f
                val gy = ((event.values.getOrNull(1) ?: 0f) - 4.5f) / 9.81f
                val targetX = gx.coerceIn(-1f, 1f)
                val targetY = gy.coerceIn(-1f, 1f)
                // Gentle low-pass filter + deadband so a stationary phone triggers ZERO redraws!
                smoothX += (targetX - smoothX) * 0.12f
                smoothY += (targetY - smoothY) * 0.12f
                if (abs(smoothX - emittedX) > 0.006f || abs(smoothY - emittedY) > 0.006f) {
                    emittedX = smoothX
                    emittedY = smoothY
                    tiltState.value = GyroTilt(smoothX, smoothY)
                }
            }

            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
        }

        fun register() {
            if (!registered) {
                sm.registerListener(listener, sensor, SensorManager.SENSOR_DELAY_UI)
                registered = true
            }
        }

        fun unregister() {
            if (registered) {
                sm.unregisterListener(listener)
                registered = false
            }
        }

        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> register()
                Lifecycle.Event.ON_PAUSE -> unregister()
                else -> {}
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            register()
        }

        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            unregister()
        }
    }
    return tiltState
}

fun Modifier.tilt3D(
    tilt: GyroTilt,
    maxDegrees: Float = 5.5f,
    cameraDist: Float = 14f
): Modifier = this.graphicsLayer {
    rotationY = (-tilt.x * maxDegrees).coerceIn(-maxDegrees, maxDegrees)
    rotationX = (tilt.y * maxDegrees).coerceIn(-maxDegrees, maxDegrees)
    cameraDistance = cameraDist * density
}

fun Modifier.tilt3D(
    tiltState: State<GyroTilt>,
    maxDegrees: Float = 5.5f,
    cameraDist: Float = 14f
): Modifier = this.graphicsLayer {
    val tilt = tiltState.value
    rotationY = (-tilt.x * maxDegrees).coerceIn(-maxDegrees, maxDegrees)
    rotationX = (tilt.y * maxDegrees).coerceIn(-maxDegrees, maxDegrees)
    cameraDistance = cameraDist * density
}

// ---------------------------------------------------------------------------
// U4: LIVE GPU AGSL AURORA / PLASMA MESH SHADER (API 33+) + CANVAS FALLBACK
// ---------------------------------------------------------------------------

private const val AETHER_AURORA_AGSL = """
uniform float2 uResolution;
uniform float uTime;
uniform float3 uAccent;
uniform float3 uAccentBright;
uniform float uIntensity;
uniform float uEnergy;
uniform float2 uTilt;

float wave(float2 p, float t) {
    float v = sin(p.x * 2.1 + t * 0.65) * cos(p.y * 1.7 - t * 0.45);
    v += 0.55 * sin((p.x + p.y) * 2.9 - t * 0.85);
    v += 0.35 * cos(length(p * 1.9) - t * 1.05);
    return v * 0.5 + 0.5;
}

half4 main(float2 fragCoord) {
    float2 uv = fragCoord / max(uResolution, float2(1.0, 1.0));
    float2 centered = (uv - float2(0.5, 0.28)) * float2(1.35, 1.0) + uTilt * 0.08;
    float t = uTime * (0.45 + uEnergy * 0.55);

    float w1 = wave(centered * 1.6, t);
    float w2 = wave(centered * 2.5 + float2(w1 * 0.6, -w1 * 0.4), t * 1.25);

    float radial = exp(-dot(centered, centered) * 2.15);
    float ribbon = smoothstep(0.28, 0.88, w1 * 0.55 + w2 * 0.45) * radial;

    float3 col = mix(uAccent, uAccentBright, clamp(w2, 0.0, 1.0));
    float alpha = clamp(ribbon * uIntensity * 0.42, 0.0, 0.44);
    return half4(col * alpha, alpha);
}
"""

@Composable
fun AetherAuroraBackdrop(
    running: Boolean,
    connecting: Boolean,
    accent: Color,
    accentBright: Color,
    throughputMbps: Double,
    tiltState: State<GyroTilt>,
    reducedMotion: Boolean,
    isHomeTab: Boolean,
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

    val safeMbps = if (throughputMbps.isFinite() && throughputMbps >= 0.0) throughputMbps else 0.0
    val targetColor = when {
        connecting -> Color(0xFFF59E0B)
        running -> accent
        else -> accent.copy(alpha = 0.65f)
    }
    val targetBright = when {
        connecting -> Color(0xFFFBBF24)
        running -> accentBright
        else -> Color(0xFF94A3B8)
    }
    val animAccentState = animateColorAsState(targetColor, tween(600), label = "auroraAccent")
    val animBrightState = animateColorAsState(targetBright, tween(600), label = "auroraBright")
    val animIntensityState = animateFloatAsState(
        targetValue = when {
            connecting -> if (isHomeTab) 0.92f else 0.45f
            running -> if (isHomeTab) 0.86f else 0.38f
            else -> if (isHomeTab) 0.34f else 0.16f
        },
        animationSpec = tween(550),
        label = "auroraInt"
    )
    val energyState = animateFloatAsState(
        targetValue = when {
            connecting -> 1.15f
            running -> (0.35f + (safeMbps.toFloat() / 60f).coerceIn(0f, 1.25f))
            else -> 0.15f
        },
        animationSpec = tween(450),
        label = "auroraEnergy"
    )

    val shaderTimeState = remember { mutableFloatStateOf(0f) }
    LaunchedEffect(reducedMotion, isResumed, isHomeTab, running, connecting) {
        // Save battery: pause 60-120Hz AGSL shader clock on Settings tabs or while disconnected!
        if (reducedMotion || !isResumed || !isHomeTab || (!running && !connecting)) return@LaunchedEffect
        var lastNs = 0L
        while (true) {
            withFrameNanos { ns ->
                if (lastNs != 0L) {
                    val dt = ((ns - lastNs) / 1_000_000_000f).coerceIn(0f, 0.05f)
                    shaderTimeState.floatValue = (shaderTimeState.floatValue + dt) % 628.3185f
                }
                lastNs = ns
            }
        }
    }

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !reducedMotion) {
        val runtimeShader = remember {
            try {
                RuntimeShader(AETHER_AURORA_AGSL)
            } catch (_: Throwable) {
                null
            }
        }
        val shaderBrush = remember(runtimeShader) { runtimeShader?.let { ShaderBrush(it) } }
        if (runtimeShader != null && shaderBrush != null) {
            Canvas(modifier = modifier.fillMaxSize()) {
                if (size.isEmpty()) return@Canvas
                val tilt = tiltState.value
                val animAccent = animAccentState.value
                val animBright = animBrightState.value
                runtimeShader.setFloatUniform("uResolution", size.width, size.height)
                runtimeShader.setFloatUniform("uTime", shaderTimeState.floatValue)
                runtimeShader.setFloatUniform("uAccent", animAccent.red, animAccent.green, animAccent.blue)
                runtimeShader.setFloatUniform("uAccentBright", animBright.red, animBright.green, animBright.blue)
                runtimeShader.setFloatUniform("uIntensity", animIntensityState.value)
                runtimeShader.setFloatUniform("uEnergy", energyState.value)
                runtimeShader.setFloatUniform("uTilt", tilt.x, tilt.y)
                drawRect(brush = shaderBrush)
            }
            return
        }
    }

    // Graceful Canvas Aurora fallback (API < 33 or Reduced Motion)
    Canvas(modifier = modifier.fillMaxSize()) {
        if (size.isEmpty()) return@Canvas
        val tilt = tiltState.value
        val shaderTime = shaderTimeState.floatValue
        val animAccent = animAccentState.value
        val animBright = animBrightState.value
        val animIntensity = animIntensityState.value
        val driftX = if (reducedMotion) 0f else sin(shaderTime * 0.55f) * size.width * 0.12f + tilt.x * size.width * 0.06f
        val driftY = if (reducedMotion) 0f else cos(shaderTime * 0.42f) * size.height * 0.05f + tilt.y * size.height * 0.04f
        val c1 = Offset(size.width * 0.5f + driftX, size.height * 0.24f + driftY)
        val c2 = Offset(size.width * 0.25f - driftX * 0.7f, size.height * 0.36f - driftY)
        drawRect(
            brush = Brush.radialGradient(
                colors = listOf(animAccent.copy(alpha = 0.24f * animIntensity), Color.Transparent),
                center = c1,
                radius = (size.width * 0.95f).coerceAtLeast(1f)
            )
        )
        drawRect(
            brush = Brush.radialGradient(
                colors = listOf(animBright.copy(alpha = 0.14f * animIntensity), Color.Transparent),
                center = c2,
                radius = (size.width * 0.75f).coerceAtLeast(1f)
            )
        )
    }
}

// ---------------------------------------------------------------------------
// U5: FROSTED LIQUID-GLASS CARD WITH SPECULAR EDGE SHIMMER (DRAW-PHASE ONLY!)
// ---------------------------------------------------------------------------

@Composable
fun LiquidGlassCard(
    modifier: Modifier = Modifier,
    cardColor: Color,
    borderColor: Color,
    accentBright: Color,
    highlightAccent: Boolean = false,
    tiltState: State<GyroTilt>? = null,
    reducedMotion: Boolean = false,
    cornerRadius: Dp = 20.dp,
    contentPadding: Dp = 14.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(cornerRadius)
    val shimmerState: State<Float>? = if (!reducedMotion && highlightAccent) {
        val inf = rememberInfiniteTransition(label = "glassShimmer")
        inf.animateFloat(
            initialValue = -0.35f,
            targetValue = 1.35f,
            animationSpec = infiniteRepeatable(
                animation = tween(4200, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "shimmerP"
        )
    } else {
        null
    }

    val topGlow = if (highlightAccent) accentBright.copy(alpha = 0.52f) else Color.White.copy(alpha = 0.14f)

    Column(
        modifier = modifier
            .fillMaxWidth()
            .shadow(
                elevation = if (highlightAccent) 14.dp else 6.dp,
                shape = shape,
                ambientColor = if (highlightAccent) accentBright.copy(alpha = 0.22f) else Color.Black.copy(alpha = 0.45f),
                spotColor = if (highlightAccent) accentBright.copy(alpha = 0.28f) else Color.Black.copy(alpha = 0.55f)
            )
            .clip(shape)
            .background(
                Brush.verticalGradient(
                    listOf(
                        cardColor.copy(alpha = 0.86f),
                        cardColor.copy(alpha = 0.76f)
                    )
                )
            )
            // Read shimmerState & tiltState strictly in draw phase (ZERO 60-120Hz content recompositions!)
            .drawWithContent {
                drawContent()
                val w = size.width.coerceAtLeast(1f)
                val h = size.height.coerceAtLeast(1f)
                val phase = shimmerState?.value ?: (0.5f + (tiltState?.value?.x ?: 0f) * 0.35f)
                val borderBrush = Brush.linearGradient(
                    colors = listOf(
                        borderColor.copy(alpha = 0.70f),
                        topGlow,
                        borderColor.copy(alpha = 0.55f)
                    ),
                    start = Offset(w * (phase - 0.35f), 0f),
                    end = Offset(w * (phase + 0.35f), h)
                )
                val cr = cornerRadius.toPx()
                drawRoundRect(
                    brush = borderBrush,
                    cornerRadius = CornerRadius(cr, cr),
                    style = Stroke(width = 1.dp.toPx())
                )
            }
            .padding(contentPadding),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content
    )
}

// ---------------------------------------------------------------------------
// U7: ODOMETER ROLLING DIGIT DISPLAY (RIGHT-ALIGNED STABLE KEYS)
// ---------------------------------------------------------------------------

@Composable
fun OdometerText(
    text: String,
    color: Color,
    fontSize: TextUnit,
    fontWeight: FontWeight = FontWeight.Bold,
    fontFamily: FontFamily = FontFamily.Monospace,
    reducedMotion: Boolean = false,
    modifier: Modifier = Modifier
) {
    if (reducedMotion) {
        Text(
            text = text,
            color = color,
            fontSize = fontSize,
            fontWeight = fontWeight,
            fontFamily = fontFamily,
            maxLines = 1,
            modifier = modifier
        )
        return
    }
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically
    ) {
        val n = text.length
        text.forEachIndexed { idx, ch ->
            if (!ch.isDigit()) {
                Text(
                    text = ch.toString(),
                    color = color,
                    fontSize = fontSize,
                    fontWeight = fontWeight,
                    fontFamily = fontFamily,
                    maxLines = 1
                )
            } else {
                // Key from the right edge so 9.9 -> 10.0 keeps decimal & ones slots aligned cleanly!
                key(n - idx) {
                    AnimatedContent(
                        targetState = ch,
                        transitionSpec = {
                            val dir = if (targetState >= initialState) 1 else -1
                            (slideInVertically(tween(200, easing = FastOutSlowInEasing)) { h -> dir * h / 2 } +
                                fadeIn(tween(150))) togetherWith
                                (slideOutVertically(tween(200, easing = FastOutSlowInEasing)) { h -> -dir * h / 2 } +
                                    fadeOut(tween(130))) using SizeTransform(clip = false)
                        },
                        label = "odo_${n - idx}"
                    ) { c ->
                        Text(
                            text = c.toString(),
                            color = color,
                            fontSize = fontSize,
                            fontWeight = fontWeight,
                            fontFamily = fontFamily,
                            maxLines = 1
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// U8: CONNECT SHOCKWAVE, PARTICLE BURST & QUANTUM HAPTIC RAMP
// ---------------------------------------------------------------------------

fun triggerQuantumHaptic(context: Context, connected: Boolean) {
    try {
        val vib = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            (context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        } ?: return

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val effect = if (connected) {
                VibrationEffect.createWaveform(
                    longArrayOf(0, 14, 34, 24, 28, 42),
                    intArrayOf(0, 80, 0, 145, 0, 220),
                    -1
                )
            } else {
                VibrationEffect.createOneShot(20, 110)
            }
            vib.vibrate(effect)
        }
    } catch (_: Throwable) {
    }
}

@Composable
fun ConnectShockwaveOverlay(
    triggerKey: Int,
    accent: Color,
    accentBright: Color,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier
) {
    // Initialize lastSeenKey = triggerKey so returning to Home tab while already connected NEVER replays shockwave!
    var lastSeenKey by remember { mutableIntStateOf(triggerKey) }
    val progress = remember { Animatable(1f) }
    LaunchedEffect(triggerKey, reducedMotion) {
        if (reducedMotion || triggerKey <= 0 || triggerKey == lastSeenKey) {
            lastSeenKey = triggerKey
            return@LaunchedEffect
        }
        lastSeenKey = triggerKey
        progress.snapTo(0f)
        progress.animateTo(
            targetValue = 1f,
            animationSpec = tween(durationMillis = 820, easing = FastOutSlowInEasing)
        )
    }

    if (reducedMotion) return
    val p = progress.value
    if (p >= 0.999f) return

    Canvas(modifier = modifier.fillMaxSize()) {
        val center = Offset(size.width / 2f, size.height / 2f)
        val maxR = size.minDimension * 0.62f

        // Primary shockwave ring
        val r1 = maxR * (0.28f + 0.72f * p)
        drawCircle(
            color = accentBright.copy(alpha = (1f - p) * 0.72f),
            radius = r1,
            center = center,
            style = Stroke(width = (5.5f * (1f - p) + 1f).dp.toPx())
        )
        // Secondary trailing harmonic ring
        val p2 = ((p - 0.14f) / 0.86f).coerceIn(0f, 1f)
        if (p2 > 0f) {
            drawCircle(
                color = accent.copy(alpha = (1f - p2) * 0.42f),
                radius = maxR * (0.24f + 0.76f * p2),
                center = center,
                style = Stroke(width = (3f * (1f - p2) + 0.8f).dp.toPx())
            )
        }
        // 20 radial photon sparks bursting outward
        val sparkCount = 20
        for (i in 0 until sparkCount) {
            val angle = (i.toDouble() / sparkCount) * 2.0 * PI + (i % 3) * 0.08
            val speed = 0.78f + (i % 4) * 0.12f
            val dist = maxR * (0.30f + 0.68f * p * speed)
            val sparkPos = Offset(
                x = center.x + (cos(angle) * dist).toFloat(),
                y = center.y + (sin(angle) * dist).toFloat()
            )
            val sparkAlpha = ((1f - p) * 0.92f).coerceIn(0f, 1f)
            val sparkRadius = (2.6f * (1f - p * 0.6f)).dp.toPx()
            drawCircle(
                color = if (i % 2 == 0) accentBright.copy(alpha = sparkAlpha) else accent.copy(alpha = sparkAlpha),
                radius = sparkRadius,
                center = sparkPos
            )
        }
    }
}

// ---------------------------------------------------------------------------
// U14: FLOATING LIQUID-GLASS PILL NAVIGATION DOCK
// ---------------------------------------------------------------------------

@Composable
fun AetherFloatingDock(
    selectedTab: Int,
    running: Boolean,
    connecting: Boolean,
    cardColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    textDim: Color,
    onSelectTab: (Int) -> Unit,
    homeIcon: @Composable (Color) -> Unit,
    shieldIcon: @Composable (Color) -> Unit,
    menuIcon: @Composable (Color) -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 20.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        val dockShape = RoundedCornerShape(28.dp)
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(60.dp)
                .shadow(
                    elevation = 18.dp,
                    shape = dockShape,
                    ambientColor = Color.Black.copy(alpha = 0.7f),
                    spotColor = accent.copy(alpha = if (running) 0.25f else 0.10f)
                )
                .clip(dockShape)
                .background(
                    Brush.verticalGradient(
                        listOf(
                            cardColor.copy(alpha = 0.94f),
                            cardColor.copy(alpha = 0.86f)
                        )
                    )
                )
                .border(
                    width = 1.dp,
                    brush = Brush.verticalGradient(
                        listOf(
                            Color.White.copy(alpha = 0.16f),
                            borderColor.copy(alpha = 0.8f)
                        )
                    ),
                    shape = dockShape
                )
                .padding(5.dp)
        ) {
            val slotW = maxWidth / 3f
            val clampedTab = selectedTab.coerceIn(0, 2)
            val pillOffset by animateDpAsState(
                targetValue = slotW * clampedTab,
                animationSpec = spring(
                    dampingRatio = Spring.DampingRatioNoBouncy,
                    stiffness = Spring.StiffnessMediumLow
                ),
                label = "dockCapsule"
            )

            // Morphing sliding glowing active capsule
            Box(
                modifier = Modifier
                    .offset(x = pillOffset)
                    .width(slotW)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(23.dp))
                    .background(
                        Brush.horizontalGradient(
                            listOf(
                                accent.copy(alpha = 0.24f),
                                accentBright.copy(alpha = 0.16f)
                            )
                        )
                    )
                    .border(
                        width = 1.dp,
                        color = accentBright.copy(alpha = 0.42f),
                        shape = RoundedCornerShape(23.dp)
                    )
            )

            Row(modifier = Modifier.fillMaxSize()) {
                val items = listOf(0 to "Home", 1 to "Shield", 2 to "Settings")
                items.forEach { (idx, label) ->
                    val sel = clampedTab == idx
                    val iconScale by animateFloatAsState(
                        targetValue = if (sel) 1.06f else 0.94f,
                        animationSpec = spring(
                            dampingRatio = Spring.DampingRatioMediumBouncy,
                            stiffness = Spring.StiffnessMedium
                        ),
                        label = "dockScale_$idx"
                    )
                    val contentColor by animateColorAsState(
                        targetValue = if (sel) accentBright else textDim,
                        animationSpec = tween(220),
                        label = "dockCol_$idx"
                    )
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(23.dp))
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null
                            ) { onSelectTab(idx) }
                            .padding(horizontal = 4.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier.graphicsLayer {
                                scaleX = iconScale
                                scaleY = iconScale
                            }
                        ) {
                            when (idx) {
                                0 -> homeIcon(contentColor)
                                1 -> shieldIcon(contentColor)
                                else -> menuIcon(contentColor)
                            }
                        }
                        Spacer(Modifier.width(5.dp))
                        Text(
                            text = label,
                            fontSize = 11.5.sp,
                            fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                            color = contentColor,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (idx == 0 && (running || connecting)) {
                            Spacer(Modifier.width(4.dp))
                            val dotColor = if (running) accentBright else Color(0xFFF59E0B)
                            Box(
                                modifier = Modifier
                                    .size(5.5.dp)
                                    .clip(CircleShape)
                                    .background(dotColor)
                                    .drawBehind {
                                        drawCircle(
                                            color = dotColor.copy(alpha = 0.38f),
                                            radius = size.minDimension * 1.15f
                                        )
                                    }
                            )
                        }
                    }
                }
            }
        }
    }
}
