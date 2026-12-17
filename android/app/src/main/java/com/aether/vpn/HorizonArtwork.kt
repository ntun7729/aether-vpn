package com.aether.vpn

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Spacer
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.dp
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.sin

/**
 * Calm layered horizon landscape with a clean sun disc, two mountain ridges, and subtle
 * luminous contour lines. Responds once to confirmed state changes (320 ms sunrise on
 * confirmed Connected; immediate at zero/reduced motion). Zero continuous animation,
 * particles, or sensor use. Hidden from TalkBack via clearAndSetSemantics.
 */
@Composable
fun HorizonLandscapeCanvas(
    tintColor: Color,
    isDark: Boolean,
    reducedMotion: Boolean,
    phase: ConnectionPhase = ConnectionPhase.DISCONNECTED,
    modifier: Modifier = Modifier
) {
    val resolvedTint by animateColorAsState(
        targetValue = tintColor,
        animationSpec = tween(
            durationMillis = if (reducedMotion) 0 else HorizonMotion.SUNRISE_CONFIRM_MS,
            easing = HorizonMotion.StandardEasing
        ),
        label = "horizonTint"
    )
    val targetSunProgress = when (phase) {
        ConnectionPhase.CONNECTED -> 1.0f
        ConnectionPhase.CONNECTING, ConnectionPhase.RECONNECTING -> 0.52f
        ConnectionPhase.OFFLINE, ConnectionPhase.DISCONNECTING -> 0.30f
        ConnectionPhase.FAILED -> 0.14f
        ConnectionPhase.DISCONNECTED, ConnectionPhase.NO_PROFILE -> 0.16f
    }
    val sunProgress by animateFloatAsState(
        targetValue = targetSunProgress,
        animationSpec = tween(
            durationMillis = if (reducedMotion) 0 else HorizonMotion.SUNRISE_CONFIRM_MS,
            easing = HorizonMotion.StandardEasing
        ),
        label = "horizonSunRise"
    )

    Spacer(
        modifier = modifier
            .clearAndSetSemantics {}
            .drawWithCache {
                val w = size.width
                val h = size.height
                val sx = w / 412f
                val sy = h / 300f
                val strokePx = 0.85.dp.toPx()

                // Far mountain silhouette (layer 1)
                val farRidge = Path().apply {
                    moveTo(0f, h)
                    lineTo(0f, 198f * sy)
                    var x = 0f
                    while (x <= 416f) {
                        val peak = 34f * exp(-((x - 118f) / 76f) * ((x - 118f) / 76f)) +
                            42f * exp(-((x - 306f) / 86f) * ((x - 306f) / 86f))
                        val y = 204f - peak + 6f * sin(x / 52f)
                        lineTo(x * sx, y * sy)
                        x += 6f
                    }
                    lineTo(w, h)
                    close()
                }

                // Near mountain silhouette (layer 2)
                val nearRidge = Path().apply {
                    moveTo(0f, h)
                    lineTo(0f, 224f * sy)
                    var x = 0f
                    while (x <= 416f) {
                        val peak = 36f * exp(-((x - 322f) / 74f) * ((x - 322f) / 74f)) +
                            22f * exp(-((x - 74f) / 64f) * ((x - 74f) / 64f))
                        val y = 230f - peak + 5f * cos(x / 44f)
                        lineTo(x * sx, y * sy)
                        x += 6f
                    }
                    lineTo(w, h)
                    close()
                }

                // Subtle luminous contour lines riding the lower ridge
                val contourPaths = ArrayList<Pair<Path, Float>>(14)
                val maxLineAlpha = if (isDark) 0.40f else 0.28f
                val minLineAlpha = if (isDark) 0.06f else 0.04f
                for (i in 0..13) {
                    val path = Path()
                    var first = true
                    var x = -4f
                    while (x < 420f) {
                        val dx = (x - 314f - 1.6f * i) / 56f
                        val y = 196f + 5.6f * i +
                            15f * sin(x / 58f + 0.09f * i) +
                            7f * cos(x / 34f - 0.07f * i) -
                            26f * exp(-(dx * dx))
                        val px = x * sx
                        val py = y * sy
                        if (first) {
                            path.moveTo(px, py)
                            first = false
                        } else {
                            path.lineTo(px, py)
                        }
                        x += 6f
                    }
                    val fraction = i / 13f
                    val alpha = maxLineAlpha - fraction * (maxLineAlpha - minLineAlpha)
                    contourPaths.add(path to alpha)
                }

                val skyBrush = Brush.verticalGradient(
                    colors = listOf(
                        resolvedTint.copy(alpha = if (isDark) 0.16f else 0.12f),
                        resolvedTint.copy(alpha = if (isDark) 0.05f else 0.04f),
                        Color.Transparent
                    ),
                    startY = 0f,
                    endY = h
                )

                val sunX = 206f * sx
                val sunY = (196f - sunProgress * 56f) * sy
                val sunRadius = minOf(w, h) * 0.095f
                val sunHaloRadius = (sunRadius * 3.8f).coerceAtLeast(1f)
                val sunHalo = Brush.radialGradient(
                    colors = listOf(
                        resolvedTint.copy(alpha = if (isDark) 0.30f else 0.22f),
                        resolvedTint.copy(alpha = if (isDark) 0.08f else 0.05f),
                        Color.Transparent
                    ),
                    center = Offset(sunX, sunY),
                    radius = sunHaloRadius
                )
                val farFill = if (isDark) {
                    Color(0xFF122033).copy(alpha = 0.84f)
                } else {
                    resolvedTint.copy(alpha = 0.13f)
                }
                val nearFill = if (isDark) {
                    Color(0xFF0C1420).copy(alpha = 0.94f)
                } else {
                    Color(0xFFE7EFF5).copy(alpha = 0.90f)
                }
                val strokeStyle = Stroke(width = strokePx, cap = StrokeCap.Round, join = StrokeJoin.Round)

                onDrawBehind {
                    drawRect(brush = skyBrush)
                    drawCircle(brush = sunHalo, radius = sunHaloRadius, center = Offset(sunX, sunY))
                    drawCircle(
                        color = resolvedTint.copy(alpha = if (isDark) 0.85f else 0.72f),
                        radius = sunRadius,
                        center = Offset(sunX, sunY)
                    )
                    drawPath(path = farRidge, color = farFill)
                    drawPath(path = nearRidge, color = nearFill)
                    for ((p, alpha) in contourPaths) {
                        drawPath(
                            path = p,
                            color = resolvedTint.copy(alpha = alpha),
                            style = strokeStyle
                        )
                    }
                }
            }
    )
}

// Crisp 24x24 viewport vector icons matching Aether Horizon design (no external icon library needed)
@Composable
fun HorizonIconHome(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.9f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(3f * sx, 10f * sy)
            lineTo(12f * sx, 3f * sy)
            lineTo(21f * sx, 10f * sy)
            lineTo(21f * sx, 20f * sy)
            lineTo(15f * sx, 20f * sy)
            lineTo(15f * sx, 13f * sy)
            lineTo(9f * sx, 13f * sy)
            lineTo(9f * sx, 20f * sy)
            lineTo(3f * sx, 20f * sy)
            close()
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconRoutes(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.9f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color = color, radius = 3f * sx, center = Offset(6f * sx, 5f * sy), style = stroke)
        drawCircle(color = color, radius = 3f * sx, center = Offset(18f * sx, 19f * sy), style = stroke)
        val p = Path().apply {
            moveTo(6f * sx, 8f * sy)
            lineTo(6f * sx, 16f * sy)
            quadraticTo(6f * sx, 19f * sy, 9f * sx, 19f * sy)
            lineTo(11f * sx, 19f * sy)
            moveTo(18f * sx, 16f * sy)
            lineTo(18f * sx, 8f * sy)
            quadraticTo(18f * sx, 5f * sy, 15f * sx, 5f * sy)
            lineTo(13f * sx, 5f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconActivity(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.9f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(2f * sx, 12f * sy)
            lineTo(7f * sx, 12f * sy)
            lineTo(10f * sx, 3f * sy)
            lineTo(14f * sx, 21f * sy)
            lineTo(17f * sx, 12f * sy)
            lineTo(22f * sx, 12f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconSettings(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.9f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(3f * sx, 7f * sy), Offset(8f * sx, 7f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(12f * sx, 7f * sy), Offset(21f * sx, 7f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawCircle(color, radius = 2f * sx, center = Offset(10f * sx, 7f * sy), style = stroke)
        drawLine(color, Offset(3f * sx, 17f * sy), Offset(13f * sx, 17f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(17f * sx, 17f * sy), Offset(21f * sx, 17f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawCircle(color, radius = 2f * sx, center = Offset(15f * sx, 17f * sy), style = stroke)
    }
}

@Composable
fun HorizonIconPower(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.1f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(12f * sx, 2.5f * sy), Offset(12f * sx, 11.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawArc(
            color = color,
            startAngle = -52f,
            sweepAngle = 284f,
            useCenter = false,
            topLeft = Offset(3.5f * sx, 4.5f * sy),
            size = androidx.compose.ui.geometry.Size(17f * sx, 17f * sy),
            style = stroke
        )
    }
}

@Composable
fun HorizonIconGlobe(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.8f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 9.5f * sx, center = Offset(12f * sx, 12f * sy), style = stroke)
        drawLine(color, Offset(2.5f * sx, 12f * sy), Offset(21.5f * sx, 12f * sy), strokeWidth = stroke.width)
        val meridian = Path().apply {
            moveTo(12f * sx, 2.5f * sy)
            quadraticTo(6.2f * sx, 12f * sy, 12f * sx, 21.5f * sy)
            moveTo(12f * sx, 2.5f * sy)
            quadraticTo(17.8f * sx, 12f * sy, 12f * sx, 21.5f * sy)
        }
        drawPath(meridian, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconChevronRight(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.0f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(9f * sx, 6f * sy)
            lineTo(15f * sx, 12f * sy)
            lineTo(9f * sx, 18f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconCheck(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.2f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(4.5f * sx, 12.5f * sy)
            lineTo(9.5f * sx, 17.5f * sy)
            lineTo(19.5f * sx, 6.5f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonBrandMark(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.0f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(2.5f * sx, 19.5f * sy)
            lineTo(12f * sx, 3f * sy)
            lineTo(21.5f * sx, 19.5f * sy)
            lineTo(12f * sx, 14.5f * sy)
            close()
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconPin(color: Color, filled: Boolean = false, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.9f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val head = Path().apply {
            moveTo(12f * sx, 3.5f * sy)
            lineTo(17f * sx, 8.5f * sy)
            lineTo(15.5f * sx, 13.5f * sy)
            lineTo(8.5f * sx, 13.5f * sy)
            lineTo(7f * sx, 8.5f * sy)
            close()
        }
        if (filled) {
            drawPath(head, color = color)
        } else {
            drawPath(head, color = color, style = stroke)
        }
        drawLine(color, Offset(12f * sx, 13.5f * sy), Offset(12f * sx, 20.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconInfo(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 9.5f * sx, center = Offset(12f * sx, 12f * sy), style = stroke)
        drawCircle(color, radius = 1.2f * sx, center = Offset(12f * sx, 8.2f * sy))
        drawLine(color, Offset(12f * sx, 11.2f * sy), Offset(12f * sx, 16.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconSearch(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.9f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 6.8f * sx, center = Offset(10.5f * sx, 10.5f * sy), style = stroke)
        drawLine(color, Offset(15.6f * sx, 15.6f * sy), Offset(20.5f * sx, 20.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}
