package com.aether.vpn

import androidx.compose.animation.animateColorAsState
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
 * Purely decorative luminous contour horizon drawn once via Compose drawWithCache,
 * cached by canvas size and resolved state tint. Zero continuous animation or per-frame blur.
 * Hidden from TalkBack via clearAndSetSemantics.
 */
@Composable
fun HorizonLandscapeCanvas(
    tintColor: Color,
    isDark: Boolean,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier
) {
    val resolvedTint by animateColorAsState(
        targetValue = tintColor,
        animationSpec = tween(durationMillis = if (reducedMotion) 0 else 180),
        label = "horizonTint"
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

                // 31 contour lines (i = 0..30), sampled every 4 units in 412 x 300 space
                val paths = ArrayList<Pair<Path, Float>>(31)
                val hazeAlpha = if (isDark) 0.23f else 0.14f
                val maxLineAlpha = if (isDark) 0.60f else 0.45f
                val minLineAlpha = if (isDark) 0.09f else 0.07f

                for (i in 0..30) {
                    val path = Path()
                    var first = true
                    var x = -5f
                    while (x < 421f) {
                        val dx = (x - 308f - 1.8f * i) / 53f
                        val y = 172f + 3f * i +
                            22f * sin(x / 55f + 0.08f * i) +
                            11f * cos(x / 32f - 0.075f * i) -
                            35f * exp(-(dx * dx))
                        val px = x * sx
                        val py = y * sy
                        if (first) {
                            path.moveTo(px, py)
                            first = false
                        } else {
                            path.lineTo(px, py)
                        }
                        x += 4f
                    }
                    val fraction = i / 30f
                    val alpha = maxLineAlpha - fraction * (maxLineAlpha - minLineAlpha)
                    paths.add(path to alpha)
                }

                val center = Offset(209f * sx, 150f * sy)
                val radius = maxOf(252f * sx, 148f * sy).coerceAtLeast(1f)
                val hazeBrush = Brush.radialGradient(
                    colors = listOf(resolvedTint.copy(alpha = hazeAlpha), Color.Transparent),
                    center = center,
                    radius = radius
                )
                val strokeStyle = Stroke(width = strokePx, cap = StrokeCap.Round, join = StrokeJoin.Round)

                onDrawBehind {
                    drawRect(brush = hazeBrush)
                    for ((p, alpha) in paths) {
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
