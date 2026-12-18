package com.aether.vpn

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.abs
import kotlin.math.pow

// ---------------------------------------------------------------------------
// 1. QUIET LAKE AT DUSK / DAYLIGHT LAYERED LANDSCAPE CANVAS
// ---------------------------------------------------------------------------

private data class StarSpec(val x: Float, val y: Float, val r: Float, val alpha: Float)
private data class CloudSpec(val path: Path, val alpha: Float)
private data class GlintSpec(val x: Float, val y: Float, val w: Float, val h: Float, val isSun: Boolean, val baseAlpha: Float)

private class SeededLehmer(private var seed: Long = 167L) {
    fun nextFloat(): Float {
        seed = (seed * 16807L) % 2147483647L
        return seed.toFloat() / 2147483647f
    }
}

private enum class SkyMood { WARM, RECOVERING, CALM }

private data class LakePalette(
    val sky: List<Color>,
    val mounts: List<Color>,
    val sunAlpha: Float,
    val glintHighlightScale: Float
)

private fun resolveLakePalette(isDark: Boolean, mood: SkyMood): LakePalette {
    if (!isDark) {
        val daylightSky = listOf(
            Color(0xFFC4DEF4),
            Color(0xFFC4DFF4),
            Color(0xFFFDE3C3),
            Color(0xFFFFEBBA),
            Color(0xFFEFD1A9)
        )
        val daylightMounts = listOf(
            Color(0xFFCBADA9),
            Color(0xFFA48E97),
            Color(0xFF69798D),
            Color(0xFF42586E),
            Color(0xFF344455)
        )
        return when (mood) {
            SkyMood.WARM -> LakePalette(daylightSky, daylightMounts, sunAlpha = 1f, glintHighlightScale = 0.96f)
            SkyMood.RECOVERING -> LakePalette(
                sky = listOf(
                    Color(0xFFC5D8EA),
                    Color(0xFFCBDCEB),
                    Color(0xFFF2DEC6),
                    Color(0xFFF4E2BF),
                    Color(0xFFE4CCAF)
                ),
                mounts = daylightMounts,
                sunAlpha = 0.86f,
                glintHighlightScale = 0.65f
            )
            SkyMood.CALM -> LakePalette(
                sky = listOf(
                    Color(0xFFC0D6EA),
                    Color(0xFFC8DCEE),
                    Color(0xFFEBDDD0),
                    Color(0xFFEDDDC9),
                    Color(0xFFDFCBB6)
                ),
                mounts = daylightMounts,
                sunAlpha = 0.78f,
                glintHighlightScale = 0.44f
            )
        }
    }
    return when (mood) {
        SkyMood.WARM -> LakePalette(
            sky = listOf(
                Color(0xFF131727),
                Color(0xFF2E3459),
                Color(0xFF965F88),
                Color(0xFFFD946C),
                Color(0xFFFFCE8B)
            ),
            mounts = listOf(
                Color(0xFFBD7172),
                Color(0xFF925975),
                Color(0xFF533E67),
                Color(0xFF2A2B4B),
                Color(0xFF141A2D)
            ),
            sunAlpha = 1f,
            glintHighlightScale = 0.96f
        )
        SkyMood.RECOVERING -> LakePalette(
            sky = listOf(
                Color(0xFF141828),
                Color(0xFF2D3354),
                Color(0xFF725A7E),
                Color(0xFFC6837A),
                Color(0xFFE7B698)
            ),
            mounts = listOf(
                Color(0xFFA67281),
                Color(0xFF7D5C7A),
                Color(0xFF4B4268),
                Color(0xFF292C4B),
                Color(0xFF151B2E)
            ),
            sunAlpha = 0.85f,
            glintHighlightScale = 0.62f
        )
        SkyMood.CALM -> LakePalette(
            sky = listOf(
                Color(0xFF111726),
                Color(0xFF283252),
                Color(0xFF56577E),
                Color(0xFF9B829B),
                Color(0xFFEDB3AA)
            ),
            mounts = listOf(
                Color(0xFF977692),
                Color(0xFF6F607F),
                Color(0xFF45456A),
                Color(0xFF292D4C),
                Color(0xFF171C31)
            ),
            sunAlpha = 0.72f,
            glintHighlightScale = 0.44f
        )
    }
}

private fun buildRidgeAndTrees(
    pts: List<Pair<Float, Float>>,
    sx: Float,
    sy: Float,
    mirrorX: Boolean,
    treeHeight: Float,
    rand: SeededLehmer,
    maxW: Float
): Pair<Path, Path> {
    fun tx(x: Float): Float = if (mirrorX) (400f - x) * sx else x * sx
    val ridgePath = Path()
    val treesPath = Path()
    var started = false
    for (j in 0 until pts.lastIndex) {
        val (x1, y1) = pts[j]
        val (x2, y2) = pts[j + 1]
        val span = (x2 - x1).coerceAtLeast(0.5f)
        var k = x1
        while (k < x2) {
            val yy = y1 + (k - x1) / span * (y2 - y1) + (rand.nextFloat() - 0.5f) * 2.8f
            val px = tx(k)
            val py = yy * sy
            if (!started) {
                ridgePath.moveTo(px, py)
                started = true
            } else {
                ridgePath.lineTo(px, py)
            }
            if (treeHeight > 0f) {
                val r = rand.nextFloat()
                val h = treeHeight * (0.07f + r.pow(4) * 0.95f) * (abs(k - 200f) / 200f)
                if (h > 1.2f) {
                    val topY = (yy - h) * sy
                    val baseY = (yy + 1f) * sy
                    // Crisp stylized pine silhouette (left and right tiered branches)
                    treesPath.moveTo(px, topY)
                    for (dir in intArrayOf(1, -1)) {
                        treesPath.moveTo(px, topY)
                        for (tier in 1..4) {
                            val w = dir * h * (0.032f * tier + 0.016f) * (0.68f + 0.36f * rand.nextFloat())
                            val tipX = tx(k + w)
                            val tipY = (yy - h + tier * h * 0.24f) * sy
                            val inX = tx(k + w * 0.45f)
                            val inY = (yy - h + tier * h * 0.21f) * sy
                            treesPath.lineTo(tipX, tipY)
                            treesPath.lineTo(inX, inY)
                        }
                        treesPath.lineTo(px, baseY)
                        treesPath.close()
                    }
                }
            }
            k += 2.2f
        }
    }
    val last = pts.last()
    val first = pts.first()
    ridgePath.lineTo(tx(last.first), last.second * sy)
    ridgePath.lineTo(tx(last.first), maxW.coerceAtLeast(460f * sy))
    ridgePath.lineTo(tx(first.first), maxW.coerceAtLeast(460f * sy))
    ridgePath.close()
    return ridgePath to treesPath
}

/**
 * Quiet lake at dusk / daylight landscape built natively with Compose Canvas and cached
 * deterministic geometry (400 x 460 scene space, independent landscape scaling, circular
 * screen-space sun disc, seamless fade into page background / AMOLED black).
 *
 * Responds once to confirmed state transitions (420 ms sun rise, 220 ms sky shift).
 * Starts settled when resumed into an existing state. Zero continuous animation or per-frame redraw.
 */
@Composable
fun HorizonLakeScene(
    phase: ConnectionPhase,
    isDark: Boolean,
    pageBackground: Color,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier
) {
    val mood = when (phase) {
        ConnectionPhase.CONNECTED, ConnectionPhase.CONNECTING -> SkyMood.WARM
        ConnectionPhase.RECONNECTING, ConnectionPhase.FAILED -> SkyMood.RECOVERING
        ConnectionPhase.DISCONNECTED,
        ConnectionPhase.NO_PROFILE,
        ConnectionPhase.OFFLINE,
        ConnectionPhase.DISCONNECTING -> SkyMood.CALM
    }
    val targetSunY = when (phase) {
        ConnectionPhase.CONNECTED -> 274f
        ConnectionPhase.CONNECTING -> 301f
        ConnectionPhase.RECONNECTING -> 314f
        else -> 346f
    }
    val targetPalette = remember(isDark, mood) { resolveLakePalette(isDark, mood) }

    val skyDur = if (reducedMotion) 0 else HorizonMotion.SKY_TRANSITION_MS
    val sunDur = if (reducedMotion) 0 else HorizonMotion.SUNRISE_CONFIRM_MS

    val sunY by animateFloatAsState(
        targetValue = targetSunY,
        animationSpec = tween(durationMillis = sunDur, easing = HorizonMotion.StandardEasing),
        label = "horizonLakeSunY"
    )
    val sunAlpha by animateFloatAsState(
        targetValue = targetPalette.sunAlpha,
        animationSpec = tween(durationMillis = sunDur, easing = HorizonMotion.StandardEasing),
        label = "horizonLakeSunAlpha"
    )
    val glintScale by animateFloatAsState(
        targetValue = targetPalette.glintHighlightScale,
        animationSpec = tween(durationMillis = sunDur, easing = HorizonMotion.StandardEasing),
        label = "horizonLakeGlintScale"
    )
    val sky0 by animateColorAsState(targetPalette.sky[0], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "sky0")
    val sky1 by animateColorAsState(targetPalette.sky[1], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "sky1")
    val sky2 by animateColorAsState(targetPalette.sky[2], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "sky2")
    val sky3 by animateColorAsState(targetPalette.sky[3], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "sky3")
    val sky4 by animateColorAsState(targetPalette.sky[4], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "sky4")
    val m0 by animateColorAsState(targetPalette.mounts[0], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "m0")
    val m1 by animateColorAsState(targetPalette.mounts[1], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "m1")
    val m2 by animateColorAsState(targetPalette.mounts[2], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "m2")
    val m3 by animateColorAsState(targetPalette.mounts[3], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "m3")
    val m4 by animateColorAsState(targetPalette.mounts[4], tween(skyDur, easing = HorizonMotion.StandardEasing), label = "m4")

    Spacer(
        modifier = modifier
            .clearAndSetSemantics {}
            .drawWithCache {
                val w = size.width
                val h = size.height
                if (w <= 1f || h <= 1f) {
                    return@drawWithCache onDrawBehind {}
                }
                val sx = w / 400f
                val sy = h / 460f
                val rand = SeededLehmer(167L)

                // 1. Stars (dusk only, fixed seed)
                val stars = if (isDark) {
                    List(78) {
                        StarSpec(
                            x = rand.nextFloat() * w,
                            y = rand.nextFloat() * (216f * sy),
                            r = (0.25f + rand.nextFloat() * 0.65f) * sx.coerceIn(0.8f, 1.5f),
                            alpha = 0.12f + rand.nextFloat() * 0.60f
                        )
                    }
                } else {
                    emptyList()
                }

                // 2. Subtle cloud streaks (y 212..303)
                val clouds = List(18) {
                    val cx = (rand.nextFloat() * 440f - 55f) * sx
                    val cy = (212f + rand.nextFloat() * 90f) * sy
                    val cw = (42f + rand.nextFloat() * 58f) * sx
                    val ch = (2.5f + rand.nextFloat() * 2.2f) * sy
                    val p = Path().apply {
                        moveTo(cx, cy)
                        quadraticTo(cx + cw * 0.45f, cy - ch, cx + cw, cy)
                        quadraticTo(cx + cw * 0.55f, cy + ch * 0.35f, cx, cy)
                        close()
                    }
                    CloudSpec(p, alpha = 0.05f + rand.nextFloat() * 0.16f)
                }

                // 3. Three tiny bird silhouettes off-center
                val birdsPath = Path().apply {
                    val birds = listOf(
                        Triple(265f, 218f, 12f),
                        Triple(279f, 210f, 8f),
                        Triple(294f, 217f, 6f)
                    )
                    for ((bx, by, bw) in birds) {
                        moveTo(bx * sx, by * sy)
                        quadraticTo((bx + bw * 0.25f) * sx, (by - 1.4f) * sy, (bx + bw * 0.5f) * sx, (by + 2f) * sy)
                        quadraticTo((bx + bw * 0.72f) * sx, (by - 1.2f) * sy, (bx + bw) * sx, (by - 1f) * sy)
                    }
                }
                val birdStroke = Stroke(width = 1.2f * sx.coerceIn(0.85f, 1.4f), cap = StrokeCap.Round, join = StrokeJoin.Round)

                // 4. Five mountain ridges + pine shore silhouettes (V-shaped valley centered at x=200)
                val (farRidge0, _) = buildRidgeAndTrees(
                    listOf(
                        0f to 252f, 31f to 258f, 54f to 248f, 99f to 280f, 114f to 272f,
                        137f to 287f, 156f to 285f, 181f to 305f, 212f to 309f, 241f to 288f,
                        260f to 290f, 306f to 260f, 316f to 264f, 348f to 247f, 379f to 262f,
                        402f to 246f, 402f to 318f
                    ),
                    sx, sy, mirrorX = false, treeHeight = 0f, rand = rand, maxW = h
                )
                val (farRidge1, _) = buildRidgeAndTrees(
                    listOf(
                        0f to 241f, 23f to 252f, 51f to 268f, 69f to 271f, 113f to 296f,
                        136f to 296f, 169f to 309f, 201f to 314f, 242f to 303f, 273f to 295f,
                        301f to 278f, 323f to 275f, 348f to 265f, 402f to 258f, 402f to 319f
                    ),
                    sx, sy, mirrorX = false, treeHeight = 0f, rand = rand, maxW = h
                )

                // Lake reflection glints (fixed seed, drawn over lake rectangle y=317..460)
                val glints = List(240) { i ->
                    val p = rand.nextFloat()
                    val gw = (2f + rand.nextFloat() * 38f) * sx
                    val isSun = i % 2 == 1
                    val gx = if (isSun) {
                        200f * sx + (rand.nextFloat() - 0.5f) * (36f + p * 64f) * sx - gw / 2f
                    } else {
                        rand.nextFloat() * w
                    }
                    val gy = (317f + p * 84f) * sy
                    val gh = (0.45f + rand.nextFloat() * 0.95f) * sy.coerceAtLeast(0.75f)
                    GlintSpec(gx, gy, gw, gh, isSun = isSun, baseAlpha = (1f - p) * rand.nextFloat())
                }

                // Side forested ridges (layers 2, 3, 4) framing the valley
                val (r2L, t2L) = buildRidgeAndTrees(
                    listOf(0f to 251f, 50f to 278f, 71f to 295f, 127f to 306f, 185f to 321f),
                    sx, sy, mirrorX = false, treeHeight = 5f, rand = rand, maxW = h
                )
                val (r2R, t2R) = buildRidgeAndTrees(
                    listOf(0f to 255f, 26f to 262f, 101f to 304f, 154f to 314f, 172f to 324f),
                    sx, sy, mirrorX = true, treeHeight = 5f, rand = rand, maxW = h
                )
                val (r3L, t3L) = buildRidgeAndTrees(
                    listOf(0f to 282f, 48f to 301f, 61f to 316f, 135f to 330f),
                    sx, sy, mirrorX = false, treeHeight = 19f, rand = rand, maxW = h
                )
                val (r3R, t3R) = buildRidgeAndTrees(
                    listOf(0f to 278f, 47f to 308f, 63f to 319f, 137f to 327f, 159f to 339f),
                    sx, sy, mirrorX = true, treeHeight = 19f, rand = rand, maxW = h
                )
                val (r4aL, t4aL) = buildRidgeAndTrees(
                    listOf(0f to 296f, 28f to 321f, 44f to 323f, 84f to 350f, 145f to 358f),
                    sx, sy, mirrorX = false, treeHeight = 29f, rand = rand, maxW = h
                )
                val (r4aR, t4aR) = buildRidgeAndTrees(
                    listOf(0f to 316f, 33f to 329f, 78f to 348f, 110f to 354f, 123f to 359f),
                    sx, sy, mirrorX = true, treeHeight = 29f, rand = rand, maxW = h
                )
                val (r4bL, t4bL) = buildRidgeAndTrees(
                    listOf(0f to 335f, 32f to 352f, 120f to 386f, 172f to 399f, 244f to 410f),
                    sx, sy, mirrorX = false, treeHeight = 22f, rand = rand, maxW = h
                )
                val (r4bR, t4bR) = buildRidgeAndTrees(
                    listOf(0f to 345f, 76f to 369f, 117f to 385f, 190f to 410f),
                    sx, sy, mirrorX = true, treeHeight = 22f, rand = rand, maxW = h
                )

                val bottomBank = Path().apply {
                    moveTo(0f, 395f * sy)
                    lineTo(175f * sx, 405f * sy)
                    lineTo(210f * sx, 400f * sy)
                    lineTo(w, 388f * sy)
                    lineTo(w, h)
                    lineTo(0f, h)
                    close()
                }

                val fadeTopY = 353f * sy
                val bottomFadeBrush = Brush.verticalGradient(
                    colorStops = arrayOf(
                        0.0f to pageBackground.copy(alpha = 0f),
                        0.76f to pageBackground.copy(alpha = 0.96f),
                        1.0f to pageBackground
                    ),
                    startY = fadeTopY,
                    endY = h
                )
                val lakeTopY = 317f * sy
                // Circular sun radius in screen coordinates so wide layouts never stretch the disc
                val sunRadiusPx = (31f * minOf(sx, sy * 1.15f)).coerceIn(18f, 44f * (w / 392f).coerceAtLeast(1f))
                val glowRadiusPx = (sunRadiusPx * 3.85f).coerceAtLeast(1f)
                val birdColor = if (isDark) Color(0xFF352439) else Color(0xFF3A4B63)
                val sunDiscColor = Color(0xFFFFF5CE)

                onDrawBehind {
                    // Sky gradient (exact stops 0%, 30%, 48%, 61%, 69%)
                    val skyBrush = Brush.verticalGradient(
                        colorStops = arrayOf(
                            0.00f to sky0,
                            0.30f to sky1,
                            0.48f to sky2,
                            0.61f to sky3,
                            0.69f to sky4,
                            1.00f to sky4
                        ),
                        startY = 0f,
                        endY = h
                    )
                    drawRect(brush = skyBrush)

                    // Stars in dusk sky
                    if (isDark) {
                        for (s in stars) {
                            drawCircle(
                                color = Color.White.copy(alpha = s.alpha),
                                radius = s.r,
                                center = Offset(s.x, s.y)
                            )
                        }
                    }

                    // Circular sun disc & restrained radial glow
                    val sunCenter = Offset(w * 0.5f, sunY * sy)
                    val glowBrush = Brush.radialGradient(
                        colors = listOf(
                            Color(0xFFFFF2A6).copy(alpha = 0.72f * sunAlpha),
                            Color(0xFFFFB35D).copy(alpha = 0f)
                        ),
                        center = sunCenter,
                        radius = glowRadiusPx
                    )
                    drawCircle(brush = glowBrush, radius = glowRadiusPx, center = sunCenter)
                    drawCircle(
                        color = sunDiscColor.copy(alpha = sunAlpha),
                        radius = sunRadiusPx,
                        center = sunCenter
                    )

                    // Fine wispy cloud streaks
                    for (c in clouds) {
                        drawPath(path = c.path, color = Color(0xFFFFF5E4).copy(alpha = c.alpha))
                    }

                    // Three subtle bird arcs off-center
                    drawPath(path = birdsPath, color = birdColor.copy(alpha = 0.75f), style = birdStroke)

                    // Distant mountain ridges 0 & 1
                    drawPath(farRidge0, color = m0)
                    drawPath(farRidge1, color = m1)

                    // Lake surface starting at y=317
                    val lakeBrush = Brush.verticalGradient(
                        colorStops = arrayOf(
                            0.00f to sky4,
                            0.15f to sky3,
                            0.48f to m2,
                            1.00f to pageBackground
                        ),
                        startY = lakeTopY,
                        endY = h
                    )
                    drawRect(
                        brush = lakeBrush,
                        topLeft = Offset(0f, lakeTopY),
                        size = Size(w, (h - lakeTopY).coerceAtLeast(0f))
                    )

                    // Broken horizontal lake reflection glints
                    for (g in glints) {
                        val a = (g.baseAlpha * if (g.isSun) glintScale else 0.42f).coerceIn(0f, 1f)
                        drawRect(
                            color = (if (g.isSun) Color(0xFFFFF7BE) else m1).copy(alpha = a),
                            topLeft = Offset(g.x, g.y),
                            size = Size(g.w, g.h)
                        )
                    }

                    // Forested valley ridges 2, 3, 4
                    drawPath(r2L, color = m2); drawPath(t2L, color = m2)
                    drawPath(r2R, color = m2); drawPath(t2R, color = m2)
                    drawPath(r3L, color = m3); drawPath(t3L, color = m3)
                    drawPath(r3R, color = m3); drawPath(t3R, color = m3)
                    drawPath(r4aL, color = m4); drawPath(t4aL, color = m4)
                    drawPath(r4aR, color = m4); drawPath(t4aR, color = m4)
                    drawPath(r4bL, color = m4); drawPath(t4bL, color = m4)
                    drawPath(r4bR, color = m4); drawPath(t4bR, color = m4)

                    // Foreground shore dissolving seamlessly into exact page color (incl. AMOLED black)
                    drawPath(bottomBank, color = m4)
                    drawRect(
                        brush = bottomFadeBrush,
                        topLeft = Offset(0f, fadeTopY),
                        size = Size(w, (h - fadeTopY).coerceAtLeast(0f))
                    )
                }
            }
    )
}

/**
 * Legacy-compatible wrapper kept in case any caller references HorizonLandscapeCanvas.
 */
@Composable
fun HorizonLandscapeCanvas(
    tintColor: Color,
    isDark: Boolean,
    reducedMotion: Boolean,
    phase: ConnectionPhase = ConnectionPhase.DISCONNECTED,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    HorizonLakeScene(
        phase = phase,
        isDark = isDark,
        pageBackground = hc.background,
        reducedMotion = reducedMotion,
        modifier = modifier
    )
}

// ---------------------------------------------------------------------------
// 2. DETERMINISTIC ROUTE LANDSCAPE THUMBNAIL (46 dp rounded 14 dp)
// ---------------------------------------------------------------------------

data class RouteThumbnailPalette(
    val sky: Color,
    val sun: Color,
    val farRidge: Color,
    val midRidge: Color,
    val nearRidge: Color
)

private val ROUTE_THUMB_PALETTES = listOf(
    RouteThumbnailPalette(Color(0xFF34345D), Color(0xFFFFCE97), Color(0xFFE79080), Color(0xFF81567A), Color(0xFF181C38)),
    RouteThumbnailPalette(Color(0xFF71384D), Color(0xFFFFD6A5), Color(0xFFE8987C), Color(0xFF6B4A6D), Color(0xFF1E1A33)),
    RouteThumbnailPalette(Color(0xFF204952), Color(0xFFFFE0A6), Color(0xFFD69784), Color(0xFF4F6B7E), Color(0xFF142432)),
    RouteThumbnailPalette(Color(0xFF614838), Color(0xFFFFD8A1), Color(0xFFDB9B78), Color(0xFF6F5666), Color(0xFF1E1E30)),
    RouteThumbnailPalette(Color(0xFF334466), Color(0xFFFFD39F), Color(0xFFD68D84), Color(0xFF635A82), Color(0xFF161D33)),
    RouteThumbnailPalette(Color(0xFF4F3859), Color(0xFFFFCF9C), Color(0xFFE28E85), Color(0xFF74537A), Color(0xFF1A1934))
)

/**
 * Derives a stable, deterministic miniature landscape palette from an opaque route identity.
 * Never infers geography from an IP address.
 */
fun resolveRouteThumbnailPalette(stableKey: String): RouteThumbnailPalette {
    val clean = stableKey.trim().ifEmpty { "default" }
    var h = 2166136261u
    for (ch in clean) {
        h = (h xor ch.code.toUInt()) * 16777619u
    }
    val idx = (h % ROUTE_THUMB_PALETTES.size.toUInt()).toInt()
    return ROUTE_THUMB_PALETTES[idx]
}

@Composable
fun HorizonRouteThumbnail(
    stableKey: String,
    size: Dp = 46.dp,
    modifier: Modifier = Modifier
) {
    val pal = remember(stableKey) { resolveRouteThumbnailPalette(stableKey) }
    val variant = remember(stableKey) {
        val clean = stableKey.trim().ifEmpty { "default" }
        (clean.hashCode() and 0x7fffffff) % 3
    }
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(14.dp))
            .background(pal.sky)
            .clearAndSetSemantics {}
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val sx = this.size.width / 46f
            val sy = this.size.height / 46f
            val sunX = when (variant) {
                0 -> 29f * sx
                1 -> 17f * sx
                else -> 24f * sx
            }
            val sunY = when (variant) {
                0 -> 16f * sy
                1 -> 15f * sy
                else -> 14f * sy
            }
            drawCircle(
                color = pal.sun,
                radius = 7.6f * minOf(sx, sy),
                center = Offset(sunX, sunY)
            )
            val far = Path().apply {
                moveTo(0f, 30f * sy)
                lineTo(14f * sx, (16f + variant * 2f) * sy)
                lineTo(23f * sx, 26f * sy)
                lineTo(37f * sx, (21f - variant * 1.5f) * sy)
                lineTo(46f * sx, 27f * sy)
                lineTo(46f * sx, 46f * sy)
                lineTo(0f, 46f * sy)
                close()
            }
            val mid = Path().apply {
                moveTo(0f, 22f * sy)
                lineTo(21f * sx, 33f * sy)
                lineTo(34f * sx, 28f * sy)
                lineTo(46f * sx, 21f * sy)
                lineTo(46f * sx, 46f * sy)
                lineTo(0f, 46f * sy)
                close()
            }
            val near = Path().apply {
                moveTo(0f, 29f * sy)
                lineTo(28f * sx, 39f * sy)
                lineTo(46f * sx, 28f * sy)
                lineTo(46f * sx, 46f * sy)
                lineTo(0f, 46f * sy)
                close()
            }
            drawPath(far, color = pal.farRidge)
            drawPath(mid, color = pal.midRidge)
            drawPath(near, color = pal.nearRidge)
        }
    }
}

// ---------------------------------------------------------------------------
// 3. UNIFIED 24x24 OUTLINE VECTOR ICONS (1.8-2.0 dp ROUNDED STROKES)
// ---------------------------------------------------------------------------

@Composable
fun HorizonBrandMark(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 28f
        val sy = size.height / 24f
        val outer = Path().apply {
            moveTo(0f, 21f * sy)
            lineTo(11.9f * sx, 2.8f * sy)
            quadraticTo(14f * sx, -0.3f * sy, 16f * sx, 3f * sy)
            lineTo(28f * sx, 21f * sy)
            lineTo(22.4f * sx, 21f * sy)
            lineTo(14f * sx, 7.4f * sy)
            lineTo(5.6f * sx, 21f * sy)
            close()
        }
        val inner = Path().apply {
            moveTo(10f * sx, 21f * sy)
            lineTo(14f * sx, 14.5f * sy)
            lineTo(18f * sx, 21f * sy)
            close()
        }
        drawPath(outer, color = color)
        drawPath(inner, color = color)
    }
}

@Composable
fun HorizonIconHome(color: Color, strokeWidth: Float = 1.85f, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = strokeWidth * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(3f * sx, 10f * sy)
            lineTo(12f * sx, 3f * sy)
            lineTo(21f * sx, 10f * sy)
            lineTo(21f * sx, 20f * sy)
            quadraticTo(21f * sx, 21f * sy, 20f * sx, 21f * sy)
            lineTo(15f * sx, 21f * sy)
            lineTo(15f * sx, 14f * sy)
            lineTo(9f * sx, 14f * sy)
            lineTo(9f * sx, 21f * sy)
            lineTo(4f * sx, 21f * sy)
            quadraticTo(3f * sx, 21f * sy, 3f * sx, 20f * sy)
            close()
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconRoutes(color: Color, strokeWidth: Float = 1.85f, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = strokeWidth * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color = color, radius = 3f * sx, center = Offset(6f * sx, 5f * sy), style = stroke)
        drawCircle(color = color, radius = 3f * sx, center = Offset(18f * sx, 19f * sy), style = stroke)
        val p = Path().apply {
            moveTo(9f * sx, 5f * sy)
            lineTo(16f * sx, 5f * sy)
            quadraticTo(20f * sx, 5f * sy, 20f * sx, 9f * sy)
            quadraticTo(20f * sx, 13f * sy, 16f * sx, 13f * sy)
            lineTo(8f * sx, 13f * sy)
            quadraticTo(5f * sx, 13f * sy, 5f * sx, 16f * sy)
            quadraticTo(5f * sx, 19f * sy, 8f * sx, 19f * sy)
            lineTo(15f * sx, 19f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconActivity(color: Color, strokeWidth: Float = 1.85f, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = strokeWidth * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(2f * sx, 12f * sy)
            lineTo(7f * sx, 12f * sy)
            lineTo(10f * sx, 4f * sy)
            lineTo(14f * sx, 20f * sy)
            lineTo(17f * sx, 12f * sy)
            lineTo(22f * sx, 12f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconSettings(color: Color, strokeWidth: Float = 1.85f, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = strokeWidth * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val gear = Path().apply {
            moveTo(9.5f * sx, 4f * sy)
            lineTo(10.3f * sx, 2.3f * sy)
            lineTo(13.7f * sx, 2.3f * sy)
            lineTo(14.5f * sx, 4f * sy)
            lineTo(16.6f * sx, 5f * sy)
            lineTo(18.5f * sx, 4.7f * sy)
            lineTo(20.4f * sx, 8f * sy)
            lineTo(19f * sx, 9.8f * sy)
            lineTo(19f * sx, 14.2f * sy)
            lineTo(20.4f * sx, 16f * sy)
            lineTo(18.5f * sx, 19.3f * sy)
            lineTo(16.6f * sx, 19f * sy)
            lineTo(14.5f * sx, 20f * sy)
            lineTo(13.7f * sx, 21.7f * sy)
            lineTo(10.3f * sx, 21.7f * sy)
            lineTo(9.5f * sx, 20f * sy)
            lineTo(7.4f * sx, 19f * sy)
            lineTo(5.5f * sx, 19.3f * sy)
            lineTo(3.6f * sx, 16f * sy)
            lineTo(5f * sx, 14.2f * sy)
            lineTo(5f * sx, 9.8f * sy)
            lineTo(3.6f * sx, 8f * sy)
            lineTo(5.5f * sx, 4.7f * sy)
            lineTo(7.4f * sx, 5f * sy)
            close()
        }
        drawPath(gear, color = color, style = stroke)
        drawCircle(color = color, radius = 3.2f * sx, center = Offset(12f * sx, 12f * sy), style = stroke)
    }
}

@Composable
fun HorizonIconPower(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.0f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(12f * sx, 2.5f * sy), Offset(12f * sx, 11f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawArc(
            color = color,
            startAngle = -52f,
            sweepAngle = 284f,
            useCenter = false,
            topLeft = Offset(3.5f * sx, 4.5f * sy),
            size = Size(17f * sx, 17f * sy),
            style = stroke
        )
    }
}

@Composable
fun HorizonIconArrowDown(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.0f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(12f * sx, 4f * sy)
            lineTo(12f * sx, 20f * sy)
            moveTo(6f * sx, 14f * sy)
            lineTo(12f * sx, 20f * sy)
            lineTo(18f * sx, 14f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconArrowUp(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.0f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(12f * sx, 20f * sy)
            lineTo(12f * sx, 4f * sy)
            moveTo(6f * sx, 10f * sy)
            lineTo(12f * sx, 4f * sy)
            lineTo(18f * sx, 10f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconChevronRight(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.95f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(9f * sx, 6f * sy)
            lineTo(15f * sx, 12f * sy)
            lineTo(9f * sx, 18f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconChevronLeft(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.95f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(15f * sx, 6f * sy)
            lineTo(9f * sx, 12f * sy)
            lineTo(15f * sx, 18f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconClose(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.95f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(6f * sx, 6f * sy), Offset(18f * sx, 18f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(18f * sx, 6f * sy), Offset(6f * sx, 18f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconCheck(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 2.15f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val p = Path().apply {
            moveTo(4.5f * sx, 12.5f * sy)
            lineTo(9.5f * sx, 17.5f * sy)
            lineTo(19.5f * sx, 6.5f * sy)
        }
        drawPath(p, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconPlus(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.95f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(12f * sx, 4.5f * sy), Offset(12f * sx, 19.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(4.5f * sx, 12f * sy), Offset(19.5f * sx, 12f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconInfo(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 9f * sx, center = Offset(12f * sx, 12f * sy), style = stroke)
        drawCircle(color, radius = 1.15f * sx, center = Offset(12f * sx, 8.2f * sy))
        drawLine(color, Offset(12f * sx, 11.2f * sy), Offset(12f * sx, 16.2f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconSearch(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 6.8f * sx, center = Offset(10.5f * sx, 10.5f * sy), style = stroke)
        drawLine(color, Offset(15.6f * sx, 15.6f * sy), Offset(20.5f * sx, 20.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconTune(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(3f * sx, 7f * sy), Offset(8f * sx, 7f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(12f * sx, 7f * sy), Offset(21f * sx, 7f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawRect(color, Offset(8f * sx, 4.5f * sy), Size(4f * sx, 5f * sy), style = stroke)
        drawLine(color, Offset(3f * sx, 17f * sy), Offset(12f * sx, 17f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(16f * sx, 17f * sy), Offset(21f * sx, 17f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawRect(color, Offset(12f * sx, 14.5f * sy), Size(4f * sx, 5f * sy), style = stroke)
    }
}

@Composable
fun HorizonIconApps(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawRect(color, Offset(3.5f * sx, 3.5f * sy), Size(6.5f * sx, 6.5f * sy), style = stroke)
        drawRect(color, Offset(14f * sx, 3.5f * sy), Size(6.5f * sx, 6.5f * sy), style = stroke)
        drawRect(color, Offset(3.5f * sx, 14f * sy), Size(6.5f * sx, 6.5f * sy), style = stroke)
        drawRect(color, Offset(14f * sx, 14f * sy), Size(6.5f * sx, 6.5f * sy), style = stroke)
    }
}

@Composable
fun HorizonIconShield(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val shield = Path().apply {
            moveTo(12f * sx, 2.5f * sy)
            lineTo(4.5f * sx, 5.5f * sy)
            lineTo(4.5f * sx, 11.2f * sy)
            quadraticTo(4.5f * sx, 17.5f * sy, 12f * sx, 21.5f * sy)
            quadraticTo(19.5f * sx, 17.5f * sy, 19.5f * sx, 11.2f * sy)
            lineTo(19.5f * sx, 5.5f * sy)
            close()
        }
        val check = Path().apply {
            moveTo(9f * sx, 12f * sy)
            lineTo(11.2f * sx, 14.2f * sy)
            lineTo(15.5f * sx, 9.5f * sy)
        }
        drawPath(shield, color = color, style = stroke)
        drawPath(check, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconLock(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawRect(color, Offset(5f * sx, 10.5f * sy), Size(14f * sx, 10f * sy), style = stroke)
        drawArc(
            color = color,
            startAngle = 180f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = Offset(8f * sx, 3f * sy),
            size = Size(8f * sx, 8f * sy),
            style = stroke
        )
        drawLine(color, Offset(8f * sx, 7f * sy), Offset(8f * sx, 10.5f * sy), strokeWidth = stroke.width)
        drawLine(color, Offset(16f * sx, 7f * sy), Offset(16f * sx, 10.5f * sy), strokeWidth = stroke.width)
        drawLine(color, Offset(12f * sx, 14f * sy), Offset(12f * sx, 17f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconKey(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 5f * sx, center = Offset(15f * sx, 8.5f * sy), style = stroke)
        val shaft = Path().apply {
            moveTo(11.3f * sx, 12.2f * sy)
            lineTo(3.5f * sx, 20f * sy)
            lineTo(6.5f * sx, 20f * sy)
            lineTo(6.5f * sx, 17.5f * sy)
            lineTo(9.5f * sx, 17.5f * sy)
            lineTo(9.5f * sx, 15f * sy)
        }
        drawPath(shaft, color = color, style = stroke)
        drawCircle(color, radius = 1f * sx, center = Offset(16.2f * sx, 7.4f * sy))
    }
}

@Composable
fun HorizonIconSun(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 4.6f * sx, center = Offset(12f * sx, 12f * sy), style = stroke)
        drawLine(color, Offset(12f * sx, 2.5f * sy), Offset(12f * sx, 4.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(12f * sx, 19.5f * sy), Offset(12f * sx, 21.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(2.5f * sx, 12f * sy), Offset(4.5f * sx, 12f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(19.5f * sx, 12f * sy), Offset(21.5f * sx, 12f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(5.2f * sx, 5.2f * sy), Offset(6.7f * sx, 6.7f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(17.3f * sx, 17.3f * sy), Offset(18.8f * sx, 18.8f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(5.2f * sx, 18.8f * sy), Offset(6.7f * sx, 17.3f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(17.3f * sx, 6.7f * sy), Offset(18.8f * sx, 5.2f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconSignal(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.95f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(4.5f * sx, 19.5f * sy), Offset(4.5f * sx, 16.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(9.5f * sx, 19.5f * sy), Offset(9.5f * sx, 12.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(14.5f * sx, 19.5f * sy), Offset(14.5f * sx, 8.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(19.5f * sx, 19.5f * sy), Offset(19.5f * sx, 4.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}

@Composable
fun HorizonIconGlobe(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.8f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawCircle(color, radius = 9.2f * sx, center = Offset(12f * sx, 12f * sy), style = stroke)
        drawLine(color, Offset(2.8f * sx, 12f * sy), Offset(21.2f * sx, 12f * sy), strokeWidth = stroke.width)
        val meridian = Path().apply {
            moveTo(12f * sx, 2.8f * sy)
            quadraticTo(6.4f * sx, 12f * sy, 12f * sx, 21.2f * sy)
            moveTo(12f * sx, 2.8f * sy)
            quadraticTo(17.6f * sx, 12f * sy, 12f * sx, 21.2f * sy)
        }
        drawPath(meridian, color = color, style = stroke)
    }
}

@Composable
fun HorizonIconPin(color: Color, filled: Boolean = false, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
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
fun HorizonIconTrash(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val sx = size.width / 24f
        val sy = size.height / 24f
        val stroke = Stroke(width = 1.85f * sx, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(4f * sx, 6.5f * sy), Offset(20f * sx, 6.5f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        val body = Path().apply {
            moveTo(6.5f * sx, 6.5f * sy)
            lineTo(7.5f * sx, 19.5f * sy)
            quadraticTo(7.6f * sx, 20.5f * sy, 8.6f * sx, 20.5f * sy)
            lineTo(15.4f * sx, 20.5f * sy)
            quadraticTo(16.4f * sx, 20.5f * sy, 16.5f * sx, 19.5f * sy)
            lineTo(17.5f * sx, 6.5f * sy)
            moveTo(9.5f * sx, 6.5f * sy)
            lineTo(9.5f * sx, 4.2f * sy)
            lineTo(14.5f * sx, 4.2f * sy)
            lineTo(14.5f * sx, 6.5f * sy)
        }
        drawPath(body, color = color, style = stroke)
        drawLine(color, Offset(10.2f * sx, 10.5f * sy), Offset(10.2f * sx, 16.8f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(color, Offset(13.8f * sx, 10.5f * sy), Offset(13.8f * sx, 16.8f * sy), strokeWidth = stroke.width, cap = StrokeCap.Round)
    }
}
