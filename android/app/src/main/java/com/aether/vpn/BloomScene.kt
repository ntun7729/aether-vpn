package com.aether.vpn

import android.content.Context
import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.annotation.DrawableRes
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.EaseInOutSine
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.math.max
import kotlin.math.min

private const val BLOOM_SCENE_VIEWBOX_W = 400f
private const val BLOOM_SCENE_VIEWBOX_H = 390f
private val BloomArriveEasing = CubicBezierEasing(0.2f, 0.8f, 0.2f, 1.0f)

@DrawableRes
fun bloomDrawableResFor(city: BloomCityArt, isNight: Boolean): Int? = when (city) {
    BloomCityArt.SINGAPORE -> if (isNight) R.drawable.bloom_singapore_night else R.drawable.bloom_singapore_day
    BloomCityArt.TOKYO -> if (isNight) R.drawable.bloom_tokyo_night else R.drawable.bloom_tokyo_day
    BloomCityArt.FRANKFURT -> if (isNight) R.drawable.bloom_frankfurt_night else R.drawable.bloom_frankfurt_day
    BloomCityArt.AMSTERDAM -> if (isNight) R.drawable.bloom_amsterdam_night else R.drawable.bloom_amsterdam_day
    BloomCityArt.NEW_YORK -> if (isNight) R.drawable.bloom_new_york_night else R.drawable.bloom_new_york_day
    BloomCityArt.LONDON -> if (isNight) R.drawable.bloom_london_night else R.drawable.bloom_london_day
    BloomCityArt.NEUTRAL -> null
}

fun bloomSkyBaseColor(city: BloomCityArt, isNight: Boolean): Color =
    Color(if (isNight) city.nightSkyArgb else city.daySkyArgb)

/**
 * Bounded bitmap & motion-spec caches so at most outgoing + incoming full scenes stay resident
 * and thumbnails are decoded once at compact dimensions off the UI thread.
 */
private object BloomAssetCache {
    private val fullSceneCache = LruCache<String, ImageBitmap>(2)
    private val thumbCache = LruCache<String, ImageBitmap>(12)
    private val motionCache = LruCache<String, BloomCompiledMotion>(6)

    @Volatile
    private var rawMotionJson: String? = null

    fun loadDecodedBitmap(
        context: Context,
        @DrawableRes resId: Int,
        reqW: Int,
        reqH: Int,
        isThumbnail: Boolean
    ): ImageBitmap? {
        val safeW = reqW.coerceIn(64, 1080)
        val safeH = reqH.coerceIn(64, 1080)
        val key = "$resId:${safeW}x${safeH}"
        val cache = if (isThumbnail) thumbCache else fullSceneCache
        synchronized(cache) {
            cache.get(key)?.let { return it }
        }
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeResource(context.resources, resId, bounds)
            val srcW = bounds.outWidth
            val srcH = bounds.outHeight
            if (srcW <= 0 || srcH <= 0) return null

            var sample = 1
            while ((srcW / (sample * 2)) >= safeW && (srcH / (sample * 2)) >= safeH) {
                sample *= 2
            }
            val decodeOpts = BitmapFactory.Options().apply {
                inSampleSize = sample
                inPreferredConfig = android.graphics.Bitmap.Config.ARGB_8888
            }
            val bmp = BitmapFactory.decodeResource(context.resources, resId, decodeOpts) ?: return null
            val img = bmp.asImageBitmap()
            synchronized(cache) {
                cache.put(key, img)
            }
            img
        } catch (_: Throwable) {
            null
        }
    }

    fun loadCompiledMotion(context: Context, motionKey: String): BloomCompiledMotion? {
        synchronized(motionCache) {
            motionCache.get(motionKey)?.let { return it }
        }
        val raw = rawMotionJson ?: try {
            context.resources.openRawResource(R.raw.bloom_motion)
                .bufferedReader(Charsets.UTF_8)
                .use { it.readText() }
                .also { rawMotionJson = it }
        } catch (_: Throwable) {
            return null
        }
        val parsed = parseBloomSceneMotionForKey(raw, motionKey) ?: return null
        val compiled = compileBloomMotion(parsed)
        synchronized(motionCache) {
            motionCache.put(motionKey, compiled)
        }
        return compiled
    }
}

@Immutable
private data class BloomCompiledStroke(
    val path: Path,
    val color: Color,
    val strokeWidth: Float
)

@Immutable
private data class BloomCompiledMotion(
    val cloudsOpacity: Float,
    val clouds: List<BloomCloudEllipse>,
    val shineOpacity: Float,
    val shine: List<BloomCompiledStroke>,
    val gullsOpacity: Float,
    val gulls: List<BloomCompiledStroke>
)

private fun compileBloomMotion(data: BloomSceneMotionData): BloomCompiledMotion {
    fun buildStrokeList(items: List<BloomStrokePrimitive>): List<BloomCompiledStroke> =
        items.map { prim ->
            val p = Path()
            prim.commands.forEach { cmd ->
                when (cmd) {
                    is BloomPathCmd.MoveTo -> p.moveTo(cmd.x, cmd.y)
                    is BloomPathCmd.LineTo -> p.lineTo(cmd.x, cmd.y)
                    is BloomPathCmd.QuadTo -> p.quadraticTo(cmd.cx, cmd.cy, cmd.x, cmd.y)
                    BloomPathCmd.Close -> p.close()
                }
            }
            BloomCompiledStroke(
                path = p,
                color = Color(prim.strokeArgb),
                strokeWidth = prim.strokeWidth
            )
        }

    return BloomCompiledMotion(
        cloudsOpacity = data.cloudsOpacity,
        clouds = data.clouds,
        shineOpacity = data.shineOpacity,
        shine = buildStrokeList(data.shine),
        gullsOpacity = data.gullsOpacity,
        gulls = buildStrokeList(data.gulls)
    )
}

@Immutable
private data class BloomSceneKey(
    val city: BloomCityArt,
    val isNight: Boolean
)

/**
 * Full Bloom hero scenery with:
 * - Off-main-thread sampled decoding of the visible city `.webp` (bounded 2-entry LruCache)
 * - Destination crossfade + scale settle (1.05 -> 1.0 over 650 ms, cubic-bezier(0.2, 0.8, 0.2, 1))
 * - Clipped Compose Canvas motion overlay (clouds, birds, reflections) scaled from 400 x 390
 * - Strict lifecycle, offscreen, scenery-toggle, and reduced-motion pause guarantees
 * - Neutral illustrated horizon landscape for routes without verified city art
 */
@Composable
fun BloomHeroScene(
    city: BloomCityArt,
    isNight: Boolean,
    isOfflineDimmed: Boolean,
    animateScenery: Boolean,
    reducedMotion: Boolean,
    isVisibleOnScreen: Boolean,
    modifier: Modifier = Modifier
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var isStarted by remember {
        mutableStateOf(lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
    }
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, _ ->
            isStarted = lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    val shouldAnimate = animateScenery && !reducedMotion && isVisibleOnScreen && isStarted
    val skyColor = bloomSkyBaseColor(city, isNight)
    val dimFilter = remember(isOfflineDimmed) {
        if (isOfflineDimmed) {
            ColorFilter.colorMatrix(ColorMatrix().apply { setToSaturation(0.5f) })
        } else null
    }

    BoxWithConstraints(
        modifier = modifier
            .background(skyColor)
            .clipToBounds()
    ) {
        val density = LocalDensity.current
        val reqW = with(density) { maxWidth.roundToPx() }.coerceIn(240, 1080)
        val reqH = with(density) { maxHeight.roundToPx() }.coerceIn(240, 1080)

        AnimatedContent(
            targetState = BloomSceneKey(city = city, isNight = isNight),
            transitionSpec = {
                if (reducedMotion) {
                    fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                } else {
                    (fadeIn(tween(650, easing = BloomArriveEasing)) +
                        scaleIn(
                            initialScale = 1.05f,
                            animationSpec = tween(650, easing = BloomArriveEasing)
                        )) togetherWith fadeOut(tween(420, easing = BloomArriveEasing))
                }
            },
            label = "bloomSceneCrossfade",
            modifier = Modifier.fillMaxSize()
        ) { target ->
            BloomSingleSceneLayer(
                city = target.city,
                isNight = target.isNight,
                reqW = reqW,
                reqH = reqH,
                dimFilter = dimFilter,
                shouldAnimate = shouldAnimate
            )
        }
    }
}

@Composable
private fun BloomSingleSceneLayer(
    city: BloomCityArt,
    isNight: Boolean,
    reqW: Int,
    reqH: Int,
    dimFilter: ColorFilter?,
    shouldAnimate: Boolean
) {
    val context = LocalContext.current
    val resId = bloomDrawableResFor(city, isNight)
    val motionKey = city.motionKey(isNight)

    if (resId == null) {
        BloomNeutralHorizonScene(
            isNight = isNight,
            isOfflineDimmed = dimFilter != null,
            shouldAnimate = shouldAnimate,
            modifier = Modifier.fillMaxSize()
        )
        return
    }

    val bitmap by produceState<ImageBitmap?>(initialValue = null, resId, reqW, reqH) {
        value = withContext(Dispatchers.IO) {
            BloomAssetCache.loadDecodedBitmap(
                context = context,
                resId = resId,
                reqW = reqW,
                reqH = reqH,
                isThumbnail = false
            )
        }
    }

    val motion by produceState<BloomCompiledMotion?>(initialValue = null, motionKey) {
        value = if (motionKey != null) {
            withContext(Dispatchers.IO) {
                BloomAssetCache.loadCompiledMotion(context, motionKey)
            }
        } else null
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(bloomSkyBaseColor(city, isNight))
    ) {
        bitmap?.let { img ->
            Image(
                bitmap = img,
                contentDescription = null,
                contentScale = ContentScale.Crop,
                colorFilter = dimFilter,
                modifier = Modifier.fillMaxSize()
            )
        }

        val compiled = motion
        if (compiled != null) {
            if (shouldAnimate) {
                BloomAnimatedMotionOverlay(
                    compiled = compiled,
                    isOfflineDimmed = dimFilter != null,
                    modifier = Modifier.fillMaxSize()
                )
            } else {
                BloomStaticMotionOverlay(
                    compiled = compiled,
                    isOfflineDimmed = dimFilter != null,
                    modifier = Modifier.fillMaxSize()
                )
            }
        }
    }
}

@Composable
private fun BloomAnimatedMotionOverlay(
    compiled: BloomCompiledMotion,
    isOfflineDimmed: Boolean,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "bloomSceneryLoop")
    val cloudOffsetX by transition.animateFloat(
        initialValue = -22f,
        targetValue = 34f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 28_000, easing = EaseInOutSine),
            repeatMode = RepeatMode.Reverse
        ),
        label = "bloomCloudDrift"
    )
    val gullProgress by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 14_000, easing = EaseInOutSine),
            repeatMode = RepeatMode.Reverse
        ),
        label = "bloomGullSail"
    )
    // Reflections cycle over 3.8s total (1.9s forward to opacity 0.42 & x +4, 1.9s back)
    val shineHalf by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1_900, easing = EaseInOutSine),
            repeatMode = RepeatMode.Reverse
        ),
        label = "bloomShineGlint"
    )

    val dimFactor = if (isOfflineDimmed) 0.55f else 1f
    Canvas(modifier = modifier.clipToBounds()) {
        drawBloomOverlayPrimitives(
            compiled = compiled,
            cloudDx = cloudOffsetX,
            gullDx = 21f * gullProgress,
            gullDy = -10f * gullProgress,
            shineDx = 4f * shineHalf,
            shineAlphaScale = 1f - 0.58f * shineHalf,
            dimFactor = dimFactor
        )
    }
}

@Composable
private fun BloomStaticMotionOverlay(
    compiled: BloomCompiledMotion,
    isOfflineDimmed: Boolean,
    modifier: Modifier = Modifier
) {
    val dimFactor = if (isOfflineDimmed) 0.55f else 1f
    Canvas(modifier = modifier.clipToBounds()) {
        drawBloomOverlayPrimitives(
            compiled = compiled,
            cloudDx = 0f,
            gullDx = 0f,
            gullDy = 0f,
            shineDx = 0f,
            shineAlphaScale = 1f,
            dimFactor = dimFactor
        )
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawBloomOverlayPrimitives(
    compiled: BloomCompiledMotion,
    cloudDx: Float,
    gullDx: Float,
    gullDy: Float,
    shineDx: Float,
    shineAlphaScale: Float,
    dimFactor: Float
) {
    val w = size.width
    val h = size.height
    if (w <= 1f || h <= 1f) return

    // Match ContentScale.Crop of the 1000 x 975 (400 x 390) base image cleanly
    val scale = max(w / BLOOM_SCENE_VIEWBOX_W, h / BLOOM_SCENE_VIEWBOX_H)
    val drawnW = BLOOM_SCENE_VIEWBOX_W * scale
    val drawnH = BLOOM_SCENE_VIEWBOX_H * scale
    val originX = (w - drawnW) * 0.5f
    val originY = (h - drawnH) * 0.5f

    withTransform({
        translate(left = originX, top = originY)
        scale(scaleX = scale, scaleY = scale, pivot = Offset.Zero)
    }) {
        // 1. Drifting clouds (ellipses in sky band, softly clipped above horizon y=215)
        val cloudAlpha = (compiled.cloudsOpacity * dimFactor).coerceIn(0f, 1f)
        if (compiled.clouds.isNotEmpty() && cloudAlpha > 0.01f) {
            withTransform({
                clipRect(left = 0f, top = 0f, right = BLOOM_SCENE_VIEWBOX_W, bottom = 215f)
                translate(left = cloudDx, top = 0f)
            }) {
                compiled.clouds.forEach { c ->
                    drawOval(
                        color = Color(c.colorArgb).copy(alpha = cloudAlpha),
                        topLeft = Offset(c.cx - c.rx, c.cy - c.ry),
                        size = Size(c.rx * 2f, c.ry * 2f)
                    )
                }
            }
        }

        // 2. Water reflections (shine band clipped strictly below horizon y=282)
        val shineAlpha = (compiled.shineOpacity * shineAlphaScale * dimFactor).coerceIn(0f, 1f)
        if (compiled.shine.isNotEmpty() && shineAlpha > 0.01f) {
            withTransform({
                clipRect(left = 0f, top = 282f, right = BLOOM_SCENE_VIEWBOX_W, bottom = BLOOM_SCENE_VIEWBOX_H)
                translate(left = shineDx, top = 0f)
            }) {
                compiled.shine.forEach { st ->
                    drawPath(
                        path = st.path,
                        color = st.color.copy(alpha = shineAlpha),
                        style = Stroke(
                            width = st.strokeWidth,
                            cap = StrokeCap.Round,
                            join = StrokeJoin.Round
                        )
                    )
                }
            }
        }

        // 3. Drifting gulls
        val gullAlpha = (compiled.gullsOpacity * dimFactor).coerceIn(0f, 1f)
        if (compiled.gulls.isNotEmpty() && gullAlpha > 0.01f) {
            withTransform({
                translate(left = gullDx, top = gullDy)
            }) {
                compiled.gulls.forEach { g ->
                    drawPath(
                        path = g.path,
                        color = g.color.copy(alpha = gullAlpha),
                        style = Stroke(
                            width = g.strokeWidth,
                            cap = StrokeCap.Round,
                            join = StrokeJoin.Round
                        )
                    )
                }
            }
        }
    }
}

/**
 * Calm illustrated neutral horizon for saved routes without verified city metadata or override.
 * Never fabricates a city skyline or guesses location from IP.
 */
@Composable
fun BloomNeutralHorizonScene(
    isNight: Boolean,
    isOfflineDimmed: Boolean = false,
    shouldAnimate: Boolean = false,
    modifier: Modifier = Modifier
) {
    val cloudShift = if (shouldAnimate) {
        val tr = rememberInfiniteTransition(label = "bloomNeutralClouds")
        tr.animateFloat(
            initialValue = -16f,
            targetValue = 22f,
            animationSpec = infiniteRepeatable(
                animation = tween(28_000, easing = EaseInOutSine),
                repeatMode = RepeatMode.Reverse
            ),
            label = "neutralDrift"
        ).value
    } else 0f

    val alphaScale = if (isOfflineDimmed) 0.55f else 1f
    Canvas(modifier = modifier.clipToBounds()) {
        val w = size.width
        val h = size.height
        if (w <= 1f || h <= 1f) return@Canvas

        val skyColors = if (isNight) {
            listOf(Color(0xFF162041), Color(0xFF2E3A5C), Color(0xFF5D5477))
        } else {
            listOf(Color(0xFFC5D8CB), Color(0xFFE7DFC3), Color(0xFFF9EED2))
        }
        val lakeColors = if (isNight) {
            listOf(Color(0xFF3E4463), Color(0xFF122336))
        } else {
            listOf(Color(0xFF83ABA0), Color(0xFF284F47))
        }
        val farRidge = if (isNight) Color(0xFF384160) else Color(0xFF9EB5A7)
        val nearRidge = if (isNight) Color(0xFF21304C) else Color(0xFF5A7F73)
        val orbColor = if (isNight) Color(0xFFFFEBBB) else Color(0xFFFFF8DC)

        // Sky
        drawRect(brush = Brush.verticalGradient(skyColors), size = Size(w, h * 0.74f))

        // Sun / Moon orb
        val orbR = min(w, h) * (if (isNight) 0.085f else 0.145f)
        drawCircle(
            color = orbColor.copy(alpha = 0.88f * alphaScale),
            radius = orbR,
            center = Offset(w * 0.58f, h * 0.40f)
        )

        // Soft drifting clouds
        val cloudCol = orbColor.copy(alpha = (if (isNight) 0.12f else 0.42f) * alphaScale)
        drawOval(
            color = cloudCol,
            topLeft = Offset(w * 0.14f + cloudShift, h * 0.28f),
            size = Size(w * 0.30f, h * 0.025f)
        )
        drawOval(
            color = cloudCol,
            topLeft = Offset(w * 0.52f + cloudShift * 0.75f, h * 0.22f),
            size = Size(w * 0.28f, h * 0.020f)
        )

        // Far layered hills
        val horizonY = h * 0.72f
        val farPath = Path().apply {
            moveTo(0f, horizonY)
            quadraticTo(w * 0.25f, horizonY - h * 0.14f, w * 0.52f, horizonY - h * 0.05f)
            quadraticTo(w * 0.78f, horizonY - h * 0.16f, w, horizonY - h * 0.04f)
            lineTo(w, horizonY + 2f)
            lineTo(0f, horizonY + 2f)
            close()
        }
        drawPath(farPath, farRidge.copy(alpha = alphaScale))

        // Near rolling hills
        val nearPath = Path().apply {
            moveTo(0f, horizonY)
            quadraticTo(w * 0.18f, horizonY - h * 0.07f, w * 0.42f, horizonY - h * 0.02f)
            quadraticTo(w * 0.72f, horizonY - h * 0.09f, w, horizonY - h * 0.01f)
            lineTo(w, horizonY + 2f)
            lineTo(0f, horizonY + 2f)
            close()
        }
        drawPath(nearPath, nearRidge.copy(alpha = alphaScale))

        // Calm water
        drawRect(
            brush = Brush.verticalGradient(lakeColors, startY = horizonY, endY = h),
            topLeft = Offset(0f, horizonY),
            size = Size(w, h - horizonY)
        )

        // Quiet reflections
        val reflCol = orbColor.copy(alpha = 0.45f * alphaScale)
        val strokeW = 1.6f * (w / 360f).coerceIn(0.8f, 2f)
        listOf(0.06f, 0.11f, 0.16f, 0.21f).forEachIndexed { i, dyFrac ->
            val y = horizonY + h * dyFrac
            val halfSpan = w * (0.09f - i * 0.014f).coerceAtLeast(0.025f)
            drawLine(
                color = reflCol,
                start = Offset(w * 0.58f - halfSpan, y),
                end = Offset(w * 0.58f + halfSpan, y),
                strokeWidth = strokeW,
                cap = StrokeCap.Round
            )
        }
    }
}

/**
 * Static sampled route thumbnail (`76 x 64 dp`) for Routes list & Appearance preview.
 * Decoded off the main thread at compact thumbnail dimensions; zero animation loops.
 */
@Composable
fun BloomRouteThumbnail(
    city: BloomCityArt,
    isNight: Boolean,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val resId = bloomDrawableResFor(city, isNight)

    if (resId == null) {
        BloomNeutralHorizonScene(
            isNight = isNight,
            isOfflineDimmed = false,
            shouldAnimate = false,
            modifier = modifier
        )
        return
    }

    val thumb by produceState<ImageBitmap?>(initialValue = null, resId) {
        value = withContext(Dispatchers.IO) {
            BloomAssetCache.loadDecodedBitmap(
                context = context,
                resId = resId,
                reqW = 180,
                reqH = 152,
                isThumbnail = true
            )
        }
    }

    Box(
        modifier = modifier
            .background(bloomSkyBaseColor(city, isNight))
            .clipToBounds()
    ) {
        thumb?.let { img ->
            Image(
                bitmap = img,
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize()
            )
        }
    }
}
