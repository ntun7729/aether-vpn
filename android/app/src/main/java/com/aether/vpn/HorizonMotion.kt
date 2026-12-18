package com.aether.vpn

import android.provider.Settings
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext

/**
 * Shared HorizonMotion timing tokens matching the Aether Horizon quiet-lake motion system.
 * Always honors both system ANIMATOR_DURATION_SCALE == 0 and the user's Reduce motion toggle.
 * Never runs endless decorative loops or dispatches service commands.
 */
object HorizonMotion {
    const val PRESS_DOWN_MS = 80
    const val PRESS_SETTLE_MS = 130
    const val TAB_SWITCH_MS = 150
    const val DETAIL_OPEN_MS = 220
    const val DETAIL_CLOSE_MS = 180
    const val SUNRISE_CONFIRM_MS = 420
    const val SKY_TRANSITION_MS = 220
    const val EXPAND_MS = 180
    val StandardEasing = FastOutSlowInEasing
}

/**
 * Returns true when either the user enabled Reduce motion in Aether Appearance
 * OR Android's global animator duration scale is set to 0.
 */
@Composable
fun rememberEffectiveReducedMotion(userReducedMotion: Boolean): Boolean {
    val context = LocalContext.current
    val systemZero = remember(context) {
        try {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f
            ) == 0f
        } catch (_: Throwable) {
            false
        }
    }
    return userReducedMotion || systemZero
}

/**
 * Tactile press scale (80 ms to 0.98f, 130 ms settle) preserving fixed hit bounds.
 * Skips motion immediately when reduced motion is active.
 */
fun Modifier.horizonPressScale(
    reducedMotion: Boolean,
    enabled: Boolean = true
): Modifier = composed {
    if (reducedMotion || !enabled) return@composed this
    var pressed by remember { mutableStateOf(false) }
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.98f else 1f,
        animationSpec = tween(
            durationMillis = if (pressed) HorizonMotion.PRESS_DOWN_MS else HorizonMotion.PRESS_SETTLE_MS,
            easing = HorizonMotion.StandardEasing
        ),
        label = "horizonPressScale"
    )
    this
        .graphicsLayer {
            scaleX = scale
            scaleY = scale
        }
        .pointerInput(enabled) {
            awaitPointerEventScope {
                while (true) {
                    awaitFirstDown(requireUnconsumed = false)
                    pressed = true
                    waitForUpOrCancellation()
                    pressed = false
                }
            }
        }
}

/**
 * Performs one restrained haptic confirmation ONLY for deliberate user actions
 * (never for background retries or telemetry), honoring system haptic preferences.
 */
fun performSubtleConfirmHaptic(view: View) {
    try {
        val enabled = try {
            Settings.System.getInt(
                view.context.contentResolver,
                Settings.System.HAPTIC_FEEDBACK_ENABLED,
                1
            ) != 0
        } catch (_: Throwable) {
            view.isHapticFeedbackEnabled
        }
        if (enabled && view.isHapticFeedbackEnabled) {
            view.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
        }
    } catch (_: Throwable) {
    }
}

/**
 * Single-flight tap debounce guarding against accidental double connects, switches, or writes.
 */
class HorizonTapGuard(private val minIntervalMs: Long = 350L) {
    private var lastTriggerMs: Long = 0L

    fun allow(nowMs: Long = android.os.SystemClock.elapsedRealtime()): Boolean {
        if (nowMs - lastTriggerMs < minIntervalMs) return false
        lastTriggerMs = nowMs
        return true
    }
}
