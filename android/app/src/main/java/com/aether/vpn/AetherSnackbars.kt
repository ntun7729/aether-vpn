package com.aether.vpn

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

enum class BannerTone {
    SUCCESS,
    INFO,
    WARNING,
    ERROR
}

data class AetherBannerMessage(
    val id: Long = System.currentTimeMillis(),
    val text: String,
    val tone: BannerTone = BannerTone.INFO
)

/**
 * Sleek in-app floating pill banner replacing clunky Android system Toast popups.
 * Strictly single/double-line horizontal layout so text never wraps vertically.
 */
@Composable
fun AetherFloatingBannerHost(
    message: AetherBannerMessage?,
    cardColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    textColor: Color = Color(0xFFF1F5F9)
) {
    LaunchedEffect(message?.id) {
        if (message != null) {
            delay(2600L)
            onDismiss()
        }
    }

    AnimatedVisibility(
        visible = message != null,
        enter = slideInVertically(
            animationSpec = spring(
                dampingRatio = Spring.DampingRatioMediumBouncy,
                stiffness = Spring.StiffnessMedium
            )
        ) { -it } + fadeIn(tween(160)),
        exit = slideOutVertically(tween(180)) { -it } + fadeOut(tween(140)),
        modifier = modifier
    ) {
        val cur = message ?: return@AnimatedVisibility
        val dotColor = when (cur.tone) {
            BannerTone.SUCCESS -> accentBright
            BannerTone.INFO -> Color(0xFF38BDF8)
            BannerTone.WARNING -> Color(0xFFF59E0B)
            BannerTone.ERROR -> Color(0xFFF43F5E)
        }
        val rimColor = when (cur.tone) {
            BannerTone.SUCCESS -> accent.copy(alpha = 0.55f)
            BannerTone.INFO -> Color(0xFF38BDF8).copy(alpha = 0.45f)
            BannerTone.WARNING -> Color(0xFFF59E0B).copy(alpha = 0.55f)
            BannerTone.ERROR -> Color(0xFFF43F5E).copy(alpha = 0.55f)
        }
        val shape = RoundedCornerShape(999.dp)
        Row(
            modifier = Modifier
                .padding(horizontal = 20.dp)
                .shadow(14.dp, shape, ambientColor = Color.Black.copy(alpha = 0.65f))
                .clip(shape)
                .background(cardColor.copy(alpha = 0.96f))
                .border(1.dp, rimColor.takeIf { it != Color.Unspecified } ?: borderColor, shape)
                .clickable { onDismiss() }
                .padding(horizontal = 15.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(dotColor)
            )
            Text(
                text = cur.text,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Medium,
                color = textColor,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/**
 * Well-proportioned pill button that NEVER breaks words vertically character-by-character.
 */
@Composable
fun AetherSafePill(
    text: String,
    selected: Boolean,
    accent: Color,
    accentBright: Color,
    surfaceColor: Color,
    borderColor: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(12.dp)
    Box(
        modifier = modifier
            .clip(shape)
            .background(if (selected) accent.copy(alpha = 0.20f) else surfaceColor)
            .border(
                width = 1.dp,
                color = if (selected) accentBright.copy(alpha = 0.65f) else borderColor,
                shape = shape
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 9.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = if (selected) accentBright else Color(0xFFCBD5E1),
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}
