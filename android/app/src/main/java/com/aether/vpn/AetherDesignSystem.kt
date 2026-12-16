package com.aether.vpn

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// ---------------------------------------------------------------------------
// AETHER v14.0 CALM OBSIDIAN DESIGN SYSTEM
// ---------------------------------------------------------------------------

private fun calmTitleCase(raw: String): String {
    val t = raw.trim()
    if (t.isEmpty()) return t
    // Convert legacy shouting ALL-CAPS labels into calm readable Title Case while preserving acronyms
    val letters = t.filter { it.isLetter() }
    val mostlyUpper = letters.isNotEmpty() && letters.count { it.isUpperCase() } >= (letters.length * 3) / 4
    if (!mostlyUpper) return t
    val acronyms = setOf("VPN", "DNS", "ECH", "SNI", "TLS", "HTTP", "ALPN", "UDP", "TCP", "IP", "IPv6", "AAAA", "FEC", "TOTP", "RTT", "0-RTT", "PSK", "AEAD", "QUANTA", "PHANTOM", "STRATA", "VORTEX", "HELIX", "uTLS", "DoH", "DoT", "DoQ", "PQ", "MTU", "QUIC", "H2", "H3", "WS", "ID", "URL")
    return t.split(" ").joinToString(" ") { w ->
        val clean = w.trim('(', ')', ',', '·', '/')
        val matched = acronyms.firstOrNull { it.equals(clean, ignoreCase = true) }
        when {
            matched != null -> w.replace(clean, matched, ignoreCase = true)
            w.equals("v5", ignoreCase = true) -> "v5"
            w.length <= 1 -> w
            else -> w.lowercase().replaceFirstChar { it.uppercase() }
        }
    }
}

@Composable
fun ObsidianGlassCard(
    title: String? = null,
    subtitle: String? = null,
    highlightAccent: Boolean = false,
    @Suppress("UNUSED_PARAMETER") liveModeBadge: Boolean? = null, // Intentionally omitted from header to keep UI calm & clutter-free
    cardColor: Color,
    elevatedColor: Color,
    borderColor: Color,
    @Suppress("UNUSED_PARAMETER") specularTop: Color,
    accent: Color,
    accentBright: Color,
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(18.dp)
    val isLightSurface = cardColor.luminance() > 0.5f
    val titleColor = if (highlightAccent) accentBright else if (isLightSurface) Color(0xFF12212A) else Color(0xFFE4E6EB)
    val subColor = if (isLightSurface) Color(0xFF465F6C) else Color(0xFF8B949E)
    val bgColor = if (highlightAccent) {
        elevatedColor.copy(alpha = 0.96f)
    } else {
        cardColor.copy(alpha = 0.96f)
    }
    val rimColor = if (highlightAccent) {
        accent.copy(alpha = 0.36f)
    } else {
        borderColor.copy(alpha = 0.72f)
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bgColor)
            .border(1.dp, rimColor, shape)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (title != null || trailing != null) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    if (title != null) {
                        Text(
                            text = calmTitleCase(title),
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = titleColor,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (!subtitle.isNullOrBlank()) {
                        Text(
                            text = subtitle,
                            fontSize = 11.5.sp,
                            color = subColor,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                if (trailing != null) {
                    Spacer(Modifier.width(10.dp))
                    trailing()
                }
            }
        }
        content()
    }
}

@Composable
fun GlassAccordionCard(
    title: String,
    summary: String,
    initiallyExpanded: Boolean = false,
    forceExpanded: Boolean = false,
    @Suppress("UNUSED_PARAMETER") liveModeBadge: Boolean? = null,
    cardColor: Color,
    elevatedColor: Color,
    recessedColor: Color,
    borderColor: Color,
    @Suppress("UNUSED_PARAMETER") specularTop: Color,
    accent: Color,
    accentBright: Color,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    var localExpanded by remember { mutableStateOf(initiallyExpanded) }
    val expanded = forceExpanded || localExpanded
    val chevronRot by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = tween(180),
        label = "accChev"
    )
    val shape = RoundedCornerShape(16.dp)
    val isLightSurface = cardColor.luminance() > 0.5f
    val accTitleColor = if (expanded) accentBright else if (isLightSurface) Color(0xFF12212A) else Color(0xFFE4E6EB)
    val accSubColor = if (isLightSurface) Color(0xFF465F6C) else Color(0xFF8B949E)
    val rimColor = if (expanded) accent.copy(alpha = 0.32f) else borderColor.copy(alpha = 0.65f)

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(if (expanded) elevatedColor.copy(alpha = 0.92f) else cardColor.copy(alpha = 0.92f))
            .border(1.dp, rimColor, shape)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(enabled = !forceExpanded) { localExpanded = !localExpanded }
                .padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Text(
                    text = calmTitleCase(title),
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = accTitleColor,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
                if (summary.isNotBlank()) {
                    Text(
                        text = summary,
                        fontSize = 11.5.sp,
                        color = accSubColor,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
            Box(
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(recessedColor)
                    .border(1.dp, borderColor, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Canvas(
                    modifier = Modifier
                        .size(12.dp)
                        .rotate(chevronRot)
                ) {
                    val p = Path().apply {
                        moveTo(size.width * 0.2f, size.height * 0.36f)
                        lineTo(size.width * 0.5f, size.height * 0.68f)
                        lineTo(size.width * 0.8f, size.height * 0.36f)
                    }
                    drawPath(
                        path = p,
                        color = if (expanded) accentBright else Color(0xFF9CA3AF),
                        style = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                    )
                }
            }
        }

        AnimatedVisibility(
            visible = expanded,
            enter = expandVertically(animationSpec = tween(200)) + fadeIn(tween(160)),
            exit = shrinkVertically(animationSpec = tween(160)) + fadeOut(tween(120))
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                content = content
            )
        }
    }
}
