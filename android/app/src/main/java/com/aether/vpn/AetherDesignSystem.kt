package com.aether.vpn

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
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
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// ---------------------------------------------------------------------------
// AETHER v11.1.0 CALM OBSIDIAN DESIGN SYSTEM
// Zero visual overload, zero vertigo/motion triggers, crisp readable typography,
// and strict single-line pill guards so no badge or word ever wraps vertically.
// ---------------------------------------------------------------------------

enum class CockpitTab(val label: String) {
    COCKPIT("Home"),
    NODES("Servers"),
    ENGINE("Settings"),
    SYSTEM("System")
}

private fun calmTitleCase(raw: String): String {
    val t = raw.trim()
    if (t.isEmpty()) return t
    // Convert legacy shouting ALL-CAPS labels into calm readable Title Case while preserving acronyms
    val letters = t.filter { it.isLetter() }
    val mostlyUpper = letters.isNotEmpty() && letters.count { it.isUpperCase() } >= (letters.length * 3) / 4
    if (!mostlyUpper) return t
    val acronyms = setOf("VPN", "DNS", "ECH", "SNI", "TLS", "HTTP", "ALPN", "UDP", "TCP", "IP", "IPv6", "AAAA", "FEC", "TOTP", "RTT", "0-RTT", "PSK", "AEAD", "PHANTOM", "uTLS", "DoH", "DoT", "PQ", "MTU", "QUIC", "H2", "H3", "WS", "ID", "URL")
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
                            color = if (highlightAccent) accentBright else Color(0xFFE4E6EB),
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (!subtitle.isNullOrBlank()) {
                        Text(
                            text = subtitle,
                            fontSize = 11.5.sp,
                            color = Color(0xFF8B949E),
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
                .clickable { localExpanded = !localExpanded }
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
                    color = if (expanded) accentBright else Color(0xFFE4E6EB),
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
                if (summary.isNotBlank()) {
                    Text(
                        text = summary,
                        fontSize = 11.5.sp,
                        color = Color(0xFF8B949E),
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

@Composable
fun SegmentedGlassBar(
    items: List<Pair<String, String>>,
    selectedKey: String,
    onSelect: (String) -> Unit,
    @Suppress("UNUSED_PARAMETER") cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onAccent: Color,
    modifier: Modifier = Modifier
) {
    val haptic = LocalHapticFeedback.current
    val selIdx = items.indexOfFirst { it.first == selectedKey }.coerceAtLeast(0)

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .height(44.dp)
            .clip(RoundedCornerShape(13.dp))
            .background(recessedColor)
            .border(1.dp, borderColor, RoundedCornerShape(13.dp))
            .padding(3.dp)
    ) {
        val segW = maxWidth / items.size.coerceAtLeast(1)
        val pillX by animateDpAsState(
            targetValue = segW * selIdx,
            animationSpec = tween(180),
            label = "segPillX"
        )

        Box(
            modifier = Modifier
                .offset(x = pillX)
                .width(segW)
                .fillMaxHeight()
                .clip(RoundedCornerShape(10.dp))
                .background(accent)
        )

        Row(modifier = Modifier.fillMaxWidth().fillMaxHeight()) {
            items.forEachIndexed { idx, (key, label) ->
                val active = idx == selIdx
                val txtColor by animateColorAsState(
                    targetValue = if (active) onAccent else Color(0xFF9CA3AF),
                    animationSpec = tween(150),
                    label = "segTxt$idx"
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null
                        ) {
                            if (!active) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSelect(key)
                            }
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        fontSize = 12.5.sp,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                        color = txtColor,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
fun FloatingGlassDock(
    selectedTab: CockpitTab,
    onSelect: (CockpitTab) -> Unit,
    hasUpdateBadge: Boolean,
    @Suppress("UNUSED_PARAMETER") connected: Boolean,
    cardColor: Color,
    elevatedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    modifier: Modifier = Modifier
) {
    val haptic = LocalHapticFeedback.current
    val tabs = CockpitTab.entries
    val selIdx = tabs.indexOf(selectedTab).coerceAtLeast(0)

    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 18.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(60.dp)
                .clip(RoundedCornerShape(20.dp))
                .background(elevatedColor.copy(alpha = 0.97f))
                .border(1.dp, borderColor, RoundedCornerShape(20.dp))
                .padding(5.dp)
        ) {
            val itemW = maxWidth / tabs.size
            val pillX by animateDpAsState(
                targetValue = itemW * selIdx,
                animationSpec = tween(180),
                label = "dockPillX"
            )

            Box(
                modifier = Modifier
                    .offset(x = pillX)
                    .width(itemW)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(15.dp))
                    .background(accent.copy(alpha = 0.16f))
            )

            Row(modifier = Modifier.fillMaxWidth().fillMaxHeight()) {
                tabs.forEach { tab ->
                    val active = tab == selectedTab
                    val tint by animateColorAsState(
                        targetValue = if (active) accentBright else Color(0xFF8B949E),
                        animationSpec = tween(160),
                        label = "dockTint_${tab.name}"
                    )
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(15.dp))
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null
                            ) {
                                if (!active) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSelect(tab)
                                }
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Box {
                                DockVectorIcon(
                                    tab = tab,
                                    color = tint,
                                    modifier = Modifier.size(18.dp)
                                )
                                if (tab == CockpitTab.SYSTEM && hasUpdateBadge) {
                                    Box(
                                        modifier = Modifier
                                            .align(Alignment.TopEnd)
                                            .offset(x = 4.dp, y = (-2).dp)
                                            .size(7.dp)
                                            .clip(CircleShape)
                                            .background(Color(0xFFFBBF24))
                                    )
                                }
                            }
                            Text(
                                text = tab.label,
                                fontSize = 10.5.sp,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                                color = tint,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DockVectorIcon(
    tab: CockpitTab,
    color: Color,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier) {
        val sw = 1.75.dp.toPx()
        val w = size.width
        val h = size.height
        val cx = w / 2f
        val cy = h / 2f
        when (tab) {
            CockpitTab.COCKPIT -> {
                drawCircle(color = color, radius = w * 0.36f, style = Stroke(width = sw))
                drawCircle(color = color, radius = w * 0.11f)
            }
            CockpitTab.NODES -> {
                val top = Offset(cx, h * 0.18f)
                val bl = Offset(w * 0.20f, h * 0.80f)
                val br = Offset(w * 0.80f, h * 0.80f)
                drawLine(color = color.copy(alpha = 0.65f), start = top, end = bl, strokeWidth = sw * 0.8f)
                drawLine(color = color.copy(alpha = 0.65f), start = top, end = br, strokeWidth = sw * 0.8f)
                drawLine(color = color.copy(alpha = 0.65f), start = bl, end = br, strokeWidth = sw * 0.8f)
                drawCircle(color = color, radius = w * 0.11f, center = top)
                drawCircle(color = color, radius = w * 0.10f, center = bl)
                drawCircle(color = color, radius = w * 0.10f, center = br)
            }
            CockpitTab.ENGINE -> {
                val ys = listOf(h * 0.25f, h * 0.50f, h * 0.75f)
                val xs = listOf(w * 0.35f, w * 0.68f, w * 0.44f)
                ys.forEachIndexed { idx, y ->
                    drawLine(color = color.copy(alpha = 0.55f), start = Offset(w * 0.14f, y), end = Offset(w * 0.86f, y), strokeWidth = sw, cap = StrokeCap.Round)
                    drawCircle(color = color, radius = w * 0.10f, center = Offset(xs[idx], y))
                }
            }
            CockpitTab.SYSTEM -> {
                val r = w * 0.38f
                val p = Path().apply {
                    moveTo(cx, cy - r)
                    lineTo(cx + r * 0.86f, cy - r * 0.48f)
                    lineTo(cx + r * 0.86f, cy + r * 0.48f)
                    lineTo(cx, cy + r)
                    lineTo(cx - r * 0.86f, cy + r * 0.48f)
                    lineTo(cx - r * 0.86f, cy - r * 0.48f)
                    close()
                }
                drawPath(p, color = color, style = Stroke(width = sw, join = StrokeJoin.Round))
                drawRoundRect(
                    color = color,
                    topLeft = Offset(cx - w * 0.08f, cy - h * 0.08f),
                    size = Size(w * 0.16f, h * 0.16f),
                    cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx())
                )
            }
        }
    }
}

@Composable
fun SmartFloatingApplyBar(
    visible: Boolean,
    label: String,
    isLiveOnly: Boolean,
    accent: Color,
    accentBright: Color,
    onAccent: Color,
    onApply: () -> Unit,
    modifier: Modifier = Modifier
) {
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(tween(150)) + expandVertically(expandFrom = Alignment.Bottom),
        exit = fadeOut(tween(120)) + shrinkVertically(shrinkTowards = Alignment.Bottom),
        modifier = modifier
    ) {
        val bg = if (isLiveOnly) accent else Color(0xFFD97706)
        val txtColor = if (isLiveOnly) onAccent else Color(0xFF1A1102)

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 6.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(bg)
                .clickable { onApply() }
                .padding(horizontal = 20.dp, vertical = 13.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = txtColor,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun ThemeOrbTile(
    title: String,
    orbColor: Color,
    orbBright: Color,
    selected: Boolean,
    cardColor: Color,
    borderColor: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(14.dp)
    Row(
        modifier = modifier
            .clip(shape)
            .background(if (selected) orbColor.copy(alpha = 0.14f) else cardColor)
            .border(1.dp, if (selected) orbBright.copy(alpha = 0.7f) else borderColor, shape)
            .clickable { onClick() }
            .padding(horizontal = 12.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Box(
            modifier = Modifier
                .size(18.dp)
                .clip(CircleShape)
                .background(Brush.radialGradient(listOf(orbBright, orbColor)))
        )
        Text(
            text = title,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = if (selected) Color(0xFFF4F4F5) else Color(0xFF9CA3AF),
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}
