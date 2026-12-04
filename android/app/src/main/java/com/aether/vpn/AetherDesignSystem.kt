package com.aether.vpn

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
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
import androidx.compose.ui.draw.shadow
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
// AETHER v11.0.0 "OBSIDIAN COCKPIT" DESIGN SYSTEM
// Layered frosted obsidian glass surfaces, specular hairline borders,
// collapsible accordions, LIVE/RECONNECT badges, and 4-tab Floating Glass Dock.
// ---------------------------------------------------------------------------

enum class CockpitTab(val label: String) {
    COCKPIT("Cockpit"),
    NODES("Nodes"),
    ENGINE("Engine"),
    SYSTEM("System")
}

@Composable
fun ApplyModeBadge(
    isLive: Boolean,
    accentBright: Color,
    modifier: Modifier = Modifier
) {
    val dotColor = if (isLive) accentBright else Color(0xFFFBBF24)
    val label = if (isLive) "LIVE" else "RECONNECT"
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(dotColor.copy(alpha = 0.12f))
            .border(1.dp, dotColor.copy(alpha = 0.30f), RoundedCornerShape(999.dp))
            .padding(horizontal = 7.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Box(
            modifier = Modifier
                .size(5.dp)
                .clip(CircleShape)
                .background(dotColor)
        )
        Text(
            text = label,
            fontSize = 8.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.6.sp,
            color = dotColor
        )
    }
}

@Composable
fun ObsidianGlassCard(
    title: String? = null,
    subtitle: String? = null,
    highlightAccent: Boolean = false,
    liveModeBadge: Boolean? = null, // true = LIVE, false = RECONNECT, null = none
    cardColor: Color,
    elevatedColor: Color,
    borderColor: Color,
    specularTop: Color,
    accent: Color,
    accentBright: Color,
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(20.dp)
    val bgBrush = Brush.verticalGradient(
        colors = if (highlightAccent) {
            listOf(
                accent.copy(alpha = 0.14f),
                cardColor.copy(alpha = 0.94f),
                cardColor.copy(alpha = 0.98f)
            )
        } else {
            listOf(
                elevatedColor.copy(alpha = 0.72f),
                cardColor.copy(alpha = 0.92f)
            )
        }
    )
    val rimBrush = Brush.linearGradient(
        colors = if (highlightAccent) {
            listOf(
                accentBright.copy(alpha = 0.62f),
                accent.copy(alpha = 0.25f),
                borderColor.copy(alpha = 0.45f)
            )
        } else {
            listOf(
                specularTop.copy(alpha = 0.18f),
                borderColor.copy(alpha = 0.70f),
                borderColor.copy(alpha = 0.30f)
            )
        }
    )

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bgBrush)
            .border(1.dp, rimBrush, shape)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (title != null || trailing != null || liveModeBadge != null) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        if (title != null) {
                            Text(
                                text = title,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 1.1.sp,
                                color = if (highlightAccent) accentBright else Color(0xFF9CA3AF),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (liveModeBadge != null) {
                            ApplyModeBadge(isLive = liveModeBadge, accentBright = accentBright)
                        }
                    }
                    if (!subtitle.isNullOrBlank()) {
                        Text(
                            text = subtitle,
                            fontSize = 11.sp,
                            color = Color(0xFF8B93A1),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                if (trailing != null) {
                    Spacer(Modifier.width(8.dp))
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
    liveModeBadge: Boolean? = null,
    cardColor: Color,
    elevatedColor: Color,
    recessedColor: Color,
    borderColor: Color,
    specularTop: Color,
    accent: Color,
    accentBright: Color,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    var localExpanded by remember { mutableStateOf(initiallyExpanded) }
    val expanded = forceExpanded || localExpanded
    val chevronRot by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
        label = "accChev"
    )
    val shape = RoundedCornerShape(18.dp)
    val rimBrush = Brush.linearGradient(
        colors = if (expanded) {
            listOf(accentBright.copy(alpha = 0.40f), borderColor.copy(alpha = 0.65f))
        } else {
            listOf(specularTop.copy(alpha = 0.14f), borderColor.copy(alpha = 0.55f))
        }
    )

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(
                Brush.verticalGradient(
                    listOf(elevatedColor.copy(alpha = if (expanded) 0.72f else 0.52f), cardColor.copy(alpha = 0.90f))
                )
            )
            .border(1.dp, rimBrush, shape)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { localExpanded = !localExpanded }
                .padding(horizontal = 15.dp, vertical = 13.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    Text(
                        text = title,
                        fontSize = 10.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.9.sp,
                        color = if (expanded) accentBright else Color(0xFFD4D4D8),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (liveModeBadge != null) {
                        ApplyModeBadge(isLive = liveModeBadge, accentBright = accentBright)
                    }
                }
                if (summary.isNotBlank()) {
                    Text(
                        text = summary,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFF9CA3AF),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Box(
                modifier = Modifier
                    .size(26.dp)
                    .clip(CircleShape)
                    .background(recessedColor.copy(alpha = 0.85f))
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
                        color = if (expanded) accentBright else Color(0xFFA1A1AA),
                        style = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                    )
                }
            }
        }

        AnimatedVisibility(
            visible = expanded,
            enter = expandVertically(animationSpec = tween(220)) + fadeIn(tween(180)),
            exit = shrinkVertically(animationSpec = tween(180)) + fadeOut(tween(140))
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 15.dp, end = 15.dp, bottom = 15.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                content = content
            )
        }
    }
}

@Composable
fun SegmentedGlassBar(
    items: List<Pair<String, String>>, // key -> label
    selectedKey: String,
    onSelect: (String) -> Unit,
    cardColor: Color,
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
            .height(42.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(recessedColor.copy(alpha = 0.92f))
            .border(1.dp, borderColor, RoundedCornerShape(14.dp))
            .padding(3.dp)
    ) {
        val segW = maxWidth / items.size.coerceAtLeast(1)
        val pillX by animateDpAsState(
            targetValue = segW * selIdx,
            animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMediumLow),
            label = "segPillX"
        )

        Box(
            modifier = Modifier
                .offset(x = pillX)
                .width(segW)
                .fillMaxHeight()
                .clip(RoundedCornerShape(11.dp))
                .background(
                    Brush.horizontalGradient(
                        listOf(accent.copy(alpha = 0.92f), accentBright.copy(alpha = 0.96f))
                    )
                )
        )

        Row(modifier = Modifier.fillMaxWidth().fillMaxHeight()) {
            items.forEachIndexed { idx, (key, label) ->
                val active = idx == selIdx
                val txtColor by animateColorAsState(
                    targetValue = if (active) onAccent else Color(0xFFA1A1AA),
                    animationSpec = tween(160),
                    label = "segTxt$idx"
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(11.dp))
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
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                        letterSpacing = 0.4.sp,
                        color = txtColor,
                        maxLines = 1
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
    connected: Boolean,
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
                .height(62.dp)
                .shadow(
                    elevation = 20.dp,
                    shape = RoundedCornerShape(24.dp),
                    ambientColor = Color.Black,
                    spotColor = accent.copy(alpha = if (connected) 0.35f else 0.14f)
                )
                .clip(RoundedCornerShape(24.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(elevatedColor.copy(alpha = 0.94f), cardColor.copy(alpha = 0.97f))
                    )
                )
                .border(
                    width = 1.dp,
                    brush = Brush.linearGradient(
                        listOf(
                            Color.White.copy(alpha = 0.18f),
                            borderColor.copy(alpha = 0.75f),
                            accent.copy(alpha = if (connected) 0.35f else 0.15f)
                        )
                    ),
                    shape = RoundedCornerShape(24.dp)
                )
                .padding(5.dp)
        ) {
            val itemW = maxWidth / tabs.size
            val pillX by animateDpAsState(
                targetValue = itemW * selIdx,
                animationSpec = spring(dampingRatio = 0.72f, stiffness = Spring.StiffnessMediumLow),
                label = "dockPillX"
            )

            Box(
                modifier = Modifier
                    .offset(x = pillX)
                    .width(itemW)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(19.dp))
                    .background(
                        Brush.verticalGradient(
                            listOf(accent.copy(alpha = 0.28f), accent.copy(alpha = 0.14f))
                        )
                    )
                    .border(
                        width = 1.dp,
                        color = accentBright.copy(alpha = 0.45f),
                        shape = RoundedCornerShape(19.dp)
                    )
            )

            Row(modifier = Modifier.fillMaxWidth().fillMaxHeight()) {
                tabs.forEach { tab ->
                    val active = tab == selectedTab
                    val tint by animateColorAsState(
                        targetValue = if (active) accentBright else Color(0xFF9CA3AF),
                        animationSpec = tween(180),
                        label = "dockTint_${tab.name}"
                    )
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(19.dp))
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
                                    modifier = Modifier.size(19.dp)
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
                                fontSize = 9.5.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                letterSpacing = 0.3.sp,
                                color = tint,
                                maxLines = 1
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
                // Precision Quantum Core ring + center dot
                drawCircle(color = color, radius = w * 0.38f, style = Stroke(width = sw))
                drawCircle(color = color.copy(alpha = 0.55f), radius = w * 0.21f, style = Stroke(width = sw * 0.7f))
                drawCircle(color = color, radius = w * 0.09f)
            }
            CockpitTab.NODES -> {
                // Multi-node orbital network triangle
                val top = Offset(cx, h * 0.16f)
                val bl = Offset(w * 0.18f, h * 0.80f)
                val br = Offset(w * 0.82f, h * 0.80f)
                drawLine(color = color.copy(alpha = 0.65f), start = top, end = bl, strokeWidth = sw * 0.8f)
                drawLine(color = color.copy(alpha = 0.65f), start = top, end = br, strokeWidth = sw * 0.8f)
                drawLine(color = color.copy(alpha = 0.65f), start = bl, end = br, strokeWidth = sw * 0.8f)
                drawCircle(color = color, radius = w * 0.12f, center = top)
                drawCircle(color = color, radius = w * 0.11f, center = bl)
                drawCircle(color = color, radius = w * 0.11f, center = br)
            }
            CockpitTab.ENGINE -> {
                // Sliders / Protocol Control Deck (3 precision tracks + knobs)
                val ys = listOf(h * 0.24f, h * 0.50f, h * 0.76f)
                val xs = listOf(w * 0.35f, w * 0.68f, w * 0.44f)
                ys.forEachIndexed { idx, y ->
                    drawLine(color = color.copy(alpha = 0.55f), start = Offset(w * 0.12f, y), end = Offset(w * 0.88f, y), strokeWidth = sw, cap = StrokeCap.Round)
                    drawCircle(color = color, radius = w * 0.11f, center = Offset(xs[idx], y))
                }
            }
            CockpitTab.SYSTEM -> {
                // Tactical Radar / System Shield Hexagon
                val r = w * 0.40f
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
        enter = fadeIn(tween(180)) + expandVertically(expandFrom = Alignment.Bottom),
        exit = fadeOut(tween(140)) + shrinkVertically(shrinkTowards = Alignment.Bottom),
        modifier = modifier
    ) {
        val barA = if (isLiveOnly) accent else Color(0xFFD97706)
        val barB = if (isLiveOnly) accentBright else Color(0xFFFBBF24)
        val txtColor = if (isLiveOnly) onAccent else Color(0xFF1A1102)

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 6.dp)
                .shadow(16.dp, RoundedCornerShape(999.dp), spotColor = barB.copy(alpha = 0.55f))
                .clip(RoundedCornerShape(999.dp))
                .background(Brush.horizontalGradient(listOf(barA, barB)))
                .clickable { onApply() }
                .padding(horizontal = 20.dp, vertical = 13.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(txtColor)
            )
            Spacer(Modifier.width(9.dp))
            Text(
                text = label,
                fontSize = 12.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.5.sp,
                color = txtColor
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
    val shape = RoundedCornerShape(16.dp)
    Row(
        modifier = modifier
            .clip(shape)
            .background(
                if (selected) orbColor.copy(alpha = 0.16f) else cardColor.copy(alpha = 0.82f)
            )
            .border(
                width = if (selected) 1.3.dp else 1.dp,
                color = if (selected) orbBright else borderColor,
                shape = shape
            )
            .clickable { onClick() }
            .padding(horizontal = 11.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp)
    ) {
        Box(
            modifier = Modifier
                .size(22.dp)
                .clip(CircleShape)
                .background(Brush.radialGradient(listOf(orbBright, orbColor, Color(0xFF07070A))))
                .border(1.dp, Color.White.copy(alpha = if (selected) 0.45f else 0.18f), CircleShape)
        )
        Text(
            text = title,
            fontSize = 11.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            color = if (selected) Color(0xFFF4F4F5) else Color(0xFFA1A1AA),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
