package com.aether.vpn

import android.content.Context
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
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
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale

// ---------------------------------------------------------------------------
// AETHER v11.2.0 — CALM PROTON-INSPIRED DESIGN SYSTEM
// Soft charcoal-slate surfaces, clean sans-serif grouped lists, quiet semantic
// states, zero infinite animations, and strict single-line text guards.
// ---------------------------------------------------------------------------

enum class AppTab(val label: String) {
    HOME("Home"),
    SERVERS("Servers"),
    SETTINGS("Settings")
}

data class CalmPalette(
    val bg: Color,
    val card: Color,
    val elevated: Color,
    val recessed: Color,
    val border: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val accent: Color,
    val accentSoft: Color,
    val accentBright: Color,
    val onAccent: Color,
    val connected: Color,
    val connecting: Color,
    val danger: Color
)

fun buildCalmPalette(
    accentKey: String,
    amoledBlack: Boolean,
    dynamicPrimary: Color? = null,
    dynamicSecondary: Color? = null
): CalmPalette {
    val bg = if (amoledBlack) Color(0xFF000000) else Color(0xFF16141C)
    val card = if (amoledBlack) Color(0xFF0E0D14) else Color(0xFF1F1D29)
    val elevated = if (amoledBlack) Color(0xFF171620) else Color(0xFF282536)
    val recessed = if (amoledBlack) Color(0xFF07070B) else Color(0xFF131119)
    val border = if (amoledBlack) Color(0xFF23222E) else Color(0xFF2E2B3D)
    val textPrimary = Color(0xFFF2F1F6)
    val textSecondary = Color(0xFFA7A3B8)
    val textMuted = Color(0xFF77728A)
    val connected = Color(0xFF1EA885)
    val connecting = Color(0xFFD99B38)
    val danger = Color(0xFFDC6B7B)

    return when (accentKey.lowercase(Locale.US)) {
        "emerald" -> CalmPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed, border = border,
            textPrimary = textPrimary, textSecondary = textSecondary, textMuted = textMuted,
            accent = Color(0xFF1EA885),
            accentSoft = Color(0xFF1EA885).copy(alpha = 0.16f),
            accentBright = Color(0xFF4CC9A8),
            onAccent = Color(0xFF051C16),
            connected = connected, connecting = connecting, danger = danger
        )
        "ocean", "cyan" -> CalmPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed, border = border,
            textPrimary = textPrimary, textSecondary = textSecondary, textMuted = textMuted,
            accent = Color(0xFF3B82F6),
            accentSoft = Color(0xFF3B82F6).copy(alpha = 0.16f),
            accentBright = Color(0xFF7AB3FF),
            onAccent = Color(0xFFFFFFFF),
            connected = connected, connecting = connecting, danger = danger
        )
        "slate", "titanium", "monochrome" -> CalmPalette(
            bg = bg, card = card, elevated = elevated, recessed = recessed, border = border,
            textPrimary = textPrimary, textSecondary = textSecondary, textMuted = textMuted,
            accent = Color(0xFF8B95A8),
            accentSoft = Color(0xFF8B95A8).copy(alpha = 0.18f),
            accentBright = Color(0xFFCBD5E1),
            onAccent = Color(0xFF0E1117),
            connected = connected, connecting = connecting, danger = danger
        )
        "dynamic" -> {
            val acc = dynamicPrimary ?: Color(0xFF6D4AFF)
            val brt = dynamicSecondary ?: acc
            CalmPalette(
                bg = bg, card = card, elevated = elevated, recessed = recessed, border = border,
                textPrimary = textPrimary, textSecondary = textSecondary, textMuted = textMuted,
                accent = acc,
                accentSoft = acc.copy(alpha = 0.16f),
                accentBright = brt,
                onAccent = Color(0xFF0F0D16),
                connected = connected, connecting = connecting, danger = danger
            )
        }
        else -> CalmPalette(
            // Proton-inspired calm violet default
            bg = bg, card = card, elevated = elevated, recessed = recessed, border = border,
            textPrimary = textPrimary, textSecondary = textSecondary, textMuted = textMuted,
            accent = Color(0xFF6D4AFF),
            accentSoft = Color(0xFF6D4AFF).copy(alpha = 0.18f),
            accentBright = Color(0xFFA792FF),
            onAccent = Color(0xFFFFFFFF),
            connected = connected, connecting = connecting, danger = danger
        )
    }
}

val DefaultCalmPalette = buildCalmPalette("violet", false)
val LocalCalmPalette = compositionLocalOf { DefaultCalmPalette }

fun calmAccentName(key: String): String = when (key.lowercase(Locale.US)) {
    "emerald" -> "Calm Sage"
    "ocean", "cyan" -> "Ocean Blue"
    "slate", "titanium", "monochrome" -> "Mist Slate"
    "dynamic" -> "Wallpaper"
    else -> "Proton Violet"
}

fun triggerCalmHaptic(context: Context, connected: Boolean) {
    try {
        val vibrator = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.getSystemService(VibratorManager::class.java)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        } ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val effect = if (connected) {
                VibrationEffect.createOneShot(22L, 90)
            } else {
                VibrationEffect.createOneShot(14L, 60)
            }
            vibrator.vibrate(effect)
        }
    } catch (_: Throwable) {
    }
}

// ---------------------------------------------------------------------------
// TOP BAR & GROUPED LIST CONTAINERS
// ---------------------------------------------------------------------------

@Composable
fun CalmTopBar(
    title: String,
    onBack: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null
) {
    val p = LocalCalmPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(horizontal = 20.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (onBack != null) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(p.card)
                        .border(1.dp, p.border, CircleShape)
                        .clickable { onBack() },
                    contentAlignment = Alignment.Center
                ) {
                    CalmBackIcon(color = p.textPrimary, modifier = Modifier.size(16.dp))
                }
            }
            Text(
                text = title,
                fontSize = if (onBack != null) 19.sp else 23.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.3).sp,
                color = p.textPrimary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false)
            )
        }
        if (trailing != null) {
            Spacer(Modifier.width(12.dp))
            trailing()
        }
    }
}

@Composable
fun CalmSectionGroup(
    title: String? = null,
    footer: String? = null,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val p = LocalCalmPalette.current
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        if (!title.isNullOrBlank()) {
            Text(
                text = title,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                color = p.textSecondary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 6.dp)
            )
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(p.card)
                .border(1.dp, p.border, shape),
            content = content
        )
        if (!footer.isNullOrBlank()) {
            Text(
                text = footer,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                color = p.textMuted,
                modifier = Modifier.padding(horizontal = 6.dp)
            )
        }
    }
}

@Composable
fun CalmRowDivider() {
    val p = LocalCalmPalette.current
    HorizontalDivider(
        modifier = Modifier.padding(horizontal = 16.dp),
        thickness = 0.5.dp,
        color = p.border
    )
}

@Composable
fun CalmSettingRow(
    title: String,
    subtitle: String? = null,
    value: String? = null,
    valueColor: Color? = null,
    statusDot: Color? = null,
    showChevron: Boolean = true,
    onClick: () -> Unit
) {
    val p = LocalCalmPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 56.dp)
            .clickable { onClick() }
            .padding(horizontal = 16.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (statusDot != null) {
            Box(
                modifier = Modifier
                    .size(9.dp)
                    .clip(CircleShape)
                    .background(statusDot)
            )
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
                color = p.textPrimary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 13.sp,
                    lineHeight = 17.sp,
                    color = p.textSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        if (!value.isNullOrBlank()) {
            Text(
                text = value,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.Normal,
                color = valueColor ?: p.textSecondary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (showChevron) {
            CalmChevronIcon(color = p.textMuted, modifier = Modifier.size(14.dp))
        }
    }
}

@Composable
fun CalmToggleRow(
    title: String,
    subtitle: String? = null,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val p = LocalCalmPalette.current
    val haptic = LocalHapticFeedback.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 58.dp)
            .clickable {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onCheckedChange(!checked)
            }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
                color = p.textPrimary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 13.sp,
                    lineHeight = 17.sp,
                    color = p.textSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Switch(
            checked = checked,
            onCheckedChange = {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onCheckedChange(it)
            },
            colors = SwitchDefaults.colors(
                checkedThumbColor = p.onAccent,
                checkedTrackColor = p.accent,
                uncheckedThumbColor = p.textSecondary,
                uncheckedTrackColor = p.recessed,
                uncheckedBorderColor = p.border
            )
        )
    }
}

@Composable
fun CalmRadioRow(
    title: String,
    subtitle: String? = null,
    selected: Boolean,
    onClick: () -> Unit
) {
    val p = LocalCalmPalette.current
    val haptic = LocalHapticFeedback.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 56.dp)
            .background(if (selected) p.accentSoft.copy(alpha = 0.55f) else Color.Transparent)
            .clickable {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
            .padding(horizontal = 16.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Box(
            modifier = Modifier
                .size(20.dp)
                .clip(CircleShape)
                .border(
                    width = if (selected) 6.dp else 1.5.dp,
                    color = if (selected) p.accent else p.textMuted,
                    shape = CircleShape
                )
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = p.textPrimary,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 13.sp,
                    lineHeight = 17.sp,
                    color = p.textSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun CalmCollapsibleSection(
    title: String,
    summary: String,
    initiallyExpanded: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    val p = LocalCalmPalette.current
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val chevronRot by animateFloatAsState(
        targetValue = if (expanded) 90f else 0f,
        animationSpec = tween(160),
        label = "calmCollapseRot"
    )
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(p.card)
            .border(1.dp, p.border, shape)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 58.dp)
                .clickable { expanded = !expanded }
                .padding(horizontal = 16.dp, vertical = 13.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = title,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    color = p.textPrimary,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
                if (summary.isNotBlank()) {
                    Text(
                        text = summary,
                        fontSize = 13.sp,
                        color = p.textSecondary,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            CalmChevronIcon(
                color = p.textMuted,
                modifier = Modifier
                    .size(14.dp)
                    .rotate(chevronRot)
            )
        }
        AnimatedVisibility(
            visible = expanded,
            enter = expandVertically(tween(180)) + fadeIn(tween(150)),
            exit = shrinkVertically(tween(150)) + fadeOut(tween(120))
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                CalmRowDivider()
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                    content = content
                )
            }
        }
    }
}

@Composable
fun CalmTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String = "",
    singleLine: Boolean = true,
    isPassword: Boolean = false,
    monospace: Boolean = false,
    trailing: (@Composable () -> Unit)? = null
) {
    val p = LocalCalmPalette.current
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = label,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            color = p.textSecondary
        )
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = singleLine,
            textStyle = TextStyle(
                fontSize = 14.sp,
                fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
                color = p.textPrimary
            ),
            placeholder = if (placeholder.isNotBlank()) {
                {
                    Text(
                        text = placeholder,
                        fontSize = 13.5.sp,
                        color = p.textMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            } else null,
            visualTransformation = if (isPassword) PasswordVisualTransformation() else VisualTransformation.None,
            trailingIcon = trailing,
            shape = RoundedCornerShape(14.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = p.recessed,
                unfocusedContainerColor = p.recessed,
                focusedBorderColor = p.accent,
                unfocusedBorderColor = p.border,
                cursorColor = p.accentBright,
                focusedTextColor = p.textPrimary,
                unfocusedTextColor = p.textPrimary
            ),
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@Composable
fun CalmChipRow(
    options: List<Pair<String, String>>,
    selectedKey: String,
    onSelect: (String) -> Unit
) {
    val p = LocalCalmPalette.current
    val haptic = LocalHapticFeedback.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        options.forEach { (key, label) ->
            val active = selectedKey.equals(key, ignoreCase = true)
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (active) p.accent else p.recessed)
                    .border(1.dp, if (active) p.accent else p.border, RoundedCornerShape(12.dp))
                    .clickable {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSelect(key)
                    },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    fontSize = 13.sp,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (active) p.onAccent else p.textSecondary,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FLAT 3-TAB BOTTOM BAR & FLOATING SAVE PILL
// ---------------------------------------------------------------------------

@Composable
fun CalmBottomBar(
    selectedTab: AppTab,
    onSelect: (AppTab) -> Unit,
    hasUpdateBadge: Boolean,
    modifier: Modifier = Modifier
) {
    val p = LocalCalmPalette.current
    val haptic = LocalHapticFeedback.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(p.card)
    ) {
        HorizontalDivider(thickness = 0.5.dp, color = p.border)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .height(64.dp)
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            AppTab.entries.forEach { tab ->
                val active = tab == selectedTab
                val tint by animateColorAsState(
                    targetValue = if (active) p.accentBright else p.textMuted,
                    animationSpec = tween(160),
                    label = "tabTint_${tab.name}"
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(52.dp)
                        .clip(RoundedCornerShape(14.dp))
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
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Box {
                            CalmTabIcon(
                                tab = tab,
                                color = tint,
                                modifier = Modifier.size(20.dp)
                            )
                            if (tab == AppTab.SETTINGS && hasUpdateBadge) {
                                Box(
                                    modifier = Modifier
                                        .align(Alignment.TopEnd)
                                        .offset(x = 4.dp, y = (-2).dp)
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(p.connecting)
                                )
                            }
                        }
                        Text(
                            text = tab.label,
                            fontSize = 12.sp,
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

@Composable
fun CalmSaveBar(
    visible: Boolean,
    label: String,
    isLiveOnly: Boolean,
    onApply: () -> Unit,
    modifier: Modifier = Modifier
) {
    val p = LocalCalmPalette.current
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(tween(150)) + expandVertically(expandFrom = Alignment.Bottom),
        exit = fadeOut(tween(120)) + shrinkVertically(shrinkTowards = Alignment.Bottom),
        modifier = modifier
    ) {
        val bg = if (isLiveOnly) p.accent else p.connecting
        val txtColor = if (isLiveOnly) p.onAccent else Color(0xFF1A1102)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 10.dp)
                .height(50.dp)
                .clip(RoundedCornerShape(15.dp))
                .background(bg)
                .clickable { onApply() },
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = label,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = txtColor,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

// ---------------------------------------------------------------------------
// MINIMALIST STATIC VECTOR ICONS
// ---------------------------------------------------------------------------

@Composable
fun CalmShieldIcon(
    color: Color,
    checked: Boolean = false,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sw = (w * 0.075f).coerceAtLeast(1.8.dp.toPx())
        val shield = Path().apply {
            moveTo(w * 0.50f, h * 0.10f)
            lineTo(w * 0.84f, h * 0.24f)
            lineTo(w * 0.84f, h * 0.52f)
            cubicTo(w * 0.84f, h * 0.72f, w * 0.68f, h * 0.84f, w * 0.50f, h * 0.91f)
            cubicTo(w * 0.32f, h * 0.84f, w * 0.16f, h * 0.72f, w * 0.16f, h * 0.52f)
            lineTo(w * 0.16f, h * 0.24f)
            close()
        }
        drawPath(
            path = shield,
            color = color,
            style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
        if (checked) {
            val check = Path().apply {
                moveTo(w * 0.36f, h * 0.51f)
                lineTo(w * 0.46f, h * 0.61f)
                lineTo(w * 0.66f, h * 0.40f)
            }
            drawPath(
                path = check,
                color = color,
                style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
            )
        }
    }
}

@Composable
fun CalmBackIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sw = 1.9.dp.toPx()
        val p = Path().apply {
            moveTo(size.width * 0.64f, size.height * 0.18f)
            lineTo(size.width * 0.32f, size.height * 0.50f)
            lineTo(size.width * 0.64f, size.height * 0.82f)
        }
        drawPath(p, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
fun CalmChevronIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val sw = 1.7.dp.toPx()
        val p = Path().apply {
            moveTo(size.width * 0.34f, size.height * 0.20f)
            lineTo(size.width * 0.66f, size.height * 0.50f)
            lineTo(size.width * 0.34f, size.height * 0.80f)
        }
        drawPath(p, color = color, style = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
private fun CalmTabIcon(tab: AppTab, color: Color, modifier: Modifier = Modifier) {
    when (tab) {
        AppTab.HOME -> CalmShieldIcon(color = color, checked = false, modifier = modifier)
        AppTab.SERVERS -> Canvas(modifier = modifier) {
            val sw = 1.7.dp.toPx()
            val w = size.width
            val h = size.height
            drawCircle(color = color, radius = w * 0.39f, style = Stroke(width = sw))
            drawLine(color = color.copy(alpha = 0.7f), start = Offset(w * 0.13f, h * 0.50f), end = Offset(w * 0.87f, h * 0.50f), strokeWidth = sw * 0.8f)
            drawOval(
                color = color.copy(alpha = 0.7f),
                topLeft = Offset(w * 0.31f, h * 0.11f),
                size = androidx.compose.ui.geometry.Size(w * 0.38f, h * 0.78f),
                style = Stroke(width = sw * 0.8f)
            )
        }
        AppTab.SETTINGS -> Canvas(modifier = modifier) {
            val sw = 1.7.dp.toPx()
            val w = size.width
            val h = size.height
            val ys = listOf(h * 0.27f, h * 0.50f, h * 0.73f)
            val xs = listOf(w * 0.36f, w * 0.66f, w * 0.44f)
            ys.forEachIndexed { i, y ->
                drawLine(color = color.copy(alpha = 0.65f), start = Offset(w * 0.14f, y), end = Offset(w * 0.86f, y), strokeWidth = sw, cap = StrokeCap.Round)
                drawCircle(color = color, radius = w * 0.10f, center = Offset(xs[i], y))
            }
        }
    }
}
