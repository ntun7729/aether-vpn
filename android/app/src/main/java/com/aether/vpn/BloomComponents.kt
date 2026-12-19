package com.aether.vpn

import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Aether Bloom 2.0 native editorial UI primitives and vector iconography.
 */

@Composable
fun BloomLogoMark(
    color: Color,
    modifier: Modifier = Modifier.size(26.dp)
) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val sx = w / 30f
        val sy = h / 30f
        val pivot = Offset(15f * sx, 15f * sy)
        for (j in 0 until 5) {
            rotate(degrees = j * 72f, pivot = pivot) {
                drawOval(
                    color = color,
                    topLeft = Offset((15f - 4.7f) * sx, (8f - 7f) * sy),
                    size = Size(9.4f * sx, 14f * sy)
                )
            }
        }
    }
}

@Composable
fun BloomIconSliders(color: Color, modifier: Modifier = Modifier.size(20.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        val st = Stroke(width = 1.9f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(3f * s, 5f * s), Offset(10f * s, 5f * s), st.width, StrokeCap.Round)
        drawLine(color, Offset(14f * s, 5f * s), Offset(21f * s, 5f * s), st.width, StrokeCap.Round)
        drawLine(color, Offset(14f * s, 3f * s), Offset(14f * s, 7f * s), st.width, StrokeCap.Round)

        drawLine(color, Offset(3f * s, 12f * s), Offset(8f * s, 12f * s), st.width, StrokeCap.Round)
        drawLine(color, Offset(12f * s, 12f * s), Offset(21f * s, 12f * s), st.width, StrokeCap.Round)
        drawLine(color, Offset(8f * s, 10f * s), Offset(8f * s, 14f * s), st.width, StrokeCap.Round)

        drawLine(color, Offset(3f * s, 19f * s), Offset(12f * s, 19f * s), st.width, StrokeCap.Round)
        drawLine(color, Offset(16f * s, 19f * s), Offset(21f * s, 19f * s), st.width, StrokeCap.Round)
        drawLine(color, Offset(16f * s, 17f * s), Offset(16f * s, 21f * s), st.width, StrokeCap.Round)
    }
}

@Composable
fun BloomIconMoon(color: Color, modifier: Modifier = Modifier.size(20.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        val p = Path().apply {
            moveTo(20.5f * s, 13.0f * s)
            cubicTo(19.2f * s, 18.0f * s, 14.3f * s, 21.2f * s, 9.2f * s, 20.1f * s)
            cubicTo(4.6f * s, 19.1f * s, 2.0f * s, 14.3f * s, 3.2f * s, 9.6f * s)
            cubicTo(4.2f * s, 5.7f * s, 7.6f * s, 3.2f * s, 11.4f * s, 3.1f * s)
            cubicTo(9.2f * s, 6.2f * s, 9.8f * s, 10.6f * s, 12.9f * s, 12.9f * s)
            cubicTo(15.2f * s, 14.6f * s, 18.2f * s, 14.6f * s, 20.5f * s, 13.0f * s)
            close()
        }
        drawPath(p, color, style = Stroke(width = 1.9f * s, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
fun BloomIconChevronsUpDown(color: Color, modifier: Modifier = Modifier.size(18.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        val st = Stroke(width = 2f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val up = Path().apply {
            moveTo(7f * s, 9f * s)
            lineTo(12f * s, 4f * s)
            lineTo(17f * s, 9f * s)
        }
        val down = Path().apply {
            moveTo(7f * s, 15f * s)
            lineTo(12f * s, 20f * s)
            lineTo(17f * s, 15f * s)
        }
        drawPath(up, color, style = st)
        drawPath(down, color, style = st)
    }
}

@Composable
fun BloomIconChevronLeft(color: Color, modifier: Modifier = Modifier.size(20.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        val p = Path().apply {
            moveTo(15f * s, 18f * s)
            lineTo(9f * s, 12f * s)
            lineTo(15f * s, 6f * s)
        }
        drawPath(p, color, style = Stroke(width = 2.1f * s, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}

@Composable
fun BloomIconPower(color: Color, modifier: Modifier = Modifier.size(20.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        val st = Stroke(width = 2.1f * s, cap = StrokeCap.Round)
        drawLine(color, Offset(12f * s, 2.5f * s), Offset(12f * s, 12f * s), st.width, StrokeCap.Round)
        drawArc(
            color = color,
            startAngle = -52f,
            sweepAngle = 284f,
            useCenter = false,
            topLeft = Offset(3.5f * s, 4.2f * s),
            size = Size(17f * s, 17f * s),
            style = st
        )
    }
}

@Composable
fun BloomIconArrowDown(color: Color, modifier: Modifier = Modifier.size(16.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        val st = Stroke(width = 2.1f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawLine(color, Offset(12f * s, 5f * s), Offset(12f * s, 19f * s), st.width, StrokeCap.Round)
        val head = Path().apply {
            moveTo(6f * s, 13f * s)
            lineTo(12f * s, 19f * s)
            lineTo(18f * s, 13f * s)
        }
        drawPath(head, color, style = st)
    }
}

@Composable
fun BloomIconStar(color: Color, filled: Boolean, modifier: Modifier = Modifier.size(18.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        val p = Path().apply {
            moveTo(12f * s, 2.5f * s)
            lineTo(14.9f * s, 8.4f * s)
            lineTo(21.4f * s, 9.3f * s)
            lineTo(16.7f * s, 13.9f * s)
            lineTo(17.8f * s, 20.4f * s)
            lineTo(12f * s, 17.3f * s)
            lineTo(6.2f * s, 20.4f * s)
            lineTo(7.3f * s, 13.9f * s)
            lineTo(2.6f * s, 9.3f * s)
            lineTo(9.1f * s, 8.4f * s)
            close()
        }
        if (filled) {
            drawPath(p, color)
        } else {
            drawPath(p, color, style = Stroke(width = 1.9f * s, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}

@Composable
fun BloomIconMinus(color: Color, modifier: Modifier = Modifier.size(18.dp)) {
    Canvas(modifier = modifier) {
        val s = size.width / 24f
        drawLine(color, Offset(5f * s, 12f * s), Offset(19f * s, 12f * s), 2f * s, StrokeCap.Round)
    }
}

@Composable
fun BloomEditorialTitle(
    title: String,
    trailing: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(top = 6.dp, bottom = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = title,
            fontFamily = BloomFrauncesFontFamily,
            fontSize = 36.sp,
            lineHeight = 40.sp,
            letterSpacing = (-1.1).sp,
            color = bc.fg,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
    }
}

@Composable
fun BloomSectionHeading(
    title: String,
    trailing: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(top = 18.dp, bottom = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = title,
            fontFamily = BloomFrauncesFontFamily,
            fontSize = 21.sp,
            lineHeight = 25.sp,
            letterSpacing = (-0.6).sp,
            color = bc.fg,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
    }
}

@Composable
fun BloomHairline(modifier: Modifier = Modifier) {
    HorizontalDivider(
        modifier = modifier,
        thickness = 1.dp,
        color = LocalBloomColors.current.line
    )
}

@Composable
fun BloomCardSurface(
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues(0.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    val bc = LocalBloomColors.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(BloomSpacing.CardRadius))
            .background(bc.tile)
            .border(1.dp, bc.line, RoundedCornerShape(BloomSpacing.CardRadius))
            .padding(contentPadding),
        content = content
    )
}

@Composable
fun BloomSearchField(
    query: String,
    onQueryChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 49.dp)
            .clip(RoundedCornerShape(BloomSpacing.SearchRadius))
            .background(bc.base)
            .padding(horizontal = 15.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        HorizonIconSearch(color = bc.sub, modifier = Modifier.size(19.dp))
        Box(modifier = Modifier.weight(1f)) {
            if (query.isEmpty()) {
                Text(
                    text = placeholder,
                    fontSize = 14.5.sp,
                    color = bc.sub,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            BasicTextField(
                value = query,
                onValueChange = onQueryChange,
                singleLine = true,
                textStyle = TextStyle(
                    fontSize = 14.5.sp,
                    color = bc.fg
                ),
                cursorBrush = SolidColor(bc.btn),
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (query.isNotEmpty()) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(CircleShape)
                    .semantics { contentDescription = "Clear search" }
                    .clickable(role = Role.Button) { onQueryChange("") },
                contentAlignment = Alignment.Center
            ) {
                HorizonIconClose(color = bc.sub, modifier = Modifier.size(16.dp))
            }
        }
    }
}

@Composable
fun BloomSegmentedControl(
    options: List<Pair<String, String>>,
    selectedKey: String,
    onSelect: (String) -> Unit,
    containerColor: Color = LocalBloomColors.current.base,
    selectedBgColor: Color = LocalBloomColors.current.tile,
    selectedTextColor: Color = LocalBloomColors.current.fg,
    unselectedTextColor: Color = LocalBloomColors.current.sub,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(containerColor)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        options.forEach { (key, label) ->
            val isSel = key == selectedKey
            Box(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 42.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (isSel) selectedBgColor else Color.Transparent)
                    .semantics {
                        selected = isSel
                        role = Role.Tab
                    }
                    .clickable { onSelect(key) }
                    .padding(horizontal = 8.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    fontSize = 13.sp,
                    fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (isSel) selectedTextColor else unselectedTextColor,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun BloomPrimaryPillButton(
    label: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    reducedMotion: Boolean = false,
    leading: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = BloomSpacing.PrimaryActionHeight)
            .horizonPressScale(reducedMotion = reducedMotion, enabled = enabled),
        shape = RoundedCornerShape(BloomSpacing.PrimaryActionRadius),
        colors = ButtonDefaults.buttonColors(
            containerColor = bc.btn,
            contentColor = bc.btnText,
            disabledContainerColor = bc.base,
            disabledContentColor = bc.sub
        ),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 14.dp)
    ) {
        if (leading != null) {
            leading()
            Spacer(Modifier.width(10.dp))
        }
        Text(
            text = label,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun BloomSecondaryPillButton(
    label: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    reducedMotion: Boolean = false,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 50.dp)
            .horizonPressScale(reducedMotion = reducedMotion, enabled = enabled),
        shape = RoundedCornerShape(BloomSpacing.PrimaryActionRadius),
        colors = ButtonDefaults.buttonColors(
            containerColor = bc.base,
            contentColor = bc.fg,
            disabledContainerColor = bc.base.copy(alpha = 0.5f),
            disabledContentColor = bc.sub
        ),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp)
    ) {
        Text(
            text = label,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun BloomSwitchRow(
    title: String,
    subtitle: String? = null,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 58.dp)
            .clickable(enabled = enabled, role = Role.Switch) { onCheckedChange(!checked) }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                fontSize = 15.sp,
                lineHeight = 20.sp,
                fontWeight = FontWeight.Medium,
                color = if (enabled) bc.fg else bc.sub
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 12.5.sp,
                    lineHeight = 18.sp,
                    color = bc.sub
                )
            }
        }
        Switch(
            checked = checked,
            onCheckedChange = if (enabled) onCheckedChange else null,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = bc.toggleOn,
                uncheckedThumbColor = Color.White,
                uncheckedTrackColor = bc.base,
                uncheckedBorderColor = bc.line
            )
        )
    }
}

@Composable
fun BloomExpandablePanel(
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(
                animationSpec = tween(
                    durationMillis = if (reducedMotion) 0 else 250,
                    easing = HorizonMotion.StandardEasing
                )
            ),
        content = content
    )
}

@Composable
fun BloomInlineLineRow(
    title: String,
    subtitle: String? = null,
    value: String? = null,
    valueColor: Color = LocalBloomColors.current.sub,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null,
    horizontalPadding: Dp = 0.dp,
    modifier: Modifier = Modifier
) {
    val bc = LocalBloomColors.current
    val baseMod = modifier
        .fillMaxWidth()
        .heightIn(min = 60.dp)
        .let { m -> if (onClick != null) m.clickable(role = Role.Button, onClick = onClick) else m }
        .padding(horizontal = horizontalPadding, vertical = 12.dp)
    Row(
        modifier = baseMod,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (leading != null) leading()
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                fontSize = 15.sp,
                lineHeight = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = bc.fg,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 12.5.sp,
                    lineHeight = 18.sp,
                    color = bc.sub,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        if (!value.isNullOrBlank()) {
            Text(
                text = value,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                color = valueColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (trailing != null) {
            trailing()
        } else if (onClick != null) {
            HorizonIconChevronRight(color = bc.sub, modifier = Modifier.size(16.dp))
        }
    }
}
