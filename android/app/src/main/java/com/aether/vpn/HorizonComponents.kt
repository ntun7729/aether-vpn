package com.aether.vpn

import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.net.URI
import java.util.Locale

// ---------------------------------------------------------------------------
// PURE PRESENTATION HELPERS (Unit-tested in HorizonStateTest)
// ---------------------------------------------------------------------------

/**
 * Returns a compact scope exception label for Home ONLY when app routing is restricted
 * (e.g. "Only 4 apps use Aether" or "3 apps bypass Aether"). Returns null when all apps
 * use Aether so Home stays calm and unobstructed.
 */
fun resolveScopeExceptionNotice(
    splitAppMode: String,
    bypassApps: String
): String? {
    val count = bypassApps.split(",").map { it.trim() }.filter { it.isNotEmpty() }.size
    if (splitAppMode.equals("include", ignoreCase = true)) {
        return when (count) {
            0 -> "No apps selected to use Aether"
            1 -> "Only 1 app uses Aether"
            else -> "Only $count apps use Aether"
        }
    }
    return when (count) {
        0 -> null
        1 -> "1 app bypasses Aether"
        else -> "$count apps bypass Aether"
    }
}

/**
 * Concise summary for Settings -> Apps & routing row.
 */
fun resolveCompactAppScopeSummary(
    splitAppMode: String,
    bypassApps: String
): String = resolveScopeExceptionNotice(splitAppMode, bypassApps) ?: "All apps"

/**
 * Extracts safe host (and non-default port) from an endpoint URL without exposing
 * credentials, query tokens, or raw secrets.
 */
fun resolveSafeRouteHostSummary(rawUrl: String): String {
    val clean = rawUrl.trim()
    if (clean.isEmpty()) return ""
    return try {
        val u = URI(clean)
        val host = u.host?.takeIf { it.isNotBlank() } ?: return ""
        val port = u.port
        if (port > 0 && port != 443 && port != 80) "$host:$port" else host
    } catch (_: Throwable) {
        ""
    }
}

/**
 * When multiple saved routes share the same display alias, returns safe distinguishing
 * context (host/port or path segment) so users can tell them apart without exposing secrets.
 */
fun resolveRouteDisambiguator(node: ServerNode, allNodes: List<ServerNode>): String? {
    val sameAliasCount = allNodes.count { it.name.trim().equals(node.name.trim(), ignoreCase = true) }
    if (sameAliasCount <= 1) return null
    val hostPort = resolveSafeRouteHostSummary(node.url)
    val sameHostCount = allNodes.count {
        it.name.trim().equals(node.name.trim(), ignoreCase = true) &&
            resolveSafeRouteHostSummary(it.url).equals(hostPort, ignoreCase = true)
    }
    if (sameHostCount <= 1 && hostPort.isNotBlank()) return hostPort
    val path = try {
        URI(node.url.trim()).path?.takeIf { it.isNotBlank() && it != "/" }.orEmpty()
    } catch (_: Throwable) {
        ""
    }
    return listOf(hostPort, path).filter { it.isNotBlank() }.joinToString("")
        .ifBlank { node.id.take(8) }
}

/**
 * Resolves the encryption preset display name for Settings -> Encryption & privacy summary.
 */
fun resolveEncryptionPresetLabel(cfg: AetherConfig): String {
    val fm = cfg.fragmentMode.trim().lowercase(Locale.US).let {
        when {
            it in listOf("strict", "balanced", "record") -> it
            cfg.recordSplit -> "record"
            else -> "off"
        }
    }
    val mm = cfg.morphMode.trim().lowercase(Locale.US)
    val pm = cfg.paddingMode.trim().lowercase(Locale.US)
    val shape = when {
        mm == "phantom" || pm == "stealth" -> "phantom"
        mm == "video" -> "video"
        mm == "https" -> "https"
        pm == "off" && (mm.isBlank() || mm == "off") -> "off"
        else -> "balanced"
    }
    val pathMode = when {
        cfg.totpPaths -> "totp"
        cfg.rotatePaths -> "rotate"
        else -> "fixed"
    }
    val pq = when {
        !cfg.pqEnabled || cfg.pqLevel.equals("off", ignoreCase = true) -> "off"
        cfg.pqLevel.equals("1024", ignoreCase = true) -> "1024"
        else -> "768"
    }
    val chaff = cfg.chaffMode.trim().lowercase(Locale.US).ifBlank { "off" }
    return when {
        fm == "off" && !cfg.echEnabled && !cfg.wireMask && shape == "off" && chaff == "off" && pathMode == "fixed" -> "Fast"
        fm == "record" && !cfg.echEnabled && cfg.wireMask && shape == "balanced" && chaff == "off" && pathMode == "totp" && pq == "768" -> "Balanced"
        fm == "strict" && cfg.echEnabled && cfg.wireMask && shape == "phantom" && chaff == "light" && pathMode == "totp" && pq == "1024" -> "Max stealth"
        else -> "Custom"
    }
}

/**
 * Resolves the exact dirty save bar verb according to connection state and apply impact.
 */
fun resolveSaveBarActionLabel(isConnected: Boolean, requiresReconnect: Boolean): String = when {
    !isConnected -> "Save"
    requiresReconnect -> "Save and reconnect"
    else -> "Apply now"
}

@Immutable
data class ProtocolEngineSpec(
    val key: String,
    val name: String,
    val summary: String,
    val details: String
)

/**
 * Complete catalog of every transport engine supported in this Android build.
 * Plain descriptions without speed rankings, marketing claims, or algorithm lists.
 */
fun resolveProtocolEngineCatalog(): List<ProtocolEngineSpec> = listOf(
    ProtocolEngineSpec(
        key = "spectra",
        name = "Spectra",
        summary = "Supports HTTP/2 and HTTP/3 with direct or edge routing.",
        details = "Adapts between direct server and edge endpoints, supporting HTTP/2 and HTTP/3 outer streams plus UDP datagrams when the route allows them."
    ),
    ProtocolEngineSpec(
        key = "quanta",
        name = "Quanta",
        summary = "Supports HTTP/2 and HTTP/3 using one stream per connection.",
        details = "Opens independent HTTP/3 or HTTP/2 streams without shared-stream head-of-line blocking, compatible with Cloudflare Tunnel and PaaS origins."
    ),
    ProtocolEngineSpec(
        key = "strata",
        name = "Strata",
        summary = "Balances interactive and bulk traffic across multiple paths.",
        details = "Combines HTTP/3 for interactive traffic with WebSocket or HTTP/2 lanes for bulk transfers within your configured carrier count."
    ),
    ProtocolEngineSpec(
        key = "auto",
        name = "Auto",
        summary = "Automatically selects from available transports for your route.",
        details = "Tries available transports in order and falls back if a network blocks one transport."
    ),
    ProtocolEngineSpec(
        key = "phantom",
        name = "PHANTOM",
        summary = "Fixed-size cell transport over HTTP/3, HTTP/2, or WebSocket.",
        details = "Carries traffic in uniform cells with optional cross-path error recovery and full-duplex streaming."
    ),
    ProtocolEngineSpec(
        key = "vortex",
        name = "Vortex",
        summary = "Full-duplex HTTP/3, HTTP/2, or HTTP/1.1 streaming transport.",
        details = "Uses standard HTTP streaming paths with optional HTTP/1.1 framing for restrictive proxies."
    ),
    ProtocolEngineSpec(
        key = "helix",
        name = "Helix",
        summary = "Uses a fixed HTTP/1.1 WebSocket connection with lane budgeting.",
        details = "Separates interactive and bulk traffic over budgeted WebSocket strands."
    ),
    ProtocolEngineSpec(
        key = "ws",
        name = "WebSocket",
        summary = "Uses a fixed HTTP/1.1 WebSocket connection.",
        details = "Standard WebSocket carrier with wire masking and pacing."
    ),
    ProtocolEngineSpec(
        key = "h3",
        name = "HTTP/3",
        summary = "Shared QUIC connection using HTTP/3 streams.",
        details = "Multiplexes streams over a shared HTTP/3 QUIC transport with optional fallback."
    )
)

// ---------------------------------------------------------------------------
// SHARED HORIZON UI PRIMITIVES (Quiet Lake at Dusk)
// ---------------------------------------------------------------------------

@Composable
fun HorizonDestinationTitle(
    title: String,
    trailing: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(top = 12.dp, bottom = 14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = title,
            fontSize = 32.sp,
            lineHeight = 38.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-1.1).sp,
            color = hc.textPrimary,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false)
        )
        if (trailing != null) {
            Spacer(Modifier.width(12.dp))
            trailing()
        }
    }
}

@Composable
fun HorizonBackRow(
    parentLabel: String,
    onBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = modifier
            .heightIn(min = HorizonSpacing.MinTouchTarget)
            .clip(RoundedCornerShape(12.dp))
            .clickable(role = Role.Button, onClick = onBack)
            .padding(end = 12.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        HorizonIconChevronLeft(color = hc.textSecondary, modifier = Modifier.size(18.dp))
        Text(
            text = parentLabel,
            fontSize = 15.sp,
            lineHeight = 20.sp,
            fontWeight = FontWeight.Medium,
            color = hc.textSecondary
        )
    }
}

@Composable
fun HorizonSectionLabel(
    text: String,
    trailing: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(top = 18.dp, bottom = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = text,
            fontSize = 13.sp,
            lineHeight = 18.sp,
            fontWeight = FontWeight.Medium,
            color = hc.textSecondary,
            modifier = Modifier.weight(1f, fill = false)
        )
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
    }
}

@Composable
fun HorizonGroupedSurface(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface),
        content = content
    )
}

@Composable
fun HorizonPaddedSurface(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .padding(HorizonSpacing.GroupPadding),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content
    )
}

@Composable
fun HorizonInsetDivider(modifier: Modifier = Modifier) {
    val hc = LocalHorizonColors.current
    HorizontalDivider(
        modifier = modifier.padding(horizontal = 16.dp),
        thickness = 1.dp,
        color = hc.divider
    )
}

@Composable
fun HorizonListRow(
    title: String,
    subtitle: String? = null,
    value: String? = null,
    valueColor: Color? = null,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    showChevron: Boolean = true,
    selected: Boolean = false,
    enabled: Boolean = true,
    valueBelowLabel: Boolean = false,
    onClick: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    val adaptiveBloom = LocalBloomAdaptiveControls.current
    val fontScale = LocalDensity.current.fontScale
    val stackValue = !value.isNullOrBlank() && (
        valueBelowLabel ||
            fontScale >= 1.45f ||
            (adaptiveBloom && (value.length >= 14 || fontScale >= 1.25f))
        )
    val rowMod = modifier
        .fillMaxWidth()
        .heightIn(min = 56.dp)
        .background(if (selected) hc.navPill else Color.Transparent)
        .let { m ->
            if (onClick != null) m.clickable(enabled = enabled, role = Role.Button, onClick = onClick) else m
        }
        .padding(horizontal = 16.dp, vertical = 12.dp)

    Row(
        modifier = rowMod,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (leading != null) {
            leading()
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Text(
                text = title,
                fontSize = 16.sp,
                lineHeight = 22.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = when {
                    !enabled -> hc.textMuted
                    selected -> hc.navAccent
                    else -> hc.textPrimary
                }
            )
            if (stackValue && !value.isNullOrBlank()) {
                Text(
                    text = value,
                    fontSize = 14.sp,
                    lineHeight = 19.sp,
                    fontWeight = FontWeight.Medium,
                    color = valueColor ?: hc.navAccent,
                    style = TextStyle(fontFeatureSettings = "tnum")
                )
            }
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = hc.textSecondary
                )
            }
        }
        if (!stackValue && !value.isNullOrBlank()) {
            Text(
                text = value,
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = valueColor ?: hc.textSecondary,
                textAlign = TextAlign.End,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                style = TextStyle(fontFeatureSettings = "tnum"),
                modifier = Modifier.padding(start = 4.dp)
            )
        }
        if (trailing != null) {
            trailing()
        } else if (showChevron && onClick != null) {
            HorizonIconChevronRight(
                color = if (selected) hc.navAccent else hc.textMuted,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}

@Composable
fun HorizonRadioRow(
    title: String,
    subtitle: String? = null,
    selected: Boolean,
    enabled: Boolean = true,
    disabledNote: String? = null,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    val alpha = if (enabled) 1f else 0.58f
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .semantics {
                this.selected = selected
                this.role = Role.RadioButton
            }
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Text(
                text = title,
                fontSize = 15.5.sp,
                lineHeight = 22.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = hc.textPrimary.copy(alpha = alpha)
            )
            val detail = disabledNote ?: subtitle
            if (!detail.isNullOrBlank()) {
                Text(
                    text = detail,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = if (disabledNote != null) hc.workingAccent else hc.textSecondary.copy(alpha = alpha)
                )
            }
        }
        // 21 dp radio indicator matching preview (.choice / .choice.active)
        Box(
            modifier = Modifier
                .size(21.dp)
                .clip(CircleShape)
                .border(
                    width = if (selected) 6.dp else 1.5.dp,
                    color = when {
                        selected -> hc.navAccent
                        !enabled -> hc.textMuted.copy(alpha = 0.45f)
                        else -> hc.textMuted
                    },
                    shape = CircleShape
                )
        )
    }
}

@Composable
fun HorizonSwitchRow(
    title: String,
    subtitle: String? = null,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    leading: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (leading != null) {
            leading()
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 15.5.sp,
                lineHeight = 22.sp,
                fontWeight = FontWeight.Medium,
                color = hc.textPrimary
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = hc.textSecondary
                )
            }
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = hc.background,
                checkedTrackColor = hc.connectedAccent,
                checkedBorderColor = hc.connectedAccent,
                uncheckedThumbColor = hc.textSecondary,
                uncheckedTrackColor = hc.divider,
                uncheckedBorderColor = Color.Transparent
            )
        )
    }
}

@Composable
fun HorizonSearchField(
    query: String,
    onQueryChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(HorizonSpacing.SearchRadius))
            .background(hc.surface)
            .padding(start = 15.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        HorizonIconSearch(color = hc.textSecondary, modifier = Modifier.size(19.dp))
        Box(
            modifier = Modifier
                .weight(1f)
                .padding(vertical = 8.dp),
            contentAlignment = Alignment.CenterStart
        ) {
            if (query.isEmpty()) {
                Text(
                    text = placeholder,
                    fontSize = 15.sp,
                    lineHeight = 20.sp,
                    color = hc.textSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            BasicTextField(
                value = query,
                onValueChange = onQueryChange,
                singleLine = true,
                textStyle = TextStyle(
                    fontSize = 15.sp,
                    lineHeight = 20.sp,
                    color = hc.textPrimary
                ),
                cursorBrush = SolidColor(hc.navAccent),
                modifier = Modifier
                    .fillMaxWidth()
                    .semantics { contentDescription = placeholder }
            )
        }
        if (query.isNotEmpty()) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .semantics { contentDescription = "Clear search" }
                    .clickable(role = Role.Button) { onQueryChange("") },
                contentAlignment = Alignment.Center
            ) {
                HorizonIconClose(color = hc.textSecondary, modifier = Modifier.size(16.dp))
            }
        }
    }
}

@Composable
fun HorizonPrimaryButton(
    label: String,
    onClick: () -> Unit,
    reducedMotion: Boolean,
    enabled: Boolean = true,
    leadingIcon: (@Composable (Color) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = HorizonSpacing.PrimaryActionHeight)
            .horizonPressScale(reducedMotion = reducedMotion, enabled = enabled),
        shape = RoundedCornerShape(HorizonSpacing.PillRadius),
        colors = ButtonDefaults.buttonColors(
            containerColor = hc.primaryButtonBg,
            contentColor = hc.primaryButtonText,
            disabledContainerColor = hc.primaryButtonBg.copy(alpha = 0.55f),
            disabledContentColor = hc.primaryButtonText.copy(alpha = 0.72f)
        ),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 14.dp)
    ) {
        if (leadingIcon != null) {
            leadingIcon(hc.primaryButtonText)
            Spacer(Modifier.width(10.dp))
        }
        Text(
            text = label,
            fontSize = 16.sp,
            lineHeight = 22.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.2).sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun HorizonSecondaryButton(
    label: String,
    onClick: () -> Unit,
    reducedMotion: Boolean,
    enabled: Boolean = true,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .horizonPressScale(reducedMotion = reducedMotion, enabled = enabled),
        shape = RoundedCornerShape(HorizonSpacing.PillRadius),
        colors = ButtonDefaults.buttonColors(
            containerColor = hc.surface,
            contentColor = hc.textPrimary,
            disabledContainerColor = hc.surface.copy(alpha = 0.55f),
            disabledContentColor = hc.textMuted
        ),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp)
    ) {
        Text(
            text = label,
            fontSize = 15.5.sp,
            lineHeight = 22.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun HorizonSegmentedPill(
    options: List<Pair<String, String>>,
    selectedKey: String,
    onSelect: (String) -> Unit,
    adaptiveStack: Boolean = LocalBloomAdaptiveControls.current,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    val density = LocalDensity.current
    val textMeasurer = rememberTextMeasurer()
    val measureStyle = TextStyle(fontSize = 14.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold)

    if (!adaptiveStack) {
        Row(
            modifier = modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(hc.surface)
                .padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            options.forEach { (key, label) ->
                val isSel = selectedKey.equals(key, ignoreCase = true)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 44.dp)
                        .clip(RoundedCornerShape(13.dp))
                        .background(if (isSel) hc.background else Color.Transparent)
                        .semantics {
                            selected = isSel
                            role = Role.Tab
                        }
                        .clickable { onSelect(key) }
                        .padding(horizontal = 8.dp, vertical = 10.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        fontSize = 14.sp,
                        lineHeight = 18.sp,
                        fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Medium,
                        color = if (isSel) hc.textPrimary else hc.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
        return
    }

    BoxWithConstraints(modifier = modifier.fillMaxWidth()) {
        val labelWidthsDp = remember(options, density.fontScale, density.density) {
            options.map { (_, lbl) ->
                val px = textMeasurer.measure(
                    text = lbl,
                    style = measureStyle,
                    maxLines = 1,
                    softWrap = false
                ).size.width
                with(density) { px.toDp().value }
            }
        }
        val stack = shouldStackSegmentedOptions(
            containerWidthDp = maxWidth.value,
            optionLabelWidthsDp = labelWidthsDp,
            outerPaddingDp = 8f,
            spacingDp = 4f,
            cellHorizontalPaddingDp = 16f,
            safetyBufferDp = 4f
        )

        if (stack) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(hc.surfaceRecessed)
                    .padding(4.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                options.forEach { (key, label) ->
                    val isSel = selectedKey.equals(key, ignoreCase = true)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (isSel) hc.surface else Color.Transparent)
                            .semantics {
                                selected = isSel
                                role = Role.RadioButton
                            }
                            .clickable { onSelect(key) }
                            .padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(
                            text = label,
                            fontSize = 14.sp,
                            lineHeight = 19.sp,
                            fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Medium,
                            color = if (isSel) hc.textPrimary else hc.textSecondary,
                            modifier = Modifier.weight(1f)
                        )
                        Box(
                            modifier = Modifier
                                .size(20.dp)
                                .clip(CircleShape)
                                .border(
                                    width = if (isSel) 6.dp else 1.5.dp,
                                    color = if (isSel) hc.navAccent else hc.textMuted,
                                    shape = CircleShape
                                )
                        )
                    }
                }
            }
        } else {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(hc.surfaceRecessed)
                    .padding(4.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                options.forEach { (key, label) ->
                    val isSel = selectedKey.equals(key, ignoreCase = true)
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 44.dp)
                            .clip(RoundedCornerShape(13.dp))
                            .background(if (isSel) hc.surface else Color.Transparent)
                            .semantics {
                                selected = isSel
                                role = Role.Tab
                            }
                            .clickable { onSelect(key) }
                            .padding(horizontal = 8.dp, vertical = 10.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = label,
                            fontSize = 14.sp,
                            lineHeight = 18.sp,
                            fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Medium,
                            color = if (isSel) hc.textPrimary else hc.textSecondary,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun HorizonSheetHeader(
    title: String,
    onClose: () -> Unit,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = title,
            fontSize = 22.sp,
            lineHeight = 28.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.5).sp,
            color = hc.textPrimary,
            modifier = Modifier.weight(1f)
        )
        Box(
            modifier = Modifier
                .size(44.dp)
                .clip(CircleShape)
                .semantics { contentDescription = "Close" }
                .clickable(role = Role.Button, onClick = onClose),
            contentAlignment = Alignment.Center
        ) {
            HorizonIconClose(color = hc.textSecondary, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
fun HorizonInlineTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String = "",
    errorText: String? = null,
    singleLine: Boolean = true,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    trailingIcon: (@Composable () -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = label,
            fontSize = 13.sp,
            lineHeight = 18.sp,
            fontWeight = FontWeight.Medium,
            color = hc.textSecondary
        )
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            placeholder = if (placeholder.isNotBlank()) {
                { Text(placeholder, color = hc.textMuted, fontSize = 14.sp) }
            } else null,
            singleLine = singleLine,
            isError = !errorText.isNullOrBlank(),
            visualTransformation = visualTransformation,
            trailingIcon = trailingIcon,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = hc.navAccent,
                unfocusedBorderColor = hc.border,
                errorBorderColor = hc.errorAccent,
                focusedTextColor = hc.textPrimary,
                unfocusedTextColor = hc.textPrimary,
                focusedContainerColor = hc.surfaceRecessed,
                unfocusedContainerColor = hc.surfaceRecessed,
                cursorColor = hc.navAccent
            )
        )
        if (!errorText.isNullOrBlank()) {
            Text(
                text = errorText,
                fontSize = 12.5.sp,
                lineHeight = 17.sp,
                color = hc.errorAccent
            )
        }
    }
}

@Composable
fun HorizonNoticeCard(
    title: String,
    body: String,
    accent: Color,
    primaryLabel: String? = null,
    onPrimary: (() -> Unit)? = null,
    secondaryLabel: String? = null,
    onSecondary: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .border(1.dp, accent.copy(alpha = 0.35f), RoundedCornerShape(HorizonSpacing.CardRadius))
            .padding(15.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(accent)
            )
            Text(
                text = title,
                fontSize = 14.5.sp,
                lineHeight = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.textPrimary
            )
        }
        if (body.isNotBlank()) {
            Text(
                text = body,
                fontSize = 13.sp,
                lineHeight = 19.sp,
                color = hc.textSecondary
            )
        }
        if (primaryLabel != null && onPrimary != null) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = onPrimary,
                    modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget),
                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 8.dp)
                ) {
                    Text(
                        text = primaryLabel,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = hc.navAccent
                    )
                }
                if (secondaryLabel != null && onSecondary != null) {
                    TextButton(
                        onClick = onSecondary,
                        modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget),
                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 8.dp)
                    ) {
                        Text(
                            text = secondaryLabel,
                            fontSize = 14.sp,
                            color = hc.textSecondary
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun HorizonExpandableContainer(
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(
                animationSpec = tween(
                    durationMillis = if (reducedMotion) 0 else HorizonMotion.EXPAND_MS,
                    easing = HorizonMotion.StandardEasing
                )
            ),
        content = content
    )
}

@Composable
fun HorizonDetailKeyValue(
    label: String,
    value: String,
    valueColor: Color? = null
) {
    val hc = LocalHorizonColors.current
    val stack = LocalDensity.current.fontScale >= 1.45f
    if (stack) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(text = label, fontSize = 13.sp, color = hc.textSecondary)
            Text(
                text = value,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = valueColor ?: hc.textPrimary,
                style = TextStyle(fontFeatureSettings = "tnum")
            )
        }
    } else {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Top
        ) {
            Text(
                text = label,
                fontSize = 13.5.sp,
                lineHeight = 19.sp,
                color = hc.textSecondary,
                modifier = Modifier.padding(end = 12.dp)
            )
            Text(
                text = value,
                fontSize = 13.5.sp,
                lineHeight = 19.sp,
                fontWeight = FontWeight.Medium,
                color = valueColor ?: hc.textPrimary,
                textAlign = TextAlign.End,
                style = TextStyle(fontFeatureSettings = "tnum"),
                modifier = Modifier.weight(1f, fill = false)
            )
        }
    }
}
