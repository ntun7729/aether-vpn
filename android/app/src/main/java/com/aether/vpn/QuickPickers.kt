package com.aether.vpn

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

fun adblockPresetShortLabel(preset: String): String = when (preset.lowercase()) {
    "off" -> "Off"
    "hagezi_light" -> "HaGeZi Light"
    "hagezi_pro" -> "HaGeZi Pro"
    "oisd_small" -> "OISD Small"
    "oisd_big" -> "OISD Big"
    else -> "HaGeZi Light"
}

fun protocolShortDisplay(tr: String): String = when (tr.lowercase()) {
    "auto" -> "Auto"
    "spectra", "spectra-h3", "spectra-h2", "spectra-quic", "spectra-reality", "spectra-h3-dgram" -> "Spectra"
    "quanta", "quanta-h3", "quanta-h2" -> "Quanta"
    "strata", "prism" -> "Strata"
    "phantom" -> "Phantom"
    "vortex" -> "Vortex"
    "helix" -> "Helix"
    "h3", "quic" -> "HTTP/3"
    "ws" -> "WebSocket"
    else -> "Auto"
}

/**
 * Calm 1-tap Home Quick Control Bar:
 * 3 balanced tiles (Protocol · Gaming · AdBlock) with strictly single-line labels so text never breaks vertically.
 */
@Composable
fun HomeQuickControlBar(
    transport: String,
    activeTransport: String,
    running: Boolean,
    gamingMode: Boolean,
    adblockPreset: String,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onOpenProtocolPicker: () -> Unit,
    onToggleGaming: () -> Unit,
    onOpenAdblockPicker: () -> Unit,
    modifier: Modifier = Modifier
) {
    val haptic = LocalHapticFeedback.current
    val protoValue = if (running && activeTransport.isNotBlank()) {
        protocolShortDisplay(activeTransport)
    } else {
        protocolShortDisplay(transport)
    }
    val adblockOn = !adblockPreset.equals("off", ignoreCase = true)
    val adblockShort = when (adblockPreset.lowercase()) {
        "off" -> "Off"
        "hagezi_light" -> "Light"
        "hagezi_pro" -> "Pro"
        "oisd_small" -> "OISD S"
        "oisd_big" -> "OISD Big"
        else -> "Light"
    }

    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        QuickTileItem(
            title = "Protocol",
            value = protoValue,
            active = true,
            activeColor = accentBright,
            activeBorder = accent.copy(alpha = 0.45f),
            cardColor = cardColor,
            recessedColor = recessedColor,
            borderColor = borderColor,
            modifier = Modifier.weight(1f),
            onClick = {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onOpenProtocolPicker()
            }
        )
        QuickTileItem(
            title = "Gaming",
            value = if (gamingMode) "Low-Ping" else "Normal",
            active = gamingMode,
            activeColor = Color(0xFF38BDF8),
            activeBorder = Color(0xFF38BDF8).copy(alpha = 0.55f),
            cardColor = cardColor,
            recessedColor = recessedColor,
            borderColor = borderColor,
            modifier = Modifier.weight(1f),
            onClick = {
                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                onToggleGaming()
            }
        )
        QuickTileItem(
            title = "AdBlock",
            value = adblockShort,
            active = adblockOn,
            activeColor = accentBright,
            activeBorder = accent.copy(alpha = 0.45f),
            cardColor = cardColor,
            recessedColor = recessedColor,
            borderColor = borderColor,
            modifier = Modifier.weight(1f),
            onClick = {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onOpenAdblockPicker()
            }
        )
    }
}

@Composable
private fun QuickTileItem(
    title: String,
    value: String,
    active: Boolean,
    activeColor: Color,
    activeBorder: Color,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(16.dp)
    Column(
        modifier = modifier
            .clip(shape)
            .background(if (active) cardColor.copy(alpha = 0.94f) else recessedColor.copy(alpha = 0.85f))
            .border(1.dp, if (active) activeBorder else borderColor, shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(if (active) activeColor else Color(0xFF64748B))
            )
            Text(
                text = title,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Medium,
                color = Color(0xFF94A3B8),
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
        Text(
            text = value,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (active) Color(0xFFF8FAFC) else Color(0xFF94A3B8),
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Compact in-app Gaming Mode latency/jitter mini-HUD pill (calm, non-scrolling).
 */
@Composable
fun GamingLatencyPill(
    visible: Boolean,
    rttMs: Long,
    jitterMs: Long,
    cardColor: Color,
    modifier: Modifier = Modifier
) {
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(),
        exit = fadeOut(),
        modifier = modifier
    ) {
        val cyan = Color(0xFF38BDF8)
        val pingColor = when {
            rttMs <= 0L -> Color(0xFF94A3B8)
            rttMs <= 80L -> Color(0xFF34D399)
            rttMs <= 160L -> Color(0xFFFBBF24)
            else -> Color(0xFFF87171)
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(cardColor.copy(alpha = 0.92f))
                .border(1.dp, cyan.copy(alpha = 0.42f), RoundedCornerShape(14.dp))
                .padding(horizontal = 14.dp, vertical = 9.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(cyan)
                )
                Text(
                    text = "Gaming QoS",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = cyan,
                    maxLines = 1,
                    softWrap = false
                )
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (rttMs > 0L) "Ping ${rttMs}ms" else "Ping --",
                    fontSize = 11.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = pingColor,
                    maxLines = 1,
                    softWrap = false
                )
                Text(
                    text = "Jitter ${jitterMs.coerceAtLeast(0L)}ms",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = Color(0xFFCBD5E1),
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

private data class ProtocolChoice(
    val id: String,
    val title: String,
    val badge: String,
    val desc: String
)

private val ALL_PROTOCOL_CHOICES = listOf(
    ProtocolChoice("auto", "Auto (Smart)", "Recommended", "Prefers Spectra first, auto-falls back if blocked"),
    ProtocolChoice("spectra", "Aether-Spectra", "Fastest", "Zero-mux H3/H2 with anti-loss Gaming UDP & fast roaming"),
    ProtocolChoice("quanta", "Aether-Quanta", "1:1 Native", "Direct HTTP/3 & HTTP/2 stream-per-connection engine"),
    ProtocolChoice("strata", "Aether-Strata", "Multi-ALPN", "Splits traffic across H3, H2, and WebSocket lanes"),
    ProtocolChoice("phantom", "PHANTOM v5", "Max Stealth", "0-RTT tickets, XOR-FEC recovery & traffic morphing"),
    ProtocolChoice("vortex", "Aether-Vortex", "H2 Duplex", "Full-duplex HTTP/2 transport for strict firewalls"),
    ProtocolChoice("helix", "Aether-Helix", "Burst Stealth", "Multi-strand CDN burst stealth for restricted Wi-Fi"),
    ProtocolChoice("h3", "HTTP/3 QUIC", "UDP Pool", "Multi-carrier QUIC pool with Happy-Eyeballs race"),
    ProtocolChoice("ws", "WebSocket", "Classic", "Lightweight encrypted WebSocket tunnel")
)

@Composable
fun ProtocolPickerDialog(
    currentTransport: String,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(cardColor)
                .border(1.dp, borderColor, RoundedCornerShape(24.dp))
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Choose Protocol",
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFFF8FAFC),
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = "Server AdBlock, Gaming QoS & Full-Cone NAT work on every protocol.",
                        fontSize = 11.5.sp,
                        color = Color(0xFF94A3B8),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(380.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val curNorm = normalizeTransport(currentTransport)
                ALL_PROTOCOL_CHOICES.forEach { item ->
                    val sel = curNorm.equals(item.id, ignoreCase = true)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(if (sel) accent.copy(alpha = 0.16f) else recessedColor)
                            .border(
                                1.dp,
                                if (sel) accentBright.copy(alpha = 0.65f) else borderColor,
                                RoundedCornerShape(14.dp)
                            )
                            .clickable {
                                onSelect(item.id)
                                onDismiss()
                            }
                            .padding(horizontal = 13.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = item.title,
                                    fontSize = 13.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (sel) accentBright else Color(0xFFF1F5F9),
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = item.badge,
                                    fontSize = 9.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (sel) accentBright else Color(0xFF94A3B8),
                                    maxLines = 1,
                                    softWrap = false,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(999.dp))
                                        .background(Color.White.copy(alpha = 0.06f))
                                        .padding(horizontal = 7.dp, vertical = 2.dp)
                                )
                            }
                            Text(
                                text = item.desc,
                                fontSize = 11.5.sp,
                                color = Color(0xFF94A3B8),
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            AetherSafePill(
                text = "Close",
                selected = false,
                accent = accent,
                accentBright = accentBright,
                surfaceColor = recessedColor,
                borderColor = borderColor,
                modifier = Modifier.fillMaxWidth(),
                onClick = onDismiss
            )
        }
    }
}

private data class AdblockPresetChoice(
    val id: String,
    val title: String,
    val subtitle: String
)

private val ADBLOCK_PRESET_CHOICES = listOf(
    AdblockPresetChoice("hagezi_light", "HaGeZi Light (Recommended)", "Blocks major ads & trackers with zero site breakage"),
    AdblockPresetChoice("hagezi_pro", "HaGeZi Pro", "Stronger ad, analytics & telemetry shield"),
    AdblockPresetChoice("oisd_small", "OISD Small", "Clean lightweight community blocklist"),
    AdblockPresetChoice("oisd_big", "OISD Big", "Comprehensive server-side protection (~200k+ rules)"),
    AdblockPresetChoice("off", "Off", "Disable server-side AdBlock filter lists")
)

@Composable
fun AdblockPresetDialog(
    currentPreset: String,
    serverDomainCount: Int,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(cardColor)
                .border(1.dp, borderColor, RoundedCornerShape(24.dp))
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "Server-Side AdBlock",
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFFF8FAFC),
                    maxLines = 1,
                    softWrap = false
                )
                val info = if (serverDomainCount > 0) {
                    "Runs on your server (0 phone RAM) · ${"%,d".format(serverDomainCount)} active rules"
                } else {
                    "Runs on your server with zero phone lag or battery drain."
                }
                Text(
                    text = info,
                    fontSize = 11.5.sp,
                    color = Color(0xFF94A3B8),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            ADBLOCK_PRESET_CHOICES.forEach { item ->
                val sel = currentPreset.equals(item.id, ignoreCase = true)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (sel) accent.copy(alpha = 0.16f) else recessedColor)
                        .border(
                            1.dp,
                            if (sel) accentBright.copy(alpha = 0.65f) else borderColor,
                            RoundedCornerShape(14.dp)
                        )
                        .clickable {
                            onSelect(item.id)
                            onDismiss()
                        }
                        .padding(horizontal = 13.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = item.title,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (sel) accentBright else Color(0xFFF1F5F9),
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = item.subtitle,
                        fontSize = 11.5.sp,
                        color = Color(0xFF94A3B8),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Spacer(Modifier.height(2.dp))
            AetherSafePill(
                text = "Close",
                selected = false,
                accent = accent,
                accentBright = accentBright,
                surfaceColor = recessedColor,
                borderColor = borderColor,
                modifier = Modifier.fillMaxWidth(),
                onClick = onDismiss
            )
        }
    }
}
