package com.aether.vpn

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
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
import java.util.Locale

private fun fmtMbpsCalm(mbps: Double): String = when {
    mbps <= 0.01 -> "0.0 Mbps"
    mbps < 10.0 -> String.format(Locale.US, "%.1f Mbps", mbps)
    else -> String.format(Locale.US, "%.1f Mbps", mbps)
}

@Composable
internal fun CalmHomeScreen(
    cfg: AetherConfig,
    telemetry: LiveTelemetry,
    updateState: UpdateUiState,
    errorText: String?,
    onDismissError: () -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onToggleConnect: () -> Unit,
    onOpenServers: () -> Unit,
    onQuickFastest: (onDone: () -> Unit) -> Unit
) {
    val p = LocalCalmPalette.current
    val haptic = LocalHapticFeedback.current
    var racingFastest by remember { mutableStateOf(false) }

    val activeNode = remember(cfg.savedNodes, cfg.primaryUrl) {
        cfg.savedNodes.firstOrNull { it.url.trim().equals(cfg.primaryUrl.trim(), ignoreCase = true) }
    }
    val serverDisplayName = activeNode?.name?.takeIf { it.isNotBlank() }
        ?: extractHost(cfg.primaryUrl).takeIf { it.isNotBlank() }
        ?: "No server selected"
    val serverHostSub = extractHost(cfg.primaryUrl).takeIf { it.isNotBlank() } ?: "Add a server to connect"

    val statusColor by animateColorAsState(
        targetValue = when {
            telemetry.running -> p.connected
            telemetry.connecting -> p.connecting
            else -> p.textMuted
        },
        animationSpec = tween(200),
        label = "homeStatusColor"
    )

    val hasUpdate = updateState is UpdateUiState.Available || updateState is UpdateUiState.ReadyToInstall

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Quiet Top Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .statusBarsPadding()
                .padding(top = 14.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                CalmShieldIcon(
                    color = if (telemetry.running) p.connected else p.accentBright,
                    checked = telemetry.running,
                    modifier = Modifier.size(22.dp)
                )
                Text(
                    text = "AetherVPN",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.2).sp,
                    color = p.textPrimary,
                    maxLines = 1,
                    softWrap = false
                )
            }
            if (hasUpdate) {
                val badgeText = when (updateState) {
                    is UpdateUiState.Available -> "Update v${updateState.release.versionName}"
                    is UpdateUiState.ReadyToInstall -> "Install update"
                    else -> "Update"
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(p.connecting.copy(alpha = 0.16f))
                        .border(1.dp, p.connecting.copy(alpha = 0.45f), RoundedCornerShape(999.dp))
                        .clickable { onOpenUpdateDialog() }
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = badgeText,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = p.connecting,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        Spacer(Modifier.height(28.dp))

        // Calm Static Status Emblem (zero spinning, zero glow clutter)
        Box(
            modifier = Modifier
                .size(88.dp)
                .clip(CircleShape)
                .background(
                    when {
                        telemetry.running -> p.connected.copy(alpha = 0.14f)
                        telemetry.connecting -> p.connecting.copy(alpha = 0.14f)
                        else -> p.card
                    }
                )
                .border(
                    width = 1.5.dp,
                    color = when {
                        telemetry.running -> p.connected.copy(alpha = 0.55f)
                        telemetry.connecting -> p.connecting.copy(alpha = 0.55f)
                        else -> p.border
                    },
                    shape = CircleShape
                ),
            contentAlignment = Alignment.Center
        ) {
            CalmShieldIcon(
                color = statusColor,
                checked = telemetry.running,
                modifier = Modifier.size(40.dp)
            )
        }

        Spacer(Modifier.height(18.dp))

        // Clear Status Title & Single-Line Context Subtitle
        Text(
            text = when {
                telemetry.running -> "Protected"
                telemetry.connecting -> "Connecting…"
                else -> "Unprotected"
            },
            fontSize = 25.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.4).sp,
            color = when {
                telemetry.running -> p.connected
                telemetry.connecting -> p.connecting
                else -> p.textPrimary
            },
            maxLines = 1,
            softWrap = false
        )

        Spacer(Modifier.height(6.dp))

        val liveTransport = telemetry.activeTransport.ifBlank { cfg.transport }
        val statusSubtitle = when {
            telemetry.running -> "$serverDisplayName · ${transportLabel(liveTransport)}"
            telemetry.connecting -> "Connecting to $serverDisplayName…"
            cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank() -> "Add a server to get started"
            else -> "$serverDisplayName · ${protocolProfileLabel(cfg.protocolProfile)}"
        }
        Text(
            text = statusSubtitle,
            fontSize = 14.sp,
            color = p.textSecondary,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )

        // Optional Dismissible Error Notice
        AnimatedVisibility(
            visible = !errorText.isNullOrBlank(),
            enter = fadeIn(tween(160)),
            exit = fadeOut(tween(120))
        ) {
            Column {
                Spacer(Modifier.height(16.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.danger.copy(alpha = 0.12f))
                        .border(1.dp, p.danger.copy(alpha = 0.35f), RoundedCornerShape(14.dp))
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = errorText.orEmpty(),
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        color = p.textPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = "Dismiss",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = p.danger,
                        maxLines = 1,
                        softWrap = false,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onDismissError() }
                            .padding(horizontal = 6.dp, vertical = 4.dp)
                    )
                }
            }
        }

        Spacer(Modifier.height(26.dp))

        // Primary Full-Width Connect / Disconnect Button
        val btnBg by animateColorAsState(
            targetValue = when {
                telemetry.running -> p.elevated
                telemetry.connecting -> p.elevated
                else -> p.accent
            },
            animationSpec = tween(180),
            label = "homeBtnBg"
        )
        val btnBorder = when {
            telemetry.running -> p.border
            telemetry.connecting -> p.connecting.copy(alpha = 0.55f)
            else -> p.accent
        }
        val btnText = when {
            telemetry.running -> "Disconnect"
            telemetry.connecting -> "Cancel"
            else -> "Connect"
        }
        val btnTextColor = when {
            telemetry.running -> p.textPrimary
            telemetry.connecting -> p.connecting
            else -> p.onAccent
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(btnBg)
                .border(1.dp, btnBorder, RoundedCornerShape(16.dp))
                .clickable {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    onToggleConnect()
                },
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = btnText,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                color = btnTextColor,
                maxLines = 1,
                softWrap = false
            )
        }

        Spacer(Modifier.height(22.dp))

        // Quiet Connection Stats Card (shown ONLY while connected)
        AnimatedVisibility(
            visible = telemetry.running,
            enter = fadeIn(tween(180)),
            exit = fadeOut(tween(140))
        ) {
            Column {
                CalmSectionGroup {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        CalmStatColumn(
                            label = "Download",
                            value = fmtMbpsCalm(telemetry.downMbps),
                            modifier = Modifier.weight(1f)
                        )
                        CalmStatColumn(
                            label = "Upload",
                            value = fmtMbpsCalm(telemetry.upMbps),
                            modifier = Modifier.weight(1f)
                        )
                        CalmStatColumn(
                            label = "Latency",
                            value = if (telemetry.rttMs > 0L) "${telemetry.rttMs} ms" else "—",
                            modifier = Modifier.weight(1f)
                        )
                    }
                    CalmRowDivider()
                    val secNote = buildList {
                        add("Session ${fmtDuration(telemetry.connectedSec)}")
                        if (telemetry.carriers > 0) {
                            add("${telemetry.carriers} ${if (telemetry.carriers == 1) "carrier" else "carriers"}")
                        }
                        if (telemetry.pqActive) add("Post-Quantum")
                    }.joinToString(" · ")
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 11.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = secNote,
                            fontSize = 12.5.sp,
                            color = p.textSecondary,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }

        // Active Server Card
        CalmSectionGroup(title = "Active Server") {
            CalmSettingRow(
                title = serverDisplayName,
                subtitle = serverHostSub,
                value = "Change",
                valueColor = p.accentBright,
                statusDot = when {
                    telemetry.running -> p.connected
                    cfg.primaryUrl.isNotBlank() -> p.accentBright
                    else -> p.textMuted
                },
                onClick = onOpenServers
            )
            if (cfg.savedNodes.size >= 2) {
                CalmRowDivider()
                CalmSettingRow(
                    title = "Fastest server",
                    subtitle = "Switch automatically to lowest latency",
                    value = if (racingFastest) "Testing…" else null,
                    valueColor = p.accentBright,
                    showChevron = !racingFastest,
                    onClick = {
                        if (!racingFastest) {
                            racingFastest = true
                            onQuickFastest { racingFastest = false }
                        }
                    }
                )
            }
        }

        Spacer(Modifier.height(28.dp))
    }
}

@Composable
private fun CalmStatColumn(
    label: String,
    value: String,
    modifier: Modifier = Modifier
) {
    val p = LocalCalmPalette.current
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            color = p.textMuted,
            maxLines = 1,
            softWrap = false
        )
        Text(
            text = value,
            fontSize = 14.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            color = p.textPrimary,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}
