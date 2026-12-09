package com.aether.vpn

import aethermobile.Aethermobile
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.Locale

data class TrafficSnapshotItem(
    val app: String,
    val domain: String,
    val action: String, // PROXY | DIRECT | BLOCK | ADBLOCK
    val proto: String,
    val hits: Long,
    val txBytes: Long,
    val rxBytes: Long,
    val lastSeenMs: Long
)

private fun fmtCompactBytes(bytes: Long): String {
    val b = bytes.coerceAtLeast(0L)
    return when {
        b >= 1_073_741_824L -> String.format(Locale.US, "%.1f GB", b / 1_073_741_824.0)
        b >= 1_048_576L -> String.format(Locale.US, "%.1f MB", b / 1_048_576.0)
        b >= 1024L -> String.format(Locale.US, "%.0f KB", b / 1024.0)
        else -> "${b} B"
    }
}

private fun parseTrafficSnapshot(raw: String): Pair<Long, List<TrafficSnapshotItem>> {
    if (raw.isBlank()) return 0L to emptyList()
    return try {
        val obj = JSONObject(raw)
        val blocked = obj.optLong("blocked_total", 0L)
        val arr = obj.optJSONArray("entries") ?: return blocked to emptyList()
        val list = ArrayList<TrafficSnapshotItem>(arr.length())
        for (i in 0 until arr.length()) {
            val e = arr.optJSONObject(i) ?: continue
            list.add(
                TrafficSnapshotItem(
                    app = e.optNonNullString("app", "System").ifBlank { "System" },
                    domain = e.optNonNullString("domain", ""),
                    action = e.optNonNullString("action", "PROXY"),
                    proto = e.optNonNullString("proto", "TCP"),
                    hits = e.optLong("hits", 1L),
                    txBytes = e.optLong("tx_bytes", 0L),
                    rxBytes = e.optLong("rx_bytes", 0L),
                    lastSeenMs = e.optLong("last_seen_ms", 0L)
                )
            )
        }
        blocked to list
    } catch (_: Throwable) {
        0L to emptyList()
    }
}

/**
 * TAB 1: SHIELD & STATS — Server-Side AdBlock Presets, Calm Grouped Traffic Snapshot (NO scrolling log!),
 * and 1-tap Diagnostics / Speedtest launcher.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ShieldStatsTab(
    cfg: AetherConfig,
    running: Boolean,
    cardColor: Color,
    elevatedColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onSelectAdblockPreset: (String) -> Unit,
    onSaveCustomFilterUrls: (String) -> Unit,
    onQuickRuleAction: (domain: String, action: String) -> Unit, // "DIRECT" | "BLOCK" | "PROXY"
    onOpenDiagnostics: () -> Unit,
    onOpenDnsShield: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var groupByApp by remember { mutableStateOf(true) }
    var filterAction by remember { mutableStateOf("ALL") } // ALL | BLOCKED | DIRECT | PROXY
    var searchQuery by remember { mutableStateOf("") }
    var entries by remember { mutableStateOf<List<TrafficSnapshotItem>>(emptyList()) }
    var localBlockedTotal by remember { mutableLongStateOf(0L) }
    var refreshTick by remember { mutableIntStateOf(0) }
    var selectedItemForRule by remember { mutableStateOf<TrafficSnapshotItem?>(null) }
    var showCustomUrlEditor by remember { mutableStateOf(false) }
    var customUrlDraft by remember(cfg.adblockCustomUrls) { mutableStateOf(cfg.adblockCustomUrls) }

    // Fetch snapshot ONLY on open or manual Refresh click — never auto-scrolls or makes the user dizzy!
    LaunchedEffect(refreshTick, running) {
        val (blk, list) = withContext(Dispatchers.IO) {
            val raw = try {
                Aethermobile.getTrafficSnapshotJSON()
            } catch (_: Throwable) {
                ""
            }
            parseTrafficSnapshot(raw)
        }
        localBlockedTotal = blk
        entries = list
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Server-Side AdBlock Shield Card (Zero Phone Lag!)
        ObsidianGlassCard(
            title = "Server-Side AdBlock Shield",
            subtitle = "Auto-updating blocklists run on your server — zero phone RAM or battery impact.",
            highlightAccent = !cfg.adblockPreset.equals("off", ignoreCase = true),
            cardColor = cardColor,
            elevatedColor = elevatedColor,
            borderColor = borderColor,
            specularTop = Color.White,
            accent = accent,
            accentBright = accentBright
        ) {
            // Calm 2-column stats summary
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                ShieldMetricTile(
                    label = "Active Rules",
                    value = if (cfg.adblockPreset.equals("off", true)) {
                        "Off"
                    } else if (cfg.adblockDomainsCount > 0) {
                        "%,d".format(cfg.adblockDomainsCount)
                    } else {
                        "Syncing..."
                    },
                    accentBright = accentBright,
                    bg = recessedColor,
                    border = borderColor,
                    modifier = Modifier.weight(1f)
                )
                ShieldMetricTile(
                    label = "Blocked Hits",
                    value = "%,d".format((cfg.adblockBlockedCount + localBlockedTotal).coerceAtLeast(0L)),
                    accentBright = Color(0xFF38BDF8),
                    bg = recessedColor,
                    border = borderColor,
                    modifier = Modifier.weight(1f)
                )
            }

            // Responsive 2-column preset grid (never squeezes text vertically!)
            val presets = listOf(
                "hagezi_light" to "HaGeZi Light",
                "hagezi_pro" to "HaGeZi Pro",
                "oisd_small" to "OISD Small",
                "oisd_big" to "OISD Big",
                "off" to "Off"
            )
            presets.chunked(2).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    rowItems.forEach { (id, label) ->
                        AetherSafePill(
                            text = label,
                            selected = cfg.adblockPreset.equals(id, ignoreCase = true),
                            accent = accent,
                            accentBright = accentBright,
                            surfaceColor = recessedColor,
                            borderColor = borderColor,
                            modifier = Modifier.weight(1f),
                            onClick = { onSelectAdblockPreset(id) }
                        )
                    }
                    if (rowItems.size == 1) {
                        Spacer(Modifier.weight(1f))
                    }
                }
            }

            // Optional expandable custom URLs + DNS Settings shortcut
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                AetherSafePill(
                    text = if (showCustomUrlEditor) "Hide Custom URLs" else "Custom List URLs",
                    selected = showCustomUrlEditor || cfg.adblockCustomUrls.isNotBlank(),
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.weight(1f),
                    onClick = { showCustomUrlEditor = !showCustomUrlEditor }
                )
                AetherSafePill(
                    text = "DNS & Allowlist",
                    selected = false,
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.weight(1f),
                    onClick = onOpenDnsShield
                )
            }

            if (showCustomUrlEditor) {
                OutlinedTextField(
                    value = customUrlDraft,
                    onValueChange = { customUrlDraft = it },
                    label = { Text("HTTPS Filter List URLs (comma/newline)", fontSize = 11.5.sp) },
                    placeholder = { Text("https://example.com/blocklist.txt", fontSize = 12.sp) },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = accentBright,
                        unfocusedBorderColor = borderColor,
                        focusedTextColor = Color(0xFFF8FAFC),
                        unfocusedTextColor = Color(0xFFE2E8F0)
                    )
                )
                AetherSafePill(
                    text = "Save Custom Lists to Server",
                    selected = true,
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        onSaveCustomFilterUrls(customUrlDraft.trim())
                        showCustomUrlEditor = false
                    }
                )
            }
        }

        // 2. Speedtest & Diagnostics 1-Tap Card
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(cardColor.copy(alpha = 0.95f))
                .border(1.dp, borderColor, RoundedCornerShape(18.dp))
                .clickable(onClick = onOpenDiagnostics)
                .padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = "Speedtest & Diagnostics",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = Color(0xFFF8FAFC),
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "Test download, upload, bufferbloat grade & protocol speed",
                    fontSize = 11.5.sp,
                    color = Color(0xFF94A3B8),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = "Open →",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = accentBright,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(start = 10.dp)
            )
        }

        // 3. Calm Grouped Traffic Snapshot (NO live-scrolling dizzy log!)
        ObsidianGlassCard(
            title = "Traffic Snapshot",
            subtitle = "Calm grouped summary — tap Refresh anytime, tap an item to Bypass or Block.",
            cardColor = cardColor,
            elevatedColor = elevatedColor,
            borderColor = borderColor,
            specularTop = Color.White,
            accent = accent,
            accentBright = accentBright,
            trailing = {
                AetherSafePill(
                    text = "Refresh",
                    selected = true,
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    onClick = { refreshTick++ }
                )
            }
        ) {
            // Group toggle: By App vs By Domain
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                AetherSafePill(
                    text = "By App",
                    selected = groupByApp,
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.weight(1f),
                    onClick = { groupByApp = true }
                )
                AetherSafePill(
                    text = "By Domain",
                    selected = !groupByApp,
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.weight(1f),
                    onClick = { groupByApp = false }
                )
            }

            // Filter pills using FlowRow so nothing ever squeezes vertically!
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("ALL" to "All", "BLOCKED" to "Blocked", "DIRECT" to "Direct", "PROXY" to "Proxied").forEach { (id, lbl) ->
                    AetherSafePill(
                        text = lbl,
                        selected = filterAction == id,
                        accent = accent,
                        accentBright = accentBright,
                        surfaceColor = recessedColor,
                        borderColor = borderColor,
                        onClick = { filterAction = id }
                    )
                }
                if (entries.isNotEmpty()) {
                    AetherSafePill(
                        text = "Clear",
                        selected = false,
                        accent = Color(0xFFF43F5E),
                        accentBright = Color(0xFFFDA4AF),
                        surfaceColor = recessedColor,
                        borderColor = borderColor,
                        onClick = {
                            scope.launch(Dispatchers.IO) {
                                try { Aethermobile.clearTrafficSnapshot() } catch (_: Throwable) {}
                            }
                            entries = emptyList()
                        }
                    )
                }
            }

            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Filter app or domain...", fontSize = 12.sp) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = accentBright,
                    unfocusedBorderColor = borderColor,
                    focusedTextColor = Color(0xFFF8FAFC),
                    unfocusedTextColor = Color(0xFFE2E8F0)
                )
            )

            val q = searchQuery.trim().lowercase(Locale.US)
            val filtered = entries.filter { item ->
                val matchesAction = when (filterAction) {
                    "BLOCKED" -> item.action == "BLOCK" || item.action == "ADBLOCK"
                    "DIRECT" -> item.action == "DIRECT"
                    "PROXY" -> item.action == "PROXY"
                    else -> true
                }
                val matchesQuery = q.isEmpty() ||
                    item.domain.lowercase(Locale.US).contains(q) ||
                    item.app.lowercase(Locale.US).contains(q)
                matchesAction && matchesQuery
            }

            if (filtered.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(recessedColor)
                        .padding(16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (running) "No matching traffic yet. Tap Refresh after browsing." else "Connect VPN to capture a calm traffic summary.",
                        fontSize = 12.sp,
                        color = Color(0xFF94A3B8)
                    )
                }
            } else {
                val displayRows = if (groupByApp) {
                    filtered.take(40)
                } else {
                    filtered.groupBy { it.domain to it.action }.values.map { grp ->
                        val first = grp.first()
                        first.copy(
                            app = if (grp.size > 1) "${grp.size} apps" else first.app,
                            hits = grp.sumOf { it.hits },
                            txBytes = grp.sumOf { it.txBytes },
                            rxBytes = grp.sumOf { it.rxBytes }
                        )
                    }.sortedByDescending { it.hits }.take(40)
                }

                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    displayRows.forEach { item ->
                        TrafficSnapshotRow(
                            item = item,
                            groupByApp = groupByApp,
                            recessedColor = recessedColor,
                            borderColor = borderColor,
                            accentBright = accentBright,
                            onClick = { selectedItemForRule = item }
                        )
                    }
                }
            }
        }
    }

    // 1-Tap Route Rule Action Dialog
    val picked = selectedItemForRule
    if (picked != null) {
        Dialog(
            onDismissRequest = { selectedItemForRule = null },
            properties = DialogProperties(usePlatformDefaultWidth = false)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp)
                    .clip(RoundedCornerShape(22.dp))
                    .background(cardColor)
                    .border(1.dp, borderColor, RoundedCornerShape(22.dp))
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = picked.domain,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFFF8FAFC),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "App: ${picked.app} · Currently ${picked.action} · ${picked.hits} hits",
                    fontSize = 12.sp,
                    color = Color(0xFF94A3B8),
                    maxLines = 2
                )
                AetherSafePill(
                    text = "Allow Direct (Bypass VPN)",
                    selected = picked.action == "DIRECT",
                    accent = Color(0xFF38BDF8),
                    accentBright = Color(0xFF38BDF8),
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        onQuickRuleAction(picked.domain, "DIRECT")
                        selectedItemForRule = null
                    }
                )
                AetherSafePill(
                    text = "Block Domain Locally",
                    selected = picked.action == "BLOCK" || picked.action == "ADBLOCK",
                    accent = Color(0xFFF43F5E),
                    accentBright = Color(0xFFFDA4AF),
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        onQuickRuleAction(picked.domain, "BLOCK")
                        selectedItemForRule = null
                    }
                )
                AetherSafePill(
                    text = "Force Through VPN (Proxy)",
                    selected = picked.action == "PROXY",
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        onQuickRuleAction(picked.domain, "PROXY")
                        selectedItemForRule = null
                    }
                )
                AetherSafePill(
                    text = "Cancel",
                    selected = false,
                    accent = accent,
                    accentBright = accentBright,
                    surfaceColor = recessedColor,
                    borderColor = borderColor,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { selectedItemForRule = null }
                )
            }
        }
    }
}

@Composable
private fun ShieldMetricTile(
    label: String,
    value: String,
    accentBright: Color,
    bg: Color,
    border: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(14.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Text(
            text = label,
            fontSize = 11.sp,
            color = Color(0xFF94A3B8),
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = value,
            fontSize = 16.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            color = accentBright,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun TrafficSnapshotRow(
    item: TrafficSnapshotItem,
    groupByApp: Boolean,
    recessedColor: Color,
    borderColor: Color,
    accentBright: Color,
    onClick: () -> Unit
) {
    val badgeColor = when (item.action) {
        "BLOCK", "ADBLOCK" -> Color(0xFFF43F5E)
        "DIRECT" -> Color(0xFF38BDF8)
        else -> accentBright
    }
    val totalBytes = item.txBytes + item.rxBytes

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(13.dp))
            .background(recessedColor)
            .border(1.dp, borderColor, RoundedCornerShape(13.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = if (groupByApp) item.app else item.domain,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = Color(0xFFF1F5F9),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            val subLine = if (groupByApp) {
                "${item.domain} · ${item.hits}x" + if (totalBytes > 0) " · ${fmtCompactBytes(totalBytes)}" else ""
            } else {
                "${item.app} · ${item.hits}x" + if (totalBytes > 0) " · ${fmtCompactBytes(totalBytes)}" else ""
            }
            Text(
                text = subLine,
                fontSize = 11.sp,
                color = Color(0xFF94A3B8),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.height(1.dp))
        Text(
            text = item.action,
            fontSize = 10.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            color = badgeColor,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier
                .padding(start = 8.dp)
                .clip(RoundedCornerShape(999.dp))
                .background(badgeColor.copy(alpha = 0.14f))
                .border(1.dp, badgeColor.copy(alpha = 0.40f), RoundedCornerShape(999.dp))
                .padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}
