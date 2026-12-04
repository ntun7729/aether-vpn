package com.aether.vpn

import aethermobile.Aethermobile
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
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
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

private fun fleetHostLabel(rawUrl: String): String {
    val t = rawUrl.trim()
    if (t.isBlank()) return "Not set"
    return try {
        URI(t).host?.takeIf { it.isNotBlank() } ?: t
    } catch (_: Exception) {
        t
    }
}

private fun isPaasDirectUrl(url: String): Boolean {
    val l = url.lowercase()
    return l.contains("railway.app") || l.contains("onrender.com")
}

@Composable
internal fun NodesFleetScreen(
    cfg: AetherConfig,
    pullGen: Int,
    onSaveAndSync: (AetherConfig) -> Unit,
    onImportUri: () -> Unit,
    onFloatingChange: (label: String?, isLiveOnly: Boolean, onApply: (() -> Unit)?) -> Unit
) {
    val p = LocalCalmPalette.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val initialFleet = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl, pullGen) {
        val list = cfg.savedNodes.toMutableList()
        fun ensureUrl(u: String, defaultName: String) {
            val clean = u.trim()
            if (clean.isNotBlank() && list.none { it.url.trim().equals(clean, ignoreCase = true) }) {
                list.add(
                    ServerNode(
                        id = "node_auto_${list.size}_${clean.hashCode()}",
                        name = fleetHostLabel(clean).ifBlank { defaultName },
                        url = clean,
                        cfCleanIp = if (!isPaasDirectUrl(clean)) cfg.cfCleanIp.trim() else ""
                    )
                )
            }
        }
        ensureUrl(cfg.primaryUrl, "Primary Server")
        ensureUrl(cfg.fallbackUrl, "Fallback Server")
        list.toList()
    }

    var nodes by remember(initialFleet) { mutableStateOf(initialFleet) }
    var primaryUrl by remember(cfg.primaryUrl, pullGen) { mutableStateOf(cfg.primaryUrl) }
    var fallbackUrl by remember(cfg.fallbackUrl, pullGen) { mutableStateOf(cfg.fallbackUrl) }
    var cfCleanIp by remember(cfg.cfCleanIp, pullGen) { mutableStateOf(cfg.cfCleanIp) }
    var dialTimeoutSec by remember(cfg.dialTimeoutSec, pullGen) { mutableIntStateOf(cfg.dialTimeoutSec) }
    var sessionTtlSec by remember(cfg.sessionTtlSec, pullGen) { mutableIntStateOf(cfg.sessionTtlSec) }
    var autoReturnPrimary by remember(cfg.autoReturnPrimary, pullGen) { mutableStateOf(cfg.autoReturnPrimary) }
    var autoFastestNode by remember(cfg.autoFastestNode, pullGen) { mutableStateOf(cfg.autoFastestNode) }
    var decoyUrl by remember(cfg.decoyUrl, pullGen) { mutableStateOf(cfg.decoyUrl) }

    var testingAll by remember { mutableStateOf(false) }
    var racingFastest by remember { mutableStateOf(false) }
    var nodePings by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }

    var showNodeDialog by remember { mutableStateOf(false) }
    var editingNode by remember { mutableStateOf<ServerNode?>(null) }

    var scanCidrs by remember(cfg.cfScanCidrs, pullGen) { mutableStateOf(cfg.cfScanCidrs) }
    var scanCount by remember(cfg.cfScanCount, pullGen) { mutableIntStateOf(cfg.cfScanCount.coerceIn(10, 500)) }
    var scanningCf by remember { mutableStateOf(false) }
    var cfScanHint by remember { mutableStateOf("Probe Cloudflare edge ranges for the lowest latency IP") }
    var cfScanResults by remember { mutableStateOf<List<Pair<String, Long>>>(emptyList()) }

    fun buildConfig(
        pUrl: String = primaryUrl.trim(),
        fUrl: String = fallbackUrl.trim(),
        cIp: String = cfCleanIp.trim(),
        fleet: List<ServerNode> = nodes
    ): AetherConfig = cfg.copy(
        primaryUrl = pUrl,
        fallbackUrl = fUrl,
        cfCleanIp = cIp,
        savedNodes = fleet,
        dialTimeoutSec = dialTimeoutSec,
        sessionTtlSec = sessionTtlSec,
        autoReturnPrimary = autoReturnPrimary,
        autoFastestNode = autoFastestNode,
        decoyUrl = decoyUrl.trim(),
        cfScanCidrs = scanCidrs.trim(),
        cfScanCount = scanCount.coerceIn(10, 500)
    )

    val policyDirty = dialTimeoutSec != cfg.dialTimeoutSec ||
        sessionTtlSec != cfg.sessionTtlSec ||
        autoReturnPrimary != cfg.autoReturnPrimary ||
        autoFastestNode != cfg.autoFastestNode ||
        decoyUrl.trim() != cfg.decoyUrl.trim() ||
        scanCidrs.trim() != cfg.cfScanCidrs.trim() ||
        scanCount != cfg.cfScanCount

    LaunchedEffect(
        policyDirty, dialTimeoutSec, sessionTtlSec, autoReturnPrimary,
        autoFastestNode, decoyUrl, scanCidrs, scanCount, primaryUrl, fallbackUrl, cfCleanIp, nodes, cfg
    ) {
        if (policyDirty) {
            val reconnectNeeded = dialTimeoutSec != cfg.dialTimeoutSec
            onFloatingChange(
                if (reconnectNeeded) "Apply & reconnect" else "Save changes",
                !reconnectNeeded
            ) {
                onSaveAndSync(buildConfig())
            }
        } else {
            onFloatingChange(null, true, null)
        }
    }
    DisposableEffect(Unit) { onDispose { onFloatingChange(null, true, null) } }

    fun cfTargetHost(): String {
        val cfNode = nodes.firstOrNull { !isPaasDirectUrl(it.url) } ?: nodes.firstOrNull()
        return fleetHostLabel(cfNode?.url ?: primaryUrl).takeIf { it != "Not set" } ?: ""
    }

    fun probeAllNodes(pickFastest: Boolean) {
        if (nodes.isEmpty()) return
        if (pickFastest) racingFastest = true else testingAll = true
        scope.launch {
            val measured = withContext(Dispatchers.IO) {
                val reqArr = JSONArray()
                nodes.forEach { n ->
                    val useIp = if (!isPaasDirectUrl(n.url)) n.cfCleanIp.ifBlank { cfCleanIp }.trim() else ""
                    reqArr.put(JSONObject().apply {
                        put("name", n.name)
                        put("url", n.url)
                        if (useIp.isNotBlank()) put("resolve_ip", useIp)
                        val sni = n.sniHost.ifBlank { cfg.sniHost }
                        if (sni.isNotBlank()) put("sni_host", sni)
                    })
                }
                val raw = try { Aethermobile.probeEndpoints(reqArr.toString()) } catch (_: Throwable) { "[]" }
                val parsed = mutableMapOf<Int, Long>()
                runCatching {
                    val arr = JSONArray(raw)
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val idx = o.optInt("index", i)
                        parsed[idx] = if (o.optBoolean("ok", false)) o.optLong("rtt_ms", -1L) else -1L
                    }
                }
                nodes.mapIndexed { idx, n -> n to (parsed[idx] ?: -1L) }
            }
            nodePings = measured.associate { (n, ms) -> n.id to ms }
            if (pickFastest) {
                val ranked = measured.filter { it.second >= 0L }.sortedBy { it.second }
                if (ranked.isNotEmpty()) {
                    val best = ranked[0]
                    val second = ranked.getOrNull(1)
                    primaryUrl = best.first.url
                    if (second != null) fallbackUrl = second.first.url
                    onSaveAndSync(buildConfig(pUrl = primaryUrl, fUrl = fallbackUrl))
                    Toast.makeText(context, "Selected ${best.first.name} (${best.second} ms)", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(context, "No reachable servers right now", Toast.LENGTH_SHORT).show()
                }
                racingFastest = false
            } else {
                testingAll = false
            }
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        CalmTopBar(
            title = "Servers",
            trailing = {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(p.accent)
                        .clickable {
                            editingNode = null
                            showNodeDialog = true
                        }
                        .padding(horizontal = 14.dp, vertical = 7.dp)
                ) {
                    Text(
                        text = "+ Add",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = p.onAccent,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            // Quick Latency Actions (when at least 1 server exists)
            if (nodes.isNotEmpty()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp)
                            .clip(RoundedCornerShape(13.dp))
                            .background(p.card)
                            .border(1.dp, p.border, RoundedCornerShape(13.dp))
                            .clickable(enabled = !testingAll && !racingFastest) { probeAllNodes(pickFastest = false) },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = if (testingAll) "Testing…" else "Test latencies",
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                            color = p.textPrimary,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (nodes.size >= 2) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(42.dp)
                                .clip(RoundedCornerShape(13.dp))
                                .background(p.accentSoft)
                                .border(1.dp, p.accent.copy(alpha = 0.4f), RoundedCornerShape(13.dp))
                                .clickable(enabled = !testingAll && !racingFastest) { probeAllNodes(pickFastest = true) },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (racingFastest) "Finding fastest…" else "Pick fastest",
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = p.accentBright,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            // Saved Servers List
            CalmSectionGroup(
                title = if (nodes.isEmpty()) "Saved Servers" else "Saved Servers (${nodes.size})",
                footer = if (nodes.isNotEmpty()) "Tap any server to make it active. Use Edit to set a fallback or customize overrides." else null
            ) {
                if (nodes.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                editingNode = null
                                showNodeDialog = true
                            }
                            .padding(horizontal = 20.dp, vertical = 28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "No servers added yet",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium,
                            color = p.textPrimary
                        )
                        Text(
                            text = "Tap + Add to enter a server URL or import an aether:// key from your clipboard.",
                            fontSize = 13.sp,
                            lineHeight = 18.sp,
                            color = p.textSecondary
                        )
                    }
                } else {
                    nodes.forEachIndexed { idx, node ->
                        if (idx > 0) CalmRowDivider()
                        val isPrimary = node.url.trim().equals(primaryUrl.trim(), ignoreCase = true)
                        val isFallback = !isPrimary && node.url.trim().equals(fallbackUrl.trim(), ignoreCase = true)
                        val ping = nodePings[node.id]

                        val subParts = buildList {
                            add(fleetHostLabel(node.url))
                            if (isPrimary) add("Active")
                            else if (isFallback) add("Fallback")
                            if (node.transport.isNotBlank()) add(transportLabel(node.transport))
                            val ip = node.cfCleanIp.ifBlank { if (!isPaasDirectUrl(node.url)) cfCleanIp else "" }.trim()
                            if (ip.isNotBlank()) add(ip)
                        }.joinToString(" · ")

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .defaultMinSize(minHeight = 62.dp)
                                .background(if (isPrimary) p.accentSoft.copy(alpha = 0.45f) else Color.Transparent)
                                .clickable {
                                    if (!isPrimary) {
                                        val prevPrimary = primaryUrl
                                        primaryUrl = node.url
                                        if (fallbackUrl.trim().equals(node.url.trim(), ignoreCase = true)) {
                                            fallbackUrl = prevPrimary
                                        }
                                        if (!isPaasDirectUrl(node.url) && node.cfCleanIp.isNotBlank()) {
                                            cfCleanIp = node.cfCleanIp
                                        }
                                        onSaveAndSync(buildConfig(pUrl = primaryUrl, fUrl = fallbackUrl, cIp = cfCleanIp))
                                        Toast.makeText(context, "Active server: ${node.name}", Toast.LENGTH_SHORT).show()
                                    }
                                }
                                .padding(horizontal = 16.dp, vertical = 13.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(9.dp)
                                    .clip(CircleShape)
                                    .background(
                                        when {
                                            isPrimary -> p.connected
                                            isFallback -> p.connecting
                                            else -> p.border
                                        }
                                    )
                            )
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = node.name.ifBlank { fleetHostLabel(node.url) },
                                    fontSize = 15.sp,
                                    fontWeight = if (isPrimary) FontWeight.SemiBold else FontWeight.Medium,
                                    color = p.textPrimary,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = subParts,
                                    fontSize = 13.sp,
                                    color = p.textSecondary,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (ping != null) {
                                val pingLabel = if (ping < 0L) "Offline" else "$ping ms"
                                val pingColor = when {
                                    ping < 0L -> p.danger
                                    ping <= 140L -> p.connected
                                    ping <= 280L -> p.connecting
                                    else -> p.danger
                                }
                                Text(
                                    text = pingLabel,
                                    fontSize = 13.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = pingColor,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                            Text(
                                text = "Edit",
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.Medium,
                                color = p.accentBright,
                                maxLines = 1,
                                softWrap = false,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable {
                                        editingNode = node
                                        showNodeDialog = true
                                    }
                                    .padding(horizontal = 6.dp, vertical = 4.dp)
                            )
                        }
                    }
                }
            }

            // Collapsed-by-Default Failover & Cloudflare Edge IP Section
            val edgeSummary = buildList {
                if (cfCleanIp.isNotBlank()) add("Edge IP $cfCleanIp") else add("Auto DNS")
                add("${dialTimeoutSec}s timeout")
                if (autoReturnPrimary) add("Auto-return")
            }.joinToString(" · ")

            CalmCollapsibleSection(
                title = "Failover & Cloudflare Edge",
                summary = edgeSummary
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Cloudflare Clean IP Scanner",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = p.textPrimary
                    )
                    Text(
                        text = "Target host: ${cfTargetHost().ifBlank { "Add a Cloudflare server first" }}",
                        fontSize = 12.5.sp,
                        color = p.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    CalmTextField(
                        value = scanCidrs,
                        onValueChange = { scanCidrs = it },
                        label = "Custom CIDRs (optional)",
                        placeholder = "Blank = all 14 official Cloudflare ranges",
                        monospace = true
                    )
                    CalmChipRow(
                        options = listOf("25" to "25 IPs", "50" to "50 IPs", "120" to "120 IPs", "250" to "250 IPs"),
                        selectedKey = scanCount.toString(),
                        onSelect = { scanCount = it.toIntOrNull() ?: 50 }
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(1.4f)
                                .height(42.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (!scanningCf && cfTargetHost().isNotBlank()) p.accent else p.elevated)
                                .clickable(enabled = !scanningCf && cfTargetHost().isNotBlank()) {
                                    val targetHost = cfTargetHost()
                                    scanningCf = true
                                    cfScanHint = "Probing $scanCount Cloudflare edge IPs…"
                                    scope.launch {
                                        val raw = withContext(Dispatchers.IO) {
                                            try {
                                                Aethermobile.scanCloudflareCIDRs(targetHost, scanCidrs.trim(), scanCount.toLong())
                                            } catch (_: Throwable) {
                                                "{}"
                                            }
                                        }
                                        val parsed = mutableListOf<Pair<String, Long>>()
                                        runCatching {
                                            val trimmed = raw.trim()
                                            val arr = if (trimmed.startsWith("{")) JSONObject(trimmed).optJSONArray("results") else JSONArray(trimmed)
                                            if (arr != null) {
                                                for (i in 0 until arr.length()) {
                                                    val o = arr.optJSONObject(i) ?: continue
                                                    val ip = o.optString("ip", "").trim()
                                                    val rtt = o.optLong("rtt_ms", -1L)
                                                    if (ip.isNotBlank() && rtt >= 0L) parsed.add(ip to rtt)
                                                }
                                            }
                                        }
                                        cfScanResults = parsed
                                        cfScanHint = if (parsed.isEmpty()) {
                                            "No clean IPs responded — try disconnecting VPN first"
                                        } else {
                                            "Found ${parsed.size} clean IPs · tap any row to apply"
                                        }
                                        scanningCf = false
                                    }
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (scanningCf) "Scanning…" else "Scan Clean IPs",
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (!scanningCf && cfTargetHost().isNotBlank()) p.onAccent else p.textMuted,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                        if (cfCleanIp.isNotBlank()) {
                            Box(
                                modifier = Modifier
                                    .weight(0.75f)
                                    .height(42.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(p.recessed)
                                    .border(1.dp, p.border, RoundedCornerShape(12.dp))
                                    .clickable {
                                        cfCleanIp = ""
                                        val updatedFleet = nodes.map { if (!isPaasDirectUrl(it.url)) it.copy(cfCleanIp = "") else it }
                                        nodes = updatedFleet
                                        onSaveAndSync(buildConfig(cIp = "", fleet = updatedFleet))
                                    },
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = "Clear IP",
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = p.danger,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                    }
                    Text(text = cfScanHint, fontSize = 12.5.sp, color = p.textSecondary)

                    if (cfScanResults.isNotEmpty()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(p.recessed)
                                .border(1.dp, p.border, RoundedCornerShape(12.dp))
                        ) {
                            cfScanResults.take(8).forEachIndexed { idx, (ip, rtt) ->
                                if (idx > 0) CalmRowDivider()
                                val activeIp = cfCleanIp.equals(ip, ignoreCase = true)
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            cfCleanIp = ip
                                            val updatedFleet = nodes.map { if (!isPaasDirectUrl(it.url)) it.copy(cfCleanIp = ip) else it }
                                            nodes = updatedFleet
                                            onSaveAndSync(buildConfig(cIp = ip, fleet = updatedFleet))
                                            Toast.makeText(context, "Applied Clean IP $ip ($rtt ms)", Toast.LENGTH_SHORT).show()
                                        }
                                        .padding(horizontal = 14.dp, vertical = 11.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = ip,
                                        fontSize = 13.5.sp,
                                        fontFamily = FontFamily.Monospace,
                                        color = p.textPrimary,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                    Text(
                                        text = if (activeIp) "$rtt ms · Active" else "$rtt ms",
                                        fontSize = 13.sp,
                                        fontFamily = FontFamily.Monospace,
                                        color = if (activeIp) p.connected else p.textSecondary,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            }
                        }
                    }
                }

                CalmRowDivider()

                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Dial Timeout",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = p.textSecondary
                    )
                    CalmChipRow(
                        options = listOf("5" to "5s Fast", "8" to "8s Default", "15" to "15s High-Lat"),
                        selectedKey = dialTimeoutSec.toString(),
                        onSelect = { dialTimeoutSec = it.toIntOrNull() ?: 8 }
                    )
                }

                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Session Idle TTL",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = p.textSecondary
                    )
                    CalmChipRow(
                        options = listOf("60" to "60s", "90" to "90s", "180" to "180s"),
                        selectedKey = sessionTtlSec.toString(),
                        onSelect = { sessionTtlSec = it.toIntOrNull() ?: 90 }
                    )
                }

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.recessed)
                        .border(1.dp, p.border, RoundedCornerShape(14.dp))
                ) {
                    CalmToggleRow(
                        title = "Auto-return to primary",
                        subtitle = "Recover from fallback once primary is healthy",
                        checked = autoReturnPrimary,
                        onCheckedChange = { autoReturnPrimary = it }
                    )
                    CalmRowDivider()
                    CalmToggleRow(
                        title = "Auto-pick fastest on connect",
                        subtitle = "Probe saved servers before dialing",
                        checked = autoFastestNode,
                        onCheckedChange = { autoFastestNode = it }
                    )
                }

                CalmTextField(
                    value = decoyUrl,
                    onValueChange = { decoyUrl = it },
                    label = "Active-probe decoy URL (optional)",
                    placeholder = "https://example.com"
                )
            }

            Spacer(Modifier.height(if (policyDirty) 84.dp else 24.dp))
        }
    }

    if (showNodeDialog) {
        val currentEditing = editingNode
        CalmNodeEditorDialog(
            initial = currentEditing,
            isCurrentlyFallback = currentEditing != null && currentEditing.url.trim().equals(fallbackUrl.trim(), ignoreCase = true),
            onDismiss = { showNodeDialog = false },
            onImportFromClipboard = {
                showNodeDialog = false
                onImportUri()
            },
            onSetFallback = if (currentEditing != null) {
                {
                    fallbackUrl = currentEditing.url
                    showNodeDialog = false
                    onSaveAndSync(buildConfig(fUrl = fallbackUrl))
                    Toast.makeText(context, "Fallback set to ${currentEditing.name}", Toast.LENGTH_SHORT).show()
                }
            } else null,
            onDelete = if (currentEditing != null) {
                {
                    val remaining = nodes.filterNot { it.id == currentEditing.id }
                    nodes = remaining
                    if (primaryUrl.trim().equals(currentEditing.url.trim(), ignoreCase = true)) {
                        primaryUrl = remaining.firstOrNull()?.url ?: ""
                    }
                    if (fallbackUrl.trim().equals(currentEditing.url.trim(), ignoreCase = true)) {
                        fallbackUrl = remaining.firstOrNull { !it.url.trim().equals(primaryUrl.trim(), ignoreCase = true) }?.url ?: ""
                    }
                    showNodeDialog = false
                    onSaveAndSync(buildConfig(pUrl = primaryUrl, fUrl = fallbackUrl, fleet = remaining))
                    Toast.makeText(context, "Removed ${currentEditing.name}", Toast.LENGTH_SHORT).show()
                }
            } else null,
            onSave = { saved ->
                val old = currentEditing
                val updatedFleet = if (old != null) {
                    nodes.map { if (it.id == old.id) saved else it }
                } else {
                    nodes + saved
                }
                nodes = updatedFleet
                if (old != null) {
                    if (primaryUrl.trim().equals(old.url.trim(), ignoreCase = true)) primaryUrl = saved.url
                    if (fallbackUrl.trim().equals(old.url.trim(), ignoreCase = true)) fallbackUrl = saved.url
                } else if (primaryUrl.isBlank()) {
                    primaryUrl = saved.url
                } else if (fallbackUrl.isBlank() && !primaryUrl.equals(saved.url, ignoreCase = true)) {
                    fallbackUrl = saved.url
                }
                if (saved.cfCleanIp.isNotBlank() && !isPaasDirectUrl(saved.url)) {
                    cfCleanIp = saved.cfCleanIp
                }
                showNodeDialog = false
                onSaveAndSync(buildConfig(pUrl = primaryUrl, fUrl = fallbackUrl, cIp = cfCleanIp, fleet = updatedFleet))
                Toast.makeText(context, "Saved ${saved.name}", Toast.LENGTH_SHORT).show()
            }
        )
    }
}

@Composable
private fun CalmNodeEditorDialog(
    initial: ServerNode?,
    isCurrentlyFallback: Boolean,
    onDismiss: () -> Unit,
    onImportFromClipboard: () -> Unit,
    onSetFallback: (() -> Unit)?,
    onDelete: (() -> Unit)?,
    onSave: (ServerNode) -> Unit
) {
    val p = LocalCalmPalette.current
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var url by remember { mutableStateOf(initial?.url ?: "") }
    var cleanIp by remember { mutableStateOf(initial?.cfCleanIp ?: "") }
    var sniHost by remember { mutableStateOf(initial?.sniHost ?: "") }
    var hostHeader by remember { mutableStateOf(initial?.hostHeader ?: "") }
    var transport by remember { mutableStateOf(initial?.transport ?: "") }
    var customPath by remember { mutableStateOf(initial?.customPath ?: "") }
    var fingerprint by remember { mutableStateOf(initial?.fingerprint ?: "") }
    var showOverrides by remember {
        mutableStateOf(
            !initial?.cfCleanIp.isNullOrBlank() ||
                !initial?.sniHost.isNullOrBlank() ||
                !initial?.hostHeader.isNullOrBlank() ||
                !initial?.transport.isNullOrBlank() ||
                !initial?.customPath.isNullOrBlank() ||
                !initial?.fingerprint.isNullOrBlank()
        )
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(p.card)
                .border(1.dp, p.border, RoundedCornerShape(22.dp))
                .padding(20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Text(
                text = if (initial == null) "Add Server" else "Edit Server",
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                color = p.textPrimary
            )

            if (initial == null) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(p.accentSoft)
                        .border(1.dp, p.accent.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
                        .clickable { onImportFromClipboard() }
                        .padding(horizontal = 14.dp, vertical = 11.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Import aether:// link from clipboard",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = p.accentBright,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            CalmTextField(
                value = name,
                onValueChange = { name = it },
                label = "Display name",
                placeholder = "e.g. Singapore Edge"
            )
            CalmTextField(
                value = url,
                onValueChange = { url = it },
                label = "Server URL (https:// or wss://)",
                placeholder = "https://sync.example.com/ws/sync",
                monospace = true
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(p.recessed)
                    .clickable { showOverrides = !showOverrides }
                    .padding(horizontal = 14.dp, vertical = 11.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Advanced per-server overrides",
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Medium,
                    color = p.textSecondary
                )
                Text(
                    text = if (showOverrides) "Hide" else "Show",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = p.accentBright
                )
            }

            AnimatedVisibility(visible = showOverrides) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    CalmTextField(cleanIp, { cleanIp = it }, "Cloudflare Clean IP (optional)", "Blank = automatic DNS", monospace = true)
                    CalmTextField(sniHost, { sniHost = it }, "Custom SNI (optional)", "Inherit global SNI", monospace = true)
                    CalmTextField(hostHeader, { hostHeader = it }, "Custom Host header (optional)", "Inherit global Host", monospace = true)
                    CalmTextField(transport, { transport = it }, "Transport override (optional)", "phantom, ws, h3, xhttp, media…", monospace = true)
                    CalmTextField(customPath, { customPath = it }, "Path override (optional)", "/ws/sync", monospace = true)
                    CalmTextField(fingerprint, { fingerprint = it }, "uTLS fingerprint (optional)", "chrome, firefox, safari, ios, randomized", monospace = true)
                }
            }

            if (onSetFallback != null || onDelete != null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (onSetFallback != null && !isCurrentlyFallback) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(42.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(p.recessed)
                                .border(1.dp, p.border, RoundedCornerShape(12.dp))
                                .clickable { onSetFallback() },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Set as fallback",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = p.connecting,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                    if (onDelete != null) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(42.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(p.danger.copy(alpha = 0.12f))
                                .border(1.dp, p.danger.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                                .clickable { onDelete() },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Delete server",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = p.danger,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(46.dp)
                        .clip(RoundedCornerShape(13.dp))
                        .background(p.recessed)
                        .border(1.dp, p.border, RoundedCornerShape(13.dp))
                        .clickable { onDismiss() },
                    contentAlignment = Alignment.Center
                ) {
                    Text("Cancel", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = p.textSecondary)
                }
                Box(
                    modifier = Modifier
                        .weight(1.3f)
                        .height(46.dp)
                        .clip(RoundedCornerShape(13.dp))
                        .background(if (url.isNotBlank()) p.accent else p.elevated)
                        .clickable(enabled = url.isNotBlank()) {
                            val cleanUrl = url.trim()
                            onSave(
                                ServerNode(
                                    id = initial?.id ?: "node_${System.currentTimeMillis()}",
                                    name = name.trim().ifBlank { fleetHostLabel(cleanUrl) },
                                    url = cleanUrl,
                                    cfCleanIp = cleanIp.trim(),
                                    sniHost = sniHost.trim(),
                                    hostHeader = hostHeader.trim(),
                                    transport = transport.trim().lowercase(),
                                    customPath = customPath.trim(),
                                    fingerprint = fingerprint.trim().lowercase()
                                )
                            )
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (initial == null) "Add server" else "Save",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (url.isNotBlank()) p.onAccent else p.textMuted
                    )
                }
            }
        }
    }
}
