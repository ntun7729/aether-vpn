package com.aether.vpn

import aethermobile.Aethermobile
import android.widget.Toast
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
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

// ---------------------------------------------------------------------------
// TAB 1: NODES — DEDUPLICATED UNIFIED NODE FLEET (Zero Duplicate Forms!)
// Replaces the old 1,300-line RoutesSubScreen where Primary, Fallback & Clean IP
// were duplicated across 3 separate cards.
// ---------------------------------------------------------------------------

private data class CfCandidateRow(
    val target: String,
    val resolvedIp: String,
    val rttMs: Long,
    val speedMbps: Double,
    val isDomain: Boolean
)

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

private fun isValidEndpointUrl(raw: String): Boolean {
    val clean = raw.trim()
    if (clean.isEmpty()) return false
    return try {
        val uri = URI(clean)
        val scheme = uri.scheme?.lowercase() ?: return false
        scheme in setOf("https", "wss", "http", "ws") && !uri.host.isNullOrBlank()
    } catch (_: Exception) {
        false
    }
}

private fun applyGlobalCleanIpPreservingOverrides(
    fleet: List<ServerNode>,
    previousGlobal: String,
    newGlobal: String
): List<ServerNode> {
    val prev = previousGlobal.trim()
    val next = newGlobal.trim()
    return fleet.map { node ->
        val nodeIp = node.cfCleanIp.trim()
        // Preserve per-node custom overrides; only clear nodes that were previously mirroring the old global value
        // so they cleanly inherit the updated global cfg.cfCleanIp via ConfigStore.toCoreJson().
        if (!isPaasDirectUrl(node.url) && nodeIp.isNotEmpty() && prev.isNotEmpty() && nodeIp.equals(prev, ignoreCase = true)) {
            node.copy(cfCleanIp = next)
        } else {
            node
        }
    }
}

@Composable
fun NodesFleetScreen(
    cfg: AetherConfig,
    pullGen: Int,
    cardColor: Color,
    elevatedColor: Color,
    recessedColor: Color,
    borderColor: Color,
    specularTop: Color,
    accent: Color,
    accentBright: Color,
    onAccent: Color,
    onSaveAndSync: (AetherConfig) -> Unit,
    onFloatingChange: (label: String?, isLiveOnly: Boolean, onApply: (() -> Unit)?) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val latestCfg by rememberUpdatedState(cfg)

    // Ensure primary & fallback always exist inside the unified fleet list (single source of truth)
    val initialFleet = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl, pullGen) {
        val list = cfg.savedNodes.toMutableList()
        fun ensureUrl(u: String, defaultName: String) {
            val clean = u.trim()
            if (clean.isNotBlank() && list.none { it.url.trim().equals(clean, ignoreCase = true) }) {
                list.add(
                    ServerNode(
                        id = "node_auto_${list.size}_${clean.hashCode().toUInt().toString(16)}",
                        name = fleetHostLabel(clean).ifBlank { defaultName },
                        url = clean,
                        cfCleanIp = ""
                    )
                )
            }
        }
        ensureUrl(cfg.primaryUrl, "Primary Node")
        ensureUrl(cfg.fallbackUrl, "Fallback Node")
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

    var pinging by remember { mutableStateOf(false) }
    var racing by remember { mutableStateOf(false) }
    var nodePings by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var primaryPingMs by remember { mutableStateOf<Long?>(null) }
    var fallbackPingMs by remember { mutableStateOf<Long?>(null) }

    // Modal Node Editor state (null = closed; editingExisting = null means "+ Add Node")
    var showNodeDialog by remember { mutableStateOf(false) }
    var editingNode by remember { mutableStateOf<ServerNode?>(null) }

    // Cloudflare Edge Clean IP / Domain Scanner state
    var scanCidrs by remember(cfg.cfScanCidrs, pullGen) { mutableStateOf(cfg.cfScanCidrs) }
    var scanCount by remember(cfg.cfScanCount, pullGen) { mutableIntStateOf(cfg.cfScanCount.coerceIn(10, 500)) }
    var scanningCf by remember { mutableStateOf(false) }
    var testingClean by remember { mutableStateOf(false) }
    var cfScanHint by remember { mutableStateOf("Type a Clean IP/Domain or scan Cloudflare edges below") }
    var cfScanResults by remember { mutableStateOf<List<CfCandidateRow>>(emptyList()) }

    fun buildPolicyConfig(
        cIp: String = cfCleanIp.trim(),
        fleet: List<ServerNode> = nodes
    ): AetherConfig = latestCfg.copy(
        primaryUrl = primaryUrl.trim(),
        fallbackUrl = fallbackUrl.trim(),
        cfCleanIp = cIp,
        savedNodes = fleet,
        dialTimeoutSec = dialTimeoutSec,
        sessionTtlSec = sessionTtlSec,
        autoReturnPrimary = autoReturnPrimary,
        autoFastestNode = autoFastestNode,
        cfScanCidrs = scanCidrs.trim(),
        cfScanCount = scanCount.coerceIn(10, 500)
    )

    val policyDirty = dialTimeoutSec != cfg.dialTimeoutSec ||
        sessionTtlSec != cfg.sessionTtlSec ||
        autoReturnPrimary != cfg.autoReturnPrimary ||
        autoFastestNode != cfg.autoFastestNode ||
        cfCleanIp.trim() != cfg.cfCleanIp.trim() ||
        scanCidrs.trim() != cfg.cfScanCidrs.trim() ||
        scanCount != cfg.cfScanCount

    LaunchedEffect(
        policyDirty, dialTimeoutSec, sessionTtlSec, autoReturnPrimary,
        autoFastestNode, scanCidrs, scanCount, primaryUrl, fallbackUrl, cfCleanIp, nodes, cfg
    ) {
        if (policyDirty) {
            val cleanChanged = cfCleanIp.trim() != cfg.cfCleanIp.trim()
            val reconnectNeeded = dialTimeoutSec != cfg.dialTimeoutSec || cleanChanged
            onFloatingChange(
                if (reconnectNeeded) "Apply & Reconnect" else "Save Policy Live",
                !reconnectNeeded
            ) {
                val trimmedClean = cfCleanIp.trim()
                val updatedFleet = if (cleanChanged) {
                    applyGlobalCleanIpPreservingOverrides(nodes, cfg.cfCleanIp, trimmedClean)
                } else nodes
                nodes = updatedFleet
                onSaveAndSync(buildPolicyConfig(cIp = trimmedClean, fleet = updatedFleet))
            }
        } else {
            onFloatingChange(null, true, null)
        }
    }
    DisposableEffect(Unit) {
        onDispose { onFloatingChange(null, true, null) }
    }

    fun cfTargetHost(): String {
        val cfNode = nodes.firstOrNull { !isPaasDirectUrl(it.url) }
        val candidateUrl = cfNode?.url
            ?: primaryUrl.takeIf { it.isNotBlank() && !isPaasDirectUrl(it) }
            ?: fallbackUrl.takeIf { it.isNotBlank() && !isPaasDirectUrl(it) }
            ?: return ""
        return fleetHostLabel(candidateUrl).takeIf { it != "Not set" } ?: ""
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. ACTIVE FAILOVER ROUTE COMMAND CARD
        ObsidianGlassCard(
            title = "ACTIVE FAILOVER ROUTE",
            highlightAccent = primaryUrl.isNotBlank(),
            cardColor = cardColor,
            elevatedColor = elevatedColor,
            borderColor = borderColor,
            specularTop = specularTop,
            accent = accent,
            accentBright = accentBright,
            trailing = {
                Text(
                    text = "${nodes.size} ${if (nodes.size == 1) "NODE" else "NODES"}",
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = accentBright
                )
            }
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(recessedColor.copy(alpha = 0.85f))
                    .border(1.dp, borderColor, RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                        Box(Modifier.size(6.dp).clip(CircleShape).background(accentBright))
                        Text("PRIMARY", fontSize = 8.5.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = accentBright)
                    }
                    Text(
                        text = fleetHostLabel(primaryUrl),
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFFF4F4F5),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    FleetPingPill(ms = primaryPingMs, busy = pinging, accentBright = accentBright)
                }

                Text(
                    text = "→",
                    fontSize = 16.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = accentBright
                )

                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                        Box(Modifier.size(6.dp).clip(CircleShape).background(Color(0xFF71717A)))
                        Text("FALLBACK", fontSize = 8.5.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Color(0xFFA1A1AA))
                    }
                    Text(
                        text = fleetHostLabel(fallbackUrl),
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFFD4D4D8),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    FleetPingPill(ms = fallbackPingMs, busy = pinging, accentBright = accentBright)
                }
            }

            // 1-Tap Action Strip: Swap | Ping | Race Fastest
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FleetActionPill(
                    label = "⇄ Swap",
                    enabled = primaryUrl.isNotBlank() && fallbackUrl.isNotBlank(),
                    highlighted = false,
                    recessedColor = recessedColor,
                    borderColor = borderColor,
                    accent = accent,
                    accentBright = accentBright,
                    onAccent = onAccent,
                    modifier = Modifier.weight(0.9f)
                ) {
                    val oldP = primaryUrl.trim()
                    val oldF = fallbackUrl.trim()
                    primaryUrl = oldF
                    fallbackUrl = oldP
                    onSaveAndSync(latestCfg.copy(primaryUrl = oldF, fallbackUrl = oldP, savedNodes = nodes))
                    Toast.makeText(context, "Swapped Primary ↔ Fallback", Toast.LENGTH_SHORT).show()
                }

                FleetActionPill(
                    label = if (pinging) "Pinging…" else "◉ Ping",
                    enabled = !pinging && primaryUrl.isNotBlank(),
                    highlighted = false,
                    recessedColor = recessedColor,
                    borderColor = borderColor,
                    accent = accent,
                    accentBright = accentBright,
                    onAccent = onAccent,
                    modifier = Modifier.weight(0.9f)
                ) {
                    val snapPrimary = primaryUrl.trim()
                    val snapFallback = fallbackUrl.trim()
                    val snapNodes = nodes
                    val snapCfg = latestCfg
                    pinging = true
                    scope.launch {
                        val pingMap = withContext(Dispatchers.IO) {
                            val targets = buildList {
                                if (snapPrimary.isNotBlank()) add(snapPrimary)
                                if (snapFallback.isNotBlank() && !snapFallback.equals(snapPrimary, ignoreCase = true)) add(snapFallback)
                            }
                            val reqArr = JSONArray()
                            targets.forEach { urlStr ->
                                val node = snapNodes.firstOrNull { it.url.trim().equals(urlStr, ignoreCase = true) }
                                val useIp = node?.cfCleanIp?.trim()?.takeIf { it.isNotBlank() }
                                    ?: if (!isPaasDirectUrl(urlStr)) snapCfg.cfCleanIp.trim() else ""
                                val sni = node?.sniHost?.trim()?.takeIf { it.isNotBlank() } ?: snapCfg.sniHost.trim()
                                val hh = node?.hostHeader?.trim()?.takeIf { it.isNotBlank() } ?: snapCfg.hostHeader.trim()
                                reqArr.put(JSONObject().apply {
                                    put("name", node?.name ?: fleetHostLabel(urlStr))
                                    put("url", urlStr)
                                    if (useIp.isNotBlank()) put("resolve_ip", useIp)
                                    if (sni.isNotBlank()) put("sni_host", sni)
                                    if (hh.isNotBlank()) put("host_header", hh)
                                })
                            }
                            val raw = try { Aethermobile.probeEndpoints(reqArr.toString()) } catch (_: Throwable) { "[]" }
                            val out = mutableMapOf<String, Long>()
                            runCatching {
                                val arr = JSONArray(raw)
                                for (i in 0 until arr.length()) {
                                    val o = arr.optJSONObject(i) ?: continue
                                    val idx = o.optInt("index", i)
                                    if (idx in targets.indices) {
                                        out[targets[idx].lowercase()] = if (o.optBoolean("ok", false)) o.optLong("rtt_ms", -1L) else -1L
                                    }
                                }
                            }
                            out
                        }
                        primaryPingMs = if (snapPrimary.isNotBlank()) pingMap[snapPrimary.lowercase()] ?: -1L else null
                        fallbackPingMs = if (snapFallback.isNotBlank()) pingMap[snapFallback.lowercase()] ?: -1L else null
                        val updatedNodePings = nodePings.toMutableMap()
                        snapNodes.forEach { n ->
                            pingMap[n.url.trim().lowercase()]?.let { ms -> updatedNodePings[n.id] = ms }
                        }
                        nodePings = updatedNodePings
                        pinging = false
                    }
                }

                FleetActionPill(
                    label = if (racing) "Racing…" else "⚡ Race Fastest",
                    enabled = !racing && nodes.isNotEmpty(),
                    highlighted = true,
                    recessedColor = recessedColor,
                    borderColor = borderColor,
                    accent = accent,
                    accentBright = accentBright,
                    onAccent = onAccent,
                    modifier = Modifier.weight(1.3f)
                ) {
                    val snapNodes = nodes
                    val snapCfg = latestCfg
                    racing = true
                    scope.launch {
                        val measured = withContext(Dispatchers.IO) {
                            val reqArr = JSONArray()
                            snapNodes.forEach { n ->
                                val useIp = n.cfCleanIp.trim().ifBlank {
                                    if (!isPaasDirectUrl(n.url)) snapCfg.cfCleanIp.trim() else ""
                                }
                                reqArr.put(JSONObject().apply {
                                    put("name", n.name)
                                    put("url", n.url)
                                    if (useIp.isNotBlank()) put("resolve_ip", useIp)
                                    val sni = n.sniHost.ifBlank { snapCfg.sniHost }
                                    if (sni.isNotBlank()) put("sni_host", sni)
                                    val hh = n.hostHeader.ifBlank { snapCfg.hostHeader }
                                    if (hh.isNotBlank()) put("host_header", hh)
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
                            snapNodes.mapIndexed { idx, n -> n to (parsed[idx] ?: -1L) }
                        }
                        nodePings = measured.associate { (n, ms) -> n.id to ms }
                        val ranked = measured.filter { it.second >= 0L }.sortedBy { it.second }
                        if (ranked.isNotEmpty()) {
                            // Sort fleet list fastest-first (unreachable nodes kept at bottom)
                            val sortedFleet = ranked.map { it.first } + measured.filter { it.second < 0L }.map { it.first }
                            nodes = sortedFleet
                            val best = ranked[0]
                            val second = ranked.getOrNull(1)
                            val nextPrimary = best.first.url.trim()
                            val nextFallback = when {
                                second != null && !second.first.url.trim().equals(nextPrimary, ignoreCase = true) -> second.first.url.trim()
                                !fallbackUrl.trim().equals(nextPrimary, ignoreCase = true) -> fallbackUrl.trim()
                                else -> sortedFleet.firstOrNull { !it.url.trim().equals(nextPrimary, ignoreCase = true) }?.url?.trim() ?: ""
                            }
                            primaryUrl = nextPrimary
                            fallbackUrl = nextFallback
                            primaryPingMs = best.second
                            fallbackPingMs = if (second != null && nextFallback.equals(second.first.url.trim(), ignoreCase = true)) {
                                second.second
                            } else {
                                sortedFleet.firstOrNull { it.url.trim().equals(nextFallback, ignoreCase = true) }?.let { nodePings[it.id] }
                            }
                            onSaveAndSync(latestCfg.copy(primaryUrl = nextPrimary, fallbackUrl = nextFallback, savedNodes = sortedFleet))
                            Toast.makeText(context, "Fastest: ${best.first.name} (${best.second} ms)", Toast.LENGTH_SHORT).show()
                        } else {
                            Toast.makeText(context, "No reachable nodes during race", Toast.LENGTH_SHORT).show()
                        }
                        racing = false
                    }
                }
            }
        }

        // 2. SINGLE SOURCE OF TRUTH — UNIFIED NODE FLEET LIST (No Duplicate Manual Endpoints!)
        ObsidianGlassCard(
            title = "SERVER NODE FLEET",
            subtitle = "Single source of truth — tap any node to assign Primary, Fallback, or Edit",
            cardColor = cardColor,
            elevatedColor = elevatedColor,
            borderColor = borderColor,
            specularTop = specularTop,
            accent = accent,
            accentBright = accentBright,
            trailing = {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(Brush.horizontalGradient(listOf(accent, accentBright)))
                        .clickable {
                            editingNode = null
                            showNodeDialog = true
                        }
                        .padding(horizontal = 12.dp, vertical = 5.dp)
                ) {
                    Text(
                        text = "+ ADD NODE",
                        fontSize = 9.5.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = onAccent
                    )
                }
            }
        ) {
            if (nodes.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(recessedColor)
                        .border(1.dp, borderColor, RoundedCornerShape(14.dp))
                        .clickable {
                            editingNode = null
                            showNodeDialog = true
                        }
                        .padding(18.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "No server nodes yet · Tap + ADD NODE or import an aether:// key",
                        fontSize = 11.5.sp,
                        color = Color(0xFFA1A1AA)
                    )
                }
            } else {
                nodes.forEach { node ->
                    val isPrimary = node.url.trim().equals(primaryUrl.trim(), ignoreCase = true)
                    val isFallback = node.url.trim().equals(fallbackUrl.trim(), ignoreCase = true)
                    val ping = nodePings[node.id]

                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(15.dp))
                            .background(
                                if (isPrimary) accent.copy(alpha = 0.11f) else recessedColor.copy(alpha = 0.84f)
                            )
                            .border(
                                width = if (isPrimary) 1.2.dp else 1.dp,
                                color = if (isPrimary) accentBright.copy(alpha = 0.55f) else borderColor,
                                shape = RoundedCornerShape(15.dp)
                            )
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(
                                        text = node.name.ifBlank { fleetHostLabel(node.url) },
                                        fontSize = 13.5.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = Color(0xFFF4F4F5),
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f, fill = false)
                                    )
                                    if (isPrimary) {
                                        Text(
                                            text = "PRIMARY",
                                            fontSize = 8.5.sp,
                                            fontFamily = FontFamily.Monospace,
                                            fontWeight = FontWeight.Bold,
                                            color = onAccent,
                                            maxLines = 1,
                                            softWrap = false,
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(999.dp))
                                                .background(accentBright)
                                                .padding(horizontal = 7.dp, vertical = 2.dp)
                                        )
                                    } else if (isFallback) {
                                        Text(
                                            text = "FALLBACK",
                                            fontSize = 8.5.sp,
                                            fontFamily = FontFamily.Monospace,
                                            fontWeight = FontWeight.Bold,
                                            color = Color(0xFFFBBF24),
                                            maxLines = 1,
                                            softWrap = false,
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(999.dp))
                                                .background(Color(0xFFF59E0B).copy(alpha = 0.18f))
                                                .border(1.dp, Color(0xFFFBBF24).copy(alpha = 0.4f), RoundedCornerShape(999.dp))
                                                .padding(horizontal = 7.dp, vertical = 2.dp)
                                        )
                                    }
                                }
                                Text(
                                    text = node.url,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = Color(0xFF9CA3AF),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                val metaTags = buildList {
                                    val ip = node.cfCleanIp.ifBlank { if (!isPaasDirectUrl(node.url)) cfCleanIp else "" }.trim()
                                    if (ip.isNotBlank()) add("IP $ip")
                                    if (node.transport.isNotBlank()) add(node.transport.uppercase())
                                    if (node.sniHost.isNotBlank()) add("SNI ${node.sniHost}")
                                    if (node.customPath.isNotBlank()) add(node.customPath)
                                }
                                if (metaTags.isNotEmpty()) {
                                    Text(
                                        text = metaTags.joinToString(" · "),
                                        fontSize = 9.5.sp,
                                        fontFamily = FontFamily.Monospace,
                                        color = accentBright.copy(alpha = 0.85f),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                            if (ping != null) {
                                FleetPingPill(ms = ping, busy = false, accentBright = accentBright)
                            }
                        }

                        // Compact node action row
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            FleetMiniChip(
                                label = if (isPrimary) "✓ Primary" else "Set Primary",
                                active = isPrimary,
                                accentBright = accentBright,
                                borderColor = borderColor,
                                modifier = Modifier.weight(1.1f)
                            ) {
                                if (!isPrimary) {
                                    val prevP = primaryUrl.trim()
                                    val nextP = node.url.trim()
                                    val nextF = if (fallbackUrl.trim().equals(nextP, ignoreCase = true)) {
                                        if (!prevP.equals(nextP, ignoreCase = true)) prevP else ""
                                    } else {
                                        fallbackUrl.trim()
                                    }
                                    primaryUrl = nextP
                                    fallbackUrl = nextF
                                    onSaveAndSync(latestCfg.copy(primaryUrl = nextP, fallbackUrl = nextF, savedNodes = nodes))
                                }
                            }
                            FleetMiniChip(
                                label = if (isFallback) "✓ Fallback" else "Set Fallback",
                                active = isFallback,
                                enabled = !isPrimary,
                                accentBright = Color(0xFFFBBF24),
                                borderColor = borderColor,
                                modifier = Modifier.weight(1.1f)
                            ) {
                                if (!isFallback && !isPrimary) {
                                    val nextF = node.url.trim()
                                    fallbackUrl = nextF
                                    onSaveAndSync(latestCfg.copy(fallbackUrl = nextF, savedNodes = nodes))
                                }
                            }
                            FleetMiniChip(
                                label = "Edit",
                                active = false,
                                accentBright = accentBright,
                                borderColor = borderColor,
                                modifier = Modifier.weight(0.75f)
                            ) {
                                editingNode = node
                                showNodeDialog = true
                            }
                            FleetMiniChip(
                                label = "Del",
                                active = false,
                                accentBright = Color(0xFFFB7185),
                                borderColor = borderColor,
                                modifier = Modifier.weight(0.65f)
                            ) {
                                val nextFleet = nodes.filterNot { it.id == node.id }
                                nodes = nextFleet
                                var nextP = primaryUrl.trim()
                                var nextF = fallbackUrl.trim()
                                if (isPrimary) {
                                    nextP = nextFleet.firstOrNull()?.url?.trim() ?: ""
                                }
                                if (isFallback || nextF.equals(nextP, ignoreCase = true)) {
                                    nextF = nextFleet.firstOrNull { !it.url.trim().equals(nextP, ignoreCase = true) }?.url?.trim() ?: ""
                                }
                                primaryUrl = nextP
                                fallbackUrl = nextF
                                onSaveAndSync(latestCfg.copy(primaryUrl = nextP, fallbackUrl = nextF, savedNodes = nextFleet))
                            }
                        }
                    }
                }
            }
        }

        // 3. INTEGRATED CLOUDFLARE CLEAN IP / DOMAIN & SCANNER (Collapsible Accordion — Zero Duplicate Fields!)
        GlassAccordionCard(
            title = "CLOUDFLARE CLEAN IP / DOMAIN",
            summary = if (cfCleanIp.isNotBlank()) "Active: $cfCleanIp · Tap to edit or scan" else "Automatic DNS · Accepts IP or Clean Domain",
            liveModeBadge = false,
            cardColor = cardColor,
            elevatedColor = elevatedColor,
            recessedColor = recessedColor,
            borderColor = borderColor,
            specularTop = specularTop,
            accent = accent,
            accentBright = accentBright
        ) {
            Text(
                text = "Target Edge Host: ${cfTargetHost().ifBlank { "Add a Cloudflare node first" }}",
                fontSize = 10.5.sp,
                fontFamily = FontFamily.Monospace,
                color = accentBright
            )
            FleetTextField(
                value = cfCleanIp,
                onValueChange = { cfCleanIp = it },
                label = "Clean IP or Clean Domain (applies to CF Worker nodes)",
                placeholder = "e.g. 104.16.x.x or saas.sin.fan or discord.com",
                recessedColor = recessedColor,
                borderColor = borderColor,
                accentBright = accentBright
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FleetActionPill(
                    label = if (testingClean) "Testing…" else "◉ Test Live",
                    enabled = !testingClean && cfCleanIp.isNotBlank() && cfTargetHost().isNotBlank(),
                    highlighted = false,
                    recessedColor = recessedColor,
                    borderColor = borderColor,
                    accent = accent,
                    accentBright = accentBright,
                    onAccent = onAccent,
                    modifier = Modifier.weight(1f)
                ) {
                    val targetHost = cfTargetHost()
                    val candidate = cfCleanIp.trim()
                    testingClean = true
                    cfScanHint = "Resolving & testing $candidate via Chrome uTLS…"
                    scope.launch {
                        val raw = withContext(Dispatchers.IO) {
                            try { Aethermobile.testCleanTarget(targetHost, candidate) } catch (_: Throwable) { "{}" }
                        }
                        runCatching {
                            val o = JSONObject(raw)
                            if (o.optBoolean("ok", false)) {
                                val rip = o.optString("resolved_ip", "")
                                val rtt = o.optLong("rtt_ms", -1L)
                                val spd = o.optDouble("speed_mbps", 0.0)
                                val spdTxt = if (spd > 0.0) " · ${String.format(java.util.Locale.US, "%.1f", spd)} Mbps" else ""
                                val ripTxt = if (rip.isNotBlank() && !rip.equals(candidate, ignoreCase = true)) " → $rip" else ""
                                cfScanHint = "✓ $candidate$ripTxt OK (${rtt}ms$spdTxt)"
                            } else {
                                cfScanHint = "✗ ${o.optString("error", "Edge unreachable")}"
                            }
                        }
                        testingClean = false
                    }
                }
                FleetActionPill(
                    label = "✓ Apply Target",
                    enabled = cfCleanIp.trim() != cfg.cfCleanIp.trim(),
                    highlighted = cfCleanIp.trim() != cfg.cfCleanIp.trim(),
                    recessedColor = recessedColor,
                    borderColor = borderColor,
                    accent = accent,
                    accentBright = accentBright,
                    onAccent = onAccent,
                    modifier = Modifier.weight(1f)
                ) {
                    val trimmed = cfCleanIp.trim()
                    val updatedFleet = applyGlobalCleanIpPreservingOverrides(nodes, latestCfg.cfCleanIp, trimmed)
                    nodes = updatedFleet
                    onSaveAndSync(latestCfg.copy(cfCleanIp = trimmed, savedNodes = updatedFleet))
                    Toast.makeText(
                        context,
                        if (trimmed.isBlank()) "Cleared Cloudflare Clean IP/Domain" else "Applied $trimmed to CF nodes",
                        Toast.LENGTH_SHORT
                    ).show()
                }
                if (cfCleanIp.isNotBlank()) {
                    FleetActionPill(
                        label = "Clear",
                        enabled = true,
                        highlighted = false,
                        recessedColor = recessedColor,
                        borderColor = borderColor,
                        accent = accent,
                        accentBright = Color(0xFFFB7185),
                        onAccent = onAccent,
                        modifier = Modifier.weight(0.65f)
                    ) {
                        val prevGlobal = latestCfg.cfCleanIp
                        cfCleanIp = ""
                        val updatedFleet = applyGlobalCleanIpPreservingOverrides(nodes, prevGlobal, "")
                        nodes = updatedFleet
                        onSaveAndSync(latestCfg.copy(cfCleanIp = "", savedNodes = updatedFleet))
                    }
                }
            }
            FleetTextField(
                value = scanCidrs,
                onValueChange = { scanCidrs = it },
                label = "Custom CIDRs (blank = all 14 official Cloudflare ranges)",
                placeholder = "e.g. 104.16.0.0/16, 172.64.0.0/16",
                recessedColor = recessedColor,
                borderColor = borderColor,
                accentBright = accentBright
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                listOf(25, 50, 120, 250).forEach { cnt ->
                    FleetMiniChip(
                        label = "${cnt} IPs",
                        active = scanCount == cnt,
                        accentBright = accentBright,
                        borderColor = borderColor,
                        modifier = Modifier.weight(1f)
                    ) { scanCount = cnt }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FleetActionPill(
                    label = if (scanningCf) "Scanning…" else "⚡ Scan Edge IPs",
                    enabled = !scanningCf && cfTargetHost().isNotBlank(),
                    highlighted = true,
                    recessedColor = recessedColor,
                    borderColor = borderColor,
                    accent = accent,
                    accentBright = accentBright,
                    onAccent = onAccent,
                    modifier = Modifier.weight(1f)
                ) {
                    val targetHost = cfTargetHost()
                    scanningCf = true
                    cfScanHint = "Probing $scanCount Cloudflare IPs (Chrome uTLS + speed)…"
                    scope.launch {
                        val raw = withContext(Dispatchers.IO) {
                            try { Aethermobile.scanCloudflareCIDRs(targetHost, scanCidrs.trim(), scanCount.toLong()) } catch (_: Throwable) { "{}" }
                        }
                        val parsed = mutableListOf<CfCandidateRow>()
                        runCatching {
                            val trimmed = raw.trim()
                            val arr = if (trimmed.startsWith("{")) JSONObject(trimmed).optJSONArray("results") else JSONArray(trimmed)
                            if (arr != null) {
                                for (i in 0 until arr.length()) {
                                    val o = arr.optJSONObject(i) ?: continue
                                    val ip = o.optString("ip", "").trim()
                                    val rtt = o.optLong("rtt_ms", -1L)
                                    val spd = o.optDouble("speed_mbps", 0.0)
                                    if (ip.isNotBlank() && rtt >= 0L) {
                                        parsed.add(CfCandidateRow(ip, o.optString("resolved_ip", ""), rtt, spd, o.optBoolean("is_domain", false)))
                                    }
                                }
                            }
                        }
                        cfScanResults = parsed
                        cfScanHint = if (parsed.isEmpty()) "0 clean IPs responded — try pausing VPN or scanning Clean Domains" else "Found ${parsed.size} fast IPs · tap any result to apply"
                        scanningCf = false
                    }
                }

                FleetActionPill(
                    label = if (scanningCf) "Scanning…" else "🌐 Clean Domains",
                    enabled = !scanningCf && cfTargetHost().isNotBlank(),
                    highlighted = false,
                    recessedColor = recessedColor,
                    borderColor = borderColor,
                    accent = accent,
                    accentBright = accentBright,
                    onAccent = onAccent,
                    modifier = Modifier.weight(1f)
                ) {
                    val targetHost = cfTargetHost()
                    scanningCf = true
                    cfScanHint = "Racing Cloudflare Clean Domains (uTLS + speed)…"
                    scope.launch {
                        val raw = withContext(Dispatchers.IO) {
                            try { Aethermobile.scanCleanDomains(targetHost, "") } catch (_: Throwable) { "{}" }
                        }
                        val parsed = mutableListOf<CfCandidateRow>()
                        runCatching {
                            val arr = JSONObject(raw).optJSONArray("results")
                            if (arr != null) {
                                for (i in 0 until arr.length()) {
                                    val o = arr.optJSONObject(i) ?: continue
                                    val dom = o.optString("ip", "").trim()
                                    val rtt = o.optLong("rtt_ms", -1L)
                                    val spd = o.optDouble("speed_mbps", 0.0)
                                    if (dom.isNotBlank() && rtt >= 0L) {
                                        parsed.add(CfCandidateRow(dom, o.optString("resolved_ip", ""), rtt, spd, o.optBoolean("is_domain", true)))
                                    }
                                }
                            }
                        }
                        cfScanResults = parsed
                        cfScanHint = if (parsed.isEmpty()) "0 clean domains responded — try pausing VPN first" else "Found ${parsed.size} fast Clean Domains · tap any to apply"
                        scanningCf = false
                    }
                }
            }
            Text(text = cfScanHint, fontSize = 10.5.sp, color = Color(0xFF9CA3AF))

            cfScanResults.take(8).forEach { row ->
                val activeIp = cfCleanIp.equals(row.target, ignoreCase = true)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (activeIp) accent.copy(alpha = 0.16f) else recessedColor)
                        .border(1.dp, if (activeIp) accentBright else borderColor, RoundedCornerShape(10.dp))
                        .clickable {
                            val prevGlobal = latestCfg.cfCleanIp
                            cfCleanIp = row.target
                            val updatedFleet = applyGlobalCleanIpPreservingOverrides(nodes, prevGlobal, row.target)
                            nodes = updatedFleet
                            onSaveAndSync(latestCfg.copy(cfCleanIp = row.target, savedNodes = updatedFleet))
                            Toast.makeText(context, "Applied ${row.target} (${row.rttMs} ms)", Toast.LENGTH_SHORT).show()
                        }
                        .padding(horizontal = 12.dp, vertical = 9.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(row.target, fontSize = 12.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = Color(0xFFF4F4F5))
                        if (row.resolvedIp.isNotBlank() && row.resolvedIp != row.target) {
                            Text("→ ${row.resolvedIp}", fontSize = 9.5.sp, fontFamily = FontFamily.Monospace, color = Color(0xFF9CA3AF))
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        if (row.speedMbps > 0.0) {
                            Text(
                                text = "${String.format(java.util.Locale.US, "%.1f", row.speedMbps)}M",
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = if (row.speedMbps >= 10.0) accentBright else Color(0xFFFBBF24)
                            )
                        }
                        FleetPingPill(ms = row.rttMs, busy = false, accentBright = accentBright)
                        Text(
                            text = if (activeIp) "APPLIED" else "USE",
                            fontSize = 9.5.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = if (activeIp) accentBright else Color(0xFFA1A1AA)
                        )
                    }
                }
            }
        }

        // 4. FAILOVER & RESILIENCE POLICY ACCORDION
        GlassAccordionCard(
            title = "FAILOVER & RESILIENCE POLICY",
            summary = "Dial ${dialTimeoutSec}s · TTL ${sessionTtlSec}s · ${if (autoReturnPrimary) "Auto-Return" else "Manual"}",
            liveModeBadge = true,
            cardColor = cardColor,
            elevatedColor = elevatedColor,
            recessedColor = recessedColor,
            borderColor = borderColor,
            specularTop = specularTop,
            accent = accent,
            accentBright = accentBright
        ) {
            Text("DIAL TIMEOUT", fontSize = 9.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Color(0xFF9CA3AF))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(5 to "5s Fast", 8 to "8s Default", 15 to "15s High-Lat").forEach { (sec, lbl) ->
                    FleetMiniChip(lbl, dialTimeoutSec == sec, accentBright, borderColor, Modifier.weight(1f)) {
                        dialTimeoutSec = sec
                    }
                }
            }

            Text("SESSION IDLE TTL", fontSize = 9.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Color(0xFF9CA3AF))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(60 to "60s", 90 to "90s", 180 to "180s").forEach { (sec, lbl) ->
                    FleetMiniChip(lbl, sessionTtlSec == sec, accentBright, borderColor, Modifier.weight(1f)) {
                        sessionTtlSec = sec
                    }
                }
            }

            HorizontalDivider(color = borderColor, thickness = 1.dp)
            FleetSwitchRow(
                title = "Auto-Return to Primary",
                subtitle = "Automatically recover from Fallback once Primary is healthy",
                checked = autoReturnPrimary,
                accent = accent,
                onCheckedChange = { autoReturnPrimary = it }
            )
            FleetSwitchRow(
                title = "Auto-Fastest Node on Connect",
                subtitle = "Probe all fleet nodes before connecting and pick lowest RTT",
                checked = autoFastestNode,
                accent = accent,
                onCheckedChange = { autoFastestNode = it }
            )
            if (cfg.decoyUrl.isNotBlank()) {
                HorizontalDivider(color = borderColor, thickness = 1.dp)
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "ACTIVE-PROBE DECOY URL (ADMIN MANAGED)",
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF9CA3AF)
                    )
                    Text(
                        text = cfg.decoyUrl,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFFD4D4D8),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }

    // UNIFIED MODAL NODE EDITOR DIALOG (Single Authoritative Editor!)
    if (showNodeDialog) {
        NodeEditorDialog(
            initial = editingNode,
            cardColor = cardColor,
            recessedColor = recessedColor,
            borderColor = borderColor,
            accent = accent,
            accentBright = accentBright,
            onAccent = onAccent,
            onDismiss = { showNodeDialog = false },
            onSave = { saved ->
                val old = editingNode
                val dupExisting = nodes.firstOrNull {
                    it.url.trim().equals(saved.url.trim(), ignoreCase = true) && (old == null || it.id != old.id)
                }
                val updatedFleet = when {
                    old != null -> {
                        nodes
                            .filterNot { dupExisting != null && it.id == dupExisting.id }
                            .map { if (it.id == old.id) saved else it }
                    }
                    dupExisting != null -> {
                        nodes.map { if (it.id == dupExisting.id) saved.copy(id = dupExisting.id) else it }
                    }
                    else -> nodes + saved
                }
                nodes = updatedFleet
                var nextP = primaryUrl.trim()
                var nextF = fallbackUrl.trim()
                if (old != null) {
                    if (nextP.equals(old.url.trim(), ignoreCase = true)) nextP = saved.url.trim()
                    if (nextF.equals(old.url.trim(), ignoreCase = true)) nextF = saved.url.trim()
                } else if (nextP.isBlank()) {
                    nextP = saved.url.trim()
                } else if (nextF.isBlank() && !nextP.equals(saved.url.trim(), ignoreCase = true)) {
                    nextF = saved.url.trim()
                }
                if (nextF.equals(nextP, ignoreCase = true)) {
                    nextF = updatedFleet.firstOrNull { !it.url.trim().equals(nextP, ignoreCase = true) }?.url?.trim() ?: ""
                }
                primaryUrl = nextP
                fallbackUrl = nextF
                showNodeDialog = false
                onSaveAndSync(latestCfg.copy(primaryUrl = nextP, fallbackUrl = nextF, savedNodes = updatedFleet))
                Toast.makeText(context, "Saved node ${saved.name}", Toast.LENGTH_SHORT).show()
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NodeEditorDialog(
    initial: ServerNode?,
    cardColor: Color,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onAccent: Color,
    onDismiss: () -> Unit,
    onSave: (ServerNode) -> Unit
) {
    val editKey = initial?.id ?: "__new__"
    var name by remember(editKey) { mutableStateOf(initial?.name ?: "") }
    var url by remember(editKey) { mutableStateOf(initial?.url ?: "") }
    var cleanIp by remember(editKey) { mutableStateOf(initial?.cfCleanIp ?: "") }
    var sniHost by remember(editKey) { mutableStateOf(initial?.sniHost ?: "") }
    var hostHeader by remember(editKey) { mutableStateOf(initial?.hostHeader ?: "") }
    var transport by remember(editKey) { mutableStateOf(normalizeTransport(initial?.transport ?: "", allowBlank = true)) }
    var customPath by remember(editKey) { mutableStateOf(initial?.customPath ?: "") }
    var fingerprint by remember(editKey) { mutableStateOf(initial?.fingerprint?.trim()?.lowercase() ?: "") }
    var spectraMode by remember(editKey) { mutableStateOf(initial?.spectraMode?.trim()?.lowercase()?.ifBlank { "auto" } ?: "auto") }
    var realitySni by remember(editKey) { mutableStateOf(initial?.realitySni ?: "") }
    var directPortText by remember(editKey) { mutableStateOf(if ((initial?.directPort ?: 0) > 0) initial!!.directPort.toString() else "") }
    val urlTrimmed = url.trim()
    val urlValid = isValidEndpointUrl(urlTrimmed)

    val transportChoices = listOf(
        "" to "Inherit",
        "spectra" to "Spectra",
        "quanta" to "Quanta",
        "strata" to "Strata",
        "phantom" to "PHANTOM",
        "auto" to "Auto",
        "vortex" to "Vortex",
        "helix" to "Helix",
        "ws" to "WS",
        "h3" to "H3"
    )
    val fpChoices = listOf(
        "" to "Inherit",
        "chrome" to "Chrome",
        "firefox" to "Firefox",
        "safari" to "Safari",
        "ios" to "iOS",
        "randomized" to "Random"
    )

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(Brush.verticalGradient(listOf(cardColor, recessedColor)))
                .border(1.dp, accentBright.copy(alpha = 0.45f), RoundedCornerShape(24.dp))
                .padding(18.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            Text(
                text = if (initial == null) "ADD SERVER NODE" else "EDIT SERVER NODE",
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.sp,
                color = accentBright
            )
            FleetTextField(name, { name = it }, "Node Display Name", "e.g. Cloudflare SG Edge", recessedColor, borderColor, accentBright)
            FleetTextField(url, { url = it }, "Endpoint URL (wss:// or https://)", "https://edge.example.com/ws/sync", recessedColor, borderColor, accentBright)
            if (urlTrimmed.isNotEmpty() && !urlValid) {
                Text(
                    text = "URL must start with https:// or wss:// and include a valid host",
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    color = Color(0xFFFB7185)
                )
            }
            FleetTextField(cleanIp, { cleanIp = it }, "Cloudflare Clean IP or Domain Override (Optional)", "e.g. 104.16.x.x or saas.sin.fan", recessedColor, borderColor, accentBright)
            FleetTextField(sniHost, { sniHost = it }, "Custom SNI Override (Optional)", "Leave blank to inherit global SNI", recessedColor, borderColor, accentBright)
            FleetTextField(hostHeader, { hostHeader = it }, "Custom Host Header (Optional)", "Leave blank to inherit global Host", recessedColor, borderColor, accentBright)

            Text("PER-NODE TRANSPORT OVERRIDE", fontSize = 9.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Color(0xFF9CA3AF))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                transportChoices.forEach { (key, label) ->
                    val sel = transport.equals(key, ignoreCase = true)
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(9.dp))
                            .background(if (sel) accentBright.copy(alpha = 0.16f) else Color(0xFF14151B))
                            .border(1.dp, if (sel) accentBright.copy(alpha = 0.55f) else borderColor, RoundedCornerShape(9.dp))
                            .clickable { transport = key }
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = label,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                            color = if (sel) accentBright else Color(0xFFA1A1AA)
                        )
                    }
                }
            }

            FleetTextField(customPath, { customPath = it }, "Per-Node Path Override (Optional)", "/ws/sync", recessedColor, borderColor, accentBright)

            Text("PER-NODE uTLS FINGERPRINT OVERRIDE", fontSize = 9.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Color(0xFF9CA3AF))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                fpChoices.forEach { (key, label) ->
                    val sel = fingerprint.equals(key, ignoreCase = true)
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(9.dp))
                            .background(if (sel) accentBright.copy(alpha = 0.16f) else Color(0xFF14151B))
                            .border(1.dp, if (sel) accentBright.copy(alpha = 0.55f) else borderColor, RoundedCornerShape(9.dp))
                            .clickable { fingerprint = key }
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = label,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                            color = if (sel) accentBright else Color(0xFFA1A1AA)
                        )
                    }
                }
            }

            Text("SPECTRA MODE (DIRECT VPS vs EDGE)", fontSize = 9.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Color(0xFF9CA3AF))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("auto" to "Auto", "edge" to "Edge (CDN/PaaS)", "direct" to "Direct VPS").forEach { (key, label) ->
                    val sel = spectraMode.equals(key, ignoreCase = true)
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(9.dp))
                            .background(if (sel) accentBright.copy(alpha = 0.16f) else Color(0xFF14151B))
                            .border(1.dp, if (sel) accentBright.copy(alpha = 0.55f) else borderColor, RoundedCornerShape(9.dp))
                            .clickable { spectraMode = key }
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = label,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                            color = if (sel) accentBright else Color(0xFFA1A1AA)
                        )
                    }
                }
            }
            FleetTextField(realitySni, { realitySni = it }, "REALITY Cover SNI (Direct VPS Optional)", "e.g. www.microsoft.com", recessedColor, borderColor, accentBright)
            FleetTextField(directPortText, { directPortText = it.filter { ch -> ch.isDigit() }.take(5) }, "Direct VPS Port Override (Optional)", "443", recessedColor, borderColor, accentBright)

            Spacer(Modifier.height(4.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(14.dp))
                        .background(recessedColor)
                        .border(1.dp, borderColor, RoundedCornerShape(14.dp))
                        .clickable { onDismiss() }
                        .padding(vertical = 12.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text("Cancel", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = Color(0xFFA1A1AA))
                }
                Box(
                    modifier = Modifier
                        .weight(1.3f)
                        .clip(RoundedCornerShape(14.dp))
                        .background(
                            if (urlValid) Brush.horizontalGradient(listOf(accent, accentBright))
                            else Brush.horizontalGradient(listOf(Color(0xFF27272A), Color(0xFF27272A)))
                        )
                        .clickable(enabled = urlValid) {
                            val cleanUrl = urlTrimmed
                            onSave(
                                ServerNode(
                                    id = initial?.id ?: "node_${System.currentTimeMillis()}",
                                    name = name.trim().ifBlank { fleetHostLabel(cleanUrl) },
                                    url = cleanUrl,
                                    cfCleanIp = cleanIp.trim(),
                                    sniHost = sniHost.trim(),
                                    hostHeader = hostHeader.trim(),
                                    transport = normalizeTransport(transport, allowBlank = true),
                                    customPath = customPath.trim(),
                                    fingerprint = fingerprint.trim().lowercase(),
                                    spectraMode = spectraMode.trim().lowercase().ifBlank { "auto" },
                                    realitySni = realitySni.trim(),
                                    directPort = directPortText.toIntOrNull()?.coerceIn(0, 65535) ?: 0
                                )
                            )
                        }
                        .padding(vertical = 12.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (initial == null) "Add & Sync" else "Save & Sync",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (urlValid) onAccent else Color(0xFF71717A)
                    )
                }
            }
        }
    }
}

@Composable
private fun FleetPingPill(ms: Long?, busy: Boolean, accentBright: Color) {
    val txt = when {
        busy -> "…"
        ms == null -> "-- ms"
        ms < 0L -> "OFFLINE"
        else -> "${ms}ms"
    }
    val col = when {
        busy || ms == null -> Color(0xFF9CA3AF)
        ms < 0L -> Color(0xFFFB7185)
        ms <= 140L -> accentBright
        ms <= 280L -> Color(0xFFFBBF24)
        else -> Color(0xFFFB7185)
    }
    Text(
        text = txt,
        fontSize = 10.sp,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        color = col
    )
}

@Composable
private fun FleetActionPill(
    label: String,
    enabled: Boolean,
    highlighted: Boolean,
    recessedColor: Color,
    borderColor: Color,
    accent: Color,
    accentBright: Color,
    onAccent: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val bg = when {
        !enabled -> recessedColor.copy(alpha = 0.5f)
        highlighted -> accent.copy(alpha = 0.24f)
        else -> recessedColor
    }
    val bd = when {
        !enabled -> borderColor.copy(alpha = 0.4f)
        highlighted -> accentBright.copy(alpha = 0.65f)
        else -> borderColor
    }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(bg)
            .border(1.dp, bd, RoundedCornerShape(12.dp))
            .clickable(enabled = enabled) { onClick() }
            .padding(vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (!enabled) Color(0xFF52525B) else if (highlighted) accentBright else Color(0xFFE4E4E7),
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun FleetMiniChip(
    label: String,
    active: Boolean,
    accentBright: Color,
    borderColor: Color,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val bg = when {
        !enabled -> Color(0xFF101116)
        active -> accentBright.copy(alpha = 0.16f)
        else -> Color(0xFF14151B)
    }
    val bd = when {
        !enabled -> borderColor.copy(alpha = 0.4f)
        active -> accentBright.copy(alpha = 0.55f)
        else -> borderColor
    }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(bg)
            .border(1.dp, bd, RoundedCornerShape(10.dp))
            .clickable(enabled = enabled) { onClick() }
            .padding(vertical = 7.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 10.sp,
            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
            color = when {
                !enabled -> Color(0xFF52525B)
                active -> accentBright
                else -> Color(0xFFA1A1AA)
            },
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun FleetTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    recessedColor: Color,
    borderColor: Color,
    accentBright: Color
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, fontSize = 11.sp) },
        placeholder = { Text(placeholder, fontSize = 11.sp, color = Color(0xFF71717A)) },
        singleLine = true,
        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = Color(0xFFF4F4F5)),
        shape = RoundedCornerShape(12.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = accentBright,
            unfocusedBorderColor = borderColor,
            focusedLabelColor = accentBright,
            unfocusedLabelColor = Color(0xFF9CA3AF),
            focusedContainerColor = recessedColor,
            unfocusedContainerColor = recessedColor
        ),
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun FleetSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = Color(0xFFF4F4F5))
            Text(subtitle, fontSize = 10.5.sp, color = Color(0xFF9CA3AF), lineHeight = 14.sp)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color(0xFF03140E),
                checkedTrackColor = accent,
                uncheckedThumbColor = Color(0xFFA1A1AA),
                uncheckedTrackColor = Color(0xFF1F2028)
            )
        )
    }
}
