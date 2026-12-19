package com.aether.vpn

import aethermobile.Aethermobile
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

@Composable
fun BloomRoutesScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    isNight: Boolean,
    twoPane: Boolean,
    reducedMotion: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    probesByUrl: Map<String, RouteProbeEntry>,
    onProbesUpdated: (Map<String, RouteProbeEntry>) -> Unit,
    previousServerNode: ServerNode?,
    showManageRoutes: Boolean,
    onToggleManageRoutes: (Boolean) -> Unit,
    onInspectRoute: (ServerNode) -> Unit,
    onOpenScenePicker: (ServerNode) -> Unit,
    onTogglePinRoute: (String) -> Unit,
    onReturnToPreviousServer: (ServerNode) -> Unit,
    onRetryCurrentRoute: () -> Unit,
    onOpenImport: () -> Unit,
    onOpenProtocol: () -> Unit,
    advancedFleetContent: @Composable () -> Unit
) {
    val bc = LocalBloomColors.current
    val scope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var filterGroup by remember { mutableStateOf("all") } // all | favorites
    var testing by remember { mutableStateOf(false) }
    var probeToken by remember { mutableLongStateOf(0L) }
    var probeJob by remember { mutableStateOf<Job?>(null) }
    var lastTestMs by remember { mutableLongStateOf(0L) }
    var showManageMenuSheet by remember { mutableStateOf(false) }

    val activeUrl = cfg.primaryUrl.trim()
    val isConnected = display.phase == ConnectionPhase.CONNECTED
    val isOffline = display.phase == ConnectionPhase.OFFLINE
    val pinnedIds = remember(cfg.pinnedRouteIds) { cfg.pinnedRouteSet() }
    val artOverrides = remember(cfg.routeArtOverrides) { cfg.routeArtOverrideMap() }

    val allNodes = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl, cfg.primaryNodeId, cfg.fallbackNodeId) {
        dedupeBloomSavedRoutes(cfg)
    }

    val filteredNodes = remember(allNodes, searchQuery, filterGroup, pinnedIds) {
        val q = searchQuery.trim().lowercase(Locale.US)
        allNodes.filter { n ->
            val inGroup = filterGroup != "favorites" || n.id in pinnedIds
            val matchesQuery = q.isEmpty() ||
                n.name.lowercase(Locale.US).contains(q) ||
                resolveSafeRouteHostSummary(n.url).lowercase(Locale.US).contains(q)
            inGroup && matchesQuery
        }
    }

    fun startOrCancelProbe() {
        if (testing) {
            probeToken += 1L
            probeJob?.cancel()
            probeJob = null
            testing = false
            return
        }
        if (allNodes.isEmpty()) return
        val thisToken = probeToken + 1L
        probeToken = thisToken
        testing = true
        val snapshot = allNodes.toList()
        probeJob = scope.launch {
            val (results, now) = withContext(Dispatchers.IO) {
                val req = JSONArray()
                snapshot.forEach { n ->
                    val useIp = if (!n.url.contains("railway.app", true) && !n.url.contains("onrender.com", true)) {
                        n.cfCleanIp.ifBlank { cfg.cfCleanIp }.trim()
                    } else ""
                    req.put(JSONObject().apply {
                        put("name", n.name)
                        put("url", n.url)
                        if (useIp.isNotBlank()) put("resolve_ip", useIp)
                        val sni = n.sniHost.ifBlank { cfg.sniHost }
                        if (sni.isNotBlank()) put("sni_host", sni)
                        val hh = n.hostHeader.ifBlank { cfg.hostHeader }
                        if (hh.isNotBlank()) put("host_header", hh)
                    })
                }
                val raw = try { Aethermobile.probeEndpoints(req.toString()) } catch (_: Throwable) { "[]" }
                val sampledAt = System.currentTimeMillis()
                val out = mutableMapOf<String, RouteProbeEntry>()
                snapshot.forEach { n ->
                    out[n.url.trim()] = RouteProbeEntry(rttMs = null, failed = true, sampledAtMs = sampledAt)
                }
                try {
                    val arr = JSONArray(raw)
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val idx = o.optInt("index", i)
                        val ms = o.optLong("rtt_ms", -1L)
                        if (idx in snapshot.indices) {
                            val key = snapshot[idx].url.trim()
                            out[key] = if (o.optBoolean("ok", false) && ms >= 0L) {
                                RouteProbeEntry(rttMs = ms, failed = false, sampledAtMs = sampledAt)
                            } else {
                                RouteProbeEntry(rttMs = null, failed = true, sampledAtMs = sampledAt)
                            }
                        }
                    }
                } catch (_: Throwable) {}
                out to sampledAt
            }
            if (probeToken != thisToken) return@launch
            onProbesUpdated(probesByUrl + results)
            lastTestMs = now
            testing = false
            probeJob = null
        }
    }

    val listPane: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod.statusBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            BloomEditorialTitle(
                title = "Routes",
                trailing = {
                    Row(
                        modifier = Modifier
                            .heightIn(min = 44.dp)
                            .clip(RoundedCornerShape(22.dp))
                            .background(bc.base)
                            .semantics {
                                contentDescription = "Add route or manage servers"
                                role = Role.Button
                            }
                            .clickable { showManageMenuSheet = true }
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        HorizonIconPlus(color = bc.fg, modifier = Modifier.size(17.dp))
                        Text(
                            text = "Add",
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = bc.fg
                        )
                    }
                }
            )

            if (previousServerNode != null &&
                (display.phase == ConnectionPhase.FAILED || display.usingFallbackLabel != null)
            ) {
                HorizonNoticeCard(
                    title = display.usingFallbackLabel ?: "Couldn't verify ${display.routeAlias}",
                    body = if (display.usingFallbackLabel != null) {
                        "Aether stayed connected via fallback. Restore ${previousServerNode.name} anytime."
                    } else {
                        display.sanitizedError ?: "${previousServerNode.name} is still saved for recovery."
                    },
                    accent = if (display.usingFallbackLabel != null) bc.warningAccent else bc.errorAccent,
                    primaryLabel = "Return to ${previousServerNode.name}",
                    onPrimary = { onReturnToPreviousServer(previousServerNode) },
                    secondaryLabel = "Retry",
                    onSecondary = onRetryCurrentRoute
                )
            }

            if (allNodes.isEmpty()) {
                BloomCardSurface(contentPadding = PaddingValues(18.dp)) {
                    Text(
                        text = "No routes configured yet",
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 22.sp,
                        color = bc.fg
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Import an aether:// connection link or add your server manually.",
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        color = bc.sub
                    )
                    Spacer(Modifier.height(14.dp))
                    BloomPrimaryPillButton(
                        label = "Import connection",
                        onClick = onOpenImport,
                        reducedMotion = reducedMotion
                    )
                    Spacer(Modifier.height(8.dp))
                    BloomSecondaryPillButton(
                        label = "Add server manually",
                        onClick = { onToggleManageRoutes(true) },
                        reducedMotion = reducedMotion
                    )
                }
            } else {
                BloomSearchField(
                    query = searchQuery,
                    onQueryChange = { searchQuery = it },
                    placeholder = "Search routes"
                )

                BloomSegmentedControl(
                    options = listOf("all" to "All routes", "favorites" to "Favorites"),
                    selectedKey = filterGroup,
                    onSelect = { filterGroup = it }
                )

                val nowMs = System.currentTimeMillis()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = when {
                            isOffline -> "Offline"
                            lastTestMs > 0L -> "Tested ${formatRelativeTimeAgo(lastTestMs, nowMs)}"
                            else -> "Route latency"
                        },
                        fontSize = 12.5.sp,
                        color = bc.sub
                    )
                    Text(
                        text = if (testing) "Cancel test" else "Test latency",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = bc.btn,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(role = Role.Button) { startOrCancelProbe() }
                            .padding(horizontal = 6.dp, vertical = 6.dp)
                    )
                }

                if (filteredNodes.isEmpty()) {
                    Column(
                        modifier = Modifier.padding(vertical = 18.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = if (filterGroup == "favorites" && searchQuery.isBlank()) {
                                "No favorite routes yet. Tap the star beside any route to pin it."
                            } else {
                                "No matching routes."
                            },
                            fontSize = 14.sp,
                            color = bc.sub
                        )
                        if (searchQuery.isNotBlank() || filterGroup == "favorites") {
                            Text(
                                text = "Show all routes",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = bc.btn,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable(role = Role.Button) {
                                        searchQuery = ""
                                        filterGroup = "all"
                                    }
                                    .padding(vertical = 6.dp)
                            )
                        }
                    }
                } else {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        filteredNodes.forEachIndexed { idx, node ->
                            val isCurrent = routeUrlsEqual(node.url, activeUrl)
                            val isPinned = node.id in pinnedIds
                            val sample = probesByUrl[node.url.trim()]
                            val cityArt = remember(node, artOverrides) {
                                resolveBloomCityArtForNode(node = node, overrides = artOverrides, hasProfile = true)
                            }
                            val disambig = remember(node, allNodes) { resolveRouteDisambiguator(node, allNodes) }
                            val safeHost = remember(node.url) { resolveSafeRouteHostSummary(node.url) }
                            val subtitle = when {
                                isCurrent && isConnected -> "Connected"
                                isCurrent -> "Selected"
                                !disambig.isNullOrBlank() -> disambig
                                else -> safeHost
                            }
                            val rttText = when {
                                isOffline -> "Offline"
                                testing -> "Testing…"
                                sample == null -> "—"
                                sample.failed -> "Timed out"
                                sample.rttMs != null -> "${sample.rttMs} ms"
                                else -> "—"
                            }

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 74.dp)
                                        .clip(RoundedCornerShape(14.dp))
                                        .clickable(role = Role.Button) { onInspectRoute(node) }
                                        .padding(vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                                ) {
                                    BloomRouteThumbnail(
                                        city = cityArt,
                                        isNight = isNight,
                                        modifier = Modifier
                                            .size(width = 76.dp, height = 62.dp)
                                            .clip(RoundedCornerShape(BloomSpacing.ThumbnailRadius))
                                    )
                                    Column(
                                        modifier = Modifier.weight(1f),
                                        verticalArrangement = Arrangement.spacedBy(2.dp)
                                    ) {
                                        Text(
                                            text = node.name,
                                            fontFamily = BloomFrauncesFontFamily,
                                            fontSize = 19.sp,
                                            lineHeight = 23.sp,
                                            letterSpacing = (-0.4).sp,
                                            color = bc.fg,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = subtitle,
                                            fontSize = 12.5.sp,
                                            color = if (isCurrent && isConnected) bc.connectedDot else bc.sub,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    Text(
                                        text = rttText,
                                        fontSize = 12.5.sp,
                                        color = when {
                                            testing -> bc.warningAccent
                                            sample?.failed == true -> bc.errorAccent
                                            else -> bc.sub
                                        },
                                        style = TextStyle(fontFeatureSettings = "tnum"),
                                        textAlign = TextAlign.End,
                                        modifier = Modifier.widthIn(min = 48.dp)
                                    )
                                }

                                Box(
                                    modifier = Modifier
                                        .size(48.dp)
                                        .clip(CircleShape)
                                        .semantics {
                                            contentDescription = if (isPinned) "Remove ${node.name} from favorites" else "Favorite ${node.name}"
                                            stateDescription = if (isPinned) "Favorited" else "Not favorited"
                                            role = Role.Button
                                        }
                                        .clickable { onTogglePinRoute(node.id) },
                                    contentAlignment = Alignment.Center
                                ) {
                                    BloomIconStar(
                                        color = if (isPinned) bc.btn else bc.sub,
                                        filled = isPinned,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                            if (isCurrent) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(start = 88.dp, bottom = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .heightIn(min = 38.dp)
                                            .clip(RoundedCornerShape(12.dp))
                                            .background(bc.base)
                                            .semantics {
                                                contentDescription = "Choose scene illustration for ${node.name}"
                                                role = Role.Button
                                            }
                                            .clickable { onOpenScenePicker(node) }
                                            .padding(horizontal = 11.dp, vertical = 7.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        BloomIconPalette(color = bc.btn, modifier = Modifier.size(15.dp))
                                        Text(
                                            text = "Scene illustration · ${cityArt.label}",
                                            fontSize = 12.5.sp,
                                            fontWeight = FontWeight.Medium,
                                            color = bc.fg,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }
                            if (idx < filteredNodes.lastIndex) {
                                BloomHairline()
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(4.dp))
            BloomHairline()
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(role = Role.Button) { showManageMenuSheet = true }
                    .padding(vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (showManageRoutes) "Manage routes & domains (open)" else "Manage routes, import & split domains",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = bc.btn,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                HorizonIconChevronRight(color = bc.btn, modifier = Modifier.size(16.dp))
            }
        }
    }

    val managePane: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            BloomSectionHeading(
                title = "Manage servers & domains",
                trailing = if (!twoPane) {
                    {
                        Text(
                            text = "Done",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = bc.btn,
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .clickable(role = Role.Button) { onToggleManageRoutes(false) }
                                .padding(horizontal = 8.dp, vertical = 6.dp)
                        )
                    }
                } else null
            )
            advancedFleetContent()
        }
    }

    if (showManageMenuSheet) {
        BloomModalBottomSheet(onDismissRequest = { showManageMenuSheet = false }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
                    .padding(bottom = 28.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Manage routes",
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 26.sp,
                        color = bc.fg
                    )
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .background(bc.base)
                            .semantics { contentDescription = "Close manage menu" }
                            .clickable(role = Role.Button) { showManageMenuSheet = false },
                        contentAlignment = Alignment.Center
                    ) {
                        HorizonIconClose(color = bc.fg, modifier = Modifier.size(18.dp))
                    }
                }
                BloomCardSurface {
                    BloomInlineLineRow(
                        title = "Import connection",
                        subtitle = "Paste and inspect an aether:// link",
                        leading = { HorizonIconPlus(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = {
                            showManageMenuSheet = false
                            onOpenImport()
                        },
                        horizontalPadding = 16.dp
                    )
                    BloomHairline(Modifier.padding(horizontal = 16.dp))
                    BloomInlineLineRow(
                        title = "Server management & Clean IP",
                        subtitle = if (showManageRoutes) "Hide fleet editor" else "Add, edit, or scan edge IPs",
                        leading = { HorizonIconRoutes(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = {
                            showManageMenuSheet = false
                            onToggleManageRoutes(!showManageRoutes)
                        },
                        horizontalPadding = 16.dp
                    )
                    BloomHairline(Modifier.padding(horizontal = 16.dp))
                    BloomInlineLineRow(
                        title = "Split domains & routing",
                        subtitle = "Upload/download split domains and bypass rules",
                        leading = { HorizonIconShield(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = {
                            showManageMenuSheet = false
                            onToggleManageRoutes(true)
                        },
                        horizontalPadding = 16.dp
                    )
                    BloomHairline(Modifier.padding(horizontal = 16.dp))
                    BloomInlineLineRow(
                        title = "Protocol & transport",
                        subtitle = humanTransportName(cfg.transport),
                        leading = { HorizonIconTune(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = {
                            showManageMenuSheet = false
                            onOpenProtocol()
                        },
                        horizontalPadding = 16.dp
                    )
                }
            }
        }
    }

    if (twoPane) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = BloomSpacing.PaperHorizontalPadding),
            horizontalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            listPane(
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .verticalScroll(scrollState)
                    .padding(bottom = 28.dp)
            )
            managePane(
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .statusBarsPadding()
                    .verticalScroll(rememberScrollState())
                    .padding(top = 12.dp, bottom = 28.dp)
            )
        }
    } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(scrollState)
                .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            listPane(Modifier.fillMaxWidth())
            if (showManageRoutes) {
                managePane(Modifier.fillMaxWidth())
            }
        }
    }
}

/**
 * Bloom-styled Route Detail Sheet with:
 * - Switch/Select route, Pin/Favorite, Edit, Safe Delete (protects last usable profile)
 * - Explicit Scene illustration picker (Auto / Neutral / 6 cities) — stored device-locally only
 */
@Composable
fun BloomRouteDetailSheet(
    targetNode: ServerNode,
    isNight: Boolean,
    isActiveRoute: Boolean,
    isSessionActive: Boolean,
    isPinned: Boolean,
    currentArtOverride: String?,
    probeEntry: RouteProbeEntry?,
    canDelete: Boolean,
    reducedMotion: Boolean,
    onConfirmSwitchOrSelect: () -> Unit,
    onTogglePin: () -> Unit,
    onOpenScenePicker: () -> Unit,
    onEditRoute: () -> Unit,
    onDeleteRoute: () -> Unit,
    onOpenConnectionDetails: () -> Unit,
    onDismiss: () -> Unit
) {
    val bc = LocalBloomColors.current
    var showDeleteConfirm by remember { mutableStateOf(false) }
    val nowMs = System.currentTimeMillis()
    val safeHost = remember(targetNode.url) { resolveSafeRouteHostSummary(targetNode.url) }
    val coverResolution = remember(targetNode, currentArtOverride) {
        val ovMap = if (!currentArtOverride.isNullOrBlank()) mapOf(stableBloomRouteKey(targetNode) to currentArtOverride) else emptyMap()
        resolveBloomSceneCover(targetNode, ovMap, hasProfile = true)
    }
    val testSummary = when {
        probeEntry == null -> "Not tested"
        probeEntry.failed -> "Timed out · ${formatRelativeTimeAgo(probeEntry.sampledAtMs, nowMs)}"
        probeEntry.rttMs != null -> "${probeEntry.rttMs} ms · ${formatRelativeTimeAgo(probeEntry.sampledAtMs, nowMs)}"
        else -> "Not tested"
    }

    BloomModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = BloomSpacing.PaperHorizontalPadding)
                .padding(bottom = 28.dp)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                BloomRouteThumbnail(
                    city = coverResolution.city,
                    isNight = isNight,
                    modifier = Modifier
                        .size(width = 64.dp, height = 54.dp)
                        .clip(RoundedCornerShape(BloomSpacing.ThumbnailRadius))
                )
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = targetNode.name,
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 24.sp,
                        lineHeight = 28.sp,
                        color = bc.fg,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = when {
                            isActiveRoute && isSessionActive -> "Connected route"
                            isActiveRoute -> "Selected for next connection"
                            else -> "Last test · $testSummary"
                        },
                        fontSize = 13.sp,
                        color = if (isActiveRoute && isSessionActive) bc.connectedDot else bc.sub
                    )
                }
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(bc.base)
                        .semantics { contentDescription = "Close" }
                        .clickable(role = Role.Button, onClick = onDismiss),
                    contentAlignment = Alignment.Center
                ) {
                    HorizonIconClose(color = bc.fg, modifier = Modifier.size(18.dp))
                }
            }

            if (!isActiveRoute) {
                BloomPrimaryPillButton(
                    label = if (isSessionActive) "Switch to ${targetNode.name}" else "Select ${targetNode.name}",
                    onClick = onConfirmSwitchOrSelect,
                    reducedMotion = reducedMotion
                )
            } else if (isSessionActive) {
                BloomSecondaryPillButton(
                    label = "View connection details",
                    onClick = {
                        onDismiss()
                        onOpenConnectionDetails()
                    },
                    reducedMotion = reducedMotion
                )
            }

            BloomCardSurface {
                BloomInlineLineRow(
                    title = "Server",
                    value = safeHost,
                    horizontalPadding = 16.dp
                )
                BloomHairline(Modifier.padding(horizontal = 16.dp))
                BloomInlineLineRow(
                    title = if (isPinned) "Remove from favorites" else "Add to favorites",
                    leading = { BloomIconStar(color = if (isPinned) bc.btn else bc.sub, filled = isPinned) },
                    onClick = onTogglePin,
                    horizontalPadding = 16.dp
                )
                BloomHairline(Modifier.padding(horizontal = 16.dp))
                BloomInlineLineRow(
                    title = "Scene illustration",
                    subtitle = "${coverResolution.summaryLabel()} · Artwork only",
                    leading = { BloomIconPalette(bc.btn, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        onDismiss()
                        onOpenScenePicker()
                    },
                    horizontalPadding = 16.dp
                )
                BloomHairline(Modifier.padding(horizontal = 16.dp))
                BloomInlineLineRow(
                    title = "Edit server settings",
                    subtitle = "URL, Clean IP, SNI, per-route transport",
                    leading = { HorizonIconTune(bc.btn, modifier = Modifier.size(20.dp)) },
                    onClick = {
                        onDismiss()
                        onEditRoute()
                    },
                    horizontalPadding = 16.dp
                )
                if (canDelete) {
                    BloomHairline(Modifier.padding(horizontal = 16.dp))
                    BloomInlineLineRow(
                        title = "Delete route",
                        valueColor = bc.errorAccent,
                        onClick = { showDeleteConfirm = true },
                        horizontalPadding = 16.dp
                    )
                }
            }
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = { Text("Delete ${targetNode.name}?", fontFamily = BloomFrauncesFontFamily, fontSize = 22.sp) },
            text = { Text("This removes the saved route from this device.") },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteConfirm = false
                        onDismiss()
                        onDeleteRoute()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = bc.errorAccent,
                        contentColor = Color.White
                    )
                ) {
                    Text("Delete", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text("Cancel", color = bc.sub)
                }
            }
        )
    }
}
