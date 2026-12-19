package com.aether.vpn

import aethermobile.Aethermobile
import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.BackEventCompat
import androidx.activity.compose.BackHandler
import androidx.activity.compose.PredictiveBackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

enum class HorizonTab(val label: String) {
    HOME("Home"),
    ROUTES("Routes"),
    ACTIVITY("Activity"),
    SETTINGS("Settings")
}

enum class HorizonSettingsDestination(val title: String, val group: String) {
    PROTOCOL("Protocol & transport", "Connection"),
    APPS_ROUTING("Apps & routing", "Connection"),
    DNS_ADBLOCK("DNS & ad blocking", "Privacy"),
    ENCRYPTION("Encryption & privacy", "Privacy"),
    ACCESS_KEYS("Access keys", "App"),
    APPEARANCE("Appearance", "App"),
    UPDATES("Updates", "App")
}

data class RouteProbeEntry(
    val rttMs: Long? = null,
    val failed: Boolean = false,
    val sampledAtMs: Long = 0L
)

private const val ROUTE_PROBE_STALE_MS = 10L * 60L * 1000L

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AetherHorizonScaffold(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    sessionHistory: List<ThroughputHistoryPoint> = emptyList(),
    timelineEvents: List<SessionTimelineEvent> = emptyList(),
    liveCarriers: List<HomeCarrierPulse>,
    diagState: DiagSessionState,
    updateState: UpdateUiState,
    appVersionName: String,
    appVersionCode: Long,
    onTogglePinRoute: (String) -> Unit = {},
    onDeleteRoute: (ServerNode) -> Unit = {},
    hasDirtySettingsDraft: Boolean,
    floatingSaveLabel: String?,
    onApplyFloatingSave: (() -> Unit)?,
    onDiscardFloatingSave: () -> Unit,
    onPrimaryAction: () -> Unit,
    onReconnectNow: () -> Unit,
    onDismissPendingReconnect: () -> Unit,
    onRetryServerSync: () -> Unit,
    onSwitchServerConfirmed: (ServerNode) -> Unit,
    onReturnToPreviousServer: (ServerNode) -> Unit,
    previousServerNode: ServerNode?,
    pendingSwitchTargetAlias: String? = null,
    onToggleGamingMode: () -> Unit,
    onImportUriConfirmed: (String) -> Unit,
    onSaveKey: (AetherConfig) -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onCheckUpdates: () -> Unit,
    onStartUpdateDownload: (AetherReleaseInfo) -> Unit,
    onInstallVerifiedApk: (java.io.File) -> Unit,
    onRunSpeedTest: () -> Unit,
    onCancelSpeedTest: () -> Unit,
    onRunSecurityCheck: () -> Unit,
    onRunBenchmark: () -> Unit,
    onSelectTransport: (String) -> Unit,
    routesAdvancedContent: @Composable () -> Unit,
    protocolSettingsContent: @Composable (onOpenAppQuic: () -> Unit) -> Unit,
    appsRoutingSettingsContent: @Composable () -> Unit,
    dnsSettingsContent: @Composable () -> Unit,
    encryptionSettingsContent: @Composable () -> Unit
) {
    val hc = LocalHorizonColors.current
    val view = LocalView.current
    val reducedMotion = rememberEffectiveReducedMotion(cfg.reducedMotion)
    val tapGuard = remember { HorizonTapGuard(350L) }

    var activeTab by remember { mutableStateOf(HorizonTab.HOME) }
    var settingsDetail by remember { mutableStateOf<HorizonSettingsDestination?>(null) }
    var settingsReturnTab by remember { mutableStateOf<HorizonTab?>(null) }
    var showImportDialog by remember { mutableStateOf(false) }
    var showConnectionDetailsSheet by remember { mutableStateOf(false) }
    var showDiscardDialog by remember { mutableStateOf(false) }
    var pendingBackAction by remember { mutableStateOf<(() -> Unit)?>(null) }
    var inspectedRouteNode by remember { mutableStateOf<ServerNode?>(null) }
    var showManageRoutesOnRoutesTab by remember { mutableStateOf(false) }
    var routeProbesByUrl by remember { mutableStateOf<Map<String, RouteProbeEntry>>(emptyMap()) }
    var detailBackProgress by remember { mutableFloatStateOf(0f) }

    // Preserve independent scroll state per destination
    val homeScroll = rememberScrollState()
    val routesScroll = rememberScrollState()
    val activityScroll = rememberScrollState()
    val settingsScroll = rememberScrollState()
    val settingsDetailScroll = rememberScrollState()

    fun guardDirtyNavigation(action: () -> Unit) {
        if (hasDirtySettingsDraft && activeTab == HorizonTab.SETTINGS && settingsDetail != null) {
            pendingBackAction = action
            showDiscardDialog = true
        } else {
            action()
        }
    }

    fun exitSettingsDetail() {
        val returnTo = settingsReturnTab
        settingsDetail = null
        settingsReturnTab = null
        if (returnTo != null) {
            activeTab = returnTo
        }
    }

    // Predictive Back for Settings detail -> parent (restores cleanly on cancel)
    val predictiveDetailBackEnabled = !showImportDialog && !showConnectionDetailsSheet &&
        inspectedRouteNode == null && activeTab == HorizonTab.SETTINGS && settingsDetail != null
    PredictiveBackHandler(enabled = predictiveDetailBackEnabled) { progress: Flow<BackEventCompat> ->
        try {
            progress.collect { event ->
                detailBackProgress = if (reducedMotion) 0f else event.progress.coerceIn(0f, 1f)
            }
            detailBackProgress = 0f
            guardDirtyNavigation { exitSettingsDetail() }
        } catch (_: CancellationException) {
            detailBackProgress = 0f
        }
    }

    // Standard Back dismisses smallest active surface first
    BackHandler(
        enabled = showImportDialog || showConnectionDetailsSheet || inspectedRouteNode != null ||
            (activeTab == HorizonTab.ROUTES && showManageRoutesOnRoutesTab) ||
            (!predictiveDetailBackEnabled && activeTab != HorizonTab.HOME)
    ) {
        when {
            showImportDialog -> showImportDialog = false
            showConnectionDetailsSheet -> showConnectionDetailsSheet = false
            inspectedRouteNode != null -> inspectedRouteNode = null
            activeTab == HorizonTab.ROUTES && showManageRoutesOnRoutesTab -> showManageRoutesOnRoutesTab = false
            activeTab != HorizonTab.HOME -> activeTab = HorizonTab.HOME
        }
    }

    val updateAvailableTag = when (updateState) {
        is UpdateUiState.Available -> updateState.release.tagName
        is UpdateUiState.ReadyToInstall -> updateState.release.tagName
        else -> null
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(hc.background)
    ) {
        val useSideRail = maxWidth >= 600.dp
        val useTwoPane = maxWidth >= 840.dp
        val isShortScreen = maxHeight < 700.dp
        val isWideHome = maxWidth >= 600.dp && maxWidth > maxHeight
        val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
        val activeRouteProbe = routeProbesByUrl[activeUrl]

        val mainContent: @Composable (Modifier) -> Unit = { contentMod ->
            Box(modifier = contentMod) {
                val density = LocalDensity.current
                val tabSettlePx = with(density) { 6.dp.roundToPx() }
                AnimatedContent(
                    targetState = activeTab,
                    transitionSpec = {
                        if (reducedMotion) {
                            fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                        } else {
                            (fadeIn(tween(HorizonMotion.TAB_SWITCH_MS, easing = HorizonMotion.StandardEasing)) +
                                slideInVertically(tween(HorizonMotion.TAB_SWITCH_MS, easing = HorizonMotion.StandardEasing)) { tabSettlePx }) togetherWith
                                fadeOut(tween(HorizonMotion.TAB_SWITCH_MS, easing = HorizonMotion.StandardEasing))
                        }
                    },
                    label = "horizonTabSwitch"
                ) { tab ->
                    when (tab) {
                        HorizonTab.HOME -> HorizonHomeScreen(
                            cfg = cfg,
                            display = display,
                            activeRouteProbe = activeRouteProbe,
                            pendingSwitchTargetAlias = pendingSwitchTargetAlias,
                            previousServerNode = previousServerNode,
                            isShortScreen = isShortScreen,
                            isWideLayout = isWideHome,
                            reducedMotion = reducedMotion,
                            scrollState = homeScroll,
                            onPrimaryAction = {
                                if (!tapGuard.allow()) return@HorizonHomeScreen
                                performSubtleConfirmHaptic(view)
                                if (display.phase == ConnectionPhase.NO_PROFILE) {
                                    showImportDialog = true
                                } else {
                                    onPrimaryAction()
                                }
                            },
                            onManualSetup = {
                                showManageRoutesOnRoutesTab = true
                                activeTab = HorizonTab.ROUTES
                            },
                            onOpenRoutes = { activeTab = HorizonTab.ROUTES },
                            onOpenConnectionDetails = { showConnectionDetailsSheet = true },
                            onOpenActivity = { activeTab = HorizonTab.ACTIVITY },
                            onOpenTrafficScope = {
                                settingsReturnTab = HorizonTab.HOME
                                activeTab = HorizonTab.SETTINGS
                                settingsDetail = HorizonSettingsDestination.APPS_ROUTING
                            },
                            onReconnectNow = {
                                if (!tapGuard.allow()) return@HorizonHomeScreen
                                performSubtleConfirmHaptic(view)
                                onReconnectNow()
                            },
                            onDismissPendingReconnect = onDismissPendingReconnect,
                            onRetrySync = {
                                if (!tapGuard.allow()) return@HorizonHomeScreen
                                onRetryServerSync()
                            },
                            onReturnToPreviousServer = { prev ->
                                if (!tapGuard.allow()) return@HorizonHomeScreen
                                performSubtleConfirmHaptic(view)
                                onReturnToPreviousServer(prev)
                            }
                        )

                        HorizonTab.ROUTES -> HorizonRoutesScreen(
                            cfg = cfg,
                            display = display,
                            twoPane = useTwoPane,
                            reducedMotion = reducedMotion,
                            scrollState = routesScroll,
                            probesByUrl = routeProbesByUrl,
                            onProbesUpdated = { routeProbesByUrl = it },
                            previousServerNode = previousServerNode,
                            showManageRoutes = showManageRoutesOnRoutesTab,
                            onToggleManageRoutes = { showManageRoutesOnRoutesTab = it },
                            onInspectRoute = { node -> inspectedRouteNode = node },
                            onReturnToPreviousServer = { prevNode ->
                                performSubtleConfirmHaptic(view)
                                onReturnToPreviousServer(prevNode)
                            },
                            onRetryCurrentRoute = {
                                if (tapGuard.allow()) {
                                    performSubtleConfirmHaptic(view)
                                    onReconnectNow()
                                }
                            },
                            onOpenImport = { showImportDialog = true },
                            onOpenProtocol = {
                                settingsReturnTab = HorizonTab.ROUTES
                                activeTab = HorizonTab.SETTINGS
                                settingsDetail = HorizonSettingsDestination.PROTOCOL
                            },
                            advancedFleetContent = routesAdvancedContent
                        )

                        HorizonTab.ACTIVITY -> HorizonActivityScreen(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            sessionHistory = sessionHistory,
                            timelineEvents = timelineEvents,
                            liveCarriers = liveCarriers,
                            diagState = diagState,
                            appVersion = "v$appVersionName ($appVersionCode)",
                            reducedMotion = reducedMotion,
                            scrollState = activityScroll,
                            onOpenConnectionDetails = { showConnectionDetailsSheet = true },
                            onOpenRouting = {
                                settingsReturnTab = HorizonTab.ACTIVITY
                                activeTab = HorizonTab.SETTINGS
                                settingsDetail = HorizonSettingsDestination.APPS_ROUTING
                            },
                            onRunSpeedTest = onRunSpeedTest,
                            onCancelSpeedTest = onCancelSpeedTest,
                            onRunSecurityCheck = onRunSecurityCheck,
                            onRunBenchmark = onRunBenchmark,
                            onSelectTransport = onSelectTransport
                        )

                        HorizonTab.SETTINGS -> HorizonSettingsScreen(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            updateState = updateState,
                            updateAvailableTag = updateAvailableTag,
                            appVersionName = appVersionName,
                            appVersionCode = appVersionCode,
                            twoPane = useTwoPane,
                            reducedMotion = reducedMotion,
                            predictiveBackProgress = detailBackProgress,
                            selectedDetail = settingsDetail,
                            backParentLabel = settingsReturnTab?.label ?: "Settings",
                            listScrollState = settingsScroll,
                            detailScrollState = settingsDetailScroll,
                            onSelectDetail = { dest ->
                                guardDirtyNavigation {
                                    settingsReturnTab = null
                                    settingsDetail = dest
                                }
                            },
                            onBackFromDetail = {
                                guardDirtyNavigation { exitSettingsDetail() }
                            },
                            onRetrySync = onRetryServerSync,
                            onOpenImport = { showImportDialog = true },
                            onSaveKey = onSaveKey,
                            onUpdateAppearance = onUpdateAppearance,
                            onCheckUpdates = onCheckUpdates,
                            onStartUpdateDownload = onStartUpdateDownload,
                            onInstallVerifiedApk = onInstallVerifiedApk,
                            protocolContent = {
                                protocolSettingsContent {
                                    guardDirtyNavigation {
                                        settingsDetail = HorizonSettingsDestination.DNS_ADBLOCK
                                    }
                                }
                            },
                            appsRoutingContent = appsRoutingSettingsContent,
                            dnsContent = dnsSettingsContent,
                            encryptionContent = encryptionSettingsContent
                        )
                    }
                }

                // Sticky save bar shown ONLY when a settings draft differs from saved config
                val applyDisabledReason = if (activeTab == HorizonTab.SETTINGS &&
                    settingsDetail == HorizonSettingsDestination.APPS_ROUTING
                ) {
                    display.compatibility.applyDisabledReason
                } else null

                androidx.compose.animation.AnimatedVisibility(
                    visible = hasDirtySettingsDraft && floatingSaveLabel != null && onApplyFloatingSave != null,
                    enter = fadeIn(tween(if (reducedMotion) 0 else HorizonMotion.TAB_SWITCH_MS)),
                    exit = fadeOut(tween(if (reducedMotion) 0 else 120)),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .imePadding()
                        .padding(horizontal = HorizonSpacing.OuterMargin, vertical = 12.dp)
                ) {
                    HorizonDirtyApplyBar(
                        label = floatingSaveLabel ?: "Save",
                        disabledReason = applyDisabledReason,
                        reducedMotion = reducedMotion,
                        onApply = {
                            if (!tapGuard.allow()) return@HorizonDirtyApplyBar
                            performSubtleConfirmHaptic(view)
                            onApplyFloatingSave?.invoke()
                        },
                        onCancel = onDiscardFloatingSave
                    )
                }
            }
        }

        if (useSideRail) {
            Row(modifier = Modifier.fillMaxSize()) {
                HorizonNavigationRail(
                    selectedTab = activeTab,
                    hasUpdateDot = !updateAvailableTag.isNullOrBlank(),
                    onSelectTab = { target ->
                        guardDirtyNavigation {
                            if (target == HorizonTab.SETTINGS && activeTab == HorizonTab.SETTINGS) {
                                settingsDetail = null
                                settingsReturnTab = null
                            } else if (target != HorizonTab.SETTINGS) {
                                settingsReturnTab = null
                            }
                            activeTab = target
                        }
                    }
                )
                mainContent(Modifier.weight(1f).fillMaxHeight())
            }
        } else {
            Column(modifier = Modifier.fillMaxSize()) {
                mainContent(Modifier.weight(1f).fillMaxWidth())
                HorizonBottomNavBar(
                    selectedTab = activeTab,
                    hasUpdateDot = !updateAvailableTag.isNullOrBlank(),
                    onSelectTab = { target ->
                        guardDirtyNavigation {
                            if (target == HorizonTab.SETTINGS && activeTab == HorizonTab.SETTINGS) {
                                settingsDetail = null
                                settingsReturnTab = null
                            } else if (target != HorizonTab.SETTINGS) {
                                settingsReturnTab = null
                            }
                            activeTab = target
                        }
                    }
                )
            }
        }
    }

    // One unified Connection details sheet (opened from Home info button or Activity)
    if (showConnectionDetailsSheet) {
        val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
        HorizonConnectionDetailsSheet(
            cfg = cfg,
            display = display,
            telemetry = telemetry,
            lastTimelineEvent = timelineEvents.firstOrNull(),
            activeRouteProbe = routeProbesByUrl[activeUrl],
            reducedMotion = reducedMotion,
            onDismiss = { showConnectionDetailsSheet = false },
            onEditProtocol = {
                settingsReturnTab = activeTab
                activeTab = HorizonTab.SETTINGS
                settingsDetail = HorizonSettingsDestination.PROTOCOL
            },
            onOpenRoutes = { activeTab = HorizonTab.ROUTES },
            onOpenAppsRouting = {
                settingsReturnTab = activeTab
                activeTab = HorizonTab.SETTINGS
                settingsDetail = HorizonSettingsDestination.APPS_ROUTING
            },
            onOpenActivity = { activeTab = HorizonTab.ACTIVITY }
        )
    }

    // Route detail sheet (inspect, switch/select, pin, edit, safe delete)
    val routeNode = inspectedRouteNode
    if (routeNode != null) {
        val activeUrl = cfg.primaryUrl.trim()
        val isActive = routeUrlsEqual(routeNode.url, activeUrl)
        val isSessionActive = display.phase in setOf(
            ConnectionPhase.CONNECTED,
            ConnectionPhase.CONNECTING,
            ConnectionPhase.RECONNECTING
        )
        val pinnedIds = cfg.pinnedRouteSet()
        val totalUsableCount = cfg.savedNodes.count { it.url.isNotBlank() }.coerceAtLeast(
            listOf(cfg.primaryUrl, cfg.fallbackUrl).count { it.isNotBlank() }
        )
        HorizonRouteDetailSheet(
            targetNode = routeNode,
            allNodes = cfg.savedNodes,
            isActiveRoute = isActive,
            isSessionActive = isSessionActive,
            isPinned = routeNode.id in pinnedIds,
            currentRouteAlias = display.routeAlias,
            trafficScopeSummary = display.trafficScopeSummary,
            probeEntry = routeProbesByUrl[routeNode.url.trim()],
            canDelete = totalUsableCount > 1,
            reducedMotion = reducedMotion,
            onConfirmSwitchOrSelect = {
                inspectedRouteNode = null
                performSubtleConfirmHaptic(view)
                onSwitchServerConfirmed(routeNode)
                activeTab = HorizonTab.HOME
            },
            onTogglePin = {
                performSubtleConfirmHaptic(view)
                onTogglePinRoute(routeNode.id)
            },
            onEditRoute = {
                showManageRoutesOnRoutesTab = true
            },
            onDeleteRoute = {
                performSubtleConfirmHaptic(view)
                onDeleteRoute(routeNode)
            },
            onOpenConnectionDetails = { showConnectionDetailsSheet = true },
            onDismiss = { inspectedRouteNode = null }
        )
    }

    // Dirty edits guard: Save, Discard, or Keep editing
    if (showDiscardDialog) {
        AlertDialog(
            onDismissRequest = {
                showDiscardDialog = false
                pendingBackAction = null
            },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Unsaved changes", fontWeight = FontWeight.SemiBold) },
            text = { Text("Save your changes before leaving this screen, or discard them.") },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        onClick = {
                            showDiscardDialog = false
                            onDiscardFloatingSave()
                            pendingBackAction?.invoke()
                            pendingBackAction = null
                        }
                    ) {
                        Text("Discard", color = hc.errorAccent, fontWeight = FontWeight.SemiBold)
                    }
                    if (onApplyFloatingSave != null) {
                        Button(
                            onClick = {
                                showDiscardDialog = false
                                onApplyFloatingSave.invoke()
                                pendingBackAction?.invoke()
                                pendingBackAction = null
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = hc.primaryButtonBg,
                                contentColor = hc.primaryButtonText
                            )
                        ) {
                            Text("Save", fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showDiscardDialog = false
                        pendingBackAction = null
                    }
                ) {
                    Text("Keep editing", color = hc.textSecondary)
                }
            }
        )
    }

    // Import connection dialog with deliberate paste + redacted preview (never auto-reads clipboard)
    if (showImportDialog) {
        HorizonImportConnectionDialog(
            onDismiss = { showImportDialog = false },
            onConfirmImport = { uri ->
                showImportDialog = false
                performSubtleConfirmHaptic(view)
                onImportUriConfirmed(uri)
            },
            onManualSetup = {
                showImportDialog = false
                showManageRoutesOnRoutesTab = true
                activeTab = HorizonTab.ROUTES
            }
        )
    }
}

// ---------------------------------------------------------------------------
// PERSISTENT NAVIGATION (Quiet hairline divider, no floating dock or halo)
// ---------------------------------------------------------------------------

@Composable
private fun HorizonBottomNavBar(
    selectedTab: HorizonTab,
    hasUpdateDot: Boolean,
    onSelectTab: (HorizonTab) -> Unit
) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(hc.navBackground)
    ) {
        HorizontalDivider(thickness = 1.dp, color = hc.divider)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .heightIn(min = HorizonSpacing.NavBarMinHeight)
                .padding(horizontal = 8.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            HorizonTab.entries.forEach { tab ->
                val isSelected = tab == selectedTab
                val fg = if (isSelected) hc.navAccent else hc.textSecondary
                val stroke = if (isSelected) 2.2f else 1.8f
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget)
                        .clip(RoundedCornerShape(12.dp))
                        .semantics {
                            selected = isSelected
                            role = Role.Tab
                            if (tab == HorizonTab.SETTINGS && hasUpdateDot) {
                                contentDescription = "Settings, update available"
                            }
                        }
                        .clickable { onSelectTab(tab) }
                        .padding(vertical = 4.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Box(contentAlignment = Alignment.TopEnd) {
                        HorizonTabIcon(
                            tab = tab,
                            color = fg,
                            strokeWidth = stroke,
                            modifier = Modifier.size(22.dp)
                        )
                        if (tab == HorizonTab.SETTINGS && hasUpdateDot) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(hc.navAccent)
                            )
                        }
                    }
                    Text(
                        text = tab.label,
                        fontSize = 12.sp,
                        lineHeight = 16.sp,
                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                        color = fg,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun HorizonNavigationRail(
    selectedTab: HorizonTab,
    hasUpdateDot: Boolean,
    onSelectTab: (HorizonTab) -> Unit
) {
    val hc = LocalHorizonColors.current
    NavigationRail(
        containerColor = hc.navBackground,
        contentColor = hc.textSecondary,
        modifier = Modifier
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        Spacer(Modifier.height(16.dp))
        HorizonTab.entries.forEach { tab ->
            val isSelected = tab == selectedTab
            NavigationRailItem(
                selected = isSelected,
                onClick = { onSelectTab(tab) },
                icon = {
                    Box(contentAlignment = Alignment.TopEnd) {
                        HorizonTabIcon(
                            tab = tab,
                            color = if (isSelected) hc.navAccent else hc.textSecondary,
                            strokeWidth = if (isSelected) 2.2f else 1.8f,
                            modifier = Modifier.size(22.dp)
                        )
                        if (tab == HorizonTab.SETTINGS && hasUpdateDot) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(hc.navAccent)
                            )
                        }
                    }
                },
                label = {
                    Text(
                        text = tab.label,
                        fontSize = 12.sp,
                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium
                    )
                },
                alwaysShowLabel = true,
                colors = NavigationRailItemDefaults.colors(
                    selectedIconColor = hc.navAccent,
                    selectedTextColor = hc.navAccent,
                    indicatorColor = Color.Transparent,
                    unselectedIconColor = hc.textSecondary,
                    unselectedTextColor = hc.textSecondary
                )
            )
        }
    }
}

@Composable
private fun HorizonTabIcon(
    tab: HorizonTab,
    color: Color,
    strokeWidth: Float = 1.85f,
    modifier: Modifier = Modifier
) {
    when (tab) {
        HorizonTab.HOME -> HorizonIconHome(color, strokeWidth, modifier)
        HorizonTab.ROUTES -> HorizonIconRoutes(color, strokeWidth, modifier)
        HorizonTab.ACTIVITY -> HorizonIconActivity(color, strokeWidth, modifier)
        HorizonTab.SETTINGS -> HorizonIconSettings(color, strokeWidth, modifier)
    }
}

// ---------------------------------------------------------------------------
// 1. HOME SCREEN — A QUIET LAKE AT DUSK
// ---------------------------------------------------------------------------

@Composable
private fun HorizonHomeScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    activeRouteProbe: RouteProbeEntry?,
    pendingSwitchTargetAlias: String?,
    previousServerNode: ServerNode?,
    isShortScreen: Boolean,
    isWideLayout: Boolean,
    reducedMotion: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    onPrimaryAction: () -> Unit,
    onManualSetup: () -> Unit,
    onOpenRoutes: () -> Unit,
    onOpenConnectionDetails: () -> Unit,
    onOpenActivity: () -> Unit,
    onOpenTrafficScope: () -> Unit,
    onReconnectNow: () -> Unit,
    onDismissPendingReconnect: () -> Unit,
    onRetrySync: () -> Unit,
    onReturnToPreviousServer: (ServerNode) -> Unit
) {
    val hc = LocalHorizonColors.current
    val density = LocalDensity.current
    val largeText = density.fontScale >= 1.45f
    val isConnected = display.phase == ConnectionPhase.CONNECTED
    val isNoProfile = display.phase == ConnectionPhase.NO_PROFILE

    val statusHeadline = when (display.phase) {
        ConnectionPhase.NO_PROFILE -> "Set up Aether"
        else -> display.headline
    }
    val statusSecondary = when (display.phase) {
        ConnectionPhase.NO_PROFILE -> "Add your first connection."
        ConnectionPhase.DISCONNECTED ->
            if (display.subtitle.contains("declined", ignoreCase = true)) display.subtitle else "Ready to connect"
        ConnectionPhase.CONNECTING ->
            if (!pendingSwitchTargetAlias.isNullOrBlank()) "Switching to $pendingSwitchTargetAlias…"
            else "Contacting ${display.routeAlias}…"
        ConnectionPhase.CONNECTED ->
            display.elapsedSec?.let { formatHorizonDuration(it) } ?: "Checking connection"
        ConnectionPhase.RECONNECTING ->
            if (!pendingSwitchTargetAlias.isNullOrBlank()) "Switching to $pendingSwitchTargetAlias…"
            else display.subtitle
        ConnectionPhase.OFFLINE ->
            if (display.subtitle.contains("Automatic retry", ignoreCase = true)) "We'll retry when you're online"
            else "No active network detected"
        ConnectionPhase.FAILED -> display.sanitizedError ?: "Server unreachable"
        ConnectionPhase.DISCONNECTING -> "Closing tunnel…"
    }

    val primaryVerb = when (display.phase) {
        ConnectionPhase.OFFLINE -> "Stop retrying"
        else -> display.primaryActionLabel
    }

    val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
    val activeNode = remember(cfg.savedNodes, activeUrl, cfg.primaryNodeId) {
        findSavedNodeForRoute(cfg.savedNodes, activeUrl, cfg.primaryNodeId)
    }
    val routeDisambiguator = remember(activeNode, cfg.savedNodes) {
        activeNode?.let { resolveRouteDisambiguator(it, cfg.savedNodes) }
    }
    val routeTitle = if (!routeDisambiguator.isNullOrBlank()) {
        "${display.routeAlias} ($routeDisambiguator)"
    } else {
        display.routeAlias
    }
    val routeTransportLine = when {
        isConnected && display.usingFallbackLabel != null ->
            "${display.usingFallbackLabel} · ${display.liveTransport.primaryWording}"
        isConnected -> display.liveTransport.primaryWording
        else -> "${humanTransportName(cfg.transport)} · ${display.policyCapability.policyShortLabel}"
    }

    val nowMs = System.currentTimeMillis()
    val freshRouteRtt = remember(activeRouteProbe, display.phase, largeText) {
        if (largeText || display.phase == ConnectionPhase.OFFLINE) return@remember null
        val p = activeRouteProbe ?: return@remember null
        val ms = p.rttMs ?: return@remember null
        if (p.failed || (nowMs - p.sampledAtMs) > ROUTE_PROBE_STALE_MS) null else "$ms ms"
    }
    val routeThumbKey = activeNode?.id?.ifBlank { canonicalRouteUrl(activeUrl) }
        ?: canonicalRouteUrl(activeUrl).ifBlank { display.routeAlias }

    val scopeException = remember(cfg.splitAppMode, cfg.bypassApps, display.trafficScopeSummary, isNoProfile) {
        if (isNoProfile) null else resolveScopeExceptionNotice(cfg.splitAppMode, cfg.bypassApps)
    }

    // Contrast-safe text colors over Dusk / Daylight sky
    val skyInkPrimary = if (hc.isDark) Color(0xFFF7F6FB) else Color(0xFF15263B)
    val skyInkSecondary = if (hc.isDark) Color(0xFFE7E8F3) else Color(0xFF1E324B)

    val heroBlock: @Composable (Modifier) -> Unit = { heroMod ->
        Box(modifier = heroMod.background(hc.skyBase)) {
            HorizonLakeScene(
                phase = display.phase,
                isDark = hc.isDark,
                pageBackground = hc.background,
                reducedMotion = reducedMotion,
                modifier = Modifier.matchParentSize()
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding(),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                // Full-bleed sky header: left Aether mark + wordmark, right quiet info button
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 22.dp, end = 18.dp, top = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(9.dp)
                    ) {
                        HorizonBrandMark(color = skyInkPrimary, modifier = Modifier.size(width = 26.dp, height = 22.dp))
                        Text(
                            text = "Aether",
                            fontSize = 19.sp,
                            lineHeight = 24.sp,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = (-0.65).sp,
                            color = skyInkPrimary
                        )
                    }
                    if (!isNoProfile) {
                        Box(
                            modifier = Modifier
                                .size(44.dp)
                                .clip(CircleShape)
                                .background(hc.headerButtonBg)
                                .semantics { contentDescription = "Connection details" }
                                .clickable(role = Role.Button, onClick = onOpenConnectionDetails),
                            contentAlignment = Alignment.Center
                        ) {
                            HorizonIconInfo(color = skyInkPrimary, modifier = Modifier.size(21.dp))
                        }
                    }
                }

                Spacer(Modifier.height(if (isShortScreen || largeText) 8.dp else 22.dp))

                // Centered honest status headline (38/44 sp Medium; never duplicated in a chip)
                Text(
                    text = statusHeadline,
                    fontSize = if (isShortScreen) 33.sp else 38.sp,
                    lineHeight = if (isShortScreen) 39.sp else 44.sp,
                    fontWeight = FontWeight.Medium,
                    letterSpacing = (-1.4).sp,
                    color = skyInkPrimary,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .padding(horizontal = HorizonSpacing.OuterMargin)
                        .semantics { liveRegion = LiveRegionMode.Polite }
                )

                Spacer(Modifier.height(6.dp))

                Row(
                    modifier = Modifier.padding(horizontal = HorizonSpacing.OuterMargin),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (isConnected) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(hc.connectedAccent)
                        )
                    }
                    Text(
                        text = statusSecondary,
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        color = skyInkSecondary,
                        textAlign = TextAlign.Center,
                        style = TextStyle(fontFeatureSettings = "tnum")
                    )
                }
            }
        }
    }

    val controlsBlock: @Composable (Modifier) -> Unit = { ctrlMod ->
        Column(
            modifier = ctrlMod.padding(horizontal = HorizonSpacing.OuterMargin, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (isNoProfile) {
                HorizonPrimaryButton(
                    label = "Import connection",
                    onClick = onPrimaryAction,
                    reducedMotion = reducedMotion,
                    leadingIcon = { c -> HorizonIconPlus(c, Modifier.size(20.dp)) }
                )
                HorizonSecondaryButton(
                    label = "Set up manually",
                    onClick = onManualSetup,
                    reducedMotion = reducedMotion
                )
            } else {
                // Concise banners only when actionable
                if (display.hasPendingConfigChanges) {
                    HorizonNoticeCard(
                        title = "Saved · reconnect to apply",
                        body = display.pendingChangesDetail,
                        accent = hc.workingAccent,
                        primaryLabel = "Reconnect",
                        onPrimary = onReconnectNow,
                        secondaryLabel = "Later",
                        onSecondary = onDismissPendingReconnect
                    )
                } else if (display.serverSyncFailed) {
                    HorizonNoticeCard(
                        title = "Saved on this phone. Sync failed.",
                        body = "Retry syncing preferences to your server.",
                        accent = hc.workingAccent,
                        primaryLabel = "Retry",
                        onPrimary = onRetrySync
                    )
                } else if (previousServerNode != null &&
                    (display.phase == ConnectionPhase.FAILED || display.usingFallbackLabel != null)
                ) {
                    val recoveryTitle = if (display.usingFallbackLabel != null) {
                        "${pendingSwitchTargetAlias ?: "Requested route"} didn't respond. Back on ${previousServerNode.name}."
                    } else {
                        "Couldn't reach ${display.routeAlias}"
                    }
                    HorizonNoticeCard(
                        title = recoveryTitle,
                        body = if (display.usingFallbackLabel != null) {
                            "You can stay on ${previousServerNode.name} or try switching again from Routes."
                        } else {
                            "Return to ${previousServerNode.name} or retry."
                        },
                        accent = if (display.usingFallbackLabel != null) hc.workingAccent else hc.errorAccent,
                        primaryLabel = "Back to ${previousServerNode.name}",
                        onPrimary = { onReturnToPreviousServer(previousServerNode) }
                    )
                }

                // Live Download / Upload rate pair -> opens Activity
                HorizonRatePairBlock(
                    downText = display.downRateText,
                    upText = display.upRateText,
                    connected = isConnected,
                    stackMetrics = largeText,
                    onClick = onOpenActivity
                )

                // Persistent compact scope exception line ONLY when routing is restricted
                if (!scopeException.isNullOrBlank()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 40.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .clickable(role = Role.Button, onClick = onOpenTrafficScope)
                            .padding(horizontal = 4.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        HorizonIconApps(color = hc.navAccent, modifier = Modifier.size(16.dp))
                        Text(
                            text = scopeException,
                            fontSize = 13.5.sp,
                            lineHeight = 19.sp,
                            fontWeight = FontWeight.Medium,
                            color = hc.navAccent,
                            modifier = Modifier.weight(1f)
                        )
                        HorizonIconChevronRight(color = hc.navAccent, modifier = Modifier.size(15.dp))
                    }
                }

                // Single 20 dp rounded Route surface -> opens Routes
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = HorizonSpacing.RouteRowMinHeight)
                        .clip(RoundedCornerShape(HorizonSpacing.RouteRadius))
                        .background(hc.surface)
                        .clickable(role = Role.Button, onClick = onOpenRoutes)
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    HorizonRouteThumbnail(stableKey = routeThumbKey, size = 46.dp)
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text(
                            text = routeTitle,
                            fontSize = 16.sp,
                            lineHeight = 22.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = hc.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = routeTransportLine,
                            fontSize = 13.sp,
                            lineHeight = 18.sp,
                            color = hc.textSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (!freshRouteRtt.isNullOrBlank()) {
                        Text(
                            text = freshRouteRtt,
                            fontSize = 13.sp,
                            color = hc.textSecondary,
                            style = TextStyle(fontFeatureSettings = "tnum")
                        )
                    }
                    HorizonIconChevronRight(color = hc.textSecondary, modifier = Modifier.size(17.dp))
                }

                // Primary full-width action pill (cream in Dusk, deep navy in Daylight)
                HorizonPrimaryButton(
                    label = primaryVerb,
                    onClick = onPrimaryAction,
                    reducedMotion = reducedMotion,
                    enabled = display.primaryActionEnabled,
                    leadingIcon = { ink -> HorizonIconPower(color = ink, modifier = Modifier.size(21.dp)) }
                )

                if (display.phase == ConnectionPhase.FAILED) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        TextButton(
                            onClick = onOpenRoutes,
                            modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget)
                        ) {
                            Text("Choose route", color = hc.navAccent, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        }
                        Spacer(Modifier.width(8.dp))
                        TextButton(
                            onClick = onOpenConnectionDetails,
                            modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget)
                        ) {
                            Text("Details", color = hc.textSecondary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        }
                    }
                }
            }
        }
    }

    if (isWideLayout) {
        // Tablet / landscape Home: place scene + status alongside controls without stretching the landscape
        Row(
            modifier = Modifier
                .fillMaxSize()
                .background(hc.background)
                .padding(horizontal = 20.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(20.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            heroBlock(
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(24.dp))
            )
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .verticalScroll(scrollState),
                verticalArrangement = Arrangement.Center
            ) {
                controlsBlock(Modifier.fillMaxWidth())
            }
        }
    } else if (isShortScreen || largeText) {
        // Short screen or 200% text: scroll content above a fixed primary action so Cancel/Connect is never buried!
        Column(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(scrollState)
            ) {
                heroBlock(
                    Modifier
                        .fillMaxWidth()
                        .height(264.dp)
                )
                controlsBlock(Modifier.fillMaxWidth())
            }
        }
    } else {
        // Standard portrait canvas: full-bleed sky takes remaining height, controls anchored cleanly at bottom
        Column(modifier = Modifier.fillMaxSize()) {
            heroBlock(
                Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .heightIn(min = 310.dp)
            )
            controlsBlock(Modifier.fillMaxWidth())
        }
    }
}

// ---------------------------------------------------------------------------
// 2. ROUTES SCREEN — PICK A PLACE QUICKLY
// ---------------------------------------------------------------------------

@Composable
private fun HorizonRoutesScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    twoPane: Boolean,
    reducedMotion: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    probesByUrl: Map<String, RouteProbeEntry>,
    onProbesUpdated: (Map<String, RouteProbeEntry>) -> Unit,
    previousServerNode: ServerNode?,
    showManageRoutes: Boolean,
    onToggleManageRoutes: (Boolean) -> Unit,
    onInspectRoute: (ServerNode) -> Unit,
    onReturnToPreviousServer: (ServerNode) -> Unit,
    onRetryCurrentRoute: () -> Unit,
    onOpenImport: () -> Unit,
    onOpenProtocol: () -> Unit,
    advancedFleetContent: @Composable () -> Unit
) {
    val hc = LocalHorizonColors.current
    val scope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var racingJob by remember { mutableStateOf<Job?>(null) }
    var racing by remember { mutableStateOf(false) }
    var probeToken by remember { mutableLongStateOf(0L) }
    var lastTestTimestampMs by remember { mutableLongStateOf(0L) }

    val activeUrl = cfg.primaryUrl.trim()
    val isConnected = display.phase == ConnectionPhase.CONNECTED
    val isOffline = display.phase == ConnectionPhase.OFFLINE
    val pinnedIds = remember(cfg.pinnedRouteIds) { cfg.pinnedRouteSet() }

    // Deduplicate by stable identity (node ID / case-preserving canonical URL)
    val allNodes = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl) {
        val list = mutableListOf<ServerNode>()
        val seenIds = mutableSetOf<String>()
        cfg.savedNodes.forEach { n ->
            val key = n.id.trim().ifBlank { canonicalRouteUrl(n.url) }
            if (key.isNotBlank() && seenIds.add(key)) {
                list.add(n)
            }
        }
        fun ensure(u: String, fallbackName: String) {
            val clean = u.trim()
            if (clean.isNotBlank() && list.none { routeUrlsEqual(it.url, clean) }) {
                list.add(ServerNode(id = "auto_${clean.hashCode()}", name = fallbackName, url = clean))
            }
        }
        ensure(cfg.primaryUrl, resolveSavedRouteAlias(cfg))
        if (cfg.fallbackUrl.isNotBlank()) ensure(cfg.fallbackUrl, "Fallback route")
        list.toList()
    }

    val filteredNodes = remember(allNodes, searchQuery) {
        val q = searchQuery.trim().lowercase(Locale.US)
        allNodes.filter {
            q.isEmpty() ||
                it.name.lowercase(Locale.US).contains(q) ||
                resolveSafeRouteHostSummary(it.url).lowercase(Locale.US).contains(q)
        }
    }
    // Keep row positions stable while latency measurements arrive (never sort by RTT)
    val currentNodes = remember(filteredNodes, activeUrl) {
        filteredNodes.filter { routeUrlsEqual(it.url, activeUrl) }
    }
    val pinnedNodes = remember(filteredNodes, activeUrl, pinnedIds) {
        filteredNodes.filter { !routeUrlsEqual(it.url, activeUrl) && it.id in pinnedIds }
    }
    val otherNodes = remember(filteredNodes, activeUrl, pinnedIds) {
        filteredNodes.filter { !routeUrlsEqual(it.url, activeUrl) && it.id !in pinnedIds }
    }

    fun startOrCancelManualProbe() {
        if (racing) {
            probeToken += 1L
            racingJob?.cancel()
            racingJob = null
            racing = false
            return
        }
        if (allNodes.isEmpty()) return
        val thisToken = probeToken + 1L
        probeToken = thisToken
        racing = true
        val snapshotNodes = allNodes.toList()
        racingJob = scope.launch {
            val results = withContext(Dispatchers.IO) {
                val req = JSONArray()
                snapshotNodes.forEach { n ->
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
                val now = System.currentTimeMillis()
                val out = mutableMapOf<String, RouteProbeEntry>()
                snapshotNodes.forEach { n ->
                    out[n.url.trim()] = RouteProbeEntry(rttMs = null, failed = true, sampledAtMs = now)
                }
                try {
                    val arr = JSONArray(raw)
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val idx = o.optInt("index", i)
                        val ms = o.optLong("rtt_ms", -1L)
                        if (idx in snapshotNodes.indices) {
                            val key = snapshotNodes[idx].url.trim()
                            if (o.optBoolean("ok", false) && ms >= 0L) {
                                out[key] = RouteProbeEntry(rttMs = ms, failed = false, sampledAtMs = now)
                            } else {
                                out[key] = RouteProbeEntry(rttMs = null, failed = true, sampledAtMs = now)
                            }
                        }
                    }
                } catch (_: Throwable) {}
                out to now
            }
            if (probeToken != thisToken) return@launch
            onProbesUpdated(probesByUrl + results.first)
            lastTestTimestampMs = results.second
            racing = false
            racingJob = null
        }
    }

    @Composable
    fun RenderRouteList(nodes: List<ServerNode>, nowMs: Long, showPerRowAge: Boolean) {
        if (nodes.isEmpty()) return
        Column(modifier = Modifier.fillMaxWidth()) {
            nodes.forEachIndexed { idx, node ->
                val isCurrent = routeUrlsEqual(node.url, activeUrl)
                val sample = probesByUrl[node.url.trim()]
                val disambig = remember(node, allNodes) { resolveRouteDisambiguator(node, allNodes) }
                val thumbKey = node.id.ifBlank { canonicalRouteUrl(node.url) }
                val latencyText = when {
                    isOffline -> "Offline"
                    racing -> "Testing…"
                    sample == null -> "—"
                    sample.failed -> "Timed out"
                    sample.rttMs != null -> "${sample.rttMs} ms"
                    else -> "—"
                }
                val rowSub = buildString {
                    if (!disambig.isNullOrBlank()) append(disambig)
                    if (isCurrent && !isConnected) {
                        if (isNotEmpty()) append(" · ")
                        append("Selected")
                    }
                    if (showPerRowAge && sample != null) {
                        if (isNotEmpty()) append(" · ")
                        append(formatRelativeTimeAgo(sample.sampledAtMs, nowMs))
                    }
                }.ifBlank { null }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 64.dp)
                        .clickable(role = Role.Button) { onInspectRoute(node) }
                        .padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    HorizonRouteThumbnail(stableKey = thumbKey, size = 46.dp)
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text(
                            text = node.name,
                            fontSize = 15.5.sp,
                            lineHeight = 22.sp,
                            fontWeight = FontWeight.Medium,
                            color = hc.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (rowSub != null) {
                            Text(
                                text = rowSub,
                                fontSize = 13.sp,
                                lineHeight = 18.sp,
                                color = hc.textSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    if (isCurrent && isConnected) {
                        HorizonIconCheck(color = hc.connectedAccent, modifier = Modifier.size(18.dp))
                    }
                    Text(
                        text = latencyText,
                        fontSize = 13.sp,
                        color = when {
                            racing -> hc.workingAccent
                            sample?.failed == true -> hc.errorAccent
                            else -> hc.textSecondary
                        },
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        textAlign = TextAlign.End,
                        modifier = Modifier.widthIn(min = 52.dp)
                    )
                    HorizonIconChevronRight(color = hc.textMuted, modifier = Modifier.size(16.dp))
                }
                if (idx < nodes.lastIndex) {
                    HorizontalDivider(thickness = 1.dp, color = hc.divider)
                }
            }
        }
    }

    val listPane: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod.statusBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            HorizonDestinationTitle(
                title = "Routes",
                trailing = {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .semantics { contentDescription = "Add or manage routes" }
                            .clickable(role = Role.Button) { onToggleManageRoutes(!showManageRoutes) },
                        contentAlignment = Alignment.Center
                    ) {
                        HorizonIconPlus(color = hc.textPrimary, modifier = Modifier.size(22.dp))
                    }
                }
            )

            // Recovery notice if route switch failed or connected via fallback
            if (previousServerNode != null &&
                (display.phase == ConnectionPhase.FAILED || display.usingFallbackLabel != null)
            ) {
                HorizonNoticeCard(
                    title = display.usingFallbackLabel ?: "Couldn't verify ${display.routeAlias}",
                    body = if (display.usingFallbackLabel != null) {
                        "Aether fell back so your connection stayed active. You can restore ${previousServerNode.name} anytime."
                    } else {
                        display.sanitizedError ?: "${previousServerNode.name} is still saved for recovery."
                    },
                    accent = if (display.usingFallbackLabel != null) hc.workingAccent else hc.errorAccent,
                    primaryLabel = "Return to ${previousServerNode.name}",
                    onPrimary = { onReturnToPreviousServer(previousServerNode) },
                    secondaryLabel = "Retry",
                    onSecondary = onRetryCurrentRoute
                )
                Spacer(Modifier.height(6.dp))
            }

            if (allNodes.isEmpty()) {
                HorizonPaddedSurface {
                    Text(
                        text = "No routes configured yet.",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Medium,
                        color = hc.textPrimary
                    )
                    Text(
                        text = "Import an aether:// connection link or add a server manually.",
                        fontSize = 14.sp,
                        color = hc.textSecondary
                    )
                    Spacer(Modifier.height(4.dp))
                    HorizonPrimaryButton(
                        label = "Import connection",
                        onClick = onOpenImport,
                        reducedMotion = reducedMotion
                    )
                    HorizonSecondaryButton(
                        label = "Add manually",
                        onClick = { onToggleManageRoutes(true) },
                        reducedMotion = reducedMotion
                    )
                }
            } else {
                HorizonSearchField(
                    query = searchQuery,
                    onQueryChange = { searchQuery = it },
                    placeholder = "Search routes"
                )

                val nowMs = System.currentTimeMillis()
                val distinctProbeTimes = probesByUrl.values.map { it.sampledAtMs / 60_000L }.distinct().size > 1

                if (filteredNodes.isEmpty()) {
                    Column(
                        modifier = Modifier.padding(vertical = 18.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "No routes match \"$searchQuery\".",
                            fontSize = 14.sp,
                            color = hc.textSecondary
                        )
                        Text(
                            text = "Clear search",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = hc.navAccent,
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .clickable(role = Role.Button) { searchQuery = "" }
                                .padding(vertical = 6.dp)
                        )
                    }
                } else {
                    if (currentNodes.isNotEmpty()) {
                        HorizonSectionLabel(
                            text = if (isConnected) "Connected" else "Selected",
                            trailing = if (pinnedNodes.isEmpty() && otherNodes.isEmpty()) {
                                {
                                    Text(
                                        text = if (racing) "Cancel test" else "Test latency",
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = hc.navAccent,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable(role = Role.Button) { startOrCancelManualProbe() }
                                            .padding(horizontal = 4.dp, vertical = 6.dp)
                                    )
                                }
                            } else null
                        )
                        RenderRouteList(currentNodes, nowMs, showPerRowAge = distinctProbeTimes)
                    }

                    if (pinnedNodes.isNotEmpty()) {
                        HorizonSectionLabel(
                            text = "Pinned",
                            trailing = if (otherNodes.isEmpty()) {
                                {
                                    Text(
                                        text = if (racing) "Cancel test" else "Test latency",
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = hc.navAccent,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable(role = Role.Button) { startOrCancelManualProbe() }
                                            .padding(horizontal = 4.dp, vertical = 6.dp)
                                    )
                                }
                            } else null
                        )
                        RenderRouteList(pinnedNodes, nowMs, showPerRowAge = distinctProbeTimes)
                    }

                    if (otherNodes.isNotEmpty()) {
                        HorizonSectionLabel(
                            text = "Other routes",
                            trailing = {
                                Text(
                                    text = if (racing) "Cancel test" else "Test latency",
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = hc.navAccent,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable(role = Role.Button) { startOrCancelManualProbe() }
                                        .padding(horizontal = 4.dp, vertical = 6.dp)
                                )
                            }
                        )
                        RenderRouteList(otherNodes, nowMs, showPerRowAge = distinctProbeTimes)
                    }

                    if (lastTestTimestampMs > 0L) {
                        Text(
                            text = "Tested ${formatRelativeTimeAgo(lastTestTimestampMs, nowMs)} · Route latency",
                            fontSize = 13.sp,
                            color = hc.textSecondary,
                            modifier = Modifier.padding(top = 8.dp, bottom = 6.dp)
                        )
                    }
                }
            }

            Spacer(Modifier.height(8.dp))

            // Footer grouped shortcuts (Protocol & transport returns to Routes; Manage routes opens server/split/clean-IP editor)
            HorizonGroupedSurface {
                HorizonListRow(
                    title = "Protocol & transport",
                    value = humanTransportName(cfg.transport),
                    leading = { HorizonIconTune(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = onOpenProtocol
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Import connection",
                    subtitle = "Review an aether:// link before saving",
                    leading = { HorizonIconPlus(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = onOpenImport
                )
                HorizonInsetDivider()
                HorizonListRow(
                    title = "Manage routes",
                    subtitle = if (showManageRoutes) "Hide server, split domain, and clean IP editor" else "Edit servers, split domains, and clean IP",
                    value = if (showManageRoutes) "Hide" else null,
                    valueColor = hc.navAccent,
                    leading = { HorizonIconRoutes(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                    onClick = { onToggleManageRoutes(!showManageRoutes) }
                )
            }
        }
    }

    val managePane: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            HorizonSectionLabel("Manage routes, split domains & clean IP")
            advancedFleetContent()
        }
    }

    if (twoPane) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = HorizonSpacing.OuterMargin),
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
                .padding(horizontal = HorizonSpacing.OuterMargin)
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

// ---------------------------------------------------------------------------
// 3. ACTIVITY SCREEN — UNDERSTAND A SLOWDOWN
// ---------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HorizonActivityScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    sessionHistory: List<ThroughputHistoryPoint>,
    timelineEvents: List<SessionTimelineEvent>,
    liveCarriers: List<HomeCarrierPulse>,
    diagState: DiagSessionState,
    appVersion: String,
    reducedMotion: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    onOpenConnectionDetails: () -> Unit,
    onOpenRouting: () -> Unit,
    onRunSpeedTest: () -> Unit,
    onCancelSpeedTest: () -> Unit,
    onRunSecurityCheck: () -> Unit,
    onRunBenchmark: () -> Unit,
    onSelectTransport: (String) -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    val isConnected = display.phase == ConnectionPhase.CONNECTED
    var showDiagnosticsSheet by remember { mutableStateOf(false) }
    var showDiagnosticPreview by remember { mutableStateOf(false) }
    var showSpeedDataConfirm by remember { mutableStateOf(false) }
    var pendingSuggestedTransport by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(scrollState)
            .padding(horizontal = HorizonSpacing.OuterMargin)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        HorizonDestinationTitle(
            title = "Activity",
            trailing = if (isConnected) {
                {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(hc.connectedAccent)
                        )
                        Text(
                            text = "Live",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            color = hc.textPrimary
                        )
                    }
                }
            } else null
        )

        // Live rates + 60s/5m scrubbable chart
        HorizonScrubbableTransferCard(
            display = display,
            sessionHistory = sessionHistory
        )

        // Connection details + Traffic routing group
        HorizonGroupedSurface {
            HorizonListRow(
                title = "Connection details",
                subtitle = if (isConnected) display.liveTransport.primaryWording else display.headline,
                leading = { HorizonIconRoutes(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                onClick = onOpenConnectionDetails
            )
            HorizonInsetDivider()
            HorizonListRow(
                title = "Traffic routing",
                value = display.trafficScopeSummary,
                leading = { HorizonIconApps(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                onClick = onOpenRouting
            )
        }

        // Short session timeline
        HorizonSectionLabel("Session events")
        HorizonSessionTimelinePanel(events = timelineEvents)

        // Diagnostics behind a single clean entry
        HorizonGroupedSurface {
            HorizonListRow(
                title = "Diagnostics",
                subtitle = "Speed test, connection checks, benchmark, and redacted export",
                leading = { HorizonIconActivity(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                onClick = { showDiagnosticsSheet = true }
            )
        }
    }

    if (showDiagnosticsSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showDiagnosticsSheet = false },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = HorizonSpacing.SheetRadius, topEnd = HorizonSpacing.SheetRadius),
            containerColor = hc.background,
            contentColor = hc.textPrimary,
            scrimColor = Color(0x94030716)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = HorizonSpacing.OuterMargin)
                    .padding(bottom = 28.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                HorizonSheetHeader(title = "Diagnostics", onClose = { showDiagnosticsSheet = false })
                Text(
                    text = "Tests only run when you start them. Results never change your settings automatically.",
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp,
                    color = hc.textSecondary
                )

                HorizonGroupedSurface {
                    HorizonListRow(
                        title = "Preview redacted diagnostics",
                        subtitle = "Inspect and copy a redacted snapshot with no keys or visited domains",
                        leading = { HorizonIconInfo(hc.textSecondary, modifier = Modifier.size(20.dp)) },
                        onClick = { showDiagnosticPreview = true }
                    )
                }

                DiagnosticsSubScreen(
                    cfg = cfg,
                    isRunning = isConnected,
                    liveCarriers = liveCarriers,
                    diagState = diagState,
                    palette = DiagPalette(
                        accent = hc.connectedAccent,
                        accentBright = hc.navAccent,
                        card = hc.surface,
                        recessed = hc.surfaceRecessed,
                        border = hc.border,
                        textPrimary = hc.textPrimary,
                        textSecondary = hc.textSecondary,
                        textDim = hc.textMuted,
                        onAccent = hc.connectedOnAccent,
                        amber = hc.workingAccent,
                        rose = hc.errorAccent
                    ),
                    onRunSpeedTest = { showSpeedDataConfirm = true },
                    onCancelSpeedTest = onCancelSpeedTest,
                    onRunSecurityCheck = onRunSecurityCheck,
                    onRunBenchmark = onRunBenchmark,
                    onSelectTransport = { suggested -> pendingSuggestedTransport = suggested }
                )
            }
        }
    }

    if (showSpeedDataConfirm) {
        AlertDialog(
            onDismissRequest = { showSpeedDataConfirm = false },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Run speed test?", fontWeight = FontWeight.SemiBold) },
            text = {
                Text("This test downloads and uploads sample payloads (typically 20–50 MB) through your active connection. You can cancel it while running.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        showSpeedDataConfirm = false
                        onRunSpeedTest()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.primaryButtonBg,
                        contentColor = hc.primaryButtonText
                    )
                ) {
                    Text("Start test", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showSpeedDataConfirm = false }) {
                    Text("Cancel", color = hc.textSecondary)
                }
            }
        )
    }

    val suggestedTr = pendingSuggestedTransport
    if (suggestedTr != null) {
        AlertDialog(
            onDismissRequest = { pendingSuggestedTransport = null },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Switch protocol to ${humanTransportName(suggestedTr)}?", fontWeight = FontWeight.SemiBold) },
            text = {
                Text("Benchmark results do not change your settings automatically. Confirm to save ${humanTransportName(suggestedTr)} and reconnect.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingSuggestedTransport = null
                        onSelectTransport(suggestedTr)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.primaryButtonBg,
                        contentColor = hc.primaryButtonText
                    )
                ) {
                    Text("Apply & reconnect", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingSuggestedTransport = null }) {
                    Text("Cancel", color = hc.textSecondary)
                }
            }
        )
    }

    if (showDiagnosticPreview) {
        val redacted = remember(cfg, telemetry, display, appVersion) {
            buildRedactedDiagnosticsExport(cfg, telemetry, display, appVersion)
        }
        AlertDialog(
            onDismissRequest = { showDiagnosticPreview = false },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Redacted diagnostic preview", fontWeight = FontWeight.SemiBold) },
            text = {
                Text(
                    text = redacted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = hc.textPrimary,
                    modifier = Modifier.verticalScroll(rememberScrollState())
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val cm = context.getSystemService(ClipboardManager::class.java)
                        cm?.setPrimaryClip(ClipData.newPlainText("Aether Diagnostics", redacted))
                        Toast.makeText(context, "Copied redacted diagnostics", Toast.LENGTH_SHORT).show()
                        showDiagnosticPreview = false
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.primaryButtonBg,
                        contentColor = hc.primaryButtonText
                    )
                ) {
                    Text("Copy redacted report", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDiagnosticPreview = false }) {
                    Text("Close", color = hc.textSecondary)
                }
            }
        )
    }
}

// ---------------------------------------------------------------------------
// 4. SETTINGS HUB & SEVEN DESTINATIONS
// ---------------------------------------------------------------------------

@Composable
private fun HorizonSettingsScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    updateState: UpdateUiState,
    updateAvailableTag: String?,
    appVersionName: String,
    appVersionCode: Long,
    twoPane: Boolean,
    reducedMotion: Boolean,
    predictiveBackProgress: Float,
    selectedDetail: HorizonSettingsDestination?,
    backParentLabel: String,
    listScrollState: androidx.compose.foundation.ScrollState,
    detailScrollState: androidx.compose.foundation.ScrollState,
    onSelectDetail: (HorizonSettingsDestination) -> Unit,
    onBackFromDetail: () -> Unit,
    onRetrySync: () -> Unit,
    onOpenImport: () -> Unit,
    onSaveKey: (AetherConfig) -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit,
    onCheckUpdates: () -> Unit,
    onStartUpdateDownload: (AetherReleaseInfo) -> Unit,
    onInstallVerifiedApk: (java.io.File) -> Unit,
    protocolContent: @Composable () -> Unit,
    appsRoutingContent: @Composable () -> Unit,
    dnsContent: @Composable () -> Unit,
    encryptionContent: @Composable () -> Unit
) {
    val hc = LocalHorizonColors.current
    val layoutDirection = LocalLayoutDirection.current
    val density = LocalDensity.current
    var searchQuery by remember { mutableStateOf("") }
    val matchingDestinations = remember(searchQuery) { filterSettingsDestinations(searchQuery).toSet() }

    fun summaryFor(dest: HorizonSettingsDestination): String? = when (dest) {
        HorizonSettingsDestination.PROTOCOL -> humanTransportName(cfg.transport)
        HorizonSettingsDestination.APPS_ROUTING -> resolveCompactAppScopeSummary(cfg.splitAppMode, cfg.bypassApps)
        HorizonSettingsDestination.DNS_ADBLOCK -> when (cfg.dnsPreset.trim().lowercase(Locale.US)) {
            "adguard_doh" -> "AdGuard DoH"
            "adguard_doq" -> "AdGuard DoQ"
            "cloudflare_doh" -> "Cloudflare DoH"
            "quad9_doh" -> "Quad9 DoH"
            "cloudflare" -> "Cloudflare"
            "google" -> "Google"
            "custom" -> "Custom"
            else -> "AdGuard"
        }
        HorizonSettingsDestination.ENCRYPTION -> resolveEncryptionPresetLabel(cfg)
        HorizonSettingsDestination.ACCESS_KEYS -> null // Never show any key fragment in the list
        HorizonSettingsDestination.APPEARANCE -> when (cfg.themeMode.trim().lowercase(Locale.US)) {
            "light" -> "Light"
            "dark" -> "Dark"
            else -> "System"
        }
        HorizonSettingsDestination.UPDATES -> if (!updateAvailableTag.isNullOrBlank()) "Update available" else "v$appVersionName"
    }

    @Composable
    fun IconForDestination(dest: HorizonSettingsDestination, tint: Color) {
        val m = Modifier.size(21.dp)
        when (dest) {
            HorizonSettingsDestination.PROTOCOL -> HorizonIconTune(tint, m)
            HorizonSettingsDestination.APPS_ROUTING -> HorizonIconApps(tint, m)
            HorizonSettingsDestination.DNS_ADBLOCK -> HorizonIconShield(tint, m)
            HorizonSettingsDestination.ENCRYPTION -> HorizonIconLock(tint, m)
            HorizonSettingsDestination.ACCESS_KEYS -> HorizonIconKey(tint, m)
            HorizonSettingsDestination.APPEARANCE -> HorizonIconSun(tint, m)
            HorizonSettingsDestination.UPDATES -> HorizonIconArrowUp(tint, m)
        }
    }

    @Composable
    fun RenderSettingsGroup(groupTitle: String, items: List<HorizonSettingsDestination>) {
        val visible = items.filter { it in matchingDestinations }
        if (visible.isEmpty()) return
        HorizonSectionLabel(groupTitle)
        HorizonGroupedSurface {
            visible.forEachIndexed { idx, dest ->
                val isSel = twoPane && selectedDetail == dest
                val tint = if (isSel) hc.navAccent else hc.textSecondary
                val isUpdateHighlight = dest == HorizonSettingsDestination.UPDATES && !updateAvailableTag.isNullOrBlank()
                HorizonListRow(
                    title = dest.title,
                    value = summaryFor(dest),
                    valueColor = if (isUpdateHighlight) hc.navAccent else hc.textSecondary,
                    leading = { IconForDestination(dest, tint) },
                    selected = isSel,
                    onClick = { onSelectDetail(dest) }
                )
                if (idx < visible.lastIndex) {
                    HorizonInsetDivider()
                }
            }
        }
    }

    val settingsList: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod.statusBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            HorizonDestinationTitle(title = "Settings")

            HorizonSearchField(
                query = searchQuery,
                onQueryChange = { searchQuery = it },
                placeholder = "Search settings"
            )

            if (display.serverSyncFailed) {
                Spacer(Modifier.height(8.dp))
                HorizonNoticeCard(
                    title = "Saved on this phone. Sync failed.",
                    body = "Retry syncing your preferences to your server.",
                    accent = hc.workingAccent,
                    primaryLabel = "Retry",
                    onPrimary = onRetrySync
                )
            }

            if (matchingDestinations.isEmpty()) {
                Column(
                    modifier = Modifier.padding(vertical = 18.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "No settings match \"$searchQuery\".",
                        fontSize = 14.sp,
                        color = hc.textSecondary
                    )
                    Text(
                        text = "Clear search",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = hc.navAccent,
                        modifier = Modifier.clickable { searchQuery = "" }
                    )
                }
            } else {
                RenderSettingsGroup(
                    "Connection",
                    listOf(HorizonSettingsDestination.PROTOCOL, HorizonSettingsDestination.APPS_ROUTING)
                )
                RenderSettingsGroup(
                    "Privacy",
                    listOf(HorizonSettingsDestination.DNS_ADBLOCK, HorizonSettingsDestination.ENCRYPTION)
                )
                RenderSettingsGroup(
                    "App",
                    listOf(
                        HorizonSettingsDestination.ACCESS_KEYS,
                        HorizonSettingsDestination.APPEARANCE,
                        HorizonSettingsDestination.UPDATES
                    )
                )
            }
        }
    }

    val detailPane: @Composable (HorizonSettingsDestination, Modifier) -> Unit = { dest, mod ->
        Column(modifier = mod.statusBarsPadding()) {
            if (!twoPane) {
                HorizonBackRow(
                    parentLabel = backParentLabel,
                    onBack = onBackFromDetail,
                    modifier = Modifier.padding(top = 4.dp)
                )
                HorizonDestinationTitle(title = dest.title)
            } else {
                HorizonDestinationTitle(title = dest.title)
            }

            if (dest == HorizonSettingsDestination.APPS_ROUTING) {
                Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    appsRoutingContent()
                }
            } else {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(detailScrollState)
                        .padding(bottom = 104.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    when (dest) {
                        HorizonSettingsDestination.PROTOCOL -> protocolContent()
                        HorizonSettingsDestination.DNS_ADBLOCK -> dnsContent()
                        HorizonSettingsDestination.ENCRYPTION -> encryptionContent()
                        HorizonSettingsDestination.ACCESS_KEYS -> HorizonAccessKeysPanel(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            appVersion = "v$appVersionName ($appVersionCode)",
                            reducedMotion = reducedMotion,
                            onOpenImport = onOpenImport,
                            onSaveKey = onSaveKey
                        )
                        HorizonSettingsDestination.APPEARANCE -> HorizonAppearancePanel(
                            cfg = cfg,
                            effectiveReducedMotion = reducedMotion,
                            onUpdateAppearance = onUpdateAppearance
                        )
                        HorizonSettingsDestination.UPDATES -> HorizonUpdatesPanel(
                            updateState = updateState,
                            appVersionName = appVersionName,
                            appVersionCode = appVersionCode,
                            reducedMotion = reducedMotion,
                            onCheckUpdates = onCheckUpdates,
                            onStartDownload = onStartUpdateDownload,
                            onInstallVerified = onInstallVerifiedApk
                        )
                        HorizonSettingsDestination.APPS_ROUTING -> Unit
                    }
                }
            }
        }
    }

    if (twoPane) {
        val effectiveDetail = selectedDetail ?: HorizonSettingsDestination.PROTOCOL
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = HorizonSpacing.OuterMargin),
            horizontalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            settingsList(
                Modifier
                    .widthIn(min = 280.dp, max = 360.dp)
                    .fillMaxHeight()
                    .verticalScroll(listScrollState)
                    .padding(bottom = 28.dp)
            )
            detailPane(
                effectiveDetail,
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
            )
        }
    } else {
        val slidePx = with(density) { 20.dp.roundToPx() }
        val dirSign = if (layoutDirection == LayoutDirection.Rtl) -1 else 1
        AnimatedContent(
            targetState = selectedDetail,
            transitionSpec = {
                if (reducedMotion) {
                    fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                } else if (targetState != null) {
                    // Forward detail: 220 ms with 20 dp travel (mirrored in RTL)
                    (fadeIn(tween(HorizonMotion.DETAIL_OPEN_MS, easing = HorizonMotion.StandardEasing)) +
                        slideInHorizontally(tween(HorizonMotion.DETAIL_OPEN_MS, easing = HorizonMotion.StandardEasing)) { dirSign * slidePx }) togetherWith
                        fadeOut(tween(HorizonMotion.DETAIL_OPEN_MS, easing = HorizonMotion.StandardEasing))
                } else {
                    // Reverse Back: 180 ms with 20 dp travel
                    fadeIn(tween(HorizonMotion.DETAIL_CLOSE_MS, easing = HorizonMotion.StandardEasing)) togetherWith
                        (fadeOut(tween(HorizonMotion.DETAIL_CLOSE_MS, easing = HorizonMotion.StandardEasing)) +
                            slideOutHorizontally(tween(HorizonMotion.DETAIL_CLOSE_MS, easing = HorizonMotion.StandardEasing)) { dirSign * slidePx })
                }
            },
            label = "horizonSettingsDetail"
        ) { dest ->
            if (dest != null) {
                val backScale = (1f - predictiveBackProgress * 0.04f).coerceIn(0.95f, 1f)
                val backShift = dirSign * predictiveBackProgress * slidePx * 1.4f
                detailPane(
                    dest,
                    Modifier
                        .fillMaxSize()
                        .graphicsLayer {
                            scaleX = backScale
                            scaleY = backScale
                            translationX = backShift
                        }
                        .padding(horizontal = HorizonSpacing.OuterMargin)
                )
            } else {
                settingsList(
                    Modifier
                        .fillMaxSize()
                        .verticalScroll(listScrollState)
                        .padding(horizontal = HorizonSpacing.OuterMargin)
                        .padding(bottom = 28.dp)
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. ACCESS KEYS, APPEARANCE, UPDATES, IMPORT & DIRTY BAR
// ---------------------------------------------------------------------------

@Composable
private fun HorizonAccessKeysPanel(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    appVersion: String,
    reducedMotion: Boolean,
    onOpenImport: () -> Unit,
    onSaveKey: (AetherConfig) -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    var pskDraft by remember(cfg.psk) { mutableStateOf(cfg.psk) }
    var showSecret by remember { mutableStateOf(false) }
    var keyError by remember { mutableStateOf<String?>(null) }
    var showReplaceConfirm by remember { mutableStateOf(false) }
    var showDiagnosticPreview by remember { mutableStateOf(false) }
    var showShareCredentialsConfirm by remember { mutableStateOf(false) }

    val isConnected = display.phase == ConnectionPhase.CONNECTED ||
        display.phase == ConnectionPhase.CONNECTING ||
        display.phase == ConnectionPhase.RECONNECTING

    HorizonSectionLabel("Access key")
    HorizonPaddedSurface {
        HorizonInlineTextField(
            value = pskDraft,
            onValueChange = {
                pskDraft = it
                keyError = null
            },
            label = "Server access key (AETHER_PSK)",
            placeholder = "Enter access key",
            errorText = keyError,
            visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                TextButton(onClick = { showSecret = !showSecret }) {
                    Text(if (showSecret) "Hide" else "Show", color = hc.navAccent, fontWeight = FontWeight.SemiBold)
                }
            }
        )
        Text(
            text = "Masked by default. Replacing the key while connected will reconnect your session.",
            fontSize = 13.sp,
            lineHeight = 19.sp,
            color = hc.textSecondary
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            HorizonSecondaryButton(
                label = "Copy key",
                reducedMotion = reducedMotion,
                enabled = cfg.psk.isNotBlank(),
                onClick = {
                    val cm = context.getSystemService(ClipboardManager::class.java)
                    cm?.setPrimaryClip(ClipData.newPlainText("Aether Access Key", cfg.psk))
                    Toast.makeText(context, "Access key copied", Toast.LENGTH_SHORT).show()
                },
                modifier = Modifier.weight(1f)
            )
            HorizonPrimaryButton(
                label = "Save key",
                reducedMotion = reducedMotion,
                enabled = pskDraft.trim() != cfg.psk.trim() || cfg.psk.isBlank(),
                onClick = {
                    val trimmed = pskDraft.trim()
                    if (trimmed.isEmpty()) {
                        keyError = "Access key cannot be empty."
                    } else if (cfg.psk.isNotBlank() && trimmed != cfg.psk.trim()) {
                        showReplaceConfirm = true
                    } else {
                        onSaveKey(cfg.copy(psk = trimmed))
                    }
                },
                modifier = Modifier.weight(1f)
            )
        }
    }

    HorizonSectionLabel("Connection profile")
    HorizonGroupedSurface {
        HorizonListRow(
            title = "Import connection",
            subtitle = "Paste an aether:// link and review before saving",
            leading = { HorizonIconPlus(hc.textSecondary, modifier = Modifier.size(20.dp)) },
            onClick = onOpenImport
        )
        HorizonInsetDivider()
        HorizonListRow(
            title = "Share with credentials",
            subtitle = "Includes your access key · requires confirmation",
            leading = { HorizonIconKey(hc.workingAccent, modifier = Modifier.size(20.dp)) },
            onClick = { showShareCredentialsConfirm = true }
        )
    }

    HorizonSectionLabel("Support")
    HorizonGroupedSurface {
        HorizonListRow(
            title = "Preview redacted diagnostics",
            subtitle = "Inspect and copy status without credentials or visited domains",
            leading = { HorizonIconInfo(hc.textSecondary, modifier = Modifier.size(20.dp)) },
            onClick = { showDiagnosticPreview = true }
        )
    }

    if (showReplaceConfirm) {
        AlertDialog(
            onDismissRequest = { showReplaceConfirm = false },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Replace access key?", fontWeight = FontWeight.SemiBold) },
            text = {
                Text(
                    if (isConnected) {
                        "Replacing the saved access key will reconnect your active tunnel using the new key."
                    } else {
                        "Replace the saved access key with the new value?"
                    }
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showReplaceConfirm = false
                        onSaveKey(cfg.copy(psk = pskDraft.trim()))
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.primaryButtonBg,
                        contentColor = hc.primaryButtonText
                    )
                ) {
                    Text(if (isConnected) "Replace & reconnect" else "Replace", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showReplaceConfirm = false }) {
                    Text("Cancel", color = hc.textSecondary)
                }
            }
        )
    }

    if (showDiagnosticPreview) {
        val redacted = remember(cfg, telemetry, display, appVersion) {
            buildRedactedDiagnosticsExport(cfg, telemetry, display, appVersion)
        }
        AlertDialog(
            onDismissRequest = { showDiagnosticPreview = false },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Redacted diagnostics", fontWeight = FontWeight.SemiBold) },
            text = {
                Text(
                    text = redacted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = hc.textPrimary,
                    modifier = Modifier.verticalScroll(rememberScrollState())
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val cm = context.getSystemService(ClipboardManager::class.java)
                        cm?.setPrimaryClip(ClipData.newPlainText("Aether Diagnostics", redacted))
                        Toast.makeText(context, "Copied redacted diagnostics", Toast.LENGTH_SHORT).show()
                        showDiagnosticPreview = false
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.primaryButtonBg,
                        contentColor = hc.primaryButtonText
                    )
                ) {
                    Text("Copy redacted report", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDiagnosticPreview = false }) {
                    Text("Close", color = hc.textSecondary)
                }
            }
        )
    }

    if (showShareCredentialsConfirm) {
        AlertDialog(
            onDismissRequest = { showShareCredentialsConfirm = false },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Copy link with secret key?", fontWeight = FontWeight.SemiBold) },
            text = {
                Text("This aether:// link contains your AETHER_PSK access key and server list. Anyone with it can connect to your server.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        val uri = cfg.toShareUri()
                        val cm = context.getSystemService(ClipboardManager::class.java)
                        cm?.setPrimaryClip(ClipData.newPlainText("Aether Share URI", uri))
                        Toast.makeText(context, "Copied aether:// link with credentials", Toast.LENGTH_SHORT).show()
                        showShareCredentialsConfirm = false
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.workingAccent,
                        contentColor = hc.workingOnAccent
                    )
                ) {
                    Text("Copy with credentials", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showShareCredentialsConfirm = false }) {
                    Text("Cancel", color = hc.textSecondary)
                }
            }
        )
    }
}

@Composable
private fun HorizonAppearancePanel(
    cfg: AetherConfig,
    effectiveReducedMotion: Boolean,
    onUpdateAppearance: (AetherConfig) -> Unit
) {
    val hc = LocalHorizonColors.current
    val previewDark = resolveHorizonDarkMode(cfg.themeMode)
    val accents = listOf(
        Triple("emerald", "Dusk", Color(0xFFFFC199)),
        Triple("mint", "Mint", Color(0xFF94E3CD)),
        Triple("cyan", "Cyan", Color(0xFF8CDDF5)),
        Triple("amber", "Amber", Color(0xFFFFCF85)),
        Triple("violet", "Lilac", Color(0xFFCBB6FF)),
        Triple("crimson", "Coral", Color(0xFFFFAEBF)),
        Triple("titanium", "Slate", Color(0xFFC5D5E4)),
        Triple("monochrome", "Mono", Color(0xFFE4E6EE))
    )

    // Cropped live lake landscape preview at top
    HorizonAppearanceLivePreview(
        themeMode = cfg.themeMode,
        accentTheme = cfg.accentTheme,
        amoledBlack = cfg.amoledBlack,
        reducedMotion = effectiveReducedMotion
    )

    HorizonSectionLabel("Theme")
    HorizonSegmentedPill(
        options = listOf("system" to "System", "light" to "Light", "dark" to "Dark"),
        selectedKey = cfg.themeMode,
        onSelect = { onUpdateAppearance(cfg.copy(themeMode = it)) }
    )

    HorizonSectionLabel("Accent")
    HorizonPaddedSurface {
        Text(
            text = "Adjusts selected tabs and controls. Healthy, warning, and error indicators keep semantic colors.",
            fontSize = 13.sp,
            lineHeight = 19.sp,
            color = hc.textSecondary
        )
        accents.chunked(4).forEach { row ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                row.forEach { (key, label, swatch) ->
                    val sel = cfg.accentTheme.equals(key, ignoreCase = true) ||
                        (key == "emerald" && cfg.accentTheme.equals("horizon", ignoreCase = true))
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 56.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(if (sel) hc.background else hc.surfaceRecessed)
                            .border(
                                width = if (sel) 1.5.dp else 1.dp,
                                color = if (sel) hc.navAccent else Color.Transparent,
                                shape = RoundedCornerShape(14.dp)
                            )
                            .clickable(role = Role.RadioButton) {
                                onUpdateAppearance(cfg.copy(accentTheme = key))
                            }
                            .padding(vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(16.dp)
                                .clip(CircleShape)
                                .background(swatch)
                        )
                        Text(
                            text = label,
                            fontSize = 11.5.sp,
                            fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Medium,
                            color = hc.textPrimary,
                            maxLines = 1
                        )
                    }
                }
            }
        }
    }

    HorizonSectionLabel("Display & motion")
    HorizonGroupedSurface {
        if (previewDark) {
            HorizonSwitchRow(
                title = "AMOLED pure black",
                subtitle = "Fade the lake foreground into true #000000 in dark mode.",
                checked = cfg.amoledBlack,
                onCheckedChange = { onUpdateAppearance(cfg.copy(amoledBlack = it)) }
            )
            HorizonInsetDivider()
        }
        HorizonSwitchRow(
            title = "Reduce motion",
            subtitle = "Turn off decorative transitions and sunrise motion.",
            checked = cfg.reducedMotion,
            onCheckedChange = { onUpdateAppearance(cfg.copy(reducedMotion = it)) }
        )
    }

    HorizonSectionLabel("Interface")
    HorizonPaddedSurface {
        Text(
            text = "Switch between Bloom, Horizon, and Legacy immediately on this device. Your VPN connection stays active.",
            fontSize = 13.sp,
            lineHeight = 19.sp,
            color = hc.textSecondary
        )
        HorizonSegmentedPill(
            options = listOf("bloom" to "Bloom", "horizon" to "Horizon", "legacy" to "Legacy"),
            selectedKey = cfg.resolvedUiStyle(),
            onSelect = { onUpdateAppearance(cfg.withUiStyle(it)) }
        )
    }
}

@Composable
private fun HorizonUpdatesPanel(
    updateState: UpdateUiState,
    appVersionName: String,
    appVersionCode: Long,
    reducedMotion: Boolean,
    onCheckUpdates: () -> Unit,
    onStartDownload: (AetherReleaseInfo) -> Unit,
    onInstallVerified: (java.io.File) -> Unit
) {
    val hc = LocalHorizonColors.current
    HorizonPaddedSurface {
        HorizonDetailKeyValue("Installed version", "v$appVersionName (Build $appVersionCode)")
        HorizontalDivider(color = hc.divider)

        when (val st = updateState) {
            is UpdateUiState.Idle -> {
                Text(
                    text = "Updates are downloaded from GitHub Releases and verified against SHA256SUMS.txt before installation.",
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp,
                    color = hc.textSecondary
                )
                HorizonPrimaryButton(
                    label = "Check for updates",
                    onClick = onCheckUpdates,
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Checking -> {
                Text("Checking for signed updates…", fontSize = 14.sp, color = hc.textPrimary)
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = hc.navAccent, trackColor = hc.divider)
            }
            is UpdateUiState.UpToDate -> {
                Text("You're up to date (v${st.currentVersion}).", fontSize = 14.sp, color = hc.connectedAccent)
                HorizonSecondaryButton(
                    label = "Check again",
                    onClick = onCheckUpdates,
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Available -> {
                Text("Update ${st.release.tagName} available", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = hc.navAccent)
                if (st.release.changelog.isNotBlank()) {
                    Text(
                        text = st.release.changelog.replace("###", "").replace("##", "").replace("**", "").take(500),
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = hc.textSecondary
                    )
                }
                HorizonPrimaryButton(
                    label = "Download & verify ${st.release.tagName}",
                    onClick = { onStartDownload(st.release) },
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Downloading -> {
                val pct = if (st.totalBytes > 0L) (st.downloadedBytes.toFloat() / st.totalBytes.toFloat()).coerceIn(0f, 1f) else 0f
                Text("Downloading ${st.release.tagName} (${(pct * 100).toInt()}%)…", fontSize = 14.sp, color = hc.textPrimary)
                LinearProgressIndicator(progress = { pct }, modifier = Modifier.fillMaxWidth(), color = hc.navAccent, trackColor = hc.divider)
                Text("Install becomes available only after SHA-256 verification succeeds.", fontSize = 12.5.sp, color = hc.textSecondary)
            }
            is UpdateUiState.Verifying -> {
                Text("Verifying SHA-256 digest for ${st.release.tagName}…", fontSize = 14.sp, color = hc.workingAccent)
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = hc.workingAccent, trackColor = hc.divider)
            }
            is UpdateUiState.ReadyToInstall -> {
                Text("${st.release.tagName} verified (SHA-256)", fontSize = 15.5.sp, fontWeight = FontWeight.SemiBold, color = hc.connectedAccent)
                Text(
                    text = "Digest: ${st.verifiedSha256.take(16)}…",
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = hc.textSecondary
                )
                if (st.needsUnknownSourcesPerm) {
                    Text(
                        text = "Android requires allowing 'Install unknown apps' for AetherVPN before installation.",
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = hc.workingAccent
                    )
                }
                HorizonPrimaryButton(
                    label = if (st.needsUnknownSourcesPerm) "Grant install permission" else "Install ${st.release.tagName}",
                    onClick = { onInstallVerified(st.apkFile) },
                    reducedMotion = reducedMotion
                )
            }
            is UpdateUiState.Error -> {
                Text("Update failed", fontSize = 15.5.sp, fontWeight = FontWeight.SemiBold, color = hc.errorAccent)
                Text(st.message, fontSize = 13.5.sp, lineHeight = 19.sp, color = hc.textSecondary)
                HorizonPrimaryButton(
                    label = "Retry",
                    onClick = onCheckUpdates,
                    reducedMotion = reducedMotion
                )
            }
        }
    }
}

@Composable
private fun HorizonImportConnectionDialog(
    onDismiss: () -> Unit,
    onConfirmImport: (String) -> Unit,
    onManualSetup: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    var rawUri by remember { mutableStateOf("") }
    val preview = remember(rawUri) { parseRedactedImportPreview(rawUri) }
    val errorMsg = if (rawUri.isNotBlank() && preview == null) "Enter a valid aether:// connection link." else null

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = hc.surface,
        titleContentColor = hc.textPrimary,
        textContentColor = hc.textSecondary,
        title = { Text("Import connection", fontWeight = FontWeight.SemiBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Paste an aether:// link to inspect a redacted summary before saving. Clipboard is never read automatically.",
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = hc.textSecondary
                )
                HorizonInlineTextField(
                    value = rawUri,
                    onValueChange = { rawUri = it },
                    label = "Connection link",
                    placeholder = "aether://...",
                    errorText = errorMsg,
                    singleLine = false
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        onClick = {
                            val cm = context.getSystemService(ClipboardManager::class.java)
                            val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty().trim()
                            if (clip.isNotBlank()) {
                                rawUri = clip
                            } else {
                                Toast.makeText(context, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                            }
                        }
                    ) {
                        Text("Paste", color = hc.navAccent, fontWeight = FontWeight.SemiBold)
                    }
                    TextButton(onClick = onManualSetup) {
                        Text("Set up manually", color = hc.textSecondary)
                    }
                }
                if (preview != null) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(hc.surfaceRecessed)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text("Redacted review", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = hc.connectedAccent)
                        HorizonDetailKeyValue("Servers", preview.serverHosts.joinToString(", ").ifBlank { "None" })
                        HorizonDetailKeyValue("Protocol", preview.transport)
                        HorizonDetailKeyValue("Access key", preview.maskedPsk)
                        HorizonDetailKeyValue("Post-quantum", if (preview.pqEnabled) "Enabled" else "Off")
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirmImport(rawUri.trim()) },
                enabled = preview != null,
                colors = ButtonDefaults.buttonColors(
                    containerColor = hc.primaryButtonBg,
                    contentColor = hc.primaryButtonText
                )
            ) {
                Text("Save profile", fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = hc.textSecondary)
            }
        }
    )
}

@Composable
private fun HorizonDirtyApplyBar(
    label: String,
    disabledReason: String?,
    reducedMotion: Boolean,
    onApply: () -> Unit,
    onCancel: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surfaceElevated)
            .border(1.dp, hc.border, RoundedCornerShape(HorizonSpacing.CardRadius))
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = disabledReason ?: "Unsaved changes",
            fontSize = 13.5.sp,
            lineHeight = 19.sp,
            fontWeight = FontWeight.Medium,
            color = if (disabledReason != null) hc.workingAccent else hc.textPrimary,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        TextButton(
            onClick = onCancel,
            modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget)
        ) {
            Text("Discard", fontSize = 13.5.sp, color = hc.textSecondary)
        }
        Button(
            onClick = onApply,
            enabled = disabledReason == null,
            modifier = Modifier
                .heightIn(min = HorizonSpacing.MinTouchTarget)
                .horizonPressScale(reducedMotion = reducedMotion, enabled = disabledReason == null),
            shape = RoundedCornerShape(HorizonSpacing.PillRadius),
            colors = ButtonDefaults.buttonColors(
                containerColor = hc.primaryButtonBg,
                contentColor = hc.primaryButtonText
            ),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp)
        ) {
            Text(label, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
        }
    }
}
