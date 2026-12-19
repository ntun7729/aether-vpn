package com.aether.vpn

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
import androidx.compose.animation.slideInVertically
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AetherBloomScaffold(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    sessionHistory: List<ThroughputHistoryPoint>,
    timelineEvents: List<SessionTimelineEvent>,
    liveCarriers: List<HomeCarrierPulse>,
    diagState: DiagSessionState,
    updateState: UpdateUiState,
    appVersionName: String,
    appVersionCode: Long,
    isNight: Boolean,
    onTogglePinRoute: (String) -> Unit,
    onDeleteRoute: (ServerNode) -> Unit,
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
    pendingSwitchTargetAlias: String?,
    onToggleGamingMode: () -> Unit,
    onApplyPerformanceLive: (AetherConfig) -> Unit,
    onApplyPerformanceReconnect: (AetherConfig) -> Unit,
    onImportUriConfirmed: (String) -> Unit,
    onSaveKey: (AetherConfig) -> Unit,
    onUpdateAppearance: (AetherConfig) -> Unit,
    onCheckUpdates: () -> Unit,
    onStartUpdateDownload: (AetherReleaseInfo) -> Unit,
    onInstallVerifiedApk: (java.io.File) -> Unit,
    onRunSpeedTest: () -> Unit,
    onCancelSpeedTest: () -> Unit,
    onRunSecurityCheck: () -> Unit,
    onRunBenchmark: () -> Unit,
    onSelectTransport: (String) -> Unit,
    routesAdvancedContent: @Composable () -> Unit,
    protocolSettingsContent: @Composable (expandAdvanced: Boolean, onOpenAppQuic: () -> Unit, onDone: () -> Unit) -> Unit,
    appsRoutingSettingsContent: @Composable () -> Unit,
    dnsSettingsContent: @Composable (expandCustomLists: Boolean) -> Unit,
    encryptionSettingsContent: @Composable (expandAdvancedHeaders: Boolean) -> Unit
) {
    val bc = LocalBloomColors.current
    val view = LocalView.current
    val reducedMotion = rememberEffectiveReducedMotion(cfg.reducedMotion)
    val tapGuard = remember { HorizonTapGuard(350L) }

    var activeTab by remember { mutableStateOf(HorizonTab.HOME) }
    var settingsDetail by remember { mutableStateOf<HorizonSettingsDestination?>(null) }
    var settingsExpandAdvanced by remember { mutableStateOf(false) }
    var settingsExpandPerformanceSignal by remember { mutableIntStateOf(0) }
    var settingsReturnTab by remember { mutableStateOf<HorizonTab?>(null) }
    var settingsSearchQuery by remember { mutableStateOf("") }
    var activityDirectionIsDownload by remember { mutableStateOf(true) }

    var showQuickControlsSheet by remember { mutableStateOf(false) }
    var showConnectionDetailsSheet by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }
    var showDiscardDialog by remember { mutableStateOf(false) }
    var pendingBackAction by remember { mutableStateOf<(() -> Unit)?>(null) }
    var inspectedRouteNode by remember { mutableStateOf<ServerNode?>(null) }
    var scenePickerNode by remember { mutableStateOf<ServerNode?>(null) }
    var showManageRoutesOnRoutesTab by remember { mutableStateOf(false) }
    var routeProbesByUrl by remember { mutableStateOf<Map<String, RouteProbeEntry>>(emptyMap()) }
    var detailBackProgress by remember { mutableFloatStateOf(0f) }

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

    fun openSettingsDestination(
        dest: HorizonSettingsDestination,
        expandAdvanced: Boolean = false,
        returnTo: HorizonTab? = null
    ) {
        guardDirtyNavigation {
            settingsReturnTab = returnTo
            settingsExpandAdvanced = expandAdvanced
            settingsDetail = dest
            activeTab = HorizonTab.SETTINGS
        }
    }

    fun exitSettingsDetail() {
        val returnTo = settingsReturnTab
        settingsDetail = null
        settingsExpandAdvanced = false
        settingsReturnTab = null
        if (returnTo != null) {
            activeTab = returnTo
        }
    }

    val predictiveDetailBackEnabled = !showImportDialog &&
        !showQuickControlsSheet &&
        !showConnectionDetailsSheet &&
        inspectedRouteNode == null &&
        scenePickerNode == null &&
        activeTab == HorizonTab.SETTINGS &&
        settingsDetail != null

    PredictiveBackHandler(enabled = predictiveDetailBackEnabled) { progress: Flow<BackEventCompat> ->
        try {
            progress.collect { ev ->
                detailBackProgress = if (reducedMotion) 0f else ev.progress.coerceIn(0f, 1f)
            }
            detailBackProgress = 0f
            guardDirtyNavigation { exitSettingsDetail() }
        } catch (_: CancellationException) {
            detailBackProgress = 0f
        }
    }

    BackHandler(
        enabled = showImportDialog ||
            showQuickControlsSheet ||
            showConnectionDetailsSheet ||
            inspectedRouteNode != null ||
            scenePickerNode != null ||
            (activeTab == HorizonTab.ROUTES && showManageRoutesOnRoutesTab) ||
            (!predictiveDetailBackEnabled && activeTab != HorizonTab.HOME)
    ) {
        when {
            showImportDialog -> showImportDialog = false
            scenePickerNode != null -> scenePickerNode = null
            showQuickControlsSheet -> showQuickControlsSheet = false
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
            .background(bc.paper)
    ) {
        val useSideRail = maxWidth >= 600.dp
        val useTwoPane = maxWidth >= 840.dp

        val mainContent: @Composable (Modifier) -> Unit = { contentMod ->
            Box(modifier = contentMod) {
                val density = LocalDensity.current
                val offsetPx = with(density) { 8.dp.roundToPx() }
                AnimatedContent(
                    targetState = activeTab,
                    transitionSpec = {
                        if (reducedMotion) {
                            fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                        } else {
                            (fadeIn(tween(210, easing = HorizonMotion.StandardEasing)) +
                                slideInVertically(tween(210, easing = HorizonMotion.StandardEasing)) { offsetPx }) togetherWith
                                fadeOut(tween(180, easing = HorizonMotion.StandardEasing))
                        }
                    },
                    label = "bloomTabSwitch"
                ) { tab ->
                    when (tab) {
                        HorizonTab.HOME -> BloomHomeScreen(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            routeProbesByUrl = routeProbesByUrl,
                            pendingSwitchTargetAlias = pendingSwitchTargetAlias,
                            previousServerNode = previousServerNode,
                            isNight = isNight,
                            reducedMotion = reducedMotion,
                            isVisibleOnScreen = activeTab == HorizonTab.HOME &&
                                !showQuickControlsSheet &&
                                !showConnectionDetailsSheet &&
                                !showImportDialog &&
                                scenePickerNode == null,
                            scrollState = homeScroll,
                            onToggleDayNightQuick = {
                                performSubtleConfirmHaptic(view)
                                val nextMode = if (isNight) "light" else "dark"
                                onUpdateAppearance(cfg.copy(themeMode = nextMode, bloomScheduleTheme = false))
                            },
                            onOpenQuickControls = { showQuickControlsSheet = true },
                            onOpenScenePicker = { node -> scenePickerNode = node },
                            onPrimaryAction = {
                                if (!tapGuard.allow()) return@BloomHomeScreen
                                performSubtleConfirmHaptic(view)
                                onPrimaryAction()
                            },
                            onOpenImport = { showImportDialog = true },
                            onOpenManualSetup = {
                                showManageRoutesOnRoutesTab = true
                                activeTab = HorizonTab.ROUTES
                            },
                            onOpenRoutes = { activeTab = HorizonTab.ROUTES },
                            onOpenConnectionDetails = { showConnectionDetailsSheet = true },
                            onOpenProtocol = {
                                openSettingsDestination(
                                    dest = HorizonSettingsDestination.PROTOCOL,
                                    expandAdvanced = false,
                                    returnTo = HorizonTab.HOME
                                )
                            },
                            onOpenActivityDirection = { isDown ->
                                activityDirectionIsDownload = isDown
                                activeTab = HorizonTab.ACTIVITY
                            },
                            onSwitchServerConfirmed = { node ->
                                if (!tapGuard.allow()) return@BloomHomeScreen
                                performSubtleConfirmHaptic(view)
                                onSwitchServerConfirmed(node)
                            },
                            onReconnectNow = {
                                if (!tapGuard.allow()) return@BloomHomeScreen
                                performSubtleConfirmHaptic(view)
                                onReconnectNow()
                            },
                            onDismissPendingReconnect = onDismissPendingReconnect,
                            onRetrySync = {
                                if (tapGuard.allow()) onRetryServerSync()
                            },
                            onReturnToPreviousServer = { prev ->
                                if (!tapGuard.allow()) return@BloomHomeScreen
                                performSubtleConfirmHaptic(view)
                                onReturnToPreviousServer(prev)
                            }
                        )

                        HorizonTab.ROUTES -> BloomRoutesScreen(
                            cfg = cfg,
                            display = display,
                            isNight = isNight,
                            twoPane = useTwoPane,
                            reducedMotion = reducedMotion,
                            scrollState = routesScroll,
                            probesByUrl = routeProbesByUrl,
                            onProbesUpdated = { routeProbesByUrl = it },
                            previousServerNode = previousServerNode,
                            showManageRoutes = showManageRoutesOnRoutesTab,
                            onToggleManageRoutes = { showManageRoutesOnRoutesTab = it },
                            onInspectRoute = { node -> inspectedRouteNode = node },
                            onOpenScenePicker = { node -> scenePickerNode = node },
                            onTogglePinRoute = { id ->
                                performSubtleConfirmHaptic(view)
                                onTogglePinRoute(id)
                            },
                            onReturnToPreviousServer = { prev ->
                                performSubtleConfirmHaptic(view)
                                onReturnToPreviousServer(prev)
                            },
                            onRetryCurrentRoute = {
                                if (tapGuard.allow()) {
                                    performSubtleConfirmHaptic(view)
                                    onReconnectNow()
                                }
                            },
                            onOpenImport = { showImportDialog = true },
                            onOpenProtocol = {
                                openSettingsDestination(
                                    dest = HorizonSettingsDestination.PROTOCOL,
                                    expandAdvanced = false,
                                    returnTo = HorizonTab.ROUTES
                                )
                            },
                            advancedFleetContent = routesAdvancedContent
                        )

                        HorizonTab.ACTIVITY -> BloomActivityScreen(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            sessionHistory = sessionHistory,
                            timelineEvents = timelineEvents,
                            liveCarriers = liveCarriers,
                            diagState = diagState,
                            appVersion = "v$appVersionName ($appVersionCode)",
                            initialDirectionIsDownload = activityDirectionIsDownload,
                            scrollState = activityScroll,
                            onOpenConnectionDetails = { showConnectionDetailsSheet = true },
                            onOpenProtocol = {
                                openSettingsDestination(
                                    dest = HorizonSettingsDestination.PROTOCOL,
                                    expandAdvanced = false,
                                    returnTo = HorizonTab.ACTIVITY
                                )
                            },
                            onOpenRouting = {
                                openSettingsDestination(
                                    dest = HorizonSettingsDestination.APPS_ROUTING,
                                    expandAdvanced = false,
                                    returnTo = HorizonTab.ACTIVITY
                                )
                            },
                            onRunSpeedTest = onRunSpeedTest,
                            onCancelSpeedTest = onCancelSpeedTest,
                            onRunSecurityCheck = onRunSecurityCheck,
                            onRunBenchmark = onRunBenchmark,
                            onSelectTransport = onSelectTransport
                        )

                        HorizonTab.SETTINGS -> BloomSettingsScreen(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            updateState = updateState,
                            updateAvailableTag = updateAvailableTag,
                            appVersionName = appVersionName,
                            appVersionCode = appVersionCode,
                            isNight = isNight,
                            twoPane = useTwoPane,
                            reducedMotion = reducedMotion,
                            predictiveBackProgress = detailBackProgress,
                            selectedDetail = settingsDetail,
                            expandDetailAdvanced = settingsExpandAdvanced,
                            expandPerformanceSignal = settingsExpandPerformanceSignal,
                            searchQuery = settingsSearchQuery,
                            onSearchQueryChange = { settingsSearchQuery = it },
                            backParentLabel = settingsReturnTab?.label ?: "Settings",
                            listScrollState = settingsScroll,
                            detailScrollState = settingsDetailScroll,
                            onSelectDetail = { dest, expandAdv ->
                                guardDirtyNavigation {
                                    settingsReturnTab = null
                                    settingsExpandAdvanced = expandAdv
                                    settingsDetail = dest
                                }
                            },
                            onBackFromDetail = {
                                guardDirtyNavigation { exitSettingsDetail() }
                            },
                            onOpenQuickControls = { showQuickControlsSheet = true },
                            onOpenScenePicker = { node -> scenePickerNode = node },
                            onApplyPerformanceLive = onApplyPerformanceLive,
                            onApplyPerformanceReconnect = onApplyPerformanceReconnect,
                            onToggleGamingMode = onToggleGamingMode,
                            onRetrySync = onRetryServerSync,
                            onOpenImport = { showImportDialog = true },
                            onSaveKey = onSaveKey,
                            onUpdateAppearance = onUpdateAppearance,
                            onCheckUpdates = onCheckUpdates,
                            onStartUpdateDownload = onStartUpdateDownload,
                            onInstallVerifiedApk = onInstallVerifiedApk,
                            protocolContent = { expandAdv ->
                                protocolSettingsContent(
                                    expandAdv,
                                    {
                                        guardDirtyNavigation {
                                            settingsExpandAdvanced = false
                                            settingsDetail = HorizonSettingsDestination.DNS_ADBLOCK
                                        }
                                    },
                                    {
                                        guardDirtyNavigation { exitSettingsDetail() }
                                    }
                                )
                            },
                            appsRoutingContent = appsRoutingSettingsContent,
                            dnsContent = dnsSettingsContent,
                            encryptionContent = encryptionSettingsContent
                        )
                    }
                }

                // Bloom-styled sticky save bar when a settings draft differs from saved config
                val applyDisabledReason = if (activeTab == HorizonTab.SETTINGS &&
                    settingsDetail == HorizonSettingsDestination.APPS_ROUTING
                ) {
                    display.compatibility.applyDisabledReason
                } else null

                val isInlineActionProtocol = activeTab == HorizonTab.SETTINGS &&
                    settingsDetail == HorizonSettingsDestination.PROTOCOL

                AnimatedVisibility(
                    visible = hasDirtySettingsDraft && !isInlineActionProtocol && floatingSaveLabel != null && onApplyFloatingSave != null,
                    enter = fadeIn(tween(if (reducedMotion) 0 else 180)),
                    exit = fadeOut(tween(if (reducedMotion) 0 else 140)),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .imePadding()
                        .padding(horizontal = BloomSpacing.PaperHorizontalPadding, vertical = 12.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(20.dp))
                            .background(bc.tile)
                            .border(1.dp, bc.line, RoundedCornerShape(20.dp))
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = applyDisabledReason ?: "Unsaved changes",
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                            color = if (applyDisabledReason != null) bc.warningAccent else bc.fg,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(
                            onClick = onDiscardFloatingSave,
                            modifier = Modifier.heightIn(min = BloomSpacing.MinTouchTarget)
                        ) {
                            Text("Discard", fontSize = 13.5.sp, color = bc.sub)
                        }
                        Button(
                            onClick = {
                                if (!tapGuard.allow()) return@Button
                                performSubtleConfirmHaptic(view)
                                onApplyFloatingSave?.invoke()
                            },
                            enabled = applyDisabledReason == null,
                            modifier = Modifier.heightIn(min = BloomSpacing.MinTouchTarget),
                            shape = RoundedCornerShape(BloomSpacing.PrimaryActionRadius),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = bc.btn,
                                contentColor = bc.btnText
                            ),
                            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp)
                        ) {
                            Text(floatingSaveLabel ?: "Save", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                    }
                }
            }
        }

        if (useSideRail) {
            Row(modifier = Modifier.fillMaxSize()) {
                BloomNavigationRail(
                    selectedTab = activeTab,
                    hasUpdateDot = !updateAvailableTag.isNullOrBlank(),
                    onSelectTab = { target ->
                        guardDirtyNavigation {
                            if (target == HorizonTab.SETTINGS && activeTab == HorizonTab.SETTINGS) {
                                settingsDetail = null
                                settingsExpandAdvanced = false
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
                BloomBottomNavBar(
                    selectedTab = activeTab,
                    hasUpdateDot = !updateAvailableTag.isNullOrBlank(),
                    onSelectTab = { target ->
                        guardDirtyNavigation {
                            if (target == HorizonTab.SETTINGS && activeTab == HorizonTab.SETTINGS) {
                                settingsDetail = null
                                settingsExpandAdvanced = false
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

    // Quick Controls sheet — short single list matching HTML quick() with matching modal bar contrast
    if (showQuickControlsSheet) {
        val savedRoutes = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl, cfg.primaryNodeId, cfg.fallbackNodeId) {
            dedupeBloomSavedRoutes(cfg)
        }
        val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
        val activeNode = remember(savedRoutes, activeUrl, cfg.primaryNodeId) {
            findSavedNodeForRoute(savedRoutes, activeUrl, cfg.primaryNodeId) ?: savedRoutes.firstOrNull()
        }
        val activeCover = remember(activeNode, cfg.routeArtOverrides) {
            resolveBloomSceneCover(activeNode, cfg.routeArtOverrideMap(), hasProfile = activeNode != null)
        }
        val themeSummary = when {
            cfg.bloomScheduleTheme -> "6 pm–6 am"
            isNight -> "Night"
            else -> "Day"
        }

        BloomModalBottomSheet(onDismissRequest = { showQuickControlsSheet = false }) {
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
                        text = "Quick controls",
                        fontFamily = BloomFrauncesFontFamily,
                        fontSize = 26.sp,
                        color = bc.fg
                    )
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .background(bc.base)
                            .semantics { contentDescription = "Close quick controls" }
                            .clickable(role = Role.Button) { showQuickControlsSheet = false },
                        contentAlignment = Alignment.Center
                    ) {
                        HorizonIconClose(color = bc.fg, modifier = Modifier.size(18.dp))
                    }
                }

                BloomCardSurface {
                    BloomInlineLineRow(
                        title = "Protocol",
                        subtitle = "${humanTransportName(cfg.transport)} · ${display.policyCapability.policyShortLabel}",
                        leading = { HorizonIconTune(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = {
                            showQuickControlsSheet = false
                            openSettingsDestination(HorizonSettingsDestination.PROTOCOL, false, activeTab)
                        },
                        horizontalPadding = 16.dp
                    )
                    BloomHairline(Modifier.padding(horizontal = 16.dp))
                    BloomInlineLineRow(
                        title = "Performance",
                        subtitle = "${formatBloomLaneCount(cfg.carriers)} · Shadow probe ${if (cfg.shadowProbe) "on" else "off"} · H2 reuse ${if (cfg.h2CwndReuse) "on" else "off"}",
                        leading = { HorizonIconActivity(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = {
                            showQuickControlsSheet = false
                            guardDirtyNavigation {
                                settingsDetail = null
                                settingsExpandAdvanced = false
                                settingsReturnTab = null
                                settingsSearchQuery = ""
                                settingsExpandPerformanceSignal++
                                activeTab = HorizonTab.SETTINGS
                            }
                        },
                        horizontalPadding = 16.dp
                    )
                    BloomHairline(Modifier.padding(horizontal = 16.dp))
                    BloomInlineLineRow(
                        title = "Appearance",
                        subtitle = if (activeNode != null) {
                            "$themeSummary · ${activeCover.city.label} cover"
                        } else {
                            "$themeSummary · Interface & scenery"
                        },
                        leading = { BloomIconPalette(bc.btn, modifier = Modifier.size(20.dp)) },
                        trailing = if (activeNode != null) {
                            {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        text = "Scene",
                                        fontSize = 12.5.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = bc.btn,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(10.dp))
                                            .background(bc.base)
                                            .clickable(role = Role.Button) {
                                                showQuickControlsSheet = false
                                                scenePickerNode = activeNode
                                            }
                                            .padding(horizontal = 10.dp, vertical = 6.dp)
                                    )
                                    HorizonIconChevronRight(color = bc.sub, modifier = Modifier.size(16.dp))
                                }
                            }
                        } else null,
                        onClick = {
                            showQuickControlsSheet = false
                            openSettingsDestination(HorizonSettingsDestination.APPEARANCE, false, activeTab)
                        },
                        horizontalPadding = 16.dp
                    )
                    BloomHairline(Modifier.padding(horizontal = 16.dp))
                    BloomInlineLineRow(
                        title = "Connection details",
                        subtitle = if (display.phase == ConnectionPhase.CONNECTED) display.liveTransport.primaryWording else display.headline,
                        leading = { HorizonIconInfo(bc.btn, modifier = Modifier.size(20.dp)) },
                        onClick = {
                            showQuickControlsSheet = false
                            showConnectionDetailsSheet = true
                        },
                        horizontalPadding = 16.dp
                    )
                }
            }
        }
    }

    // Unified Connection Details Sheet (natively styled via Bloom-mapped LocalHorizonColors)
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
                openSettingsDestination(HorizonSettingsDestination.PROTOCOL, false, activeTab)
            },
            onOpenRoutes = { activeTab = HorizonTab.ROUTES },
            onOpenAppsRouting = {
                openSettingsDestination(HorizonSettingsDestination.APPS_ROUTING, false, activeTab)
            },
            onOpenActivity = { activeTab = HorizonTab.ACTIVITY }
        )
    }

    // Bloom Route Detail Sheet with scene illustration override picker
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
        val totalUsableCount = dedupeBloomSavedRoutes(cfg).size
        val routeKey = stableBloomRouteKey(routeNode)
        BloomRouteDetailSheet(
            targetNode = routeNode,
            isNight = isNight,
            isActiveRoute = isActive,
            isSessionActive = isSessionActive,
            isPinned = routeNode.id in pinnedIds,
            currentArtOverride = cfg.routeArtOverrideMap()[routeKey],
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
            onOpenScenePicker = {
                scenePickerNode = routeNode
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

    // Unified decorative Scene cover picker (live preview all 6 cities + Auto + Neutral, Cancel/Save, zero VPN action)
    val pickerNode = scenePickerNode
    if (pickerNode != null) {
        val pickerRouteKey = stableBloomRouteKey(pickerNode)
        BloomSceneCoverPickerSheet(
            targetNode = pickerNode,
            currentOverride = cfg.routeArtOverrideMap()[pickerRouteKey],
            isNight = isNight,
            reducedMotion = reducedMotion,
            onSaveOverride = { chosenKey ->
                performSubtleConfirmHaptic(view)
                onUpdateAppearance(cfg.withRouteArtOverride(pickerRouteKey, chosenKey))
            },
            onDismiss = { scenePickerNode = null }
        )
    }

    // Unsaved changes confirmation dialog
    if (showDiscardDialog) {
        AlertDialog(
            onDismissRequest = {
                showDiscardDialog = false
                pendingBackAction = null
            },
            containerColor = bc.tile,
            titleContentColor = bc.fg,
            textContentColor = bc.sub,
            title = { Text("Unsaved changes", fontFamily = BloomFrauncesFontFamily, fontSize = 22.sp) },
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
                        Text("Discard", color = bc.errorAccent, fontWeight = FontWeight.SemiBold)
                    }
                    if (onApplyFloatingSave != null) {
                        Button(
                            onClick = {
                                showDiscardDialog = false
                                onApplyFloatingSave.invoke()
                                pendingBackAction?.invoke()
                                pendingBackAction = null
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = bc.btn, contentColor = bc.btnText)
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
                    Text("Keep editing", color = bc.sub)
                }
            }
        )
    }

    // Import connection dialog with deliberate paste + redacted preview (never auto-reads clipboard)
    if (showImportDialog) {
        BloomImportConnectionDialog(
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

@Composable
private fun BloomBottomNavBar(
    selectedTab: HorizonTab,
    hasUpdateDot: Boolean,
    onSelectTab: (HorizonTab) -> Unit
) {
    val bc = LocalBloomColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(bc.paper)
    ) {
        BloomHairline()
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .heightIn(min = BloomSpacing.NavBarMinHeight)
                .padding(horizontal = 10.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            HorizonTab.entries.forEach { tab ->
                val isSelected = tab == selectedTab
                val fg = if (isSelected) bc.btn else bc.sub
                val stroke = if (isSelected) 2.2f else 1.8f
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = BloomSpacing.MinTouchTarget)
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
                        BloomTabIcon(
                            tab = tab,
                            color = fg,
                            strokeWidth = stroke,
                            modifier = Modifier.size(21.dp)
                        )
                        if (tab == HorizonTab.SETTINGS && hasUpdateDot) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(bc.btn)
                            )
                        }
                    }
                    Text(
                        text = tab.label,
                        fontSize = 12.sp,
                        lineHeight = 15.sp,
                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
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
private fun BloomNavigationRail(
    selectedTab: HorizonTab,
    hasUpdateDot: Boolean,
    onSelectTab: (HorizonTab) -> Unit
) {
    val bc = LocalBloomColors.current
    NavigationRail(
        containerColor = bc.paper,
        contentColor = bc.sub,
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
                        BloomTabIcon(
                            tab = tab,
                            color = if (isSelected) bc.btn else bc.sub,
                            strokeWidth = if (isSelected) 2.2f else 1.8f,
                            modifier = Modifier.size(21.dp)
                        )
                        if (tab == HorizonTab.SETTINGS && hasUpdateDot) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(bc.btn)
                            )
                        }
                    }
                },
                label = {
                    Text(
                        text = tab.label,
                        fontSize = 12.sp,
                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium
                    )
                },
                alwaysShowLabel = true,
                colors = NavigationRailItemDefaults.colors(
                    selectedIconColor = bc.btn,
                    selectedTextColor = bc.btn,
                    indicatorColor = Color.Transparent,
                    unselectedIconColor = bc.sub,
                    unselectedTextColor = bc.sub
                )
            )
        }
    }
}

@Composable
private fun BloomTabIcon(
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

@Composable
private fun BloomImportConnectionDialog(
    onDismiss: () -> Unit,
    onConfirmImport: (String) -> Unit,
    onManualSetup: () -> Unit
) {
    val bc = LocalBloomColors.current
    val context = LocalContext.current
    var rawUri by remember { mutableStateOf("") }
    val preview = remember(rawUri) { parseRedactedImportPreview(rawUri) }
    val errorMsg = if (rawUri.isNotBlank() && preview == null) "Enter a valid aether:// connection link." else null

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = bc.tile,
        titleContentColor = bc.fg,
        textContentColor = bc.sub,
        title = { Text("Import connection", fontFamily = BloomFrauncesFontFamily, fontSize = 23.sp) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Paste an aether:// link to inspect a redacted summary before saving. Clipboard is never read automatically.",
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = bc.sub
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
                        Text("Paste", color = bc.btn, fontWeight = FontWeight.SemiBold)
                    }
                    TextButton(onClick = onManualSetup) {
                        Text("Set up manually", color = bc.sub)
                    }
                }
                if (preview != null) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(bc.base)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text("Redacted review", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = bc.connectedDot)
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
                colors = ButtonDefaults.buttonColors(containerColor = bc.btn, contentColor = bc.btnText)
            ) {
                Text("Save profile", fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = bc.sub)
            }
        }
    )
}
