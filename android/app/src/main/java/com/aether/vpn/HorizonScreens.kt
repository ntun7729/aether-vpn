package com.aether.vpn

import aethermobile.Aethermobile
import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.Canvas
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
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
    DNS_ADBLOCK("DNS & ad blocking", "Connection"),
    ENCRYPTION("Encryption & privacy", "Connection"),
    ACCESS_KEYS("Access keys", "App"),
    APPEARANCE("Appearance", "App"),
    UPDATES("Updates", "App")
}

@Composable
fun AetherHorizonScaffold(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    liveCarriers: List<HomeCarrierPulse>,
    diagState: DiagSessionState,
    updateState: UpdateUiState,
    appVersionName: String,
    appVersionCode: Long,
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
    protocolSettingsContent: @Composable () -> Unit,
    appsRoutingSettingsContent: @Composable () -> Unit,
    dnsSettingsContent: @Composable () -> Unit,
    encryptionSettingsContent: @Composable () -> Unit
) {
    val hc = LocalHorizonColors.current
    var activeTab by remember { mutableStateOf(HorizonTab.HOME) }
    var settingsDetail by remember { mutableStateOf<HorizonSettingsDestination?>(null) }
    var showImportDialog by remember { mutableStateOf(false) }
    var showWhyDialog by remember { mutableStateOf(false) }
    var showDiscardDialog by remember { mutableStateOf(false) }
    var pendingBackAction by remember { mutableStateOf<(() -> Unit)?>(null) }
    var pendingSwitchNode by remember { mutableStateOf<ServerNode?>(null) }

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

    // Back dismisses open dialogs first, then navigates Settings detail -> hub -> Home
    BackHandler(
        enabled = showImportDialog || showWhyDialog || pendingSwitchNode != null ||
            (activeTab == HorizonTab.SETTINGS && settingsDetail != null) ||
            activeTab != HorizonTab.HOME
    ) {
        when {
            showImportDialog -> showImportDialog = false
            showWhyDialog -> showWhyDialog = false
            pendingSwitchNode != null -> pendingSwitchNode = null
            activeTab == HorizonTab.SETTINGS && settingsDetail != null -> guardDirtyNavigation {
                settingsDetail = null
            }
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

        val mainContent: @Composable (Modifier) -> Unit = { contentMod ->
            Column(modifier = contentMod) {
                HorizonTopBar(
                    updateTag = updateAvailableTag,
                    onTapUpdate = onOpenUpdateDialog
                )

                Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    when (activeTab) {
                        HorizonTab.HOME -> HorizonHomeScreen(
                            display = display,
                            isShortScreen = isShortScreen,
                            reducedMotion = cfg.reducedMotion,
                            scrollState = homeScroll,
                            onPrimaryAction = {
                                if (display.phase == ConnectionPhase.NO_PROFILE) {
                                    showImportDialog = true
                                } else {
                                    onPrimaryAction()
                                }
                            },
                            onChooseServer = { activeTab = HorizonTab.ROUTES },
                            onOpenRoutes = { activeTab = HorizonTab.ROUTES },
                            onOpenActivity = { activeTab = HorizonTab.ACTIVITY },
                            onOpenTrafficScope = {
                                activeTab = HorizonTab.SETTINGS
                                settingsDetail = HorizonSettingsDestination.APPS_ROUTING
                            },
                            onReconnectNow = onReconnectNow,
                            onDismissPendingReconnect = onDismissPendingReconnect,
                            onRetrySync = onRetryServerSync
                        )

                        HorizonTab.ROUTES -> HorizonRoutesScreen(
                            cfg = cfg,
                            display = display,
                            twoPane = useTwoPane,
                            scrollState = routesScroll,
                            previousServerNode = previousServerNode,
                            onRequestSwitchServer = { targetNode ->
                                val activeUrl = cfg.primaryUrl.trim()
                                if (targetNode.url.trim().equals(activeUrl, ignoreCase = true)) {
                                    // Already selected
                                } else if (display.phase in setOf(
                                        ConnectionPhase.CONNECTED,
                                        ConnectionPhase.CONNECTING,
                                        ConnectionPhase.RECONNECTING
                                    )
                                ) {
                                    pendingSwitchNode = targetNode
                                } else {
                                    onSwitchServerConfirmed(targetNode)
                                }
                            },
                            onReturnToPreviousServer = onReturnToPreviousServer,
                            onOpenImport = { showImportDialog = true },
                            onToggleGamingMode = onToggleGamingMode,
                            onOpenProtocol = {
                                activeTab = HorizonTab.SETTINGS
                                settingsDetail = HorizonSettingsDestination.PROTOCOL
                            },
                            advancedFleetContent = routesAdvancedContent
                        )

                        HorizonTab.ACTIVITY -> HorizonActivityScreen(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            liveCarriers = liveCarriers,
                            diagState = diagState,
                            scrollState = activityScroll,
                            onOpenWhyConnection = { showWhyDialog = true },
                            onOpenRouting = {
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
                            appVersionName = appVersionName,
                            appVersionCode = appVersionCode,
                            twoPane = useTwoPane,
                            selectedDetail = settingsDetail,
                            listScrollState = settingsScroll,
                            detailScrollState = settingsDetailScroll,
                            onSelectDetail = { dest ->
                                guardDirtyNavigation { settingsDetail = dest }
                            },
                            onBackFromDetail = {
                                guardDirtyNavigation { settingsDetail = null }
                            },
                            onRetrySync = onRetryServerSync,
                            onOpenImport = { showImportDialog = true },
                            onSaveKey = onSaveKey,
                            onUpdateAppearance = onUpdateAppearance,
                            onCheckUpdates = onCheckUpdates,
                            onStartUpdateDownload = onStartUpdateDownload,
                            onInstallVerifiedApk = onInstallVerifiedApk,
                            protocolContent = protocolSettingsContent,
                            appsRoutingContent = appsRoutingSettingsContent,
                            dnsContent = dnsSettingsContent,
                            encryptionContent = encryptionSettingsContent
                        )
                    }

                    // Bottom Apply bar shown ONLY while a settings screen has unsaved dirty edits
                    val applyDisabledReason = if (activeTab == HorizonTab.SETTINGS &&
                        settingsDetail == HorizonSettingsDestination.APPS_ROUTING
                    ) {
                        display.compatibility.applyDisabledReason
                    } else null

                    androidx.compose.animation.AnimatedVisibility(
                        visible = hasDirtySettingsDraft && floatingSaveLabel != null && onApplyFloatingSave != null,
                        enter = fadeIn(tween(150)),
                        exit = fadeOut(tween(120)),
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .padding(horizontal = HorizonSpacing.OuterMargin, vertical = 12.dp)
                    ) {
                        HorizonDirtyApplyBar(
                            label = floatingSaveLabel ?: "Apply",
                            disabledReason = applyDisabledReason,
                            onApply = { onApplyFloatingSave?.invoke() }
                        )
                    }
                }
            }
        }

        if (useSideRail) {
            Row(modifier = Modifier.fillMaxSize()) {
                HorizonNavigationRail(
                    selectedTab = activeTab,
                    onSelectTab = { target ->
                        guardDirtyNavigation {
                            if (target == HorizonTab.SETTINGS && activeTab == HorizonTab.SETTINGS) {
                                settingsDetail = null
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
                    onSelectTab = { target ->
                        guardDirtyNavigation {
                            if (target == HorizonTab.SETTINGS && activeTab == HorizonTab.SETTINGS) {
                                settingsDetail = null
                            }
                            activeTab = target
                        }
                    }
                )
            }
        }
    }

    // Route switch confirmation modal while connected
    val switchTarget = pendingSwitchNode
    if (switchTarget != null) {
        AlertDialog(
            onDismissRequest = { pendingSwitchNode = null },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = {
                Text(
                    text = "Switch to ${switchTarget.name}?",
                    fontWeight = FontWeight.SemiBold
                )
            },
            text = {
                Text(
                    text = "The tunnel will reconnect. Calls and downloads may pause."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingSwitchNode = null
                        onSwitchServerConfirmed(switchTarget)
                        activeTab = HorizonTab.HOME
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.connectedAccent,
                        contentColor = hc.connectedOnAccent
                    )
                ) {
                    Text("Switch and reconnect", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingSwitchNode = null }) {
                    Text("Keep current", color = hc.textSecondary)
                }
            }
        )
    }

    // Unsaved changes guard modal
    if (showDiscardDialog) {
        AlertDialog(
            onDismissRequest = {
                showDiscardDialog = false
                pendingBackAction = null
            },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Discard unsaved changes?", fontWeight = FontWeight.SemiBold) },
            text = { Text("Your edits on this screen have not been applied yet.") },
            confirmButton = {
                Button(
                    onClick = {
                        showDiscardDialog = false
                        onDiscardFloatingSave()
                        pendingBackAction?.invoke()
                        pendingBackAction = null
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = hc.errorAccent,
                        contentColor = hc.errorOnAccent
                    )
                ) {
                    Text("Discard", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showDiscardDialog = false
                        pendingBackAction = null
                    }
                ) {
                    Text("Keep editing", color = hc.textPrimary)
                }
            }
        )
    }

    // Import connection dialog with redacted preview (never reads clipboard automatically on launch!)
    if (showImportDialog) {
        HorizonImportConnectionDialog(
            onDismiss = { showImportDialog = false },
            onConfirmImport = { uri ->
                showImportDialog = false
                onImportUriConfirmed(uri)
            },
            onManualSetup = {
                showImportDialog = false
                activeTab = HorizonTab.ROUTES
            }
        )
    }

    // "Why this connection?" plain-language sheet
    if (showWhyDialog) {
        AlertDialog(
            onDismissRequest = { showWhyDialog = false },
            containerColor = hc.surface,
            titleContentColor = hc.textPrimary,
            textContentColor = hc.textSecondary,
            title = { Text("Why this connection?", fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = display.compatibility.whyThisConnectionSummary,
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        color = hc.textPrimary
                    )
                    HorizontalDivider(color = hc.border)
                    HorizonKeyValueRow("Selected", display.compatibility.selectedRow)
                    HorizonKeyValueRow("Active now", display.compatibility.activeNowRow)
                    HorizonKeyValueRow(
                        "Native app datagrams",
                        if (telemetry.nativeDatagramsActive) "Active" else "Unavailable"
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { showWhyDialog = false }) {
                    Text("Close", color = hc.navAccent, fontWeight = FontWeight.SemiBold)
                }
            }
        )
    }
}

@Composable
private fun HorizonTopBar(
    updateTag: String?,
    onTapUpdate: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .heightIn(min = HorizonSpacing.AppBarHeight)
            .padding(horizontal = HorizonSpacing.OuterMargin),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            HorizonBrandMark(color = hc.navAccent, modifier = Modifier.size(22.dp))
            Text(
                text = "Aether",
                fontSize = 21.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.6).sp,
                color = hc.textPrimary
            )
        }
        if (!updateTag.isNullOrBlank()) {
            Box(
                modifier = Modifier
                    .heightIn(min = HorizonSpacing.MinTouchTarget)
                    .clickable(role = Role.Button, onClick = onTapUpdate)
                    .padding(vertical = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(hc.workingAccent.copy(alpha = 0.16f))
                        .border(1.dp, hc.workingAccent.copy(alpha = 0.55f), RoundedCornerShape(999.dp))
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = "Update $updateTag",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = hc.workingAccent
                    )
                }
            }
        }
    }
}

@Composable
private fun HorizonBottomNavBar(
    selectedTab: HorizonTab,
    onSelectTab: (HorizonTab) -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(hc.navBackground)
            .border(width = 1.dp, color = hc.border)
            .navigationBarsPadding()
            .heightIn(min = HorizonSpacing.NavBarMinHeight)
            .padding(horizontal = 8.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceEvenly,
        verticalAlignment = Alignment.CenterVertically
    ) {
        HorizonTab.entries.forEach { tab ->
            val isSelected = tab == selectedTab
            val fg = if (isSelected) hc.navAccent else hc.textSecondary
            Column(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = HorizonSpacing.MinTouchTarget)
                    .clip(RoundedCornerShape(14.dp))
                    .semantics {
                        selected = isSelected
                        role = Role.Tab
                    }
                    .clickable { onSelectTab(tab) }
                    .padding(vertical = 4.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(width = 54.dp, height = 32.dp)
                        .clip(RoundedCornerShape(22.dp))
                        .background(if (isSelected) hc.navPill else Color.Transparent),
                    contentAlignment = Alignment.Center
                ) {
                    HorizonTabIcon(tab = tab, color = fg, modifier = Modifier.size(21.dp))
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

@Composable
private fun HorizonNavigationRail(
    selectedTab: HorizonTab,
    onSelectTab: (HorizonTab) -> Unit
) {
    val hc = LocalHorizonColors.current
    NavigationRail(
        containerColor = hc.navBackground,
        contentColor = hc.textSecondary,
        modifier = Modifier.statusBarsPadding().navigationBarsPadding()
    ) {
        Spacer(Modifier.height(16.dp))
        HorizonTab.entries.forEach { tab ->
            val isSelected = tab == selectedTab
            NavigationRailItem(
                selected = isSelected,
                onClick = { onSelectTab(tab) },
                icon = {
                    HorizonTabIcon(
                        tab = tab,
                        color = if (isSelected) hc.navAccent else hc.textSecondary,
                        modifier = Modifier.size(21.dp)
                    )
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
                    indicatorColor = hc.navPill,
                    unselectedIconColor = hc.textSecondary,
                    unselectedTextColor = hc.textSecondary
                )
            )
        }
    }
}

@Composable
private fun HorizonTabIcon(tab: HorizonTab, color: Color, modifier: Modifier = Modifier) {
    when (tab) {
        HorizonTab.HOME -> HorizonIconHome(color, modifier)
        HorizonTab.ROUTES -> HorizonIconRoutes(color, modifier)
        HorizonTab.ACTIVITY -> HorizonIconActivity(color, modifier)
        HorizonTab.SETTINGS -> HorizonIconSettings(color, modifier)
    }
}

// ---------------------------------------------------------------------------
// 1. HOME SCREEN
// ---------------------------------------------------------------------------

@Composable
private fun HorizonHomeScreen(
    display: AetherDisplayState,
    isShortScreen: Boolean,
    reducedMotion: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    onPrimaryAction: () -> Unit,
    onChooseServer: () -> Unit,
    onOpenRoutes: () -> Unit,
    onOpenActivity: () -> Unit,
    onOpenTrafficScope: () -> Unit,
    onReconnectNow: () -> Unit,
    onDismissPendingReconnect: () -> Unit,
    onRetrySync: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val (stateAccent, stateOnAccent) = hc.accentFor(display.phase)
    val heroHeight = if (isShortScreen) 232.dp else 284.dp
    val actionTopSpacer by animateDpAsState(
        targetValue = if (display.phase == ConnectionPhase.CONNECTED) {
            if (isShortScreen) 48.dp else 72.dp
        } else {
            if (isShortScreen) 44.dp else 66.dp
        },
        animationSpec = tween(durationMillis = if (reducedMotion) 0 else 220),
        label = "ctaSettle"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(bottom = 24.dp)
    ) {
        // Full-bleed Horizon Header + Status + Primary CTA
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = heroHeight),
            contentAlignment = Alignment.TopCenter
        ) {
            HorizonLandscapeCanvas(
                tintColor = stateAccent,
                isDark = hc.isDark,
                reducedMotion = reducedMotion,
                modifier = Modifier.matchParentSize()
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = HorizonSpacing.OuterMargin)
                    .padding(top = if (isShortScreen) 10.dp else 20.dp, bottom = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    text = display.eyebrow.uppercase(Locale.US),
                    fontSize = 11.sp,
                    letterSpacing = 1.6.sp,
                    fontWeight = FontWeight.Bold,
                    color = stateAccent
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = display.headline,
                    fontSize = 36.sp,
                    lineHeight = 42.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-1.1).sp,
                    color = hc.textPrimary,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.semantics {
                        liveRegion = LiveRegionMode.Polite
                    }
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = display.subtitle,
                    fontSize = 16.sp,
                    lineHeight = 22.sp,
                    color = hc.textSecondary,
                    textAlign = TextAlign.Center,
                    style = TextStyle(fontFeatureSettings = "tnum")
                )

                Spacer(Modifier.height(actionTopSpacer))

                BoxWithConstraints(
                    modifier = Modifier.fillMaxWidth(),
                    contentAlignment = Alignment.Center
                ) {
                    val targetWidth = maxOf(maxWidth * 0.65f, 200.dp).coerceAtMost(maxWidth)
                    Button(
                        onClick = onPrimaryAction,
                        enabled = display.primaryActionEnabled,
                        modifier = Modifier
                            .width(targetWidth)
                            .heightIn(min = HorizonSpacing.PrimaryActionHeight),
                        shape = RoundedCornerShape(HorizonSpacing.PillRadius),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = stateAccent,
                            contentColor = stateOnAccent,
                            disabledContainerColor = stateAccent.copy(alpha = 0.55f),
                            disabledContentColor = stateOnAccent.copy(alpha = 0.75f)
                        ),
                        contentPadding = PaddingValues(horizontal = 24.dp, vertical = 14.dp)
                    ) {
                        HorizonIconPower(
                            color = stateOnAccent,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = display.primaryActionLabel,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                if (!display.secondaryActionLabel.isNullOrBlank()) {
                    Spacer(Modifier.height(8.dp))
                    TextButton(
                        onClick = onChooseServer,
                        modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget)
                    ) {
                        Text(
                            text = display.secondaryActionLabel,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = hc.textPrimary
                        )
                    }
                }
            }
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = HorizonSpacing.OuterMargin),
            verticalArrangement = Arrangement.spacedBy(HorizonSpacing.RelatedGap)
        ) {
            // Pending config changes banner ("Changes saved · Reconnect now" + "Later")
            if (display.hasPendingConfigChanges) {
                HorizonBannerCard(
                    title = "Changes saved",
                    body = display.pendingChangesDetail,
                    accent = hc.workingAccent,
                    primaryLabel = "Reconnect now",
                    onPrimary = onReconnectNow,
                    secondaryLabel = "Later",
                    onSecondary = onDismissPendingReconnect
                )
            }

            // Server sync failure banner ("Saved on this phone. Server sync failed." + "Retry sync")
            if (display.serverSyncFailed) {
                HorizonBannerCard(
                    title = "Saved on this phone. Server sync failed.",
                    body = "Retry syncing your preferences to the server without reconnecting twice.",
                    accent = hc.workingAccent,
                    primaryLabel = "Retry sync",
                    onPrimary = onRetrySync
                )
            }

            // Route Summary Row (>= 76 dp)
            HorizonNavRowCard(
                title = display.routeAlias,
                subtitle = display.routeSubtitle,
                trailingText = display.routeRttText,
                accentColor = stateAccent,
                minHeight = HorizonSpacing.RouteRowMinHeight,
                leadingIcon = { tint -> HorizonIconGlobe(tint, Modifier.size(21.dp)) },
                onClick = onOpenRoutes
            )

            // Live Transfer Card (60s real history graph, never invented)
            HorizonLiveTransferCard(
                display = display,
                compactGraph = isShortScreen,
                onClick = onOpenActivity
            )

            // Traffic Scope Summary Row
            HorizonNavRowCard(
                title = "Traffic routing",
                subtitle = display.trafficScopeSummary,
                trailingText = if (display.hasPendingConfigChanges) "Pending" else "",
                accentColor = if (display.hasPendingConfigChanges) hc.workingAccent else stateAccent,
                minHeight = 72.dp,
                leadingIcon = { tint -> HorizonIconRoutes(tint, Modifier.size(21.dp)) },
                onClick = onOpenTrafficScope
            )
        }
    }
}

@Composable
private fun HorizonBannerCard(
    title: String,
    body: String,
    accent: Color,
    primaryLabel: String,
    onPrimary: () -> Unit,
    secondaryLabel: String? = null,
    onSecondary: (() -> Unit)? = null
) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .border(1.dp, accent.copy(alpha = 0.45f), RoundedCornerShape(HorizonSpacing.CardRadius))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = title,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            color = hc.textPrimary
        )
        if (body.isNotBlank()) {
            Text(
                text = body,
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = hc.textSecondary
            )
        }
        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Button(
                onClick = onPrimary,
                modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = accent,
                    contentColor = if (hc.isDark) Color(0xFF1A1405) else Color.White
                )
            ) {
                Text(primaryLabel, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            }
            if (secondaryLabel != null && onSecondary != null) {
                TextButton(
                    onClick = onSecondary,
                    modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget)
                ) {
                    Text(secondaryLabel, fontSize = 14.sp, color = hc.textSecondary)
                }
            }
        }
    }
}

@Composable
private fun HorizonNavRowCard(
    title: String,
    subtitle: String,
    trailingText: String,
    accentColor: Color,
    minHeight: androidx.compose.ui.unit.Dp,
    leadingIcon: @Composable (Color) -> Unit,
    onClick: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = minHeight)
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .border(1.dp, hc.border.copy(alpha = 0.65f), RoundedCornerShape(HorizonSpacing.CardRadius))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(43.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(hc.iconTileBg),
            contentAlignment = Alignment.Center
        ) {
            leadingIcon(accentColor)
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                fontSize = 16.sp,
                lineHeight = 22.sp,
                fontWeight = FontWeight.Medium,
                color = hc.textPrimary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitle,
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = hc.textSecondary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            if (trailingText.isNotBlank()) {
                Text(
                    text = trailingText,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = accentColor,
                    style = TextStyle(fontFeatureSettings = "tnum")
                )
            }
            HorizonIconChevronRight(color = hc.textSecondary, modifier = Modifier.size(18.dp))
        }
    }
}

@Composable
fun HorizonLiveTransferCard(
    display: AetherDisplayState,
    compactGraph: Boolean = false,
    onClick: (() -> Unit)? = null
) {
    val hc = LocalHorizonColors.current
    val fontScale = LocalDensity.current.fontScale
    val stackMetrics = fontScale >= 1.45f
    val connected = display.phase == ConnectionPhase.CONNECTED
    val dlColor = hc.connectedAccent
    val ulColor = hc.uploadSeries

    val cardModifier = Modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
        .background(hc.surface)
        .border(1.dp, hc.border.copy(alpha = 0.65f), RoundedCornerShape(HorizonSpacing.CardRadius))
        .let { if (onClick != null) it.clickable(role = Role.Button, onClick = onClick) else it }
        .padding(horizontal = 18.dp, vertical = 16.dp)

    Column(
        modifier = cardModifier,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (stackMetrics) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                HorizonRateColumn("↓ Download", display.downRateText, dlColor)
                HorizonRateColumn("↑ Upload", display.upRateText, ulColor)
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Box(modifier = Modifier.weight(1f)) {
                    HorizonRateColumn("↓ Download", display.downRateText, dlColor)
                }
                Box(modifier = Modifier.weight(1f)) {
                    HorizonRateColumn("↑ Upload", display.upRateText, ulColor)
                }
            }
        }

        if (connected && display.historySamples >= 2) {
            HorizonThroughputSparkline(
                downSamples = display.downHistory60,
                upSamples = display.upHistory60,
                downColor = dlColor,
                upColor = ulColor,
                gridColor = hc.border,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(if (compactGraph) 38.dp else 58.dp)
            )
        } else {
            Text(
                text = if (connected) "Collecting live transfer samples…" else "Rates appear after connection.",
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = hc.textSecondary
            )
        }
    }
}

@Composable
private fun HorizonRateColumn(label: String, rateText: String, valueColor: Color) {
    val hc = LocalHorizonColors.current
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            fontSize = 13.sp,
            lineHeight = 18.sp,
            color = hc.textSecondary
        )
        Row(
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Text(
                text = rateText,
                fontSize = 24.sp,
                lineHeight = 30.sp,
                fontWeight = FontWeight.SemiBold,
                color = valueColor,
                style = TextStyle(fontFeatureSettings = "tnum")
            )
            Text(
                text = "Mbps",
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = hc.textSecondary,
                modifier = Modifier.padding(bottom = 3.dp)
            )
        }
    }
}

@Composable
private fun HorizonThroughputSparkline(
    downSamples: List<Float>,
    upSamples: List<Float>,
    downColor: Color,
    upColor: Color,
    gridColor: Color,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val w = size.width
        val h = size.height
        if (w <= 1f || h <= 1f) return@Canvas

        // Quiet horizontal guides
        val guideStroke = 1.dp.toPx()
        for (frac in listOf(0.2f, 0.53f, 0.86f)) {
            val y = h * frac
            drawLine(gridColor.copy(alpha = 0.65f), Offset(0f, y), Offset(w, y), strokeWidth = guideStroke)
        }

        val count = minOf(downSamples.size, upSamples.size)
        if (count < 2) return@Canvas

        val maxVal = maxOf(
            downSamples.takeLast(count).maxOrNull() ?: 0f,
            upSamples.takeLast(count).maxOrNull() ?: 0f,
            1f
        ) * 1.15f

        fun buildLinePath(series: List<Float>): Path {
            val slice = series.takeLast(count)
            val p = Path()
            val stepX = w / (count - 1).coerceAtLeast(1)
            val topPad = h * 0.12f
            val usableH = h * 0.76f
            slice.forEachIndexed { idx, v ->
                val x = idx * stepX
                val clamped = (v / maxVal).coerceIn(0f, 1f)
                val y = topPad + usableH * (1f - clamped)
                if (idx == 0) p.moveTo(x, y) else p.lineTo(x, y)
            }
            return p
        }

        drawPath(
            path = buildLinePath(downSamples),
            color = downColor,
            style = Stroke(width = 2.2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
        drawPath(
            path = buildLinePath(upSamples),
            color = upColor,
            style = Stroke(
                width = 1.9.dp.toPx(),
                cap = StrokeCap.Round,
                join = StrokeJoin.Round,
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 6f))
            )
        )
    }
}

// ---------------------------------------------------------------------------
// 2. PROMOTED ROUTES TAB
// ---------------------------------------------------------------------------

private data class MeasuredNodeRtt(val rttMs: Long, val sampledAtMs: Long)

private fun formatSampleAge(sampledAtMs: Long, nowMs: Long): String {
    val diffSec = ((nowMs - sampledAtMs) / 1000L).coerceAtLeast(0L)
    return when {
        diffSec < 15L -> "just now"
        diffSec < 60L -> "${diffSec}s ago"
        diffSec < 3600L -> "${diffSec / 60}m ago"
        else -> "${diffSec / 3600}h ago"
    }
}

@Composable
private fun HorizonRoutesScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    twoPane: Boolean,
    scrollState: androidx.compose.foundation.ScrollState,
    previousServerNode: ServerNode?,
    onRequestSwitchServer: (ServerNode) -> Unit,
    onReturnToPreviousServer: (ServerNode) -> Unit,
    onOpenImport: () -> Unit,
    onToggleGamingMode: () -> Unit,
    onOpenProtocol: () -> Unit,
    advancedFleetContent: @Composable () -> Unit
) {
    val hc = LocalHorizonColors.current
    val scope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var showAdvancedFleet by remember { mutableStateOf(false) }
    var racingJob by remember { mutableStateOf<Job?>(null) }
    var racing by remember { mutableStateOf(false) }
    var rttByUrl by remember { mutableStateOf<Map<String, MeasuredNodeRtt>>(emptyMap()) }
    var lastTestTimestampMs by remember { mutableLongStateOf(0L) }

    val activeUrl = cfg.primaryUrl.trim()
    val allNodes = remember(cfg.savedNodes, cfg.primaryUrl, cfg.fallbackUrl) {
        val list = cfg.savedNodes.toMutableList()
        fun ensure(u: String, fallbackName: String) {
            val clean = u.trim()
            if (clean.isNotBlank() && list.none { it.url.trim().equals(clean, ignoreCase = true) }) {
                list.add(ServerNode(id = "auto_${clean.hashCode()}", name = fallbackName, url = clean))
            }
        }
        ensure(cfg.primaryUrl, resolveSavedRouteAlias(cfg))
        if (cfg.fallbackUrl.isNotBlank()) ensure(cfg.fallbackUrl, "Fallback server")
        list
    }

    // Current server first, followed by saved servers filtered by alias
    val orderedNodes = remember(allNodes, activeUrl, searchQuery) {
        val q = searchQuery.trim().lowercase(Locale.US)
        allNodes
            .filter { q.isEmpty() || it.name.lowercase(Locale.US).contains(q) }
            .sortedByDescending { it.url.trim().equals(activeUrl, ignoreCase = true) }
    }

    fun startManualProbe() {
        if (racing) {
            racingJob?.cancel()
            racingJob = null
            racing = false
            return
        }
        if (allNodes.isEmpty()) return
        racing = true
        racingJob = scope.launch {
            val results = withContext(Dispatchers.IO) {
                val req = JSONArray()
                allNodes.forEach { n ->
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
                val out = mutableMapOf<String, MeasuredNodeRtt>()
                try {
                    val arr = JSONArray(raw)
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val idx = o.optInt("index", i)
                        val ms = o.optLong("rtt_ms", -1L)
                        if (o.optBoolean("ok", false) && ms >= 0L && idx in allNodes.indices) {
                            out[allNodes[idx].url.trim()] = MeasuredNodeRtt(ms, now)
                        }
                    }
                } catch (_: Throwable) {}
                out to now
            }
            // Manual test NEVER auto-switches servers!
            rttByUrl = rttByUrl + results.first
            lastTestTimestampMs = results.second
            racing = false
            racingJob = null
        }
    }

    val listColumn: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod,
            verticalArrangement = Arrangement.spacedBy(HorizonSpacing.RelatedGap)
        ) {
            Text(
                text = "Routes",
                fontSize = 28.sp,
                lineHeight = 34.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.textPrimary
            )
            Text(
                text = "Choose a saved server. Times are sample round trips.",
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = hc.textSecondary
            )

            // Recovery card if a route switch failed OR connected via fallback instead of target
            if (previousServerNode != null &&
                (display.phase == ConnectionPhase.FAILED || display.usingFallbackLabel != null)
            ) {
                HorizonBannerCard(
                    title = display.usingFallbackLabel ?: "Couldn't reach ${display.routeAlias}",
                    body = if (display.usingFallbackLabel != null) {
                        "The requested server was unavailable, so Aether connected via fallback. Restore your previous server pair anytime."
                    } else {
                        display.sanitizedError ?: "The previous route is still available."
                    },
                    accent = if (display.usingFallbackLabel != null) hc.workingAccent else hc.errorAccent,
                    primaryLabel = "Return to ${previousServerNode.name}",
                    onPrimary = { onReturnToPreviousServer(previousServerNode) }
                )
            }

            // Alias search field
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Search saved servers by alias", color = hc.textMuted) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = hc.navAccent,
                    unfocusedBorderColor = hc.border,
                    focusedTextColor = hc.textPrimary,
                    unfocusedTextColor = hc.textPrimary,
                    focusedContainerColor = hc.surface,
                    unfocusedContainerColor = hc.surface
                )
            )

            // Explicit visible actions (Import + cancelable Race Fastest)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onOpenImport,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Text("Import link", color = hc.textPrimary, fontWeight = FontWeight.Medium)
                }
                Button(
                    onClick = { startManualProbe() },
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (racing) hc.workingAccent else hc.surfaceElevated,
                        contentColor = if (racing) hc.workingOnAccent else hc.textPrimary
                    )
                ) {
                    Text(
                        text = if (racing) "Cancel test" else "Test latency",
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }

            HorizonSectionHeader("Saved servers")
            if (orderedNodes.isEmpty()) {
                HorizonPanel {
                    Text(
                        text = "No saved servers match your filter. Add a server or import an aether:// link.",
                        fontSize = 14.sp,
                        color = hc.textSecondary
                    )
                }
            } else {
                HorizonGroupedPanel {
                    val nowMs = System.currentTimeMillis()
                    orderedNodes.forEachIndexed { idx, node ->
                        val isCurrent = node.url.trim().equals(activeUrl, ignoreCase = true)
                        val sample = rttByUrl[node.url.trim()]
                        val rttDesc = if (sample != null) {
                            "${sample.rttMs} ms · ${formatSampleAge(sample.sampledAtMs, nowMs)}"
                        } else {
                            "Untested"
                        }
                        val sub = buildString {
                            if (isCurrent) append("Current · ")
                            append(rttDesc)
                            if (node.transport.isNotBlank()) {
                                append(" · ")
                                append(humanTransportName(node.transport))
                            }
                        }
                        HorizonGroupItemRow(
                            title = node.name,
                            subtitle = sub,
                            trailing = {
                                if (isCurrent) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                                    ) {
                                        HorizonIconCheck(hc.connectedAccent, Modifier.size(18.dp))
                                        Text(
                                            text = "Active",
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = hc.connectedAccent
                                        )
                                    }
                                } else {
                                    Text(
                                        text = "Switch",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = hc.navAccent
                                    )
                                }
                            },
                            onClick = { onRequestSwitchServer(node) }
                        )
                        if (idx < orderedNodes.lastIndex) {
                            HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                        }
                    }
                }
            }

            if (lastTestTimestampMs > 0L) {
                Text(
                    text = "Manual test never switches servers automatically. Tap any server above to switch.",
                    fontSize = 12.sp,
                    color = hc.textSecondary
                )
            }
        }
    }

    val optionsColumn: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod,
            verticalArrangement = Arrangement.spacedBy(HorizonSpacing.RelatedGap)
        ) {
            HorizonSectionHeader("Route options")
            HorizonGroupedPanel {
                HorizonGroupItemRow(
                    title = "Protocol",
                    subtitle = humanTransportName(cfg.transport),
                    trailing = { HorizonIconChevronRight(hc.textSecondary, Modifier.size(18.dp)) },
                    onClick = onOpenProtocol
                )
                HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 64.dp)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                        Text(
                            text = "Gaming low-latency QoS",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Medium,
                            color = hc.textPrimary
                        )
                        Text(
                            text = "Prioritize interactive latency and anti-bufferbloat pacing",
                            fontSize = 13.sp,
                            color = hc.textSecondary
                        )
                    }
                    Switch(
                        checked = cfg.gamingMode,
                        onCheckedChange = { onToggleGamingMode() },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = hc.connectedOnAccent,
                            checkedTrackColor = hc.connectedAccent
                        )
                    )
                }
                HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                HorizonGroupItemRow(
                    title = "Manage servers, split domains & clean IP",
                    subtitle = if (showAdvancedFleet) "Hide editor and scanner" else "Add, edit, delete servers or scan Cloudflare edge",
                    trailing = {
                        Text(
                            text = if (showAdvancedFleet) "Hide" else "Open",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = hc.navAccent
                        )
                    },
                    onClick = { showAdvancedFleet = !showAdvancedFleet }
                )
            }

            if (showAdvancedFleet || twoPane) {
                advancedFleetContent()
            }
        }
    }

    if (twoPane) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = HorizonSpacing.OuterMargin),
            horizontalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            listColumn(
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .verticalScroll(scrollState)
                    .padding(bottom = 24.dp)
            )
            optionsColumn(
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp)
            )
        }
    } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(scrollState)
                .padding(horizontal = HorizonSpacing.OuterMargin)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(HorizonSpacing.SectionGap)
        ) {
            listColumn(Modifier.fillMaxWidth())
            optionsColumn(Modifier.fillMaxWidth())
        }
    }
}

// ---------------------------------------------------------------------------
// 3. PROMOTED ACTIVITY TAB
// ---------------------------------------------------------------------------

private fun horizonFmtBytes(bytes: Long): String = when {
    bytes >= 1_000_000_000L -> String.format(Locale.US, "%.2f GB", bytes / 1e9)
    bytes >= 1_000_000L -> String.format(Locale.US, "%.1f MB", bytes / 1e6)
    bytes >= 1_000L -> String.format(Locale.US, "%.0f KB", bytes / 1e3)
    else -> "$bytes B"
}

@Composable
private fun HorizonActivityScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    liveCarriers: List<HomeCarrierPulse>,
    diagState: DiagSessionState,
    scrollState: androidx.compose.foundation.ScrollState,
    onOpenWhyConnection: () -> Unit,
    onOpenRouting: () -> Unit,
    onRunSpeedTest: () -> Unit,
    onCancelSpeedTest: () -> Unit,
    onRunSecurityCheck: () -> Unit,
    onRunBenchmark: () -> Unit,
    onSelectTransport: (String) -> Unit
) {
    val hc = LocalHorizonColors.current
    val isConnected = display.phase == ConnectionPhase.CONNECTED
    val isStatefulOrFecPath = telemetry.fecRecovered > 0L || telemetry.sackRetransmits > 0L ||
        normalizeTransport(cfg.transport) in setOf("phantom", "strata", "helix", "ws")

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(horizontal = HorizonSpacing.OuterMargin)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(HorizonSpacing.RelatedGap)
    ) {
        Text(
            text = "Activity",
            fontSize = 28.sp,
            lineHeight = 34.sp,
            fontWeight = FontWeight.SemiBold,
            color = hc.textPrimary
        )

        HorizonLiveTransferCard(display = display)

        // Session totals, latency, jitter & selected vs actual path
        HorizonPanel {
            Text(
                text = "Live session",
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.textPrimary
            )
            HorizonKeyValueRow(
                "Transfer totals",
                if (isConnected) "${horizonFmtBytes(telemetry.rxBytes)} received · ${horizonFmtBytes(telemetry.txBytes)} sent" else "No active transfer"
            )
            HorizonKeyValueRow(
                "Latency / Jitter",
                if (isConnected && telemetry.rttMs > 0L) "${telemetry.rttMs} ms · ${telemetry.jitterMs} ms jitter" else "Unavailable"
            )
            HorizonKeyValueRow("Selected path", display.compatibility.selectedRow)
            HorizonKeyValueRow("Active now", display.compatibility.activeNowRow)
            if (isConnected && (telemetry.tunInboundInjectUs > 0L || telemetry.tunOutboundWriteUs > 0L || telemetry.clientAdmissionUs > 0L)) {
                HorizonKeyValueRow(
                    "TUN inject / write / admission",
                    "${telemetry.tunInboundInjectUs} µs · ${telemetry.tunOutboundWriteUs} µs · ${telemetry.clientAdmissionUs} µs"
                )
            }
            if (isConnected && telemetry.udpSendErrors.isNotEmpty()) {
                val summary = telemetry.udpSendErrors.entries.joinToString(", ") { "${it.key}: ${it.value}" }
                HorizonKeyValueRow("UDP send status", summary)
            }
            if (isConnected && isStatefulOrFecPath) {
                HorizonKeyValueRow(
                    "Recovery counters",
                    "SACK ${telemetry.sackRetransmits} · FEC ${telemetry.fecRecovered}"
                )
            }
        }

        HorizonGroupedPanel {
            HorizonGroupItemRow(
                title = "Why this connection?",
                subtitle = if (display.compatibility.notices.isNotEmpty()) {
                    display.compatibility.notices.first().title
                } else {
                    "Explain selected protocol, active carrier, and app QUIC behavior"
                },
                trailing = { HorizonIconChevronRight(hc.textSecondary, Modifier.size(18.dp)) },
                onClick = onOpenWhyConnection
            )
            HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
            HorizonGroupItemRow(
                title = "Traffic routing",
                subtitle = display.trafficScopeSummary,
                trailing = { HorizonIconChevronRight(hc.textSecondary, Modifier.size(18.dp)) },
                onClick = onOpenRouting
            )
        }

        HorizonSectionHeader("Diagnostics & tests")
        Text(
            text = "Speed tests transfer data over your connection and only run when you start them.",
            fontSize = 13.sp,
            lineHeight = 18.sp,
            color = hc.textSecondary
        )

        DiagnosticsSubScreen(
            cfg = cfg,
            isRunning = isConnected,
            liveCarriers = liveCarriers,
            diagState = diagState,
            palette = DiagPalette(
                accent = hc.connectedAccent,
                accentBright = hc.connectedAccent,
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
            onRunSpeedTest = onRunSpeedTest,
            onCancelSpeedTest = onCancelSpeedTest,
            onRunSecurityCheck = onRunSecurityCheck,
            onRunBenchmark = onRunBenchmark,
            onSelectTransport = onSelectTransport
        )
    }
}

// ---------------------------------------------------------------------------
// 4. GROUPED SETTINGS TAB
// ---------------------------------------------------------------------------

@Composable
private fun HorizonSettingsScreen(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    updateState: UpdateUiState,
    appVersionName: String,
    appVersionCode: Long,
    twoPane: Boolean,
    selectedDetail: HorizonSettingsDestination?,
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

    val settingsList: @Composable (Modifier) -> Unit = { mod ->
        Column(
            modifier = mod,
            verticalArrangement = Arrangement.spacedBy(HorizonSpacing.RelatedGap)
        ) {
            Text(
                text = "Settings",
                fontSize = 28.sp,
                lineHeight = 34.sp,
                fontWeight = FontWeight.SemiBold,
                color = hc.textPrimary
            )

            if (display.serverSyncFailed) {
                HorizonBannerCard(
                    title = "Saved on this phone. Server sync failed.",
                    body = "Retry syncing your settings without reconnecting twice.",
                    accent = hc.workingAccent,
                    primaryLabel = "Retry sync",
                    onPrimary = onRetrySync
                )
            }

            HorizonSectionHeader("Connection")
            HorizonGroupedPanel {
                HorizonSettingsRow(
                    title = "Protocol & transport",
                    subtitle = "${humanTransportName(cfg.transport)} · ${cfg.carriers}C",
                    selected = twoPane && selectedDetail == HorizonSettingsDestination.PROTOCOL,
                    onClick = { onSelectDetail(HorizonSettingsDestination.PROTOCOL) }
                )
                HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                HorizonSettingsRow(
                    title = "Apps & routing",
                    subtitle = display.trafficScopeSummary,
                    selected = twoPane && selectedDetail == HorizonSettingsDestination.APPS_ROUTING,
                    onClick = { onSelectDetail(HorizonSettingsDestination.APPS_ROUTING) }
                )
                HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                HorizonSettingsRow(
                    title = "DNS & ad blocking",
                    subtitle = "${cfg.dnsPreset.uppercase(Locale.US)} · AdBlock ${cfg.adblockPreset}",
                    selected = twoPane && selectedDetail == HorizonSettingsDestination.DNS_ADBLOCK,
                    onClick = { onSelectDetail(HorizonSettingsDestination.DNS_ADBLOCK) }
                )
                HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                HorizonSettingsRow(
                    title = "Encryption & privacy",
                    subtitle = "${cfg.cipher} · PQ ${if (cfg.pqEnabled) cfg.pqLevel else "off"}",
                    selected = twoPane && selectedDetail == HorizonSettingsDestination.ENCRYPTION,
                    onClick = { onSelectDetail(HorizonSettingsDestination.ENCRYPTION) }
                )
            }

            HorizonSectionHeader("App")
            HorizonGroupedPanel {
                HorizonSettingsRow(
                    title = "Access keys",
                    subtitle = "Secret key, import link, redacted diagnostics",
                    selected = twoPane && selectedDetail == HorizonSettingsDestination.ACCESS_KEYS,
                    onClick = { onSelectDetail(HorizonSettingsDestination.ACCESS_KEYS) }
                )
                HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                HorizonSettingsRow(
                    title = "Appearance",
                    subtitle = "${cfg.themeMode.replaceFirstChar { it.uppercase() }} · ${cfg.accentTheme.replaceFirstChar { it.uppercase() }}",
                    selected = twoPane && selectedDetail == HorizonSettingsDestination.APPEARANCE,
                    onClick = { onSelectDetail(HorizonSettingsDestination.APPEARANCE) }
                )
                HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
                HorizonSettingsRow(
                    title = "Updates",
                    subtitle = "v$appVersionName (Build $appVersionCode)",
                    selected = twoPane && selectedDetail == HorizonSettingsDestination.UPDATES,
                    onClick = { onSelectDetail(HorizonSettingsDestination.UPDATES) }
                )
            }
        }
    }

    val detailPane: @Composable (HorizonSettingsDestination, Modifier) -> Unit = { dest, mod ->
        Column(modifier = mod) {
            if (!twoPane) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = onBackFromDetail,
                        modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget),
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
                    ) {
                        Text("← Settings", color = hc.navAccent, fontWeight = FontWeight.SemiBold)
                    }
                    Text(
                        text = dest.title,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = hc.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            } else {
                Text(
                    text = dest.title,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = hc.textPrimary,
                    modifier = Modifier.padding(bottom = 12.dp)
                )
            }

            if (dest == HorizonSettingsDestination.APPS_ROUTING) {
                // Dedicated non-scrollable container so LazyColumn inside BypassAppsSubScreen scrolls smoothly
                Column(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    if (display.compatibility.applyDisabledReason != null) {
                        HorizonCompatibilityCard(report = display.compatibility)
                        Spacer(Modifier.height(10.dp))
                    }
                    Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                        appsRoutingContent()
                    }
                }
            } else {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(detailScrollState)
                        .padding(bottom = 84.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    when (dest) {
                        HorizonSettingsDestination.PROTOCOL -> {
                            HorizonCompatibilityCard(report = display.compatibility)
                            protocolContent()
                        }
                        HorizonSettingsDestination.DNS_ADBLOCK -> dnsContent()
                        HorizonSettingsDestination.ENCRYPTION -> encryptionContent()
                        HorizonSettingsDestination.ACCESS_KEYS -> HorizonAccessKeysPanel(
                            cfg = cfg,
                            display = display,
                            telemetry = telemetry,
                            appVersion = "v$appVersionName ($appVersionCode)",
                            onOpenImport = onOpenImport,
                            onSaveKey = onSaveKey
                        )
                        HorizonSettingsDestination.APPEARANCE -> HorizonAppearancePanel(
                            cfg = cfg,
                            onUpdateAppearance = onUpdateAppearance
                        )
                        HorizonSettingsDestination.UPDATES -> HorizonUpdatesPanel(
                            updateState = updateState,
                            appVersionName = appVersionName,
                            appVersionCode = appVersionCode,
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
                    .padding(bottom = 24.dp)
            )
            detailPane(
                effectiveDetail,
                Modifier
                    .weight(1f)
                    .fillMaxHeight()
            )
        }
    } else if (selectedDetail != null) {
        detailPane(
            selectedDetail,
            Modifier
                .fillMaxSize()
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

@Composable
fun HorizonCompatibilityCard(report: CompatibilityReport) {
    val hc = LocalHorizonColors.current
    HorizonPanel {
        Text(
            text = "Connection compatibility",
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            color = hc.textPrimary
        )
        HorizonKeyValueRow("Selected", report.selectedRow)
        HorizonKeyValueRow("Active now", report.activeNowRow)
        HorizonKeyValueRow("Applies after reconnect", report.appliesAfterReconnectRow)
        if (report.notices.isNotEmpty()) {
            HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
            report.notices.forEach { notice ->
                val accent = when (notice.severity) {
                    NoticeSeverity.ERROR -> hc.errorAccent
                    NoticeSeverity.WARNING -> hc.workingAccent
                    NoticeSeverity.INFO -> hc.connectedAccent
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(accent.copy(alpha = 0.10f))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = notice.title,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = accent
                    )
                    Text(
                        text = notice.detail,
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        color = hc.textPrimary
                    )
                }
            }
        }
    }
}

@Composable
private fun HorizonAccessKeysPanel(
    cfg: AetherConfig,
    display: AetherDisplayState,
    telemetry: HorizonTelemetrySample,
    appVersion: String,
    onOpenImport: () -> Unit,
    onSaveKey: (AetherConfig) -> Unit
) {
    val hc = LocalHorizonColors.current
    val context = LocalContext.current
    var pskDraft by remember(cfg.psk) { mutableStateOf(cfg.psk) }
    var showSecret by remember { mutableStateOf(false) }
    var showDiagnosticPreview by remember { mutableStateOf(false) }
    var showShareCredentialsConfirm by remember { mutableStateOf(false) }

    HorizonPanel {
        Text("Secret key (AETHER_PSK)", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = hc.textPrimary)
        Text(
            text = "Hidden by default. Changing the key reconnects an active session.",
            fontSize = 13.sp,
            color = hc.textSecondary
        )
        OutlinedTextField(
            value = pskDraft,
            onValueChange = { pskDraft = it },
            singleLine = true,
            visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                TextButton(onClick = { showSecret = !showSecret }) {
                    Text(if (showSecret) "Hide" else "Show", color = hc.navAccent)
                }
            },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = hc.navAccent,
                unfocusedBorderColor = hc.border,
                focusedTextColor = hc.textPrimary,
                unfocusedTextColor = hc.textPrimary
            )
        )
        Button(
            onClick = {
                val trimmed = pskDraft.trim()
                if (trimmed.isEmpty()) {
                    Toast.makeText(context, "Secret key cannot be empty", Toast.LENGTH_SHORT).show()
                } else {
                    onSaveKey(cfg.copy(psk = trimmed))
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = HorizonSpacing.MinTouchTarget),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = hc.connectedAccent,
                contentColor = hc.connectedOnAccent
            )
        ) {
            Text("Save key", fontWeight = FontWeight.SemiBold)
        }
    }

    HorizonGroupedPanel {
        HorizonGroupItemRow(
            title = "Import connection link",
            subtitle = "Paste an aether:// link with redacted preview before saving",
            trailing = { HorizonIconChevronRight(hc.textSecondary, Modifier.size(18.dp)) },
            onClick = onOpenImport
        )
        HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
        HorizonGroupItemRow(
            title = "Preview redacted diagnostic export",
            subtitle = "No access keys or credentials included",
            trailing = { HorizonIconChevronRight(hc.textSecondary, Modifier.size(18.dp)) },
            onClick = { showDiagnosticPreview = true }
        )
        HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
        HorizonGroupItemRow(
            title = "Share link with credentials",
            subtitle = "Contains your secret key — requires explicit confirmation",
            trailing = { HorizonIconChevronRight(hc.workingAccent, Modifier.size(18.dp)) },
            onClick = { showShareCredentialsConfirm = true }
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
            title = { Text("Redacted diagnostic export", fontWeight = FontWeight.SemiBold) },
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
                        containerColor = hc.connectedAccent,
                        contentColor = hc.connectedOnAccent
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
            title = { Text("Copy link containing secret key?", fontWeight = FontWeight.SemiBold) },
            text = {
                Text("This aether:// link includes your AETHER_PSK access key and server list. Anyone with this link can use your VPN server.")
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
    onUpdateAppearance: (AetherConfig) -> Unit
) {
    val hc = LocalHorizonColors.current
    val modes = listOf("system" to "System", "dark" to "Dark", "light" to "Light")
    val accents = listOf(
        Triple("emerald", "Seafoam", Color(0xFF8AF0D2)),
        Triple("cyan", "Cyan", Color(0xFF7CE8FF)),
        Triple("amber", "Amber", Color(0xFFFFD17A)),
        Triple("violet", "Lilac", Color(0xFFCBB6FF)),
        Triple("crimson", "Coral", Color(0xFFFFA8BA)),
        Triple("titanium", "Slate", Color(0xFFC5D5E4)),
        Triple("dynamic", "Wallpaper", Color(0xFF38BDF8)),
        Triple("monochrome", "Mono", Color(0xFFE4ECF2))
    )

    HorizonPanel {
        Text("Theme", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = hc.textPrimary)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            modes.forEach { (key, label) ->
                val sel = cfg.themeMode.equals(key, ignoreCase = true)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = HorizonSpacing.MinTouchTarget)
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (sel) hc.navPill else hc.surfaceRecessed)
                        .border(1.dp, if (sel) hc.navAccent else hc.border, RoundedCornerShape(14.dp))
                        .clickable { onUpdateAppearance(cfg.copy(themeMode = key)) },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        fontSize = 14.sp,
                        fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Medium,
                        color = if (sel) hc.navAccent else hc.textPrimary
                    )
                }
            }
        }
    }

    HorizonPanel {
        Text("Accent", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = hc.textPrimary)
        Text(
            text = "Applies to navigation and decorative accents. Warning and error colors remain semantic.",
            fontSize = 13.sp,
            color = hc.textSecondary
        )
        accents.chunked(4).forEach { row ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                row.forEach { (key, label, swatch) ->
                    val sel = cfg.accentTheme.equals(key, ignoreCase = true)
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 56.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(if (sel) hc.navPill else hc.surfaceRecessed)
                            .border(1.dp, if (sel) hc.navAccent else hc.border, RoundedCornerShape(14.dp))
                            .clickable { onUpdateAppearance(cfg.copy(accentTheme = key)) }
                            .padding(vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(16.dp)
                                .clip(CircleShape)
                                .background(swatch)
                        )
                        Text(
                            text = label,
                            fontSize = 11.sp,
                            fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Medium,
                            color = hc.textPrimary,
                            maxLines = 1
                        )
                    }
                }
            }
        }
    }

    HorizonGroupedPanel {
        HorizonSwitchRow(
            title = "Reduce motion",
            subtitle = "Disable horizon color transitions and connect animation",
            checked = cfg.reducedMotion,
            onCheckedChange = { onUpdateAppearance(cfg.copy(reducedMotion = it)) }
        )
        HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
        HorizonSwitchRow(
            title = "AMOLED pure black (dark theme)",
            subtitle = "Use true #000000 background in dark mode",
            checked = cfg.amoledBlack,
            onCheckedChange = { onUpdateAppearance(cfg.copy(amoledBlack = it)) }
        )
        HorizontalDivider(color = hc.border.copy(alpha = 0.7f))
        HorizonSwitchRow(
            title = "Use legacy Build 67 interface",
            subtitle = "Temporary rollback to the previous 2-tab dial layout",
            checked = cfg.useLegacyUi,
            onCheckedChange = { onUpdateAppearance(cfg.copy(useLegacyUi = it)) }
        )
    }
}

@Composable
private fun HorizonUpdatesPanel(
    updateState: UpdateUiState,
    appVersionName: String,
    appVersionCode: Long,
    onCheckUpdates: () -> Unit,
    onStartDownload: (AetherReleaseInfo) -> Unit,
    onInstallVerified: (java.io.File) -> Unit
) {
    val hc = LocalHorizonColors.current
    HorizonPanel {
        HorizonKeyValueRow("Installed version", "v$appVersionName (Build $appVersionCode)")
        HorizontalDivider(color = hc.border.copy(alpha = 0.7f))

        when (val st = updateState) {
            is UpdateUiState.Idle -> {
                Text("Check GitHub Releases for signed, SHA-256 verified updates.", fontSize = 14.sp, color = hc.textSecondary)
                Button(
                    onClick = onCheckUpdates,
                    modifier = Modifier.fillMaxWidth().heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = hc.connectedAccent, contentColor = hc.connectedOnAccent)
                ) {
                    Text("Check for updates", fontWeight = FontWeight.SemiBold)
                }
            }
            is UpdateUiState.Checking -> {
                Text("Checking for signed updates…", fontSize = 14.sp, color = hc.textPrimary)
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = hc.workingAccent)
            }
            is UpdateUiState.UpToDate -> {
                Text("You are running the latest version (v${st.currentVersion}).", fontSize = 14.sp, color = hc.connectedAccent)
                OutlinedButton(
                    onClick = onCheckUpdates,
                    modifier = Modifier.fillMaxWidth().heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Text("Check again", color = hc.textPrimary)
                }
            }
            is UpdateUiState.Available -> {
                Text("Update ${st.release.tagName} available", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = hc.workingAccent)
                if (st.release.changelog.isNotBlank()) {
                    Text(st.release.changelog.take(400), fontSize = 13.sp, color = hc.textSecondary)
                }
                Button(
                    onClick = { onStartDownload(st.release) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = hc.connectedAccent, contentColor = hc.connectedOnAccent)
                ) {
                    Text("Download & verify ${st.release.tagName}", fontWeight = FontWeight.SemiBold)
                }
            }
            is UpdateUiState.Downloading -> {
                val pct = if (st.totalBytes > 0L) (st.downloadedBytes.toFloat() / st.totalBytes.toFloat()).coerceIn(0f, 1f) else 0f
                Text("Downloading ${st.release.tagName} (${(pct * 100).toInt()}%)…", fontSize = 14.sp, color = hc.textPrimary)
                LinearProgressIndicator(progress = { pct }, modifier = Modifier.fillMaxWidth(), color = hc.workingAccent)
                Text("Install unlocks only after SHA-256 verification succeeds.", fontSize = 12.sp, color = hc.textSecondary)
            }
            is UpdateUiState.Verifying -> {
                Text("Verifying SHA-256 signature for ${st.release.tagName}…", fontSize = 14.sp, color = hc.workingAccent)
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = hc.workingAccent)
            }
            is UpdateUiState.ReadyToInstall -> {
                Text("${st.release.tagName} verified (SHA-256)", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = hc.connectedAccent)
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
                        color = hc.workingAccent
                    )
                }
                Button(
                    onClick = { onInstallVerified(st.apkFile) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = hc.connectedAccent, contentColor = hc.connectedOnAccent)
                ) {
                    Text(
                        text = if (st.needsUnknownSourcesPerm) "Grant install permission" else "Install ${st.release.tagName}",
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
            is UpdateUiState.Error -> {
                Text("Update failed", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = hc.errorAccent)
                Text(st.message, fontSize = 13.sp, color = hc.textSecondary)
                Button(
                    onClick = onCheckUpdates,
                    modifier = Modifier.fillMaxWidth().heightIn(min = HorizonSpacing.MinTouchTarget),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = hc.errorAccent, contentColor = hc.errorOnAccent)
                ) {
                    Text("Retry", fontWeight = FontWeight.SemiBold)
                }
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

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = hc.surface,
        titleContentColor = hc.textPrimary,
        textContentColor = hc.textSecondary,
        title = { Text("Import connection", fontWeight = FontWeight.SemiBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Paste an aether:// link to inspect a redacted preview before saving. Clipboard is never read automatically.",
                    fontSize = 13.sp,
                    color = hc.textSecondary
                )
                OutlinedTextField(
                    value = rawUri,
                    onValueChange = { rawUri = it },
                    placeholder = { Text("aether://...", color = hc.textMuted) },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = hc.navAccent,
                        unfocusedBorderColor = hc.border,
                        focusedTextColor = hc.textPrimary,
                        unfocusedTextColor = hc.textPrimary
                    )
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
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
                        Text("Paste", color = hc.navAccent)
                    }
                    TextButton(onClick = onManualSetup) {
                        Text("Manual setup", color = hc.textSecondary)
                    }
                }
                if (preview != null) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(hc.surfaceRecessed)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text("Redacted preview", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = hc.connectedAccent)
                        HorizonKeyValueRow("Servers", preview.serverHosts.joinToString(", ").ifBlank { "None" })
                        HorizonKeyValueRow("Transport", preview.transport)
                        HorizonKeyValueRow("Access key", preview.maskedPsk)
                        HorizonKeyValueRow("Post-Quantum", if (preview.pqEnabled) "Enabled" else "Off")
                    }
                } else if (rawUri.isNotBlank()) {
                    Text(
                        text = "Enter a valid aether:// connection link.",
                        fontSize = 12.sp,
                        color = hc.errorAccent
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirmImport(rawUri.trim()) },
                enabled = preview != null,
                colors = ButtonDefaults.buttonColors(
                    containerColor = hc.connectedAccent,
                    contentColor = hc.connectedOnAccent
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

// ---------------------------------------------------------------------------
// SHARED HORIZON UI PRIMITIVES
// ---------------------------------------------------------------------------

@Composable
private fun HorizonSectionHeader(text: String) {
    val hc = LocalHorizonColors.current
    Text(
        text = text.uppercase(Locale.US),
        fontSize = 11.sp,
        letterSpacing = 1.6.sp,
        fontWeight = FontWeight.Bold,
        color = hc.textSecondary,
        modifier = Modifier.padding(top = 8.dp, bottom = 2.dp)
    )
}

@Composable
private fun HorizonPanel(content: @Composable ColumnScope.() -> Unit) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .border(1.dp, hc.border.copy(alpha = 0.65f), RoundedCornerShape(HorizonSpacing.CardRadius))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content
    )
}

@Composable
private fun HorizonGroupedPanel(content: @Composable ColumnScope.() -> Unit) {
    val hc = LocalHorizonColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(HorizonSpacing.CardRadius))
            .background(hc.surface)
            .border(1.dp, hc.border.copy(alpha = 0.65f), RoundedCornerShape(HorizonSpacing.CardRadius)),
        content = content
    )
}

@Composable
private fun HorizonGroupItemRow(
    title: String,
    subtitle: String,
    trailing: @Composable () -> Unit,
    onClick: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                fontSize = 16.sp,
                lineHeight = 22.sp,
                fontWeight = FontWeight.Medium,
                color = hc.textPrimary
            )
            if (subtitle.isNotBlank()) {
                Text(
                    text = subtitle,
                    fontSize = 13.sp,
                    lineHeight = 18.sp,
                    color = hc.textSecondary
                )
            }
        }
        trailing()
    }
}

@Composable
private fun HorizonSettingsRow(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .background(if (selected) hc.navPill else Color.Transparent)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                fontSize = 16.sp,
                lineHeight = 22.sp,
                fontWeight = FontWeight.Medium,
                color = if (selected) hc.navAccent else hc.textPrimary
            )
            Text(
                text = subtitle,
                fontSize = 13.sp,
                lineHeight = 18.sp,
                color = hc.textSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        HorizonIconChevronRight(color = if (selected) hc.navAccent else hc.textSecondary, modifier = Modifier.size(18.dp))
    }
}

@Composable
private fun HorizonSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, fontSize = 16.sp, fontWeight = FontWeight.Medium, color = hc.textPrimary)
            Text(subtitle, fontSize = 13.sp, lineHeight = 18.sp, color = hc.textSecondary)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = hc.connectedOnAccent,
                checkedTrackColor = hc.connectedAccent
            )
        )
    }
}

@Composable
private fun HorizonKeyValueRow(label: String, value: String) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            fontSize = 13.sp,
            color = hc.textSecondary,
            modifier = Modifier.padding(end = 12.dp)
        )
        Text(
            text = value,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            color = hc.textPrimary,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f, fill = false)
        )
    }
}

@Composable
private fun HorizonDirtyApplyBar(
    label: String,
    disabledReason: String?,
    onApply: () -> Unit
) {
    val hc = LocalHorizonColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(hc.surfaceElevated)
            .border(1.dp, hc.navAccent.copy(alpha = 0.55f), RoundedCornerShape(18.dp))
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = disabledReason ?: "Unsaved changes",
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            color = if (disabledReason != null) hc.workingAccent else hc.textPrimary,
            modifier = Modifier.weight(1f).padding(end = 12.dp)
        )
        Button(
            onClick = onApply,
            enabled = disabledReason == null,
            modifier = Modifier.heightIn(min = HorizonSpacing.MinTouchTarget),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = hc.connectedAccent,
                contentColor = hc.connectedOnAccent
            )
        ) {
            Text(label, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}
