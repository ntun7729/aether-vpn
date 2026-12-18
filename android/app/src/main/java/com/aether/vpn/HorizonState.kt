package com.aether.vpn

import androidx.compose.runtime.Immutable
import org.json.JSONObject
import java.net.URI
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

/**
 * Exact user-facing connection phases defined by the Aether Horizon state contract.
 */
enum class ConnectionPhase {
    NO_PROFILE,
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    OFFLINE,
    FAILED,
    DISCONNECTING
}

enum class RouteSwitchOutcome {
    PENDING,
    CONFIRMED_TARGET,
    USING_FALLBACK,
    SUPERSEDED
}

/**
 * Independently persisted last verified (connected) primary + fallback route pair.
 * Never mutated by disconnected draft selections or failed switches; updated only when
 * a connection is verified ready on the target route.
 */
@Immutable
data class ConfirmedRoutePair(
    val primaryId: String = "",
    val primaryUrl: String = "",
    val fallbackId: String = "",
    val fallbackUrl: String = ""
)

fun encodeConfirmedRoutePair(pair: ConfirmedRoutePair?): String {
    if (pair == null || pair.primaryUrl.isBlank()) return ""
    return JSONObject().apply {
        put("primary_id", pair.primaryId)
        put("primary_url", pair.primaryUrl)
        put("fallback_id", pair.fallbackId)
        put("fallback_url", pair.fallbackUrl)
    }.toString()
}

fun decodeConfirmedRoutePair(raw: String?): ConfirmedRoutePair? {
    val clean = raw?.trim().orEmpty()
    if (clean.isEmpty()) return null
    return try {
        val j = JSONObject(clean)
        val pUrl = j.optNonNullString("primary_url", "").trim()
        if (pUrl.isEmpty()) return null
        ConfirmedRoutePair(
            primaryId = j.optNonNullString("primary_id", "").trim(),
            primaryUrl = pUrl,
            fallbackId = j.optNonNullString("fallback_id", "").trim(),
            fallbackUrl = j.optNonNullString("fallback_url", "").trim()
        )
    } catch (_: Throwable) {
        null
    }
}

private val pendingSwitchRevGen = AtomicLong(0L)

fun confirmedRoutePairFromConfig(cfg: AetherConfig): ConfirmedRoutePair? {
    val pUrl = cfg.primaryUrl.trim()
    if (pUrl.isEmpty()) return null
    val pId = opaqueRouteIdForUrl(cfg.savedNodes, pUrl, cfg.primaryNodeId)
    val fUrlRaw = cfg.fallbackUrl.trim()
    val fIdRaw = if (fUrlRaw.isNotBlank()) opaqueRouteIdForUrl(cfg.savedNodes, fUrlRaw, cfg.fallbackNodeId) else ""
    val sameRoute = fUrlRaw.isNotBlank() && routeUrlsEqual(fUrlRaw, pUrl) &&
        (fIdRaw.isEmpty() || pId.isEmpty() || fIdRaw == pId)
    val fUrl = if (sameRoute) "" else fUrlRaw
    val fId = if (sameRoute || fUrl.isEmpty()) "" else fIdRaw
    return ConfirmedRoutePair(
        primaryId = pId,
        primaryUrl = pUrl,
        fallbackId = fId,
        fallbackUrl = fUrl
    )
}

@Immutable
data class RoutePersistenceState(
    val confirmedPair: ConfirmedRoutePair? = null,
    val pendingSwitch: PendingRouteSwitch? = null
)

@Immutable
data class PendingRouteSwitch(
    val confirmedPrimaryId: String = "",
    val confirmedPrimaryUrl: String = "",
    val confirmedFallbackId: String = "",
    val confirmedFallbackUrl: String = "",
    val targetId: String = "",
    val targetUrl: String = "",
    val appliedPrimaryId: String = "",
    val appliedPrimaryUrl: String = "",
    val appliedFallbackId: String = "",
    val appliedFallbackUrl: String = "",
    val commandId: Long = 0L,
    val networkGen: Long = 0L,
    val pendingRevision: Long = 0L,
    val retiredSuperseded: Boolean = false,
    val startedAtMs: Long = 0L
)

fun confirmedPairForPendingTarget(pending: PendingRouteSwitch): ConfirmedRoutePair? {
    val pUrl = pending.appliedPrimaryUrl.trim().ifBlank { pending.targetUrl.trim() }
    if (pUrl.isEmpty()) return null
    val pId = pending.appliedPrimaryId.trim().ifBlank { pending.targetId.trim() }
    val fUrlRaw = pending.appliedFallbackUrl.trim()
    val fIdRaw = pending.appliedFallbackId.trim()
    val sameRoute = fUrlRaw.isNotEmpty() && routeUrlsEqual(fUrlRaw, pUrl) &&
        (fIdRaw.isEmpty() || pId.isEmpty() || fIdRaw == pId)
    return ConfirmedRoutePair(
        primaryId = pId,
        primaryUrl = pUrl,
        fallbackId = if (sameRoute || fUrlRaw.isEmpty()) "" else fIdRaw,
        fallbackUrl = if (sameRoute) "" else fUrlRaw
    )
}

/**
 * Pure, atomic confirmation transition: verifies expectedPending matches the currently stored
 * pending switch across commandId, networkGen, targetId, and pendingRevision, reconciles
 * CONFIRMED_TARGET, and promotes ONLY the snapshotted applied pair (never newer unverified drafts).
 */
fun applyVerifiedRouteConfirmation(
    currentState: RoutePersistenceState,
    expectedPending: PendingRouteSwitch,
    service: ServiceStateSnapshot,
    telemetry: HorizonTelemetrySample
): Pair<RoutePersistenceState, Boolean> {
    val stored = currentState.pendingSwitch ?: return currentState to false
    if (stored.retiredSuperseded ||
        stored.commandId != expectedPending.commandId ||
        stored.networkGen != expectedPending.networkGen ||
        stored.targetId != expectedPending.targetId ||
        stored.pendingRevision != expectedPending.pendingRevision
    ) {
        return currentState to false
    }
    if (reconcilePendingRouteSwitch(stored, service, telemetry) != RouteSwitchOutcome.CONFIRMED_TARGET) {
        return currentState to false
    }
    val committed = confirmedPairForPendingTarget(stored) ?: return currentState to false
    return RoutePersistenceState(confirmedPair = committed, pendingSwitch = null) to true
}

fun encodePendingRouteSwitch(pending: PendingRouteSwitch?): String {
    if (pending == null) return ""
    return JSONObject().apply {
        put("confirmed_primary_id", pending.confirmedPrimaryId)
        put("confirmed_primary_url", pending.confirmedPrimaryUrl)
        put("confirmed_fallback_id", pending.confirmedFallbackId)
        put("confirmed_fallback_url", pending.confirmedFallbackUrl)
        put("target_id", pending.targetId)
        put("target_url", pending.targetUrl)
        put("applied_primary_id", pending.appliedPrimaryId.ifBlank { pending.targetId })
        put("applied_primary_url", pending.appliedPrimaryUrl.ifBlank { pending.targetUrl })
        put("applied_fallback_id", pending.appliedFallbackId)
        put("applied_fallback_url", pending.appliedFallbackUrl)
        put("command_id", pending.commandId)
        put("network_gen", pending.networkGen)
        put("pending_revision", pending.pendingRevision)
        put("retired_superseded", pending.retiredSuperseded)
        put("started_at_ms", pending.startedAtMs)
    }.toString()
}

fun decodePendingRouteSwitch(raw: String?): PendingRouteSwitch? {
    val clean = raw?.trim().orEmpty()
    if (clean.isEmpty()) return null
    return try {
        val j = JSONObject(clean)
        val targetUrl = j.optNonNullString("target_url", "").trim()
        val confPrimary = j.optNonNullString("confirmed_primary_url", "").trim()
        if (targetUrl.isEmpty() && confPrimary.isEmpty()) return null
        val targetId = j.optNonNullString("target_id", "").trim()
        val confPrimaryId = j.optNonNullString("confirmed_primary_id", "").trim()
        val appliedPrimaryUrl = j.optNonNullString("applied_primary_url", "").trim().ifBlank { targetUrl }
        val appliedPrimaryId = j.optNonNullString("applied_primary_id", "").trim().ifBlank { targetId }
        val hasAppliedFb = !j.isNull("applied_fallback_url")
        val appliedFallbackUrl = if (hasAppliedFb) {
            j.optNonNullString("applied_fallback_url", "").trim()
        } else if (confPrimary.isNotEmpty() && !routeUrlsEqual(confPrimary, appliedPrimaryUrl)) {
            confPrimary
        } else {
            ""
        }
        val appliedFallbackId = if (hasAppliedFb) {
            j.optNonNullString("applied_fallback_id", "").trim()
        } else if (appliedFallbackUrl.isNotEmpty()) {
            confPrimaryId
        } else {
            ""
        }
        PendingRouteSwitch(
            confirmedPrimaryId = confPrimaryId,
            confirmedPrimaryUrl = confPrimary,
            confirmedFallbackId = j.optNonNullString("confirmed_fallback_id", "").trim(),
            confirmedFallbackUrl = j.optNonNullString("confirmed_fallback_url", "").trim(),
            targetId = targetId,
            targetUrl = targetUrl,
            appliedPrimaryId = appliedPrimaryId,
            appliedPrimaryUrl = appliedPrimaryUrl,
            appliedFallbackId = appliedFallbackId,
            appliedFallbackUrl = appliedFallbackUrl,
            commandId = j.optLong("command_id", 0L),
            networkGen = j.optLong("network_gen", 0L),
            pendingRevision = j.optLong("pending_revision", 0L),
            retiredSuperseded = j.optBoolean("retired_superseded", false),
            startedAtMs = j.optLong("started_at_ms", 0L)
        )
    } catch (_: Throwable) {
        null
    }
}

/**
 * Updates only the disconnected draft selection (primary + fallback + explicit node IDs)
 * WITHOUT creating a zero-token pending switch and WITHOUT mutating the persisted ConfirmedRoutePair.
 */
fun applyDisconnectedRouteSelection(
    cfg: AetherConfig,
    targetNode: ServerNode,
    confirmedPair: ConfirmedRoutePair? = null
): AetherConfig {
    val basePrimaryUrl = confirmedPair?.primaryUrl?.takeIf { it.isNotBlank() } ?: cfg.primaryUrl.trim()
    val basePrimaryId = confirmedPair?.primaryId?.takeIf { it.isNotBlank() }
        ?: opaqueRouteIdForUrl(cfg.savedNodes, basePrimaryUrl, cfg.primaryNodeId)
    val baseFallbackUrl = confirmedPair?.fallbackUrl ?: cfg.fallbackUrl.trim()
    val baseFallbackId = confirmedPair?.fallbackId?.takeIf { it.isNotBlank() }
        ?: if (baseFallbackUrl.isNotBlank()) opaqueRouteIdForUrl(cfg.savedNodes, baseFallbackUrl, cfg.fallbackNodeId) else ""
    val nextPrimary = targetNode.url.trim()
    val nextPrimaryId = targetNode.id.trim().ifBlank { opaqueRouteIdForUrl(cfg.savedNodes, nextPrimary) }
    val sameAsBasePrimary = basePrimaryUrl.isNotBlank() && routeUrlsEqual(basePrimaryUrl, nextPrimary) &&
        (basePrimaryId.isEmpty() || nextPrimaryId.isEmpty() || basePrimaryId == nextPrimaryId)
    val sameAsBaseFallback = baseFallbackUrl.isNotBlank() && routeUrlsEqual(baseFallbackUrl, nextPrimary) &&
        (baseFallbackId.isEmpty() || nextPrimaryId.isEmpty() || baseFallbackId == nextPrimaryId)
    val (nextFallback, nextFallbackId) = when {
        basePrimaryUrl.isNotBlank() && !sameAsBasePrimary -> basePrimaryUrl to basePrimaryId
        baseFallbackUrl.isNotBlank() && !sameAsBaseFallback -> baseFallbackUrl to baseFallbackId
        else -> "" to ""
    }
    return cfg.copy(
        primaryUrl = nextPrimary,
        fallbackUrl = nextFallback,
        primaryNodeId = nextPrimaryId,
        fallbackNodeId = nextFallbackId
    )
}

/**
 * Binds a draft route change to the actual non-zero service command token when VPN Start/Reconnect
 * actually begins (never on consent denial and never with commandId == 0), snapshotting the exact
 * intended applied pair so later draft edits cannot contaminate confirmation.
 */
fun bindPendingSwitchForStart(
    cfg: AetherConfig,
    confirmedPair: ConfirmedRoutePair?,
    commandId: Long,
    networkGen: Long = 0L,
    existingPending: PendingRouteSwitch? = null,
    nowMs: Long = System.currentTimeMillis()
): PendingRouteSwitch? {
    if (commandId <= 0L) return null
    val targetUrl = cfg.primaryUrl.trim()
    if (targetUrl.isEmpty()) return null
    val targetId = opaqueRouteIdForUrl(cfg.savedNodes, targetUrl, cfg.primaryNodeId)
    val basePrimaryUrl = confirmedPair?.primaryUrl?.takeIf { it.isNotBlank() }
        ?: existingPending?.confirmedPrimaryUrl?.takeIf { it.isNotBlank() }
        ?: return null
    val basePrimaryId = confirmedPair?.primaryId?.takeIf { it.isNotBlank() }
        ?: existingPending?.confirmedPrimaryId?.takeIf { it.isNotBlank() }
        ?: opaqueRouteIdForUrl(cfg.savedNodes, basePrimaryUrl)
    val baseFallbackUrl = confirmedPair?.fallbackUrl ?: existingPending?.confirmedFallbackUrl.orEmpty()
    val baseFallbackId = confirmedPair?.fallbackId?.takeIf { it.isNotBlank() }
        ?: existingPending?.confirmedFallbackId?.takeIf { it.isNotBlank() }
        ?: if (baseFallbackUrl.isNotBlank()) opaqueRouteIdForUrl(cfg.savedNodes, baseFallbackUrl) else ""

    // No pending switch needed when starting on the already-confirmed primary route.
    if (targetId == basePrimaryId && routeUrlsEqual(targetUrl, basePrimaryUrl)) {
        return null
    }
    val appliedPair = confirmedRoutePairFromConfig(cfg)
    val appliedFbUrl = appliedPair?.fallbackUrl.orEmpty()
    val appliedFbId = appliedPair?.fallbackId.orEmpty()
    return PendingRouteSwitch(
        confirmedPrimaryId = basePrimaryId,
        confirmedPrimaryUrl = basePrimaryUrl,
        confirmedFallbackId = baseFallbackId,
        confirmedFallbackUrl = baseFallbackUrl,
        targetId = targetId,
        targetUrl = targetUrl,
        appliedPrimaryId = targetId,
        appliedPrimaryUrl = targetUrl,
        appliedFallbackId = appliedFbId,
        appliedFallbackUrl = appliedFbUrl,
        commandId = commandId,
        networkGen = networkGen,
        pendingRevision = pendingSwitchRevGen.incrementAndGet(),
        retiredSuperseded = false,
        startedAtMs = nowMs
    )
}

/**
 * Evaluates a pending route switch strictly against the actual service command token,
 * generation readiness, and opaque dialed route_id (never comparing display name vs URL).
 * - Never confirms a zero command ID or a mismatched/newer unrelated command ID.
 * - Treats missing/blank route_id as UNKNOWN (PENDING), never falsely claiming fallback.
 * - Reports USING_FALLBACK only for a verified alternative opaque route_id.
 */
fun reconcilePendingRouteSwitch(
    pending: PendingRouteSwitch?,
    service: ServiceStateSnapshot,
    telemetry: HorizonTelemetrySample
): RouteSwitchOutcome {
    if (pending == null) return RouteSwitchOutcome.PENDING
    if (pending.retiredSuperseded) return RouteSwitchOutcome.SUPERSEDED
    // Zero command ID is never a wildcard; require a real bound service command token.
    if (pending.commandId <= 0L) return RouteSwitchOutcome.PENDING
    // A later unrelated command supersedes this pending switch without promoting its target!
    if (service.commandId > pending.commandId) return RouteSwitchOutcome.SUPERSEDED
    // Wait until the exact bound command token is active and path-ready on a non-stale generation.
    if (service.commandId != pending.commandId) return RouteSwitchOutcome.PENDING
    if (service.networkGen < pending.networkGen) return RouteSwitchOutcome.PENDING
    val readyNow = service.serviceRunning &&
        service.tunnelReady &&
        !service.reconnecting &&
        !service.disconnecting &&
        telemetry.running &&
        telemetry.pathReady &&
        telemetry.roamConfirmedGeneration >= service.pendingRoamGen
    if (!readyNow) return RouteSwitchOutcome.PENDING

    val actualRouteId = telemetry.routeId.trim()
    val targetRouteId = pending.targetId.trim()
    // Missing route identity is treated as UNKNOWN (never report fallback or confirm without identity!)
    if (actualRouteId.isEmpty() || targetRouteId.isEmpty()) return RouteSwitchOutcome.PENDING
    return if (actualRouteId == targetRouteId) {
        RouteSwitchOutcome.CONFIRMED_TARGET
    } else {
        RouteSwitchOutcome.USING_FALLBACK
    }
}

/**
 * Snapshots both confirmed endpoint IDs and URLs before switching routes while active.
 * Prefers the independently persisted ConfirmedRoutePair (or existing unconfirmed pending pair)
 * so chained failed switches always roll back to the last verified primary + fallback pair.
 */
fun beginRouteSwitch(
    cfg: AetherConfig,
    targetNode: ServerNode,
    commandId: Long,
    networkGen: Long = 0L,
    existingPending: PendingRouteSwitch? = null,
    confirmedPair: ConfirmedRoutePair? = null,
    nowMs: Long = System.currentTimeMillis()
): Pair<AetherConfig, PendingRouteSwitch> {
    val confPrimaryUrl = confirmedPair?.primaryUrl?.takeIf { it.isNotBlank() }
        ?: existingPending?.confirmedPrimaryUrl?.takeIf { it.isNotBlank() }
        ?: cfg.primaryUrl.trim()
    val confFallbackUrl = confirmedPair?.fallbackUrl
        ?: existingPending?.confirmedFallbackUrl
        ?: cfg.fallbackUrl.trim()
    val confPrimaryId = confirmedPair?.primaryId?.takeIf { it.isNotBlank() }
        ?: existingPending?.confirmedPrimaryId?.takeIf { it.isNotBlank() }
        ?: opaqueRouteIdForUrl(cfg.savedNodes, confPrimaryUrl, cfg.primaryNodeId)
    val confFallbackId = confirmedPair?.fallbackId?.takeIf { it.isNotBlank() }
        ?: existingPending?.confirmedFallbackId?.takeIf { it.isNotBlank() }
        ?: if (confFallbackUrl.isNotBlank()) opaqueRouteIdForUrl(cfg.savedNodes, confFallbackUrl, cfg.fallbackNodeId) else ""

    val nextPrimary = targetNode.url.trim()
    val targetId = targetNode.id.trim().ifBlank { opaqueRouteIdForUrl(cfg.savedNodes, nextPrimary) }
    val sameAsConfPrimary = confPrimaryUrl.isNotBlank() && routeUrlsEqual(confPrimaryUrl, nextPrimary) &&
        (confPrimaryId.isEmpty() || targetId.isEmpty() || confPrimaryId == targetId)
    val sameAsConfFallback = confFallbackUrl.isNotBlank() && routeUrlsEqual(confFallbackUrl, nextPrimary) &&
        (confFallbackId.isEmpty() || targetId.isEmpty() || confFallbackId == targetId)
    val (nextFallback, nextFallbackId) = when {
        confPrimaryUrl.isNotBlank() && !sameAsConfPrimary -> confPrimaryUrl to confPrimaryId
        confFallbackUrl.isNotBlank() && !sameAsConfFallback -> confFallbackUrl to confFallbackId
        else -> "" to ""
    }

    val pending = PendingRouteSwitch(
        confirmedPrimaryId = confPrimaryId,
        confirmedPrimaryUrl = confPrimaryUrl,
        confirmedFallbackId = confFallbackId,
        confirmedFallbackUrl = confFallbackUrl,
        targetId = targetId,
        targetUrl = nextPrimary,
        appliedPrimaryId = targetId,
        appliedPrimaryUrl = nextPrimary,
        appliedFallbackId = nextFallbackId,
        appliedFallbackUrl = nextFallback,
        commandId = commandId,
        networkGen = networkGen,
        pendingRevision = pendingSwitchRevGen.incrementAndGet(),
        retiredSuperseded = false,
        startedAtMs = nowMs
    )
    return cfg.copy(
        primaryUrl = nextPrimary,
        fallbackUrl = nextFallback,
        primaryNodeId = targetId,
        fallbackNodeId = nextFallbackId
    ) to pending
}

/**
 * Restores BOTH confirmed primaryUrl and fallbackUrl (resolving saved IDs after activity recreation
 * or edits) while preserving all unrelated newer edits or newer remote revisions in currentCfg.
 */
fun rollbackRouteSwitch(currentCfg: AetherConfig, pending: PendingRouteSwitch): AetherConfig {
    val resolvedPrimaryNode = pending.confirmedPrimaryId
        .takeIf { it.isNotBlank() }
        ?.let { id -> currentCfg.savedNodes.firstOrNull { it.id == id } }
    val resolvedPrimary = resolvedPrimaryNode?.url?.trim()?.takeIf { it.isNotBlank() }
        ?: pending.confirmedPrimaryUrl.trim()
    val resolvedPrimaryId = resolvedPrimaryNode?.id?.trim()
        ?: pending.confirmedPrimaryId.trim()
    val resolvedFallbackNode = pending.confirmedFallbackId
        .takeIf { it.isNotBlank() }
        ?.let { id -> currentCfg.savedNodes.firstOrNull { it.id == id } }
    val resolvedFallbackRaw = resolvedFallbackNode?.url?.trim()?.takeIf { it.isNotBlank() }
        ?: pending.confirmedFallbackUrl.trim()
    val resolvedFallbackIdRaw = resolvedFallbackNode?.id?.trim()
        ?: pending.confirmedFallbackId.trim()
    val sameRoute = resolvedFallbackRaw.isNotBlank() && routeUrlsEqual(resolvedFallbackRaw, resolvedPrimary) &&
        (resolvedFallbackIdRaw.isEmpty() || resolvedPrimaryId.isEmpty() || resolvedFallbackIdRaw == resolvedPrimaryId)
    val resolvedFallback = if (sameRoute) "" else resolvedFallbackRaw
    val resolvedFallbackId = if (sameRoute || resolvedFallback.isEmpty()) "" else resolvedFallbackIdRaw
    return currentCfg.copy(
        primaryUrl = resolvedPrimary,
        fallbackUrl = resolvedFallback,
        primaryNodeId = resolvedPrimaryId,
        fallbackNodeId = resolvedFallbackId
    )
}

fun resolvePreviousConfirmedNode(cfg: AetherConfig, pending: PendingRouteSwitch?): ServerNode? {
    if (pending == null || pending.confirmedPrimaryUrl.isBlank()) return null
    val byId = pending.confirmedPrimaryId.takeIf { it.isNotBlank() }?.let { id ->
        cfg.savedNodes.firstOrNull { it.id == id }
    }
    if (byId != null) return byId
    val byUrl = findSavedNodeForRoute(cfg.savedNodes, pending.confirmedPrimaryUrl)
    if (byUrl != null) return byUrl
    val host = try { URI(pending.confirmedPrimaryUrl).host ?: pending.confirmedPrimaryUrl } catch (_: Throwable) { pending.confirmedPrimaryUrl }
    return ServerNode(id = pending.confirmedPrimaryId.ifBlank { "prev_confirmed" }, name = host, url = pending.confirmedPrimaryUrl)
}

/**
 * Shared service-layer snapshot published atomically by AetherVpnService and consumed
 * by Home, foreground notification, Quick Settings tile, and home-screen widget.
 */
@Immutable
data class ServiceStateSnapshot(
    val commandId: Long = 0L,
    val networkGen: Long = 0L,
    val pendingRoamGen: Long = 0L,
    val confirmedRoamGen: Long = 0L,
    val serviceRunning: Boolean = false,
    val tunnelReady: Boolean = false,
    val connecting: Boolean = false,
    val reconnecting: Boolean = false,
    val roamFailed: Boolean = false,
    val disconnecting: Boolean = false,
    val networkOffline: Boolean = false,
    val networkHandoffConfirmed: Boolean = false,
    val autoRetryActive: Boolean = true,
    val connectedSinceElapsedMs: Long = 0L,
    val lastError: String? = null,
    val activeTransport: String = "",
    val activeEndpointAlias: String = "",
    val previousEndpointAlias: String? = null,
    val liveRateLine: String = ""
)

object AetherServiceStateStore {
    private val commandCounter = AtomicLong(0L)
    private val networkGenCounter = AtomicLong(0L)

    @Volatile
    var snapshot: ServiceStateSnapshot = ServiceStateSnapshot()
        private set

    fun nextCommandId(): Long = commandCounter.incrementAndGet()
    fun currentCommandId(): Long = commandCounter.get()
    fun adoptCommandId(id: Long): Long {
        while (true) {
            val cur = commandCounter.get()
            if (id <= cur) return id
            if (commandCounter.compareAndSet(cur, id)) return id
        }
    }
    fun nextNetworkGen(): Long = networkGenCounter.incrementAndGet()
    fun currentNetworkGen(): Long = networkGenCounter.get()

    fun update(transform: (ServiceStateSnapshot) -> ServiceStateSnapshot): ServiceStateSnapshot {
        synchronized(this) {
            val next = transform(snapshot)
            snapshot = next
            return next
        }
    }

    /**
     * Guard against late callbacks from canceled attempts or superseded network generations.
     */
    fun shouldAcceptCallback(
        callbackCommandId: Long,
        activeCommandId: Long,
        callbackNetworkGen: Long,
        activeNetworkGen: Long
    ): Boolean {
        if (callbackCommandId <= 0L || callbackCommandId != activeCommandId) return false
        if (callbackNetworkGen < activeNetworkGen) return false
        return true
    }
}

/**
 * Raw telemetry snapshot parsed from Aethermobile.getStatsJSON() including Track A mobile fields.
 */
@Immutable
data class HorizonTelemetrySample(
    val running: Boolean = false,
    val endpoint: String = "",
    val routeId: String = "",
    val carriers: Int = 0,
    val streams: Int = 0,
    val rttMs: Long = 0L,
    val jitterMs: Long = 0L,
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val failovers: Long = 0L,
    val downMbps: Double? = null,
    val upMbps: Double? = null,
    val activeTransport: String = "",
    val udpMode: String = "",
    val selectedAppQuicMode: String = "",
    val effectiveAppQuicMode: String = "",
    val effectiveAppQuicReason: String = "",
    val nativeDatagramsActive: Boolean = false,
    val tunBacklogUs: Long = 0L,
    val tunInboundInjectUs: Long = 0L,
    val tunOutboundWriteUs: Long = 0L,
    val clientAdmissionUs: Long = 0L,
    val staleGenDrops: Long = 0L,
    val udpSendErrors: Map<String, Long> = emptyMap(),
    val roamCommandId: Long = 0L,
    val roamGeneration: Long = 0L,
    val roamConfirmedGeneration: Long = 0L,
    val roamState: String = "",
    val pathReady: Boolean = true,
    val downHistory60: List<Float> = emptyList(),
    val upHistory60: List<Float> = emptyList(),
    val historySamples: Int = 0,
    val zeroCopyActive: Boolean = false,
    val realityActive: Boolean = false,
    val pqActive: Boolean = false,
    val pqLevel: String = "",
    val transcriptBound: Boolean = false,
    val echAccepted: Boolean = false,
    val fakeIpActive: Boolean = false,
    val fakeIpEntries: Int = 0,
    val handshakeMs: Long = 0L,
    val protocolVersion: Int = 1,
    val ratchetEpoch: Int = 0,
    val zeroRttUsed: Boolean = false,
    val fecRecovered: Long = 0L,
    val sackRetransmits: Long = 0L,
    val splitUploadConfirmed: Boolean = false,
    val splitDownloadConfirmed: Boolean = false,
    val controlTransport: String = "",
    val dataTransport: String = "",
    val lastDataTransport: String = "",
    val lastDataAtMs: Long = 0L,
    val activeH3Streams: Int = 0,
    val activeH2Streams: Int = 0,
    val dataOpensH3: Long = 0L,
    val dataOpensH2: Long = 0L,
    val dataFallbacksToH2: Long = 0L,
    val h3FallbackReason: String = "",
    val resolvedOuterPolicy: String = "",
    val sessionGeneration: Long = 0L,
    val networkGeneration: Long = 0L,
    val splitUploadTransport: String = "",
    val splitDownloadTransport: String = "",
    val statsAtMs: Long = 0L,
    val shadowProbesStartedH3: Long = 0L,
    val shadowProbesStartedH2: Long = 0L,
    val shadowProbesSucceeded: Long = 0L,
    val shadowProbesTimedOut: Long = 0L,
    val shadowProbesUnsupported: Long = 0L,
    val shadowProbeBytesRx: Long = 0L
)

/**
 * Single immutable live transport snapshot shared identically across Home,
 * the Connection details sheet, and Activity. Excludes idle warm pools, probes,
 * control channels, and retired network generations from live data counts.
 */
@Immutable
data class LiveTransportSnapshot(
    val sessionGeneration: Long = 0L,
    val networkGeneration: Long = 0L,
    val timestampMs: Long = 0L,
    val engineLabel: String = "",
    val primaryWording: String = "Transport unavailable",
    val policySecondaryLine: String = "Auto · HTTP/2 fallback allowed",
    val controlTransportLabel: String = "",
    val activeH3Streams: Int = 0,
    val activeH2Streams: Int = 0,
    val hasConfirmedH3FailureFallback: Boolean = false,
    val fallbackExplanation: String? = null,
    val splitUploadStatus: String? = null,
    val splitDownloadStatus: String? = null
)

enum class TimelineEventKind {
    CONNECTED,
    NETWORK_CHANGED,
    FALLBACK,
    RESTORED,
    DISCONNECTED
}

/**
 * Privacy-preserving session timeline entry (no domains, addresses, access keys, or payloads).
 */
@Immutable
data class SessionTimelineEvent(
    val id: Long,
    val timestampMs: Long,
    val kind: TimelineEventKind,
    val title: String,
    val detail: String
)

/**
 * Bounded in-memory transfer sample distinguishing measured zero (0f) from unavailable/gap (null).
 */
@Immutable
data class ThroughputHistoryPoint(
    val timestampMs: Long,
    val downMbps: Float?,
    val upMbps: Float?
)

fun appendBoundedThroughputHistory(
    existing: List<ThroughputHistoryPoint>,
    point: ThroughputHistoryPoint,
    maxPoints: Int = 300
): List<ThroughputHistoryPoint> {
    if (maxPoints <= 0) return emptyList()
    val next = if (existing.size >= maxPoints) {
        existing.subList(existing.size - maxPoints + 1, existing.size) + point
    } else {
        existing + point
    }
    return next
}

/**
 * Deduplicates consecutive retries of the same kind+title+detail so the session timeline stays calm.
 */
fun appendSessionTimelineEvent(
    existing: List<SessionTimelineEvent>,
    kind: TimelineEventKind,
    title: String,
    detail: String,
    timestampMs: Long = System.currentTimeMillis(),
    maxEvents: Int = 24
): List<SessionTimelineEvent> {
    val last = existing.firstOrNull()
    if (last != null && last.kind == kind && last.title == title && last.detail == detail) {
        return existing
    }
    val nextId = (last?.id ?: 0L) + 1L
    val entry = SessionTimelineEvent(
        id = nextId,
        timestampMs = timestampMs,
        kind = kind,
        title = title,
        detail = detail
    )
    return (listOf(entry) + existing).take(maxEvents)
}

@Immutable
data class SettingsSearchEntry(
    val destination: HorizonSettingsDestination,
    val title: String,
    val group: String,
    val aliases: List<String>
)

val HORIZON_SETTINGS_SEARCH_INDEX: List<SettingsSearchEntry> = listOf(
    SettingsSearchEntry(
        destination = HorizonSettingsDestination.PROTOCOL,
        title = "Protocol & transport",
        group = "Connection",
        aliases = listOf(
            "protocol", "transport", "connection preference", "alpn", "quic", "tunnel http/3",
            "tunnel h3", "http/3", "http3", "http/2", "http2", "http/1.1", "h3", "h2", "spectra",
            "quanta", "vortex", "strata", "phantom", "helix", "ws", "websocket", "carriers",
            "split", "domain", "direct", "edge", "strict", "fallback", "window", "gaming", "keepalive", "fec"
        )
    ),
    SettingsSearchEntry(
        destination = HorizonSettingsDestination.APPS_ROUTING,
        title = "Apps & routing",
        group = "Connection",
        aliases = listOf(
            "apps", "routing", "split", "split tunneling", "bypass", "include", "exclude",
            "lan", "local network", "per-app", "package", "domains", "cidr", "direct", "proxy", "block"
        )
    ),
    SettingsSearchEntry(
        destination = HorizonSettingsDestination.DNS_ADBLOCK,
        title = "DNS & ad blocking",
        group = "Privacy",
        aliases = listOf(
            "dns", "adblock", "ad blocking", "doh", "doq", "dot", "adguard", "cloudflare",
            "quad9", "fakeip", "aaaa", "ipv6", "hagezi", "oisd", "filter", "allowlist", "blocklist",
            "sni", "app quic", "udp", "datagram", "auto-connect", "auto connect", "boot", "battery", "kill switch", "sync"
        )
    ),
    SettingsSearchEntry(
        destination = HorizonSettingsDestination.ENCRYPTION,
        title = "Encryption & privacy",
        group = "Privacy",
        aliases = listOf(
            "encryption", "privacy", "stealth", "cipher", "xchacha20", "aes", "post-quantum", "pq",
            "ml-kem", "ech", "sni", "host", "header", "headers", "referer", "user agent", "ua",
            "fingerprint", "fragment", "record split", "wire mask", "padding", "morph", "path", "totp"
        )
    ),
    SettingsSearchEntry(
        destination = HorizonSettingsDestination.ACCESS_KEYS,
        title = "Access keys",
        group = "App",
        aliases = listOf(
            "access", "key", "keys", "psk", "secret", "import", "export", "share", "link",
            "aether://", "diagnostics", "redacted", "credentials"
        )
    ),
    SettingsSearchEntry(
        destination = HorizonSettingsDestination.APPEARANCE,
        title = "Appearance",
        group = "App",
        aliases = listOf(
            "appearance", "theme", "dark", "light", "system", "accent", "color", "amoled",
            "motion", "reduced motion", "animation", "legacy", "ui"
        )
    ),
    SettingsSearchEntry(
        destination = HorizonSettingsDestination.UPDATES,
        title = "Updates",
        group = "App",
        aliases = listOf(
            "updates", "version", "build", "release", "apk", "sha256", "signature", "changelog"
        )
    )
)

fun filterSettingsDestinations(query: String): List<HorizonSettingsDestination> {
    val q = query.trim().lowercase(Locale.US)
    if (q.isEmpty()) return HORIZON_SETTINGS_SEARCH_INDEX.map { it.destination }
    val terms = q.split(Regex("\\s+")).filter { it.isNotEmpty() }
    return HORIZON_SETTINGS_SEARCH_INDEX
        .filter { entry ->
            terms.all { term ->
                entry.title.lowercase(Locale.US).contains(term) ||
                    entry.group.lowercase(Locale.US).contains(term) ||
                    entry.aliases.any { it.contains(term) }
            }
        }
        .map { it.destination }
}

@Immutable
data class CompatibilityNotice(
    val title: String,
    val detail: String,
    val severity: NoticeSeverity = NoticeSeverity.INFO
)

enum class NoticeSeverity { INFO, WARNING, ERROR }

@Immutable
data class CompatibilityReport(
    val selectedRow: String,
    val activeNowRow: String,
    val appliesAfterReconnectRow: String,
    val notices: List<CompatibilityNotice>,
    val whyThisConnectionSummary: String,
    val applyDisabledReason: String? = null
)

@Immutable
data class AetherDisplayState(
    val phase: ConnectionPhase,
    val eyebrow: String,
    val headline: String,
    val subtitle: String,
    val primaryActionLabel: String,
    val primaryActionEnabled: Boolean,
    val secondaryActionLabel: String?,
    val elapsedSec: Long?,
    val routeAlias: String,
    val previousRouteAlias: String?,
    val usingFallbackLabel: String?,
    val routeSubtitle: String,
    val routeRttText: String,
    val downRateText: String,
    val upRateText: String,
    val downHistory60: List<Float>,
    val upHistory60: List<Float>,
    val historySamples: Int,
    val trafficScopeSummary: String,
    val hasPendingConfigChanges: Boolean,
    val pendingChangesDetail: String,
    val serverSyncFailed: Boolean,
    val sanitizedError: String?,
    val compatibility: CompatibilityReport,
    val notificationTitle: String,
    val notificationText: String,
    val tileSubtitle: String,
    val widgetStatus: String,
    val widgetAction: String,
    val compactDurationText: String = "",
    val liveTransport: LiveTransportSnapshot = LiveTransportSnapshot(),
    val policyCapability: TransportPolicyCapability = TransportPolicyCapability(
        engine = "auto",
        isFixedTransport = false
    )
)

fun sanitizeConnectionError(raw: String?): String? {
    val clean = raw?.trim().orEmpty()
    if (clean.isEmpty()) return null
    val lower = clean.lowercase(Locale.US)
    return when {
        lower.contains("cancel") -> null
        lower.contains("include-only") -> "Select at least one installed app before connecting."
        lower.contains("set aether_psk") -> "Add an access key before connecting."
        lower.contains("add a server endpoint") -> "Add a server endpoint before connecting."
        lower.contains("timeout") || lower.contains("deadline") -> "Connection timed out. Server did not respond."
        lower.contains("refused") -> "Server refused the connection."
        lower.contains("no such host") || lower.contains("dns") -> "Could not resolve server address."
        lower.contains("tls") || lower.contains("handshake") || lower.contains("certificate") -> "Secure handshake failed."
        lower.contains("auth") || lower.contains("unauthorized") || lower.contains("401") || lower.contains("403") -> "Authentication failed. Check your access key."
        lower.contains("network is unreachable") || lower.contains("no route") -> "Network is unreachable."
        else -> clean.replace(Regex("[A-Za-z0-9_+/=-]{28,}"), "[redacted]").take(140)
    }
}

fun formatHorizonRateMbps(mbps: Double?): String {
    if (mbps == null || !mbps.isFinite() || mbps < 0.0) return "—"
    if (mbps < 0.005) return "0"
    return when {
        mbps >= 100.0 -> String.format(Locale.US, "%.0f", mbps)
        mbps >= 10.0 -> String.format(Locale.US, "%.1f", mbps)
        else -> String.format(Locale.US, "%.2f", mbps)
    }
}

fun formatHorizonDuration(sec: Long): String {
    val safe = sec.coerceAtLeast(0L)
    val h = safe / 3600
    val m = (safe % 3600) / 60
    val s = safe % 60
    return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
}

fun formatCompactSessionDuration(sec: Long): String {
    val safe = sec.coerceAtLeast(0L)
    val h = safe / 3600
    val m = (safe % 3600) / 60
    return when {
        h > 0 -> "${h}h ${m}m"
        m > 0 -> "$m min"
        else -> "< 1 min"
    }
}

fun formatRelativeTimeAgo(eventMs: Long, nowMs: Long): String {
    if (eventMs <= 0L || nowMs <= 0L) return ""
    val diffSec = ((nowMs - eventMs) / 1000L).coerceAtLeast(0L)
    return when {
        diffSec < 15L -> "just now"
        diffSec < 60L -> "${diffSec}s ago"
        diffSec < 3600L -> "${diffSec / 60} min ago"
        else -> "${diffSec / 3600}h ago"
    }
}

private fun humanOuterProtoShort(raw: String): String = when (raw.trim().lowercase(Locale.US)) {
    "h3", "direct-quic", "quic" -> "HTTP/3 (QUIC)"
    "h2", "reality-h2" -> "HTTP/2"
    "h3+h2" -> "HTTP/3 + HTTP/2"
    "http/1.1", "http1", "h1", "ws" -> "HTTP/1.1"
    else -> raw.trim()
}

private fun humanOuterProtoBrief(raw: String): String = when (raw.trim().lowercase(Locale.US)) {
    "h3", "direct-quic", "quic" -> "HTTP/3"
    "h2", "reality-h2" -> "HTTP/2"
    "h3+h2" -> "HTTP/3 + HTTP/2"
    "http/1.1", "http1", "h1", "ws" -> "HTTP/1.1"
    else -> raw.trim()
}

private fun confirmedH3FailureExplanation(reason: String, fallbackCount: Long): String? = when (reason.trim().lowercase(Locale.US)) {
    "h3_dial_failed" -> "An HTTP/3 (QUIC) connection attempt failed on this network, so traffic moved to HTTP/2."
    "h3_stream_error_rollover" -> "An HTTP/3 stream failed during transfer, so streams rolled over to HTTP/2."
    "control_resume_h2_fallback" -> "Control session resumed over HTTP/2 after an HTTP/3 resume attempt failed."
    "endpoint_cleartext" -> "This endpoint uses cleartext HTTP/WS, where HTTP/3 is unavailable."
    "endpoint_tcp_only_paas" -> "This endpoint is TCP-only (Railway/Render), so HTTP/2 is used."
    "policy_require_h2" -> "Your preference is set to HTTP/2 only."
    else -> if (fallbackCount > 0L) {
        "An HTTP/3 attempt did not succeed, so Aether fell back to HTTP/2."
    } else null
}

private fun isConfirmedH3AttemptFailure(reason: String, fallbackCount: Long): Boolean {
    val norm = reason.trim().lowercase(Locale.US)
    if (norm == "h3_dial_failed" || norm == "h3_stream_error_rollover" || norm == "control_resume_h2_fallback") {
        return true
    }
    return fallbackCount > 0L && norm != "policy_require_h2" && norm != "endpoint_cleartext" && norm != "endpoint_tcp_only_paas"
}

/**
 * Produces the single immutable LiveTransportSnapshot shared by Home, Connection details, and Activity.
 * Follows the exact Home wording table and clears stale evidence when disconnected or roaming.
 */
fun resolveLiveTransportSnapshot(
    cfg: AetherConfig,
    telemetry: HorizonTelemetrySample,
    isConnected: Boolean,
    policyCapability: TransportPolicyCapability = resolveTransportPolicyCapability(cfg),
    nowWallMs: Long = System.currentTimeMillis()
): LiveTransportSnapshot {
    val activeLower = telemetry.activeTransport.trim().lowercase(Locale.US)
    val engineName = when {
        activeLower.startsWith("spectra") -> "Spectra"
        activeLower.startsWith("quanta") -> "Quanta"
        activeLower.startsWith("strata") -> "Strata"
        activeLower.startsWith("phantom") -> "PHANTOM"
        activeLower.startsWith("vortex") -> "Vortex"
        activeLower.startsWith("helix") -> "Helix"
        activeLower == "ws" -> "WebSocket"
        else -> humanTransportName(policyCapability.engine)
    }

    if (!isConnected || !telemetry.pathReady) {
        return LiveTransportSnapshot(
            sessionGeneration = 0L,
            networkGeneration = 0L,
            timestampMs = 0L,
            engineLabel = engineName,
            primaryWording = "$engineName · Not connected",
            policySecondaryLine = policyCapability.policySecondaryLine,
            controlTransportLabel = "",
            activeH3Streams = 0,
            activeH2Streams = 0,
            hasConfirmedH3FailureFallback = false,
            fallbackExplanation = null,
            splitUploadStatus = if (cfg.domainMode.equals("split", ignoreCase = true)) "Not connected" else null,
            splitDownloadStatus = if (cfg.domainMode.equals("split", ignoreCase = true)) "Not connected" else null
        )
    }

    val dataRaw = telemetry.dataTransport.trim().lowercase(Locale.US)
    val lastRaw = telemetry.lastDataTransport.trim().lowercase(Locale.US)
    val ctrlRaw = telemetry.controlTransport.trim().lowercase(Locale.US)
    val h3Streams = telemetry.activeH3Streams.coerceAtLeast(0)
    val h2Streams = telemetry.activeH2Streams.coerceAtLeast(0)
    val confirmedH3Fail = isConfirmedH3AttemptFailure(telemetry.h3FallbackReason, telemetry.dataFallbacksToH2)
    val fallbackExpl = confirmedH3FailureExplanation(telemetry.h3FallbackReason, telemetry.dataFallbacksToH2)
    val refNowMs = if (telemetry.statsAtMs > 0L) maxOf(telemetry.statsAtMs, nowWallMs) else nowWallMs

    val primaryWording = when {
        dataRaw == "h3+h2" || (h3Streams > 0 && h2Streams > 0) ->
            "$engineName · HTTP/3 + HTTP/2"

        dataRaw == "h3" || dataRaw == "direct-quic" || (h3Streams > 0 && h2Streams == 0) ->
            "$engineName · HTTP/3 (QUIC)"

        (dataRaw == "h2" || dataRaw == "reality-h2" || h2Streams > 0) && confirmedH3Fail ->
            "$engineName · HTTP/2 · QUIC attempt failed"

        dataRaw == "h2" || dataRaw == "reality-h2" || h2Streams > 0 ->
            "$engineName · HTTP/2"

        dataRaw == "http/1.1" ->
            "$engineName · HTTP/1.1"

        dataRaw == "idle" && lastRaw.isNotEmpty() && telemetry.lastDataAtMs > 0L -> {
            val age = formatRelativeTimeAgo(telemetry.lastDataAtMs, refNowMs)
            if (age.isNotEmpty()) {
                "Last used ${humanOuterProtoBrief(lastRaw)} · $age"
            } else {
                "Last used ${humanOuterProtoBrief(lastRaw)}"
            }
        }

        dataRaw == "idle" -> "Connected · Idle"

        lastRaw.isNotEmpty() && telemetry.lastDataAtMs > 0L -> {
            val age = formatRelativeTimeAgo(telemetry.lastDataAtMs, refNowMs)
            if (age.isNotEmpty()) {
                "Last used ${humanOuterProtoBrief(lastRaw)} · $age"
            } else {
                "Last used ${humanOuterProtoBrief(lastRaw)}"
            }
        }

        else -> "Transport unavailable"
    }

    val splitEnabled = cfg.domainMode.equals("split", ignoreCase = true)
    val splitUpStatus = if (splitEnabled) {
        val t = humanOuterProtoShort(telemetry.splitUploadTransport)
        when {
            telemetry.splitUploadConfirmed && t.isNotBlank() -> "$t · confirmed"
            telemetry.splitUploadConfirmed -> "Confirmed"
            else -> "Waiting"
        }
    } else null
    val splitDownStatus = if (splitEnabled) {
        val t = humanOuterProtoShort(telemetry.splitDownloadTransport)
        when {
            telemetry.splitDownloadConfirmed && t.isNotBlank() -> "$t · confirmed"
            telemetry.splitDownloadConfirmed -> "Confirmed"
            else -> "Waiting"
        }
    } else null

    return LiveTransportSnapshot(
        sessionGeneration = telemetry.sessionGeneration,
        networkGeneration = telemetry.networkGeneration,
        timestampMs = telemetry.statsAtMs,
        engineLabel = engineName,
        primaryWording = primaryWording,
        policySecondaryLine = policyCapability.policySecondaryLine,
        controlTransportLabel = if (ctrlRaw.isNotEmpty()) humanOuterProtoShort(ctrlRaw) else "",
        activeH3Streams = h3Streams,
        activeH2Streams = h2Streams,
        hasConfirmedH3FailureFallback = confirmedH3Fail,
        fallbackExplanation = fallbackExpl,
        splitUploadStatus = splitUpStatus,
        splitDownloadStatus = splitDownStatus
    )
}

fun humanTransportName(raw: String): String = when (normalizeTransport(raw, allowBlank = true)) {
    "spectra" -> "Spectra"
    "quanta" -> "Quanta"
    "strata" -> "Strata"
    "phantom" -> "PHANTOM"
    "vortex" -> "Vortex"
    "helix" -> "Helix"
    "ws" -> "WebSocket"
    "h3" -> "HTTP/3"
    "auto" -> "Auto"
    else -> raw.trim().ifBlank { "Auto" }
}

fun humanCarrierLabel(activeTransportRaw: String, realityActive: Boolean = false): String {
    val lower = activeTransportRaw.trim().lowercase(Locale.US)
    return when {
        lower.isEmpty() -> ""
        realityActive || lower.contains("reality") -> "REALITY TLS"
        lower.contains("h3-dgram") -> "HTTP/3 + Datagrams"
        lower.contains("h3") || lower.contains("quic") -> "HTTP/3"
        lower.contains("h2") || lower.contains("grpc") -> "HTTP/2"
        lower.contains("ws") -> "WebSocket"
        lower.contains("spectra") -> "Spectra"
        lower.contains("quanta") -> "Quanta"
        lower.contains("strata") -> "Strata"
        lower.contains("phantom") -> "PHANTOM"
        lower.contains("vortex") -> "Vortex"
        lower.contains("helix") -> "Helix"
        else -> activeTransportRaw.trim()
    }
}

/**
 * Resolves the display alias for the active route.
 * When connected, matches the opaque dialed route_id first (accurately distinguishing same-alias
 * nodes and distinct ports/paths on one host), then falls back to display name or selected node.
 * Never infers a country from an edge IP and never exposes credential-bearing URLs.
 */
fun resolveSavedRouteAlias(
    cfg: AetherConfig,
    connectedRouteId: String = "",
    connectedEndpoint: String = ""
): String {
    val cleanId = connectedRouteId.trim()
    if (cleanId.isNotEmpty()) {
        val byId = cfg.savedNodes.firstOrNull { it.id.trim() == cleanId }
        if (byId != null && byId.name.isNotBlank()) return byId.name.trim()
        if (cfg.primaryUrl.isNotBlank() && opaqueRouteIdForUrl(cfg.savedNodes, cfg.primaryUrl, cfg.primaryNodeId) == cleanId) {
            return try { URI(cfg.primaryUrl.trim()).host?.takeIf { it.isNotBlank() } ?: "Primary" } catch (_: Throwable) { "Primary" }
        }
        if (cfg.fallbackUrl.isNotBlank() && opaqueRouteIdForUrl(cfg.savedNodes, cfg.fallbackUrl, cfg.fallbackNodeId) == cleanId) {
            return try { URI(cfg.fallbackUrl.trim()).host?.takeIf { it.isNotBlank() } ?: "Fallback" } catch (_: Throwable) { "Fallback" }
        }
    }
    val cleanConnected = connectedEndpoint.trim()
    val useConnected = cleanConnected.isNotBlank() &&
        !cleanConnected.equals("connected", ignoreCase = true) &&
        !cleanConnected.equals("disconnected", ignoreCase = true)
    if (useConnected) {
        val matchedByName = cfg.savedNodes.firstOrNull { it.name.trim().equals(cleanConnected, ignoreCase = true) }
        if (matchedByName != null) return matchedByName.name.trim()
        val matchedByUrl = findSavedNodeForRoute(cfg.savedNodes, cleanConnected)
        if (matchedByUrl != null && matchedByUrl.name.isNotBlank()) return matchedByUrl.name.trim()
        return try { URI(cleanConnected).host?.takeIf { it.isNotBlank() } ?: cleanConnected } catch (_: Throwable) { cleanConnected }
    }
    val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
    if (activeUrl.isBlank()) return "No server selected"
    val activeNodeId = if (cfg.primaryUrl.isNotBlank()) cfg.primaryNodeId else cfg.fallbackNodeId
    val saved = findSavedNodeForRoute(cfg.savedNodes, activeUrl, activeNodeId)
    if (saved != null && saved.name.isNotBlank()) return saved.name.trim()
    return try {
        URI(activeUrl).host?.takeIf { it.isNotBlank() } ?: activeUrl
    } catch (_: Throwable) {
        activeUrl
    }
}

fun summarizeTrafficScope(
    splitAppMode: String,
    bypassApps: String,
    bypassLan: Boolean
): String {
    val apps = bypassApps.split(",").map { it.trim() }.filter { it.isNotEmpty() }
    val count = apps.size
    val appPart = if (splitAppMode.equals("include", ignoreCase = true)) {
        when (count) {
            0 -> "No apps selected (include-only)"
            1 -> "Only 1 app uses VPN"
            else -> "Only $count apps use VPN"
        }
    } else {
        when (count) {
            0 -> "All apps"
            1 -> "1 app bypasses VPN"
            else -> "$count apps bypass VPN"
        }
    }
    return if (bypassLan) "$appPart · LAN bypassed" else appPart
}

fun hasUsableProfile(cfg: AetherConfig): Boolean =
    cfg.psk.trim().isNotEmpty() && (cfg.primaryUrl.trim().isNotEmpty() || cfg.fallbackUrl.trim().isNotEmpty())

/**
 * Single capability and compatibility model driving Protocol screen rows,
 * Activity "Why this connection?" sheet, and Settings validation.
 */
fun humanAppQuicMode(raw: String): String = when (raw.trim().lowercase(Locale.US)) {
    "native_datagrams" -> "Native QUIC datagrams"
    "tcp_fallback", "force_tcp" -> "App QUIC → TCP/443"
    "full" -> "App QUIC active"
    "dns_only" -> "App QUIC DNS-only"
    else -> raw.trim().replace('_', ' ').replaceFirstChar { ch -> ch.titlecase(Locale.US) }
}

fun humanAppQuicReason(raw: String): String = when (raw.trim().lowercase(Locale.US)) {
    "udp_non_dns_disabled" -> "Non-DNS UDP is disabled; only DNS uses UDP."
    "udp_443_blocked_by_user" -> "App QUIC is forced to TCP on port 443 by your setting."
    "udp_443_tunneled_explicit" -> "App QUIC UDP/443 is tunneled directly as requested."
    "native_quic_datagrams_active" -> "Native QUIC datagrams are active for low-latency app UDP."
    "h3_tunnel_without_app_datagrams" -> "HTTP/3 is active for the tunnel; app QUIC falls back to TCP/443 because this route has no native datagrams."
    "h2_or_tcp_tunnel_no_datagrams" -> "Tunnel is over HTTP/2 or TCP; app QUIC falls back to TCP/443 to avoid UDP-over-TCP stalls."
    else -> raw.trim().replace('_', ' ').replaceFirstChar { ch -> ch.titlecase(Locale.US) }
}

fun resolveCompatibility(
    cfg: AetherConfig,
    telemetry: HorizonTelemetrySample,
    isConnected: Boolean,
    serverSyncFailed: Boolean = false,
    hasPendingReconnectChanges: Boolean = false
): CompatibilityReport {
    val selectedProto = humanTransportName(cfg.transport)
    val selectedQuic = when (cfg.quicMode.lowercase(Locale.US)) {
        "full" -> "App QUIC On"
        "force_tcp" -> "App QUIC TCP"
        "dns_only" -> "App QUIC DNS-only"
        else -> "App QUIC Auto"
    }
    val selectedRow = buildString {
        append(selectedProto)
        append(" · ")
        append(selectedQuic)
        if (cfg.domainMode.equals("split", ignoreCase = true)) {
            append(" · Split domains")
        }
    }

    val activeCarrier = humanCarrierLabel(telemetry.activeTransport, telemetry.realityActive)
    val activeNowRow = when {
        !isConnected -> "Not connected"
        activeCarrier.isBlank() -> "Checking connection"
        else -> buildString {
            append(activeCarrier)
            if (telemetry.effectiveAppQuicMode.isNotBlank()) {
                append(" · ")
                append(humanAppQuicMode(telemetry.effectiveAppQuicMode))
            }
        }
    }

    val appliesAfterReconnectRow = when {
        hasPendingReconnectChanges -> "Pending saved changes apply on next reconnect"
        isConnected -> "Current settings are active"
        else -> "Selected settings apply when you connect"
    }

    val notices = mutableListOf<CompatibilityNotice>()
    var applyDisabledReason: String? = null

    val lowerActive = telemetry.activeTransport.lowercase(Locale.US)
    val activeIsH2 = lowerActive.contains("h2") || lowerActive.contains("grpc")
    val activeIsH3 = lowerActive.contains("h3") || lowerActive.contains("quic")
    val isSpectraSelected = normalizeTransport(cfg.transport) == "spectra" || lowerActive.contains("spectra")

    // Exact user-facing compatibility explanations from Round 12 §4
    if (isConnected && isSpectraSelected && activeIsH2 &&
        cfg.quicMode.equals("auto", ignoreCase = true) && !telemetry.nativeDatagramsActive
    ) {
        notices.add(
            CompatibilityNotice(
                title = "HTTP/2 tunnel fallback",
                detail = "The tunnel uses HTTP/2. Apps using the VPN can fall back to TCP on port 443.",
                severity = NoticeSeverity.INFO
            )
        )
    } else if (isConnected && activeIsH3 && !telemetry.nativeDatagramsActive &&
        !cfg.quicMode.equals("force_tcp", ignoreCase = true)
    ) {
        notices.add(
            CompatibilityNotice(
                title = "Native app datagrams unavailable",
                detail = "HTTP/3 is active for the tunnel. This route doesn't support native app datagrams.",
                severity = NoticeSeverity.INFO
            )
        )
    }

    if (isConnected && cfg.domainMode.equals("split", ignoreCase = true)) {
        val ulOk = telemetry.splitUploadConfirmed
        val dlOk = telemetry.splitDownloadConfirmed
        if (ulOk.xor(dlOk) || (!ulOk && !dlOk && telemetry.carriers == 1)) {
            val legDetail = "Upload leg: ${if (ulOk) "confirmed" else "waiting"} · Download leg: ${if (dlOk) "confirmed" else "waiting"}"
            notices.add(
                CompatibilityNotice(
                    title = "Waiting for the second connection.",
                    detail = legDetail,
                    severity = NoticeSeverity.WARNING
                )
            )
        }
    }

    if (cfg.splitAppMode.equals("include", ignoreCase = true) && cfg.bypassSet().isEmpty()) {
        val msg = "Select at least one installed app."
        applyDisabledReason = msg
        notices.add(
            CompatibilityNotice(
                title = "Include-only list is empty",
                detail = msg,
                severity = NoticeSeverity.WARNING
            )
        )
    }

    if (serverSyncFailed) {
        notices.add(
            CompatibilityNotice(
                title = "Saved on this phone. Server sync failed.",
                detail = "Your changes are saved locally. Use Retry sync to push them to the server without reconnecting twice.",
                severity = NoticeSeverity.WARNING
            )
        )
    }

    val whySummary = when {
        !isConnected -> "Start the VPN to see the negotiated transport, carrier, and app QUIC path."
        notices.isNotEmpty() -> notices.joinToString("\n\n") { "${it.title}\n${it.detail}" }
        telemetry.effectiveAppQuicReason.isNotBlank() -> humanAppQuicReason(telemetry.effectiveAppQuicReason)
        else -> "Selected $selectedProto is active over ${activeCarrier.ifBlank { selectedProto }}."
    }

    return CompatibilityReport(
        selectedRow = selectedRow,
        activeNowRow = activeNowRow,
        appliesAfterReconnectRow = appliesAfterReconnectRow,
        notices = notices,
        whyThisConnectionSummary = whySummary,
        applyDisabledReason = applyDisabledReason
    )
}

/**
 * Pure reducer producing the single immutable AetherDisplayState shared by Home,
 * foreground notification, Quick Settings tile, and home-screen widget.
 */
fun resolveDisplayState(
    cfg: AetherConfig,
    service: ServiceStateSnapshot,
    telemetry: HorizonTelemetrySample,
    nowElapsedMs: Long,
    permissionDeclined: Boolean = false,
    appliedBypassApps: String? = null,
    appliedSplitAppMode: String? = null,
    appliedBypassLan: Boolean? = null,
    hasOtherPendingConfigChanges: Boolean = false,
    serverSyncFailed: Boolean = false,
    pendingRouteSwitch: PendingRouteSwitch? = null
): AetherDisplayState {
    val usable = hasUsableProfile(cfg)
    val sanitizedErr = sanitizeConnectionError(service.lastError)

    // Go core handoff readiness gating: an active old instance with stale transport/carrier/RTT
    // MUST NOT produce Connected while a roam transition is still pending or failed!
    val roamPending = service.reconnecting ||
        telemetry.roamState.equals("reconnecting", ignoreCase = true) ||
        (service.pendingRoamGen > 0L && telemetry.roamConfirmedGeneration < service.pendingRoamGen) ||
        (telemetry.running && !telemetry.pathReady && !telemetry.roamState.equals("failed", ignoreCase = true))
    val roamFailed = telemetry.running && telemetry.roamState.equals("failed", ignoreCase = true)

    val phase = when {
        !usable && !service.serviceRunning && !service.connecting -> ConnectionPhase.NO_PROFILE
        service.disconnecting -> ConnectionPhase.DISCONNECTING
        service.networkOffline && (service.serviceRunning || service.connecting || service.reconnecting) -> ConnectionPhase.OFFLINE
        roamFailed -> ConnectionPhase.FAILED
        roamPending -> ConnectionPhase.RECONNECTING
        service.connecting && !telemetry.running -> ConnectionPhase.CONNECTING
        (telemetry.running && telemetry.pathReady) || (service.serviceRunning && service.tunnelReady && !roamPending) -> ConnectionPhase.CONNECTED
        sanitizedErr != null -> ConnectionPhase.FAILED
        else -> ConnectionPhase.DISCONNECTED
    }

    val isConnected = phase == ConnectionPhase.CONNECTED
    // When connected, display the actual connected route by opaque route_id (including fallback!)
    val routeAlias = if (isConnected) {
        resolveSavedRouteAlias(cfg, telemetry.routeId, telemetry.endpoint)
    } else {
        resolveSavedRouteAlias(cfg)
    }
    val readinessKnown = isConnected && telemetry.pathReady &&
        (telemetry.activeTransport.isNotBlank() || telemetry.carriers > 0 || telemetry.rttMs > 0L)

    val appliedApps = if (isConnected && appliedBypassApps != null) appliedBypassApps else cfg.bypassApps
    val appliedMode = if (isConnected && appliedSplitAppMode != null) appliedSplitAppMode else cfg.splitAppMode
    val appliedLan = if (isConnected && appliedBypassLan != null) appliedBypassLan else cfg.bypassLan
    val scopeChanged = isConnected && (
        (appliedBypassApps != null && appliedBypassApps != cfg.bypassApps) ||
        (appliedSplitAppMode != null && appliedSplitAppMode != cfg.splitAppMode) ||
        (appliedBypassLan != null && appliedBypassLan != cfg.bypassLan)
    )
    val hasPendingChanges = isConnected && (scopeChanged || hasOtherPendingConfigChanges)
    val pendingDetail = when {
        scopeChanged && hasOtherPendingConfigChanges -> "App routing and transport changes will apply after reconnect."
        scopeChanged -> "Saved app & LAN rules differ from active tunnel. Reconnect to apply."
        hasOtherPendingConfigChanges -> "Saved settings require reconnecting the tunnel."
        else -> ""
    }

    val trafficScope = summarizeTrafficScope(appliedMode, appliedApps, appliedLan)
    val elapsedSec = if (isConnected && service.connectedSinceElapsedMs > 0L && nowElapsedMs >= service.connectedSinceElapsedMs) {
        (nowElapsedMs - service.connectedSinceElapsedMs) / 1000L
    } else null

    val eyebrow = when (phase) {
        ConnectionPhase.NO_PROFILE -> "Setup required"
        ConnectionPhase.DISCONNECTED -> "VPN inactive"
        ConnectionPhase.CONNECTING -> "Please wait"
        ConnectionPhase.CONNECTED -> if (readinessKnown) "VPN active" else "Checking connection"
        ConnectionPhase.RECONNECTING -> "Please wait"
        ConnectionPhase.OFFLINE -> "Offline"
        ConnectionPhase.FAILED -> "Connection failed"
        ConnectionPhase.DISCONNECTING -> "Stopping"
    }

    val headline = when (phase) {
        ConnectionPhase.NO_PROFILE -> "Add your first server"
        ConnectionPhase.DISCONNECTED -> "Disconnected"
        ConnectionPhase.CONNECTING -> "Connecting"
        ConnectionPhase.CONNECTED -> if (readinessKnown) "Connected" else "Checking connection"
        ConnectionPhase.RECONNECTING -> "Reconnecting"
        ConnectionPhase.OFFLINE -> "Waiting for network"
        ConnectionPhase.FAILED -> "Couldn't connect"
        ConnectionPhase.DISCONNECTING -> "Disconnecting"
    }

    val subtitle = when (phase) {
        ConnectionPhase.NO_PROFILE -> "Import an aether:// link or add a server manually"
        ConnectionPhase.DISCONNECTED -> if (permissionDeclined) "VPN permission was declined." else "Ready when you are"
        ConnectionPhase.CONNECTING -> "Establishing encrypted tunnel"
        ConnectionPhase.CONNECTED -> if (elapsedSec != null) formatHorizonDuration(elapsedSec) else "Checking connection"
        ConnectionPhase.RECONNECTING -> if (service.networkHandoffConfirmed) "Switching networks" else "Re-establishing tunnel"
        ConnectionPhase.OFFLINE -> if (service.autoRetryActive) "Automatic retry is active when connectivity returns" else "No active network detected"
        ConnectionPhase.FAILED -> sanitizedErr ?: "Server unreachable"
        ConnectionPhase.DISCONNECTING -> "Closing tunnel…"
    }

    val primaryActionLabel = when (phase) {
        ConnectionPhase.NO_PROFILE -> "Import connection"
        ConnectionPhase.DISCONNECTED -> "Connect"
        ConnectionPhase.CONNECTING -> "Cancel"
        ConnectionPhase.CONNECTED -> "Disconnect"
        ConnectionPhase.RECONNECTING -> "Cancel"
        ConnectionPhase.OFFLINE -> "Stop"
        ConnectionPhase.FAILED -> "Retry"
        ConnectionPhase.DISCONNECTING -> "Disconnecting"
    }

    val secondaryActionLabel = when (phase) {
        ConnectionPhase.FAILED -> "Choose server"
        else -> null
    }

    val protoName = humanTransportName(cfg.transport)
    val carrierName = humanCarrierLabel(telemetry.activeTransport, telemetry.realityActive)
    val switchOutcome = reconcilePendingRouteSwitch(pendingRouteSwitch, service, telemetry)
    val usingFallbackLabel = if (isConnected && switchOutcome == RouteSwitchOutcome.USING_FALLBACK) {
        "Using fallback $routeAlias"
    } else null
    val routeSubtitle = when {
        phase == ConnectionPhase.NO_PROFILE -> "No server configured"
        usingFallbackLabel != null -> "$usingFallbackLabel · $protoName"
        isConnected && carrierName.isNotBlank() -> "$protoName · $carrierName"
        isConnected -> "$protoName · Checking connection"
        phase == ConnectionPhase.RECONNECTING && !service.previousEndpointAlias.isNullOrBlank() ->
            "Previous: ${service.previousEndpointAlias} · $protoName"
        else -> "Selected · $protoName"
    }
    val routeRttText = if (isConnected && telemetry.rttMs > 0L) "${telemetry.rttMs} ms" else ""

    // Clear stale rates during RECONNECTING, OFFLINE, DISCONNECTED, FAILED, DISCONNECTING
    val downRateText = if (isConnected) formatHorizonRateMbps(telemetry.downMbps) else "—"
    val upRateText = if (isConnected) formatHorizonRateMbps(telemetry.upMbps) else "—"
    val downHist = if (isConnected) telemetry.downHistory60 else emptyList()
    val upHist = if (isConnected) telemetry.upHistory60 else emptyList()
    val histCount = if (isConnected) telemetry.historySamples.coerceAtMost(minOf(downHist.size, upHist.size)) else 0

    val policyCap = resolveTransportPolicyCapability(cfg)
    val liveTransport = resolveLiveTransportSnapshot(
        cfg = cfg,
        telemetry = telemetry,
        isConnected = isConnected,
        policyCapability = policyCap
    )
    val compactDuration = elapsedSec?.let { formatCompactSessionDuration(it) }.orEmpty()

    val compatibility = resolveCompatibility(
        cfg = cfg,
        telemetry = telemetry,
        isConnected = isConnected,
        serverSyncFailed = serverSyncFailed,
        hasPendingReconnectChanges = hasPendingChanges
    )

    val notifTitle = when (phase) {
        ConnectionPhase.CONNECTED -> "AetherVPN · Connected ($routeAlias)"
        ConnectionPhase.CONNECTING -> "AetherVPN · Connecting"
        ConnectionPhase.RECONNECTING -> "AetherVPN · Reconnecting"
        ConnectionPhase.OFFLINE -> "AetherVPN · Waiting for network"
        ConnectionPhase.DISCONNECTING -> "AetherVPN · Disconnecting"
        ConnectionPhase.FAILED -> "AetherVPN · Couldn't connect"
        else -> "AetherVPN · Disconnected"
    }
    val notifText = when (phase) {
        ConnectionPhase.CONNECTED -> service.liveRateLine.ifBlank { "$protoName · $trafficScope" }
        else -> subtitle
    }
    val tileSubtitle = when (phase) {
        ConnectionPhase.CONNECTED -> service.liveRateLine.ifBlank { routeAlias }
        ConnectionPhase.CONNECTING -> "Connecting"
        ConnectionPhase.RECONNECTING -> "Reconnecting"
        ConnectionPhase.OFFLINE -> "Waiting for network"
        ConnectionPhase.DISCONNECTING -> "Disconnecting"
        ConnectionPhase.FAILED -> "Couldn't connect"
        else -> "Tap to connect"
    }
    val widgetStatus = when (phase) {
        ConnectionPhase.CONNECTED -> "CONNECTED"
        ConnectionPhase.CONNECTING -> "CONNECTING"
        ConnectionPhase.RECONNECTING -> "RECONNECTING"
        ConnectionPhase.OFFLINE -> "OFFLINE"
        ConnectionPhase.DISCONNECTING -> "DISCONNECTING"
        ConnectionPhase.FAILED -> "FAILED"
        else -> "DISCONNECTED"
    }
    val widgetAction = when (phase) {
        ConnectionPhase.CONNECTED -> "DISCONNECT"
        ConnectionPhase.CONNECTING, ConnectionPhase.RECONNECTING -> "CANCEL"
        ConnectionPhase.OFFLINE -> "STOP"
        ConnectionPhase.FAILED -> "RETRY"
        ConnectionPhase.DISCONNECTING -> "..."
        else -> "CONNECT"
    }

    return AetherDisplayState(
        phase = phase,
        eyebrow = eyebrow,
        headline = headline,
        subtitle = subtitle,
        primaryActionLabel = primaryActionLabel,
        primaryActionEnabled = phase != ConnectionPhase.DISCONNECTING,
        secondaryActionLabel = secondaryActionLabel,
        elapsedSec = elapsedSec,
        routeAlias = routeAlias,
        previousRouteAlias = service.previousEndpointAlias,
        usingFallbackLabel = usingFallbackLabel,
        routeSubtitle = routeSubtitle,
        routeRttText = routeRttText,
        downRateText = downRateText,
        upRateText = upRateText,
        downHistory60 = downHist,
        upHistory60 = upHist,
        historySamples = histCount,
        trafficScopeSummary = trafficScope,
        hasPendingConfigChanges = hasPendingChanges,
        pendingChangesDetail = pendingDetail,
        serverSyncFailed = serverSyncFailed,
        sanitizedError = sanitizedErr,
        compatibility = compatibility,
        notificationTitle = notifTitle,
        notificationText = notifText,
        tileSubtitle = tileSubtitle,
        widgetStatus = widgetStatus,
        widgetAction = widgetAction,
        compactDurationText = compactDuration,
        liveTransport = liveTransport,
        policyCapability = policyCap
    )
}

/**
 * Redacted preview of an aether:// share link for import confirmation — never exposes raw PSK!
 */
@Immutable
data class RedactedImportPreview(
    val serverHosts: List<String>,
    val transport: String,
    val hasPsk: Boolean,
    val maskedPsk: String,
    val pqEnabled: Boolean,
    val domainMode: String
)

fun parseRedactedImportPreview(uri: String): RedactedImportPreview? {
    val trimmed = uri.trim()
    if (!trimmed.startsWith("aether://", ignoreCase = true)) return null
    return try {
        val b64 = trimmed.substring(9)
            .substringBefore('#')
            .substringBefore('?')
            .replace(Regex("\\s+"), "")
            .replace('+', '-')
            .replace('/', '_')
        val padLen = (4 - b64.length % 4) % 4
        val padded = b64 + "=".repeat(padLen)
        val raw = String(Base64.getUrlDecoder().decode(padded), Charsets.UTF_8)
        val j = JSONObject(raw)
        val hosts = mutableListOf<String>()
        fun addHost(u: String) {
            val clean = u.trim()
            if (clean.isBlank()) return
            val host = try { URI(clean).host?.takeIf { it.isNotBlank() } ?: clean } catch (_: Throwable) { clean }
            if (host !in hosts) hosts.add(host)
        }
        val eps = j.optJSONArray("endpoints")
        if (eps != null) {
            for (i in 0 until eps.length()) {
                val o = eps.optJSONObject(i) ?: continue
                addHost(o.optNonNullString("url", ""))
            }
        }
        addHost(j.optNonNullString("primary_url", ""))
        addHost(j.optNonNullString("fallback_url", ""))
        val psk = j.optNonNullString("psk", "").trim()
        val masked = when {
            psk.isEmpty() -> "Not included"
            psk.length <= 6 -> "••••••"
            else -> "${psk.take(2)}••••••${psk.takeLast(2)} (${psk.length} chars)"
        }
        RedactedImportPreview(
            serverHosts = hosts,
            transport = humanTransportName(j.optNonNullString("transport", "auto")),
            hasPsk = psk.isNotEmpty(),
            maskedPsk = masked,
            pqEnabled = j.optBoolean("pq_enabled", true),
            domainMode = if (j.optNonNullString("domain_mode", "main").equals("split", true)) "Split" else "Single"
        )
    } catch (_: Throwable) {
        null
    }
}

/**
 * Redacted diagnostic export text for preview before copying/sharing — strips PSK, credentials, and raw tokens.
 */
fun buildRedactedDiagnosticsExport(
    cfg: AetherConfig,
    telemetry: HorizonTelemetrySample,
    display: AetherDisplayState,
    appVersion: String
): String {
    val activeAlias = resolveSavedRouteAlias(cfg)
    val udpErrs = if (telemetry.udpSendErrors.isEmpty()) "none" else telemetry.udpSendErrors.entries.joinToString(", ") { "${it.key}=${it.value}" }
    return buildString {
        appendLine("AetherVPN Redacted Diagnostic Report")
        appendLine("Version: $appVersion")
        appendLine("State: ${display.phase.name} (${display.headline})")
        appendLine("Selected route alias: $activeAlias")
        appendLine("Selected transport: ${humanTransportName(cfg.transport)} · Preference: ${display.policyCapability.policyShortLabel} · Profile: ${cfg.protocolProfile}")
        appendLine("Live transport: ${display.liveTransport.primaryWording} · Control: ${display.liveTransport.controlTransportLabel.ifBlank { "unknown" }}")
        appendLine("Active transport: ${telemetry.activeTransport.ifBlank { "none" }} · Carriers: ${telemetry.carriers} · H3/H2 streams: ${telemetry.activeH3Streams}/${telemetry.activeH2Streams}")
        if (telemetry.h3FallbackReason.isNotBlank()) {
            appendLine("Fallback reason: ${telemetry.h3FallbackReason}")
        }
        appendLine("App QUIC selected/effective: ${telemetry.selectedAppQuicMode.ifBlank { cfg.quicMode }} / ${telemetry.effectiveAppQuicMode.ifBlank { "unknown" }}")
        appendLine("Native datagrams active: ${telemetry.nativeDatagramsActive}")
        appendLine("RTT / Jitter: ${if (telemetry.rttMs > 0) "${telemetry.rttMs} ms" else "—"} / ${if (telemetry.jitterMs > 0) "${telemetry.jitterMs} ms" else "—"}")
        appendLine("TUN inbound / outbound / admission: ${telemetry.tunInboundInjectUs} us / ${telemetry.tunOutboundWriteUs} us / ${telemetry.clientAdmissionUs} us")
        appendLine("Roam state / gen / confirmed / ready: ${telemetry.roamState.ifBlank { "steady" }} / ${telemetry.roamGeneration} / ${telemetry.roamConfirmedGeneration} / ${telemetry.pathReady}")
        appendLine("UDP send errors: $udpErrs")
        appendLine("Traffic scope: ${display.trafficScopeSummary}")
        appendLine("Domain mode: ${cfg.domainMode}")
        appendLine("PQ / ECH / FakeIP: ${telemetry.pqActive} (${telemetry.pqLevel.ifBlank { cfg.pqLevel }}) / ${telemetry.echAccepted} / ${telemetry.fakeIpActive}")
        appendLine("Credentials: [REDACTED]")
    }
}

/**
 * Pure parser for Aethermobile.getStatsJSON() populating both existing and Track A mobile telemetry fields.
 */
fun parseHorizonTelemetryJson(raw: String, running: Boolean): HorizonTelemetrySample {
    if (!running || raw.isBlank()) return HorizonTelemetrySample(running = running)
    return try {
        val j = JSONObject(raw)
        val hasCoreRates = j.has("down_mbps") && !j.isNull("down_mbps") && j.has("up_mbps") && !j.isNull("up_mbps")
        val downVal = if (hasCoreRates) {
            j.optDouble("down_mbps", Double.NaN).takeIf { it.isFinite() && it >= 0.0 }
        } else null
        val upVal = if (hasCoreRates) {
            j.optDouble("up_mbps", Double.NaN).takeIf { it.isFinite() && it >= 0.0 }
        } else null

        // Prefer 60-sample real history from Track A mobile.go; never pad or invent missing samples.
        val d60 = j.optJSONArray("down_history_60") ?: j.optJSONArray("down_history")
        val u60 = j.optJSONArray("up_history_60") ?: j.optJSONArray("up_history")
        val histSamples = j.optInt("history_samples", d60?.length() ?: 0).coerceAtLeast(0)
        val downList = if (d60 != null && histSamples > 0) {
            val n = minOf(d60.length(), histSamples)
            List(n) { idx ->
                val v = d60.optDouble(idx, 0.0)
                if (v.isFinite() && v >= 0.0) v.toFloat() else 0f
            }
        } else emptyList()
        val upList = if (u60 != null && histSamples > 0) {
            val n = minOf(u60.length(), histSamples)
            List(n) { idx ->
                val v = u60.optDouble(idx, 0.0)
                if (v.isFinite() && v >= 0.0) v.toFloat() else 0f
            }
        } else emptyList()

        val udpErrMap = mutableMapOf<String, Long>()
        val udpErrObj = j.optJSONObject("udp_send_errors")
        if (udpErrObj != null) {
            val keys = udpErrObj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val v = udpErrObj.optLong(k, 0L)
                if (v > 0L) udpErrMap[k] = v
            }
        }

        fun extractHistP95OrLast(key: String): Long {
            val obj = j.optJSONObject(key)
            if (obj != null) {
                val p95 = obj.optLong("p95_us", 0L)
                return if (p95 > 0L) p95 else obj.optLong("last_us", 0L)
            }
            return j.optLong(key, 0L)
        }

        val hasPathReadyField = j.has("path_ready") && !j.isNull("path_ready")
        val parsedRoamState = j.optNonNullString("roam_state", "")
        val parsedRoamGen = j.optLong("roam_generation", 0L)
        val parsedRoamConfGen = j.optLong("roam_confirmed_generation", 0L)
        val parsedPathReady = if (hasPathReadyField) {
            j.optBoolean("path_ready", false)
        } else {
            !parsedRoamState.equals("reconnecting", ignoreCase = true) &&
                !parsedRoamState.equals("failed", ignoreCase = true) &&
                parsedRoamConfGen >= parsedRoamGen
        }

        HorizonTelemetrySample(
            running = true,
            endpoint = j.optNonNullString("endpoint", ""),
            routeId = j.optNonNullString("route_id", "").trim(),
            carriers = j.optInt("active_carriers", 0),
            streams = j.optInt("active_streams", 0),
            rttMs = j.optLong("rtt_ms", 0L),
            jitterMs = j.optLong("jitter_ms", 0L),
            txBytes = j.optLong("tx_bytes", 0L),
            rxBytes = j.optLong("rx_bytes", 0L),
            failovers = j.optLong("failovers", 0L),
            downMbps = if (parsedPathReady) downVal else null,
            upMbps = if (parsedPathReady) upVal else null,
            activeTransport = j.optNonNullString("active_transport", ""),
            udpMode = j.optNonNullString("udp_mode", ""),
            selectedAppQuicMode = j.optNonNullString("selected_app_quic_mode", ""),
            effectiveAppQuicMode = j.optNonNullString("effective_app_quic_mode", ""),
            effectiveAppQuicReason = j.optNonNullString("effective_app_quic_reason", ""),
            nativeDatagramsActive = j.optBoolean("native_datagrams_active", false),
            tunBacklogUs = extractHistP95OrLast("tun_backlog_us"),
            tunInboundInjectUs = extractHistP95OrLast("tun_inbound_inject_us"),
            tunOutboundWriteUs = extractHistP95OrLast("tun_outbound_write_us"),
            clientAdmissionUs = extractHistP95OrLast("client_admission_us"),
            staleGenDrops = j.optLong("stale_gen_drops", 0L),
            udpSendErrors = udpErrMap,
            roamCommandId = j.optLong("roam_command_id", 0L),
            roamGeneration = parsedRoamGen,
            roamConfirmedGeneration = parsedRoamConfGen,
            roamState = parsedRoamState,
            pathReady = parsedPathReady,
            downHistory60 = if (parsedPathReady) downList else emptyList(),
            upHistory60 = if (parsedPathReady) upList else emptyList(),
            historySamples = if (parsedPathReady) minOf(histSamples, minOf(downList.size, upList.size)) else 0,
            zeroCopyActive = j.optBoolean("zero_copy_active", false),
            realityActive = j.optBoolean("reality_active", false),
            pqActive = j.optBoolean("pq_active", false),
            pqLevel = j.optNonNullString("pq_level", ""),
            transcriptBound = j.optBoolean("transcript_bound", false),
            echAccepted = j.optBoolean("ech_accepted", false),
            fakeIpActive = j.optBoolean("fake_ip_active", false),
            fakeIpEntries = j.optInt("fake_ip_entries", 0),
            handshakeMs = j.optLong("handshake_ms", 0L),
            protocolVersion = j.optInt("protocol_version", 1),
            ratchetEpoch = j.optInt("ratchet_epoch", 0),
            zeroRttUsed = j.optBoolean("zero_rtt_used", false),
            fecRecovered = j.optLong("fec_recovered", 0L),
            sackRetransmits = j.optLong("sack_retransmits", 0L),
            splitUploadConfirmed = j.optBoolean("split_upload_confirmed", false),
            splitDownloadConfirmed = j.optBoolean("split_download_confirmed", false),
            controlTransport = if (parsedPathReady) j.optNonNullString("control_transport", "").trim() else "",
            dataTransport = if (parsedPathReady) j.optNonNullString("data_transport", "").trim() else "",
            lastDataTransport = if (parsedPathReady) j.optNonNullString("last_data_transport", "").trim() else "",
            lastDataAtMs = if (parsedPathReady) j.optLong("last_data_at_ms", 0L) else 0L,
            activeH3Streams = if (parsedPathReady) j.optInt("active_h3_streams", 0).coerceAtLeast(0) else 0,
            activeH2Streams = if (parsedPathReady) j.optInt("active_h2_streams", 0).coerceAtLeast(0) else 0,
            dataOpensH3 = if (parsedPathReady) j.optLong("data_opens_h3", 0L).coerceAtLeast(0L) else 0L,
            dataOpensH2 = if (parsedPathReady) j.optLong("data_opens_h2", 0L).coerceAtLeast(0L) else 0L,
            dataFallbacksToH2 = if (parsedPathReady) j.optLong("data_fallbacks_to_h2", 0L).coerceAtLeast(0L) else 0L,
            h3FallbackReason = if (parsedPathReady) j.optNonNullString("h3_fallback_reason", "").trim() else "",
            resolvedOuterPolicy = if (parsedPathReady) j.optNonNullString("resolved_outer_policy", "").trim() else "",
            sessionGeneration = j.optLong("session_generation", 0L).coerceAtLeast(0L),
            networkGeneration = j.optLong("network_generation", 0L).coerceAtLeast(0L),
            splitUploadTransport = if (parsedPathReady) j.optNonNullString("split_upload_transport", "").trim() else "",
            splitDownloadTransport = if (parsedPathReady) j.optNonNullString("split_download_transport", "").trim() else "",
            statsAtMs = j.optLong("stats_at_ms", 0L).coerceAtLeast(0L),
            shadowProbesStartedH3 = if (parsedPathReady) j.optLong("shadow_probes_started_h3", 0L).coerceAtLeast(0L) else 0L,
            shadowProbesStartedH2 = if (parsedPathReady) j.optLong("shadow_probes_started_h2", 0L).coerceAtLeast(0L) else 0L,
            shadowProbesSucceeded = if (parsedPathReady) j.optLong("shadow_probes_succeeded", 0L).coerceAtLeast(0L) else 0L,
            shadowProbesTimedOut = if (parsedPathReady) j.optLong("shadow_probes_timed_out", 0L).coerceAtLeast(0L) else 0L,
            shadowProbesUnsupported = if (parsedPathReady) j.optLong("shadow_probes_unsupported", 0L).coerceAtLeast(0L) else 0L,
            shadowProbeBytesRx = if (parsedPathReady) j.optLong("shadow_probe_bytes_rx", 0L).coerceAtLeast(0L) else 0L
        )
    } catch (_: Throwable) {
        HorizonTelemetrySample(running = true)
    }
}
