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

@Immutable
data class PendingRouteSwitch(
    val confirmedPrimaryId: String = "",
    val confirmedPrimaryUrl: String = "",
    val confirmedFallbackId: String = "",
    val confirmedFallbackUrl: String = "",
    val targetId: String = "",
    val targetUrl: String = "",
    val commandId: Long = 0L,
    val networkGen: Long = 0L,
    val retiredSuperseded: Boolean = false,
    val startedAtMs: Long = 0L
)

fun encodePendingRouteSwitch(pending: PendingRouteSwitch?): String {
    if (pending == null) return ""
    return JSONObject().apply {
        put("confirmed_primary_id", pending.confirmedPrimaryId)
        put("confirmed_primary_url", pending.confirmedPrimaryUrl)
        put("confirmed_fallback_id", pending.confirmedFallbackId)
        put("confirmed_fallback_url", pending.confirmedFallbackUrl)
        put("target_id", pending.targetId)
        put("target_url", pending.targetUrl)
        put("command_id", pending.commandId)
        put("network_gen", pending.networkGen)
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
        PendingRouteSwitch(
            confirmedPrimaryId = j.optNonNullString("confirmed_primary_id", "").trim(),
            confirmedPrimaryUrl = confPrimary,
            confirmedFallbackId = j.optNonNullString("confirmed_fallback_id", "").trim(),
            confirmedFallbackUrl = j.optNonNullString("confirmed_fallback_url", "").trim(),
            targetId = j.optNonNullString("target_id", "").trim(),
            targetUrl = targetUrl,
            commandId = j.optLong("command_id", 0L),
            networkGen = j.optLong("network_gen", 0L),
            retiredSuperseded = j.optBoolean("retired_superseded", false),
            startedAtMs = j.optLong("started_at_ms", 0L)
        )
    } catch (_: Throwable) {
        null
    }
}

fun endpointMatchesTarget(connectedEndpoint: String, targetUrl: String): Boolean {
    val conn = connectedEndpoint.trim()
    val target = targetUrl.trim()
    if (conn.isEmpty() || target.isEmpty()) return false
    if (conn.equals("connected", ignoreCase = true) || conn.equals("disconnected", ignoreCase = true)) return false
    if (conn.equals(target, ignoreCase = true)) return true
    val connHost = try { URI(conn).host?.trim().orEmpty() } catch (_: Throwable) { conn }
    val targetHost = try { URI(target).host?.trim().orEmpty() } catch (_: Throwable) { target }
    return connHost.isNotEmpty() && targetHost.isNotEmpty() && connHost.equals(targetHost, ignoreCase = true)
}

/**
 * Evaluates a pending route switch strictly against the actual service command token,
 * generation readiness, and connected target endpoint.
 * - Never confirms a zero command ID or a mismatched/newer unrelated command ID.
 * - Never clears a pending switch when a fallback endpoint connected instead of the target.
 * - Explicitly marks superseded switches so their unconfirmed target is never promoted.
 */
fun reconcilePendingRouteSwitch(
    pending: PendingRouteSwitch?,
    service: ServiceStateSnapshot,
    telemetry: HorizonTelemetrySample
): RouteSwitchOutcome {
    if (pending == null) return RouteSwitchOutcome.PENDING
    if (pending.retiredSuperseded) return RouteSwitchOutcome.SUPERSEDED
    // A zero command ID cannot confirm a switch; require a real bound service command token.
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
    return if (endpointMatchesTarget(telemetry.endpoint, pending.targetUrl)) {
        RouteSwitchOutcome.CONFIRMED_TARGET
    } else if (telemetry.endpoint.isNotBlank() &&
        !telemetry.endpoint.equals("connected", ignoreCase = true) &&
        !telemetry.endpoint.equals("disconnected", ignoreCase = true)
    ) {
        RouteSwitchOutcome.USING_FALLBACK
    } else {
        RouteSwitchOutcome.PENDING
    }
}

/**
 * Snapshots both confirmed endpoint IDs and URLs before switching routes.
 * If another unconfirmed switch is already pending, preserves the original confirmed pair so
 * chained failed switches still roll back cleanly to the last confirmed primary + fallback.
 */
fun beginRouteSwitch(
    cfg: AetherConfig,
    targetNode: ServerNode,
    commandId: Long,
    networkGen: Long = 0L,
    existingPending: PendingRouteSwitch? = null,
    nowMs: Long = System.currentTimeMillis()
): Pair<AetherConfig, PendingRouteSwitch> {
    val confPrimaryUrl = existingPending?.confirmedPrimaryUrl ?: cfg.primaryUrl.trim()
    val confFallbackUrl = existingPending?.confirmedFallbackUrl ?: cfg.fallbackUrl.trim()
    val confPrimaryId = existingPending?.confirmedPrimaryId ?: cfg.savedNodes
        .firstOrNull { it.url.trim().equals(confPrimaryUrl, ignoreCase = true) }?.id.orEmpty()
    val confFallbackId = existingPending?.confirmedFallbackId ?: cfg.savedNodes
        .firstOrNull { it.url.trim().equals(confFallbackUrl, ignoreCase = true) }?.id.orEmpty()

    val nextPrimary = targetNode.url.trim()
    val nextFallback = when {
        confPrimaryUrl.isNotBlank() && !confPrimaryUrl.equals(nextPrimary, ignoreCase = true) -> confPrimaryUrl
        confFallbackUrl.isNotBlank() && !confFallbackUrl.equals(nextPrimary, ignoreCase = true) -> confFallbackUrl
        else -> ""
    }

    val pending = PendingRouteSwitch(
        confirmedPrimaryId = confPrimaryId,
        confirmedPrimaryUrl = confPrimaryUrl,
        confirmedFallbackId = confFallbackId,
        confirmedFallbackUrl = confFallbackUrl,
        targetId = targetNode.id,
        targetUrl = nextPrimary,
        commandId = commandId,
        networkGen = networkGen,
        retiredSuperseded = false,
        startedAtMs = nowMs
    )
    return cfg.copy(primaryUrl = nextPrimary, fallbackUrl = nextFallback) to pending
}

/**
 * Restores BOTH confirmed primaryUrl and fallbackUrl (resolving saved IDs after activity recreation
 * or edits) while preserving all unrelated newer edits or newer remote revisions in currentCfg.
 */
fun rollbackRouteSwitch(currentCfg: AetherConfig, pending: PendingRouteSwitch): AetherConfig {
    val resolvedPrimary = pending.confirmedPrimaryId
        .takeIf { it.isNotBlank() }
        ?.let { id -> currentCfg.savedNodes.firstOrNull { it.id == id }?.url?.trim() }
        ?.takeIf { it.isNotBlank() }
        ?: pending.confirmedPrimaryUrl.trim()
    val resolvedFallbackRaw = pending.confirmedFallbackId
        .takeIf { it.isNotBlank() }
        ?.let { id -> currentCfg.savedNodes.firstOrNull { it.id == id }?.url?.trim() }
        ?.takeIf { it.isNotBlank() }
        ?: pending.confirmedFallbackUrl.trim()
    val resolvedFallback = if (resolvedFallbackRaw.equals(resolvedPrimary, ignoreCase = true)) {
        ""
    } else {
        resolvedFallbackRaw
    }
    return currentCfg.copy(
        primaryUrl = resolvedPrimary,
        fallbackUrl = resolvedFallback
    )
}

fun resolvePreviousConfirmedNode(cfg: AetherConfig, pending: PendingRouteSwitch?): ServerNode? {
    if (pending == null || pending.confirmedPrimaryUrl.isBlank()) return null
    val byId = pending.confirmedPrimaryId.takeIf { it.isNotBlank() }?.let { id ->
        cfg.savedNodes.firstOrNull { it.id == id }
    }
    if (byId != null) return byId
    val byUrl = cfg.savedNodes.firstOrNull { it.url.trim().equals(pending.confirmedPrimaryUrl.trim(), ignoreCase = true) }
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
    val splitDownloadConfirmed: Boolean = false
)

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
    val widgetAction: String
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
 * Resolves the saved alias for the currently selected route, or the actual connected endpoint
 * when the tunnel connected to a fallback endpoint instead of primaryUrl.
 * Never infers a country from an edge IP.
 */
fun resolveSavedRouteAlias(cfg: AetherConfig, connectedEndpoint: String = ""): String {
    val cleanConnected = connectedEndpoint.trim()
    val useConnected = cleanConnected.isNotBlank() &&
        !cleanConnected.equals("connected", ignoreCase = true) &&
        !cleanConnected.equals("disconnected", ignoreCase = true)
    if (useConnected) {
        val matchedConn = cfg.savedNodes.firstOrNull { node ->
            val nu = node.url.trim()
            if (nu.equals(cleanConnected, ignoreCase = true)) return@firstOrNull true
            val nh = try { URI(nu).host.orEmpty() } catch (_: Throwable) { "" }
            val ch = try { URI(cleanConnected).host.orEmpty() } catch (_: Throwable) { cleanConnected }
            nh.isNotBlank() && nh.equals(ch, ignoreCase = true)
        }
        if (matchedConn != null && matchedConn.name.isNotBlank()) return matchedConn.name.trim()
        val connHost = try { URI(cleanConnected).host?.takeIf { it.isNotBlank() } ?: cleanConnected } catch (_: Throwable) { cleanConnected }
        return connHost
    }
    val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
    if (activeUrl.isBlank()) return "No server selected"
    val saved = cfg.savedNodes.firstOrNull { it.url.trim().equals(activeUrl, ignoreCase = true) }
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
                val effLabel = when (telemetry.effectiveAppQuicMode.lowercase(Locale.US)) {
                    "full" -> "App QUIC active"
                    "force_tcp" -> "App QUIC → TCP/443"
                    "dns_only" -> "App QUIC DNS-only"
                    else -> telemetry.effectiveAppQuicMode
                }
                append(" · ")
                append(effLabel)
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
        telemetry.effectiveAppQuicReason.isNotBlank() -> telemetry.effectiveAppQuicReason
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
    // When connected, display the actual connected route (including if fallback connected instead of primary!)
    val routeAlias = if (isConnected) {
        resolveSavedRouteAlias(cfg, telemetry.endpoint)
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
        widgetAction = widgetAction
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
        appendLine("Selected transport: ${humanTransportName(cfg.transport)} · Profile: ${cfg.protocolProfile}")
        appendLine("Active transport: ${telemetry.activeTransport.ifBlank { "none" }} · Carriers: ${telemetry.carriers}")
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
            splitDownloadConfirmed = j.optBoolean("split_download_confirmed", false)
        )
    } catch (_: Throwable) {
        HorizonTelemetrySample(running = true)
    }
}
