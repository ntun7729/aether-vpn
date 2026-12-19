package com.aether.vpn

import androidx.compose.runtime.Immutable
import org.json.JSONObject
import java.util.Locale

/**
 * Pure, JVM-testable state, city-art resolution, route preview, telemetry windowing,
 * deep settings search, and motion-overlay JSON/SVG parsing for Aether Bloom 2.0.
 */

enum class BloomCityArt(
    val key: String,
    val label: String,
    val stem: String?,
    val daySkyArgb: Long,
    val nightSkyArgb: Long
) {
    SINGAPORE("singapore", "Singapore", "bloom_singapore", 0xFFF7B9A5L, 0xFF162041L),
    TOKYO("tokyo", "Tokyo", "bloom_tokyo", 0xFFE6C4DBL, 0xFF162041L),
    FRANKFURT("frankfurt", "Frankfurt", "bloom_frankfurt", 0xFFA7D5DBL, 0xFF162041L),
    AMSTERDAM("amsterdam", "Amsterdam", "bloom_amsterdam", 0xFFEFD5A9L, 0xFF162041L),
    NEW_YORK("new_york", "New York", "bloom_new_york", 0xFFFFB18CL, 0xFF162041L),
    LONDON("london", "London", "bloom_london", 0xFFC5C6DFL, 0xFF162041L),
    NEUTRAL("neutral", "Neutral horizon", null, 0xFFC5D5C8L, 0xFF162041L);

    fun motionKey(isNight: Boolean): String? = stem?.let { "${it}_${if (isNight) "night" else "day"}" }
}

fun bloomCityArtByKey(raw: String?): BloomCityArt? {
    val norm = raw?.trim()?.lowercase(Locale.US)?.replace('-', '_')?.replace(' ', '_') ?: return null
    return BloomCityArt.entries.firstOrNull { it.key == norm }
}

enum class BloomSceneCoverSource {
    EXPLICIT_OVERRIDE,
    MATCHED_METADATA,
    AUTO_DEFAULT_COVER,
    NO_PROFILE_NEUTRAL
}

@Immutable
data class BloomSceneCoverResolution(
    val city: BloomCityArt,
    val source: BloomSceneCoverSource
) {
    fun summaryLabel(): String = when (source) {
        BloomSceneCoverSource.EXPLICIT_OVERRIDE -> "${city.label} · Custom"
        BloomSceneCoverSource.MATCHED_METADATA -> "${city.label} · Auto"
        BloomSceneCoverSource.AUTO_DEFAULT_COVER -> "${city.label} · Default cover"
        BloomSceneCoverSource.NO_PROFILE_NEUTRAL -> city.label
    }
}

/**
 * Separates decorative scene selection from location identity:
 * 1. When no profile is configured (`!hasProfile` or `node == null`), keeps onboarding distinct as [BloomCityArt.NEUTRAL].
 * 2. Explicit per-profile override (`overrides[routeKey]`) ALWAYS wins, including explicit `"neutral"` or any of the 6 cities.
 * 3. Recognized city keyword in the user's own profile label maps to that city illustration.
 * 4. An unmatched saved profile with Auto artwork (such as "Primary") defaults to [BloomCityArt.SINGAPORE]
 *    purely as a decorative cover — never inferring exit country, renaming the route, or altering any endpoint.
 */
fun resolveBloomSceneCover(
    node: ServerNode?,
    overrides: Map<String, String> = emptyMap(),
    fallbackAlias: String = "",
    hasProfile: Boolean = node != null
): BloomSceneCoverResolution {
    if (!hasProfile || node == null) {
        return BloomSceneCoverResolution(BloomCityArt.NEUTRAL, BloomSceneCoverSource.NO_PROFILE_NEUTRAL)
    }

    val routeKey = stableBloomRouteKey(node)
    if (routeKey.isNotEmpty()) {
        val ov = overrides[routeKey]
        if (!ov.isNullOrBlank()) {
            bloomCityArtByKey(ov)?.let {
                return BloomSceneCoverResolution(it, BloomSceneCoverSource.EXPLICIT_OVERRIDE)
            }
        }
    }

    val label = (node.name.trim().takeIf { it.isNotEmpty() } ?: fallbackAlias.trim()).lowercase(Locale.US)
    if (label.isNotEmpty()) {
        fun hasWord(token: String): Boolean {
            val idx = label.indexOf(token)
            if (idx < 0) return false
            val beforeOk = idx == 0 || !label[idx - 1].isLetter()
            val afterIdx = idx + token.length
            val afterOk = afterIdx >= label.length || !label[afterIdx].isLetter()
            return beforeOk && afterOk
        }

        val matched = when {
            hasWord("singapore") || hasWord("sgp") || hasWord("sin") -> BloomCityArt.SINGAPORE
            hasWord("tokyo") || hasWord("nrt") || hasWord("hnd") -> BloomCityArt.TOKYO
            hasWord("frankfurt") || hasWord("fra") -> BloomCityArt.FRANKFURT
            hasWord("amsterdam") || hasWord("ams") -> BloomCityArt.AMSTERDAM
            hasWord("new york") || hasWord("new-york") || hasWord("nyc") || hasWord("ewr") || hasWord("jfk") -> BloomCityArt.NEW_YORK
            hasWord("london") || hasWord("lhr") || hasWord("ldn") -> BloomCityArt.LONDON
            else -> null
        }
        if (matched != null) {
            return BloomSceneCoverResolution(matched, BloomSceneCoverSource.MATCHED_METADATA)
        }
    }

    return BloomSceneCoverResolution(BloomCityArt.SINGAPORE, BloomSceneCoverSource.AUTO_DEFAULT_COVER)
}

fun resolveBloomCityArtForNode(
    node: ServerNode?,
    overrides: Map<String, String> = emptyMap(),
    fallbackAlias: String = "",
    hasProfile: Boolean = node != null
): BloomCityArt = resolveBloomSceneCover(
    node = node,
    overrides = overrides,
    fallbackAlias = fallbackAlias,
    hasProfile = hasProfile
).city

/**
 * Pure non-connecting state machine for the decorative Scene Cover Picker.
 * Previewing any of the 6 cities, Auto, or Neutral never mutates config and never initiates a connection;
 * Cancel discards the preview; Save returns an updated config modifying only device-local routeArtOverrides.
 */
@Immutable
data class BloomScenePickerDraft(
    val routeKey: String,
    val initialOverride: String?,
    val draftOverride: String? = initialOverride
) {
    fun preview(cityKey: String?): BloomScenePickerDraft = copy(draftOverride = cityKey)

    fun resolvedPreviewCity(node: ServerNode): BloomCityArt {
        val ovMap = if (!draftOverride.isNullOrBlank()) mapOf(routeKey to draftOverride) else emptyMap()
        return resolveBloomCityArtForNode(node = node, overrides = ovMap, hasProfile = true)
    }

    fun cancel(cfg: AetherConfig): AetherConfig = cfg

    fun save(cfg: AetherConfig): AetherConfig = cfg.withRouteArtOverride(routeKey, draftOverride)
}

/**
 * Quantity-aware configured lane label ("1 lane" vs "4 lanes").
 * Describes configured target lanes only, never active runtime streams.
 */
fun formatBloomLaneCount(count: Int): String {
    val safe = count.coerceAtLeast(0)
    return if (safe == 1) "1 lane" else "$safe lanes"
}

/**
 * Pure portrait Home layout geometry calculated from the measured lower paper panel
 * and available viewport height after bottom navigation.
 */
@Immutable
data class BloomPortraitHomeGeometry(
    val needsScroll: Boolean,
    val artHeightDp: Float,
    val paperTopDp: Float
)

fun computeBloomPortraitHomeGeometry(
    availableHeightDp: Float,
    paperHeightDp: Float,
    overlapDp: Float = 28f,
    minVisibleArtDp: Float = 210f,
    forceScroll: Boolean = false
): BloomPortraitHomeGeometry {
    val safeAvail = availableHeightDp.coerceAtLeast(1f)
    val safePaper = paperHeightDp.coerceAtLeast(0f)
    val naturalVisibleArt = safeAvail - safePaper
    if (!forceScroll && naturalVisibleArt >= minVisibleArtDp) {
        return BloomPortraitHomeGeometry(
            needsScroll = false,
            artHeightDp = (naturalVisibleArt + overlapDp).coerceAtMost(safeAvail),
            paperTopDp = naturalVisibleArt
        )
    }
    val scrollArt = (safeAvail * 0.48f).coerceIn(220f, 360f)
    return BloomPortraitHomeGeometry(
        needsScroll = true,
        artHeightDp = scrollArt,
        paperTopDp = (scrollArt - overlapDp).coerceAtLeast(0f)
    )
}

/**
 * Decides whether a horizontal segmented control should switch cleanly to stacked full-width
 * single-select rows so no option label is ever truncated or font-shrunk.
 */
fun shouldStackSegmentedOptions(
    containerWidthDp: Float,
    optionLabelWidthsDp: List<Float>,
    outerPaddingDp: Float = 8f,
    spacingDp: Float = 4f,
    cellHorizontalPaddingDp: Float = 16f,
    safetyBufferDp: Float = 4f
): Boolean {
    val count = optionLabelWidthsDp.size
    if (count <= 1) return false
    val totalOverhead = outerPaddingDp + spacingDp * (count - 1)
    val perSegmentWidth = (containerWidthDp - totalOverhead) / count.toFloat()
    val usableTextWidth = perSegmentWidth - cellHorizontalPaddingDp - safetyBufferDp
    if (usableTextWidth <= 0f) return true
    return optionLabelWidthsDp.any { it > usableTextWidth }
}

/**
 * Conservative typographic width estimate (in dp) for JVM unit tests verifying 320 / 360 / 393 dp
 * containers at 1.0x and 1.3x text scale. Compose runtime uses exact TextMeasurer measurements.
 */
fun estimateOptionLabelWidthDp(
    label: String,
    fontSizeSp: Float = 14f,
    fontScale: Float = 1f
): Float {
    var units = 0f
    label.forEach { ch ->
        units += when {
            ch == ' ' -> 0.30f
            ch in "ilI1|.,!:'" -> 0.34f
            ch in "MW@#%&" -> 0.88f
            ch == '-' || ch == '/' -> 0.42f
            ch.isUpperCase() -> 0.70f
            ch.isDigit() -> 0.60f
            else -> 0.56f
        }
    }
    return units * fontSizeSp * fontScale
}

/**
 * Pure non-mutating route preview state machine for Bloom Home's swipeable scenery & `< >` pager.
 */
@Immutable
data class BloomRoutePreviewState(
    val previewRouteId: String? = null
) {
    fun isPreviewing(activeRouteId: String): Boolean =
        !previewRouteId.isNullOrBlank() && previewRouteId != activeRouteId
}

fun stableBloomRouteKey(node: ServerNode): String =
    node.id.trim().ifBlank { canonicalRouteUrl(node.url) }

fun dedupeBloomSavedRoutes(cfg: AetherConfig): List<ServerNode> {
    val list = mutableListOf<ServerNode>()
    val seenKeys = mutableSetOf<String>()
    cfg.savedNodes.forEach { n ->
        val k = stableBloomRouteKey(n)
        if (n.url.isNotBlank() && k.isNotBlank() && seenKeys.add(k)) {
            list.add(n)
        }
    }
    fun ensure(url: String, fallbackName: String, preferredId: String) {
        val clean = url.trim()
        if (clean.isBlank()) return
        if (list.none { routeUrlsEqual(it.url, clean) || (preferredId.isNotBlank() && it.id == preferredId) }) {
            val id = preferredId.ifBlank { opaqueRouteIdForUrl(list, clean) }
            list.add(ServerNode(id = id, name = fallbackName, url = clean))
        }
    }
    ensure(cfg.primaryUrl, resolveSavedRouteAlias(cfg), cfg.primaryNodeId)
    if (cfg.fallbackUrl.isNotBlank()) {
        ensure(cfg.fallbackUrl, "Fallback route", cfg.fallbackNodeId)
    }
    return list
}

fun stepBloomRoutePreview(
    current: BloomRoutePreviewState,
    routes: List<ServerNode>,
    activeRouteKey: String,
    delta: Int,
    isBusy: Boolean
): BloomRoutePreviewState {
    if (isBusy || routes.size <= 1) return current
    val shownKey = current.previewRouteId?.takeIf { id -> routes.any { stableBloomRouteKey(it) == id } }
        ?: activeRouteKey
    val curIdx = routes.indexOfFirst { stableBloomRouteKey(it) == shownKey }.let { if (it < 0) 0 else it }
    val nextIdx = ((curIdx + delta) % routes.size + routes.size) % routes.size
    val nextKey = stableBloomRouteKey(routes[nextIdx])
    return if (nextKey == activeRouteKey) {
        BloomRoutePreviewState(previewRouteId = null)
    } else {
        BloomRoutePreviewState(previewRouteId = nextKey)
    }
}

fun reconcileBloomRoutePreview(
    current: BloomRoutePreviewState,
    routes: List<ServerNode>,
    activeRouteKey: String,
    isBusy: Boolean
): BloomRoutePreviewState {
    if (isBusy) return BloomRoutePreviewState(previewRouteId = null)
    val pid = current.previewRouteId ?: return current
    if (pid == activeRouteKey) return BloomRoutePreviewState(previewRouteId = null)
    val stillExists = routes.any { stableBloomRouteKey(it) == pid }
    return if (stillExists) current else BloomRoutePreviewState(previewRouteId = null)
}

/**
 * Bounded throughput history tracker that resets cleanly on session change or counter rollback
 * and preserves explicit `null` gaps when the tunnel path is not ready.
 */
@Immutable
data class BloomThroughputTrackerState(
    val sessionGeneration: Long = 0L,
    val lastTxBytes: Long = 0L,
    val lastRxBytes: Long = 0L,
    val history: List<ThroughputHistoryPoint> = emptyList()
)

fun updateBloomThroughputTracker(
    prev: BloomThroughputTrackerState,
    sample: HorizonTelemetrySample,
    nowWallMs: Long,
    isConnecting: Boolean = false,
    maxPoints: Int = 900
): BloomThroughputTrackerState {
    if (!sample.running) {
        return if (!isConnecting) {
            BloomThroughputTrackerState()
        } else {
            prev.copy(history = emptyList(), lastTxBytes = 0L, lastRxBytes = 0L)
        }
    }
    val sessionChanged = sample.sessionGeneration > 0L &&
        prev.sessionGeneration > 0L &&
        sample.sessionGeneration != prev.sessionGeneration
    val countersRolledBack = (prev.lastRxBytes > 0L && sample.rxBytes < prev.lastRxBytes) ||
        (prev.lastTxBytes > 0L && sample.txBytes < prev.lastTxBytes)
    val baseHistory = if (sessionChanged || countersRolledBack) emptyList() else prev.history
    val nextGen = if (sample.sessionGeneration > 0L) sample.sessionGeneration else prev.sessionGeneration

    val nextHistory = when {
        sample.pathReady -> {
            val dPt = sample.downMbps?.takeIf { it.isFinite() && it >= 0.0 }?.toFloat()
            val uPt = sample.upMbps?.takeIf { it.isFinite() && it >= 0.0 }?.toFloat()
            appendBoundedThroughputHistory(
                existing = baseHistory,
                point = ThroughputHistoryPoint(timestampMs = nowWallMs, downMbps = dPt, upMbps = uPt),
                maxPoints = maxPoints
            )
        }
        baseHistory.isNotEmpty() -> {
            appendBoundedThroughputHistory(
                existing = baseHistory,
                point = ThroughputHistoryPoint(timestampMs = nowWallMs, downMbps = null, upMbps = null),
                maxPoints = maxPoints
            )
        }
        else -> baseHistory
    }

    return BloomThroughputTrackerState(
        sessionGeneration = nextGen,
        lastTxBytes = sample.txBytes.coerceAtLeast(0L),
        lastRxBytes = sample.rxBytes.coerceAtLeast(0L),
        history = nextHistory
    )
}

enum class BloomActivityRange(val label: String, val maxSeconds: Int) {
    ONE_MIN("1 min", 60),
    FIVE_MIN("5 min", 300),
    FIFTEEN_MIN("15 min", 900)
}

@Immutable
data class BloomChartWindow(
    val points: List<ThroughputHistoryPoint>,
    val validSampleCount: Int,
    val hasGaps: Boolean,
    val spanSeconds: Long,
    val insufficientHistory: Boolean
)

fun sliceBloomActivityWindow(
    history: List<ThroughputHistoryPoint>,
    range: BloomActivityRange,
    isDownload: Boolean
): BloomChartWindow {
    if (history.isEmpty()) {
        return BloomChartWindow(emptyList(), 0, false, 0L, true)
    }
    val latestTs = history.last().timestampMs
    val cutoffTs = latestTs - range.maxSeconds * 1000L
    val windowed = history.filter { it.timestampMs >= cutoffTs }.takeLast(range.maxSeconds)
    val values = windowed.map { if (isDownload) it.downMbps else it.upMbps }
    val validCount = values.count { it != null && it.isFinite() && it >= 0f }
    val hasGaps = values.any { it == null }
    val spanSec = if (windowed.size >= 2) {
        ((windowed.last().timestampMs - windowed.first().timestampMs) / 1000L).coerceAtLeast(0L)
    } else 0L
    return BloomChartWindow(
        points = windowed,
        validSampleCount = validCount,
        hasGaps = hasGaps,
        spanSeconds = spanSec,
        insufficientHistory = validCount < 2
    )
}

/**
 * Deep nested Settings search entry allowing Bloom Settings search to find both top-level
 * destinations and nested controls (e.g. "shadow", "cwnd", "quic", "bloom", "split") and jump
 * straight to the matching destination with the relevant collapsible section expanded.
 */
@Immutable
data class BloomSettingsSearchHit(
    val id: String,
    val title: String,
    val sectionLabel: String,
    val destination: HorizonSettingsDestination,
    val expandAdvanced: Boolean = false,
    val keywords: List<String>
)

val BLOOM_SETTINGS_DEEP_INDEX: List<BloomSettingsSearchHit> = listOf(
    BloomSettingsSearchHit(
        id = "proto_main",
        title = "Protocol & transport",
        sectionLabel = "Connection",
        destination = HorizonSettingsDestination.PROTOCOL,
        expandAdvanced = false,
        keywords = listOf("protocol", "transport", "alpn", "http/2", "http/3", "http2", "http3", "h2", "h3", "http/1.1", "spectra", "quanta", "strata", "phantom", "vortex", "helix", "ws", "websocket", "connection preference", "fallback", "strict")
    ),
    BloomSettingsSearchHit(
        id = "proto_shadow",
        title = "Adaptive shadow probe",
        sectionLabel = "Protocol & transport · Advanced",
        destination = HorizonSettingsDestination.PROTOCOL,
        expandAdvanced = true,
        keywords = listOf("shadow", "shadow probe", "probe", "background probe", "sampling", "adaptive", "spectra", "quanta")
    ),
    BloomSettingsSearchHit(
        id = "proto_cwnd",
        title = "HTTP/2 CWND lane reuse",
        sectionLabel = "Protocol & transport · Advanced",
        destination = HorizonSettingsDestination.PROTOCOL,
        expandAdvanced = true,
        keywords = listOf("cwnd", "h2 cwnd", "reuse", "warm lane", "lane reuse", "slow start")
    ),
    BloomSettingsSearchHit(
        id = "proto_perf",
        title = "Carriers, striping, rotation, keepalive & QoS",
        sectionLabel = "Protocol & transport · Advanced",
        destination = HorizonSettingsDestination.PROTOCOL,
        expandAdvanced = true,
        keywords = listOf("carriers", "parallel", "striping", "striped", "pinned", "rotate", "keepalive", "ping", "window", "gaming", "qos", "fec", "xor-fec", "0-rtt", "zero-rtt", "zero copy", "auto-heal", "clean ip", "idle power", "express lane")
    ),
    BloomSettingsSearchHit(
        id = "apps_routing",
        title = "Apps & routing",
        sectionLabel = "Connection",
        destination = HorizonSettingsDestination.APPS_ROUTING,
        expandAdvanced = false,
        keywords = listOf("apps", "app routing", "split tunneling", "bypass", "exclude", "include", "lan", "local network", "domains", "cidr", "direct", "proxy", "block", "package")
    ),
    BloomSettingsSearchHit(
        id = "dns_resolver",
        title = "DNS & ad blocking",
        sectionLabel = "Privacy & device",
        destination = HorizonSettingsDestination.DNS_ADBLOCK,
        expandAdvanced = false,
        keywords = listOf("dns", "resolver", "adguard", "cloudflare", "quad9", "google", "doh", "doq", "adblock", "ad blocking", "hagezi", "oisd", "sni", "fakeip", "dot", "port 853", "ipv6", "aaaa")
    ),
    BloomSettingsSearchHit(
        id = "dns_app_quic",
        title = "App QUIC (tunneled apps)",
        sectionLabel = "DNS & ad blocking",
        destination = HorizonSettingsDestination.DNS_ADBLOCK,
        expandAdvanced = false,
        keywords = listOf("app quic", "quic", "udp", "udp/443", "force tcp", "dns only", "datagram")
    ),
    BloomSettingsSearchHit(
        id = "dns_custom_lists",
        title = "Custom filter lists, blocklist & allowlist",
        sectionLabel = "DNS & ad blocking · Custom lists",
        destination = HorizonSettingsDestination.DNS_ADBLOCK,
        expandAdvanced = true,
        keywords = listOf("allowlist", "blocklist", "custom filter", "filter list", "override")
    ),
    BloomSettingsSearchHit(
        id = "device_startup",
        title = "Boot, kill switch, battery & server sync",
        sectionLabel = "DNS & ad blocking · Device",
        destination = HorizonSettingsDestination.DNS_ADBLOCK,
        expandAdvanced = false,
        keywords = listOf("boot", "auto-connect", "kill switch", "always-on", "battery", "doze", "sync", "auto-sync", "pull")
    ),
    BloomSettingsSearchHit(
        id = "encryption_main",
        title = "Encryption & privacy",
        sectionLabel = "Privacy & device",
        destination = HorizonSettingsDestination.ENCRYPTION,
        expandAdvanced = false,
        keywords = listOf("encryption", "privacy", "stealth", "cipher", "xchacha20", "aes", "post-quantum", "pq", "ml-kem", "rekey", "fingerprint", "browser", "fragment", "record split", "ech", "wire mask", "padding", "morph", "chaff", "totp")
    ),
    BloomSettingsSearchHit(
        id = "encryption_headers",
        title = "Custom SNI, Host header, Referer & paths",
        sectionLabel = "Encryption & privacy · Advanced headers",
        destination = HorizonSettingsDestination.ENCRYPTION,
        expandAdvanced = true,
        keywords = listOf("sni", "host header", "referer", "user agent", "ua", "custom path", "rotate paths", "camouflage")
    ),
    BloomSettingsSearchHit(
        id = "access_keys",
        title = "Access keys & redacted diagnostics",
        sectionLabel = "Aether",
        destination = HorizonSettingsDestination.ACCESS_KEYS,
        expandAdvanced = false,
        keywords = listOf("access", "key", "keys", "psk", "secret", "import", "export", "share", "aether://", "diagnostics", "redacted", "credentials")
    ),
    BloomSettingsSearchHit(
        id = "appearance_main",
        title = "Appearance & interface",
        sectionLabel = "Aether",
        destination = HorizonSettingsDestination.APPEARANCE,
        expandAdvanced = false,
        keywords = listOf("appearance", "theme", "day", "night", "dark", "light", "system", "schedule", "6 pm", "amoled", "black", "motion", "reduced motion", "scenery", "clouds", "birds", "interface", "bloom", "horizon", "legacy", "ui")
    ),
    BloomSettingsSearchHit(
        id = "updates_main",
        title = "Updates & notices",
        sectionLabel = "Aether",
        destination = HorizonSettingsDestination.UPDATES,
        expandAdvanced = false,
        keywords = listOf("updates", "version", "build", "release", "apk", "sha256", "signature", "changelog", "license", "fraunces", "notices")
    )
)

fun searchBloomSettings(query: String): List<BloomSettingsSearchHit> {
    val q = query.trim().lowercase(Locale.US)
    if (q.isEmpty()) return emptyList()
    val terms = q.split(Regex("\\s+")).filter { it.isNotEmpty() }
    return BLOOM_SETTINGS_DEEP_INDEX.filter { hit ->
        terms.all { term ->
            hit.title.lowercase(Locale.US).contains(term) ||
                hit.sectionLabel.lowercase(Locale.US).contains(term) ||
                hit.keywords.any { it.contains(term) }
        }
    }
}

// ---------------------------------------------------------------------------
// PURE MOTION JSON & SVG PATH PARSER (JVM-testable, zero Android dependency)
// ---------------------------------------------------------------------------

@Immutable
data class BloomCloudEllipse(
    val cx: Float,
    val cy: Float,
    val rx: Float,
    val ry: Float,
    val colorArgb: Long
)

sealed interface BloomPathCmd {
    data class MoveTo(val x: Float, val y: Float) : BloomPathCmd
    data class LineTo(val x: Float, val y: Float) : BloomPathCmd
    data class QuadTo(val cx: Float, val cy: Float, val x: Float, val y: Float) : BloomPathCmd
    data object Close : BloomPathCmd
}

@Immutable
data class BloomStrokePrimitive(
    val commands: List<BloomPathCmd>,
    val strokeArgb: Long,
    val strokeWidth: Float
)

@Immutable
data class BloomSceneMotionData(
    val cloudsOpacity: Float,
    val clouds: List<BloomCloudEllipse>,
    val shineOpacity: Float,
    val shine: List<BloomStrokePrimitive>,
    val gullsOpacity: Float,
    val gulls: List<BloomStrokePrimitive>
)

fun parseHexColorArgb(raw: String, fallback: Long = 0xFFFFFFFFL): Long {
    val clean = raw.trim().removePrefix("#")
    return when (clean.length) {
        3 -> {
            val r = clean[0].toString().repeat(2)
            val g = clean[1].toString().repeat(2)
            val b = clean[2].toString().repeat(2)
            ("FF$r$g$b").toLongOrNull(16) ?: fallback
        }
        6 -> ("FF$clean").toLongOrNull(16) ?: fallback
        8 -> clean.toLongOrNull(16) ?: fallback
        else -> fallback
    }
}

private val SVG_TOKEN_REGEX = Regex("[MmLlHhVvQqZz]|[-+]?(?:\\d+\\.?\\d*|\\.\\d+)(?:[eE][-+]?\\d+)?")

/**
 * Parses SVG `d` strings used in bloom_motion.json (supports M/m, L/l, H/h, V/v, Q/q, Z/z).
 */
fun parseBloomSvgPathCommands(d: String): List<BloomPathCmd> {
    val tokens = SVG_TOKEN_REGEX.findAll(d).map { it.value }.toList()
    if (tokens.isEmpty()) return emptyList()
    val out = ArrayList<BloomPathCmd>(8)
    var idx = 0
    var cmd = ' '
    var curX = 0f
    var curY = 0f
    var startX = 0f
    var startY = 0f

    fun isCommand(tok: String): Boolean = tok.length == 1 && tok[0].isLetter()
    fun nextFloat(): Float? {
        if (idx >= tokens.size || isCommand(tokens[idx])) return null
        return tokens[idx++].toFloatOrNull()
    }

    while (idx < tokens.size) {
        if (isCommand(tokens[idx])) {
            cmd = tokens[idx++][0]
        }
        when (cmd) {
            'M', 'm' -> {
                val x = nextFloat() ?: break
                val y = nextFloat() ?: break
                if (cmd == 'm') {
                    curX += x; curY += y
                } else {
                    curX = x; curY = y
                }
                startX = curX; startY = curY
                out.add(BloomPathCmd.MoveTo(curX, curY))
                cmd = if (cmd == 'm') 'l' else 'L'
            }
            'L', 'l' -> {
                val x = nextFloat() ?: break
                val y = nextFloat() ?: break
                if (cmd == 'l') {
                    curX += x; curY += y
                } else {
                    curX = x; curY = y
                }
                out.add(BloomPathCmd.LineTo(curX, curY))
            }
            'H', 'h' -> {
                val x = nextFloat() ?: break
                curX = if (cmd == 'h') curX + x else x
                out.add(BloomPathCmd.LineTo(curX, curY))
            }
            'V', 'v' -> {
                val y = nextFloat() ?: break
                curY = if (cmd == 'v') curY + y else y
                out.add(BloomPathCmd.LineTo(curX, curY))
            }
            'Q', 'q' -> {
                val cx = nextFloat() ?: break
                val cy = nextFloat() ?: break
                val x = nextFloat() ?: break
                val y = nextFloat() ?: break
                if (cmd == 'q') {
                    val absCx = curX + cx
                    val absCy = curY + cy
                    curX += x
                    curY += y
                    out.add(BloomPathCmd.QuadTo(absCx, absCy, curX, curY))
                } else {
                    curX = x
                    curY = y
                    out.add(BloomPathCmd.QuadTo(cx, cy, curX, curY))
                }
            }
            'Z', 'z' -> {
                curX = startX; curY = startY
                out.add(BloomPathCmd.Close)
                cmd = ' '
            }
            else -> idx++
        }
    }
    return out
}

fun parseBloomSceneMotionForKey(rawJson: String, motionKey: String): BloomSceneMotionData? {
    if (rawJson.isBlank() || motionKey.isBlank()) return null
    return try {
        val root = JSONObject(rawJson)
        val entry = root.optJSONObject(motionKey) ?: return null

        fun parseOpacity(obj: JSONObject?, defaultVal: Float): Float =
            obj?.optNonNullString("opacity", "")?.toFloatOrNull()?.coerceIn(0f, 1f) ?: defaultVal

        val cloudsObj = entry.optJSONObject("clouds")
        val cloudsArr = cloudsObj?.optJSONArray("items")
        val clouds = if (cloudsArr != null) {
            List(cloudsArr.length()) { i ->
                val it = cloudsArr.optJSONObject(i)
                BloomCloudEllipse(
                    cx = it?.optNonNullString("cx", "0")?.toFloatOrNull() ?: 0f,
                    cy = it?.optNonNullString("cy", "0")?.toFloatOrNull() ?: 0f,
                    rx = it?.optNonNullString("rx", "0")?.toFloatOrNull() ?: 0f,
                    ry = it?.optNonNullString("ry", "0")?.toFloatOrNull() ?: 0f,
                    colorArgb = parseHexColorArgb(it?.optNonNullString("fill", "#FFFFFF") ?: "#FFFFFF")
                )
            }.filter { it.rx > 0f && it.ry > 0f }
        } else emptyList()

        fun parseStrokeGroup(groupObj: JSONObject?, defaultStrokeWidth: Float): List<BloomStrokePrimitive> {
            val arr = groupObj?.optJSONArray("items") ?: return emptyList()
            val out = ArrayList<BloomStrokePrimitive>(arr.length())
            for (i in 0 until arr.length()) {
                val it = arr.optJSONObject(i) ?: continue
                val d = it.optNonNullString("d", "")
                val cmds = parseBloomSvgPathCommands(d)
                if (cmds.isEmpty()) continue
                out.add(
                    BloomStrokePrimitive(
                        commands = cmds,
                        strokeArgb = parseHexColorArgb(it.optNonNullString("stroke", "#FFFFFF")),
                        strokeWidth = it.optNonNullString("stroke-width", "")
                            .toFloatOrNull()
                            ?.takeIf { w -> w > 0f }
                            ?: defaultStrokeWidth
                    )
                )
            }
            return out
        }

        val shineObj = entry.optJSONObject("shine")
        val gullsObj = entry.optJSONObject("gulls")
        BloomSceneMotionData(
            cloudsOpacity = parseOpacity(cloudsObj, 0.47f),
            clouds = clouds,
            shineOpacity = parseOpacity(shineObj, 1f),
            shine = parseStrokeGroup(shineObj, 1.7f),
            gullsOpacity = parseOpacity(gullsObj, 1f),
            gulls = parseStrokeGroup(gullsObj, 1.5f)
        )
    } catch (_: Throwable) {
        null
    }
}
