package com.aether.vpn

import androidx.compose.runtime.Immutable
import java.net.URI
import java.util.Locale

/**
 * Canonical outer transport connection preference choices surfaced under
 * Settings -> Protocol & transport -> Connection preference.
 *
 * Keeps App QUIC (`quicMode`) strictly separate from tunnel outer transport policy.
 */
enum class ConnectionPreferenceKind(
    val policyValue: String,
    val legacyAlpnValue: String,
    val label: String,
    val defaultDescription: String
) {
    ADAPTIVE(
        policyValue = "adaptive",
        legacyAlpnValue = "auto",
        label = "Auto · Recommended",
        defaultDescription = "Aether can use HTTP/2 or HTTP/3."
    ),
    REQUIRE_H2(
        policyValue = "require_h2",
        legacyAlpnValue = "h2",
        label = "HTTP/2 only",
        defaultDescription = "Use TCP. Useful on networks that block UDP."
    ),
    PREFER_H3(
        policyValue = "prefer_h3",
        legacyAlpnValue = "h3",
        label = "Prefer HTTP/3",
        defaultDescription = "Try QUIC with HTTP/2 available as a fallback."
    ),
    REQUIRE_H3(
        policyValue = "require_h3",
        legacyAlpnValue = "h3",
        label = "HTTP/3 only",
        defaultDescription = "Connection fails if QUIC is unavailable."
    ),
    HTTP1(
        policyValue = "",
        legacyAlpnValue = "http/1.1",
        label = "HTTP/1.1",
        defaultDescription = "Use HTTP/1.1 framing where supported."
    )
}

@Immutable
data class OuterPolicyOption(
    val kind: ConnectionPreferenceKind,
    val label: String,
    val description: String,
    val enabled: Boolean,
    val disabledReason: String? = null
)

@Immutable
data class TransportPolicyCapability(
    val engine: String,
    val isFixedTransport: Boolean,
    val fixedSummary: String? = null,
    val options: List<OuterPolicyOption> = emptyList(),
    val effectiveKind: ConnectionPreferenceKind = ConnectionPreferenceKind.ADAPTIVE,
    val incompatibleNotice: String? = null,
    val suggestedFixKind: ConnectionPreferenceKind? = null,
    val policyShortLabel: String = "Auto",
    val policySecondaryLine: String = "Auto · HTTP/2 fallback allowed"
)

private fun isUrlCleartext(rawUrl: String): Boolean {
    val u = rawUrl.trim().lowercase(Locale.US)
    return u.startsWith("http://") || u.startsWith("ws://")
}

private fun isUrlTcpOnlyPaaS(rawUrl: String): Boolean {
    val clean = rawUrl.trim()
    if (clean.isEmpty()) return false
    val host = try {
        URI(clean).host?.lowercase(Locale.US).orEmpty()
    } catch (_: Throwable) {
        clean.lowercase(Locale.US)
    }
    return host.endsWith(".railway.app") || host.endsWith(".onrender.com")
}

private fun h3IncompatibilityReason(
    primaryUrl: String,
    domainMode: String,
    uploadUrl: String,
    downloadUrl: String
): String? {
    val main = primaryUrl.trim()
    if (main.isNotEmpty()) {
        if (isUrlCleartext(main)) return "Unavailable on cleartext HTTP/WS endpoints."
        if (isUrlTcpOnlyPaaS(main)) return "Unavailable on TCP-only PaaS endpoints (Railway/Render)."
    }
    if (domainMode.equals("split", ignoreCase = true)) {
        val legs = listOf("upload" to uploadUrl.trim(), "download" to downloadUrl.trim())
        for ((legName, url) in legs) {
            if (url.isEmpty()) continue
            if (isUrlCleartext(url)) return "Unavailable because the split $legName endpoint uses cleartext HTTP/WS."
            if (isUrlTcpOnlyPaaS(url)) return "Unavailable because the split $legName endpoint is TCP-only."
        }
    }
    return null
}

/**
 * Resolves explicit `outerPolicy` (taking precedence) or legacy `alpnMode` (preserving
 * legacy `alpn_mode=h3` as `prefer_h3`, never silently repurposing `http/1.1`).
 */
fun resolveEffectiveConnectionPreference(
    outerPolicy: String,
    alpnMode: String,
    engine: String
): ConnectionPreferenceKind {
    val normOuter = outerPolicy.trim().lowercase(Locale.US)
    when (normOuter) {
        "require_h3", "require-h3", "strict_h3", "h3_only" -> return ConnectionPreferenceKind.REQUIRE_H3
        "prefer_h3", "prefer-h3" -> return ConnectionPreferenceKind.PREFER_H3
        "require_h2", "require-h2", "strict_h2", "h2_only" -> return ConnectionPreferenceKind.REQUIRE_H2
        "adaptive", "auto" -> return ConnectionPreferenceKind.ADAPTIVE
    }
    return when (alpnMode.trim().lowercase(Locale.US)) {
        "h3", "http/3", "http3", "quic" -> ConnectionPreferenceKind.PREFER_H3
        "h2" -> ConnectionPreferenceKind.REQUIRE_H2
        "http/1.1", "http1", "h1" -> ConnectionPreferenceKind.HTTP1
        else -> if (normalizeTransport(engine) == "h3") {
            ConnectionPreferenceKind.PREFER_H3
        } else {
            ConnectionPreferenceKind.ADAPTIVE
        }
    }
}

/**
 * Maps a user-chosen ConnectionPreferenceKind back to persisted `(outerPolicy, alpnMode)` fields.
 * Strict `require_h3` persists `"require_h3"` + compatible `"h3"` so strict mode survives
 * draft, save, reload, share URI export/import, mobile JSON, and older servers that omit `outer_policy`.
 */
fun connectionPreferenceToFields(kind: ConnectionPreferenceKind): Pair<String, String> = when (kind) {
    ConnectionPreferenceKind.ADAPTIVE -> "adaptive" to "auto"
    ConnectionPreferenceKind.REQUIRE_H2 -> "require_h2" to "h2"
    ConnectionPreferenceKind.PREFER_H3 -> "prefer_h3" to "h3"
    ConnectionPreferenceKind.REQUIRE_H3 -> "require_h3" to "h3"
    ConnectionPreferenceKind.HTTP1 -> "" to "http/1.1"
}

fun applyConnectionPreference(cfg: AetherConfig, kind: ConnectionPreferenceKind): AetherConfig {
    val (outer, alpn) = connectionPreferenceToFields(kind)
    return cfg.copy(outerPolicy = outer, alpnMode = alpn)
}

/**
 * Builds the exact capability-derived Connection preference menu from the Go resolver
 * (`core/transportpolicy/policy.go`) and actual dial paths (`spectra`, `quanta`, `vortex`,
 * `h3`, `strata`, `phantom`, `auto`, `helix`, `ws`).
 */
fun resolveTransportPolicyCapability(
    cfg: AetherConfig,
    overrideTransport: String? = null,
    overrideOuterPolicy: String? = null,
    overrideAlpnMode: String? = null,
    overrideDomainMode: String? = null,
    overrideUploadUrl: String? = null,
    overrideDownloadUrl: String? = null
): TransportPolicyCapability {
    val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
    val matchedNode = if (activeUrl.isNotBlank()) {
        findSavedNodeForRoute(cfg.savedNodes, activeUrl, cfg.primaryNodeId)
    } else null
    val rawTransport = overrideTransport ?: matchedNode?.transport?.takeIf { it.isNotBlank() } ?: cfg.transport
    val engine = normalizeTransport(rawTransport)
    val outer = overrideOuterPolicy ?: cfg.outerPolicy
    val alpn = overrideAlpnMode ?: cfg.alpnMode
    val domainMode = overrideDomainMode ?: cfg.domainMode
    val uploadUrl = overrideUploadUrl ?: cfg.uploadDomain
    val downloadUrl = overrideDownloadUrl ?: cfg.downloadDomain

    val h3BlockedReason = h3IncompatibilityReason(activeUrl, domainMode, uploadUrl, downloadUrl)
    val effective = resolveEffectiveConnectionPreference(outer, alpn, engine)
    val engineName = humanTransportName(engine)

    // Fixed HTTP/1.1 WebSocket transports: hide meaningless ALPN/outer overrides.
    if (engine == "helix" || engine == "ws") {
        val fixedDesc = if (engine == "helix") {
            "Fixed transport · Helix always uses HTTP/1.1 WebSocket."
        } else {
            "Fixed transport · WebSocket always uses HTTP/1.1."
        }
        return TransportPolicyCapability(
            engine = engine,
            isFixedTransport = true,
            fixedSummary = fixedDesc,
            options = emptyList(),
            effectiveKind = ConnectionPreferenceKind.HTTP1,
            incompatibleNotice = if (effective == ConnectionPreferenceKind.REQUIRE_H3) {
                "$engineName does not support HTTP/3. Switch protocol to Spectra or Quanta for QUIC."
            } else null,
            suggestedFixKind = null,
            policyShortLabel = "HTTP/1.1 (fixed)",
            policySecondaryLine = "Fixed HTTP/1.1 WebSocket"
        )
    }

    val options: List<OuterPolicyOption> = when (engine) {
        "spectra", "quanta" -> listOf(
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.ADAPTIVE,
                label = ConnectionPreferenceKind.ADAPTIVE.label,
                description = ConnectionPreferenceKind.ADAPTIVE.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H2,
                label = ConnectionPreferenceKind.REQUIRE_H2.label,
                description = ConnectionPreferenceKind.REQUIRE_H2.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.PREFER_H3,
                label = ConnectionPreferenceKind.PREFER_H3.label,
                description = if (h3BlockedReason != null) {
                    "Falls back to HTTP/2 on this endpoint."
                } else {
                    ConnectionPreferenceKind.PREFER_H3.defaultDescription
                },
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H3,
                label = ConnectionPreferenceKind.REQUIRE_H3.label,
                description = ConnectionPreferenceKind.REQUIRE_H3.defaultDescription,
                enabled = h3BlockedReason == null,
                disabledReason = h3BlockedReason
            )
        )

        "vortex" -> listOf(
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.ADAPTIVE,
                label = ConnectionPreferenceKind.ADAPTIVE.label,
                description = "Use HTTP/2 or HTTP/3 automatically.",
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H2,
                label = ConnectionPreferenceKind.REQUIRE_H2.label,
                description = ConnectionPreferenceKind.REQUIRE_H2.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.PREFER_H3,
                label = ConnectionPreferenceKind.PREFER_H3.label,
                description = ConnectionPreferenceKind.PREFER_H3.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H3,
                label = ConnectionPreferenceKind.REQUIRE_H3.label,
                description = ConnectionPreferenceKind.REQUIRE_H3.defaultDescription,
                enabled = h3BlockedReason == null,
                disabledReason = h3BlockedReason
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.HTTP1,
                label = ConnectionPreferenceKind.HTTP1.label,
                description = "Split HTTP/1.1 framing for restrictive proxies.",
                enabled = true
            )
        )

        "h3" -> listOf(
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.PREFER_H3,
                label = ConnectionPreferenceKind.PREFER_H3.label,
                description = ConnectionPreferenceKind.PREFER_H3.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H3,
                label = ConnectionPreferenceKind.REQUIRE_H3.label,
                description = ConnectionPreferenceKind.REQUIRE_H3.defaultDescription,
                enabled = h3BlockedReason == null,
                disabledReason = h3BlockedReason
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H2,
                label = ConnectionPreferenceKind.REQUIRE_H2.label,
                description = ConnectionPreferenceKind.REQUIRE_H2.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.HTTP1,
                label = ConnectionPreferenceKind.HTTP1.label,
                description = "Fallback HTTP/1.1 framing.",
                enabled = true
            )
        )

        "strata" -> listOf(
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.ADAPTIVE,
                label = ConnectionPreferenceKind.ADAPTIVE.label,
                description = "Mixed HTTP/3, HTTP/2, and WebSocket carriers.",
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H2,
                label = ConnectionPreferenceKind.REQUIRE_H2.label,
                description = "Route Strata carriers over HTTP/2.",
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.PREFER_H3,
                label = ConnectionPreferenceKind.PREFER_H3.label,
                description = "Prefer HTTP/3 carriers with TCP fallback.",
                enabled = h3BlockedReason == null,
                disabledReason = h3BlockedReason
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H3,
                label = ConnectionPreferenceKind.REQUIRE_H3.label,
                description = ConnectionPreferenceKind.REQUIRE_H3.defaultDescription,
                enabled = false,
                disabledReason = "Strata does not enforce strict HTTP/3-only mode. Use Spectra or Quanta."
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.HTTP1,
                label = ConnectionPreferenceKind.HTTP1.label,
                description = "Use WebSocket HTTP/1.1 carriers.",
                enabled = true
            )
        )

        "phantom" -> listOf(
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.ADAPTIVE,
                label = ConnectionPreferenceKind.ADAPTIVE.label,
                description = "Binary WebSocket lanes for steady latency.",
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.PREFER_H3,
                label = ConnectionPreferenceKind.PREFER_H3.label,
                description = "Try HTTP/3 QUIC lanes with TCP fallback.",
                enabled = h3BlockedReason == null,
                disabledReason = h3BlockedReason
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H2,
                label = ConnectionPreferenceKind.REQUIRE_H2.label,
                description = "Use HTTP/2 lanes over TCP.",
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H3,
                label = ConnectionPreferenceKind.REQUIRE_H3.label,
                description = ConnectionPreferenceKind.REQUIRE_H3.defaultDescription,
                enabled = false,
                disabledReason = "PHANTOM falls back to TCP if QUIC is unavailable. Use Spectra or Quanta for strict HTTP/3."
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.HTTP1,
                label = ConnectionPreferenceKind.HTTP1.label,
                description = "Use binary WebSocket HTTP/1.1 lanes.",
                enabled = true
            )
        )

        else -> listOf( // "auto"
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.ADAPTIVE,
                label = ConnectionPreferenceKind.ADAPTIVE.label,
                description = ConnectionPreferenceKind.ADAPTIVE.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H2,
                label = ConnectionPreferenceKind.REQUIRE_H2.label,
                description = ConnectionPreferenceKind.REQUIRE_H2.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.PREFER_H3,
                label = ConnectionPreferenceKind.PREFER_H3.label,
                description = ConnectionPreferenceKind.PREFER_H3.defaultDescription,
                enabled = true
            ),
            OuterPolicyOption(
                kind = ConnectionPreferenceKind.REQUIRE_H3,
                label = ConnectionPreferenceKind.REQUIRE_H3.label,
                description = ConnectionPreferenceKind.REQUIRE_H3.defaultDescription,
                enabled = false,
                disabledReason = "Auto can cascade across transports. Select Spectra or Quanta for strict HTTP/3."
            )
        )
    }

    // Detect incompatible inherited/imported values WITHOUT silently overwriting them!
    var incompatibleNotice: String? = null
    var suggestedFix: ConnectionPreferenceKind? = null

    if (effective == ConnectionPreferenceKind.HTTP1 && (engine == "spectra" || engine == "quanta")) {
        incompatibleNotice = "This profile requests HTTP/1.1 (ALPN), which $engineName does not support. Choose a supported preference above to update it."
        suggestedFix = ConnectionPreferenceKind.ADAPTIVE
    } else if (effective == ConnectionPreferenceKind.REQUIRE_H3) {
        val h3Opt = options.firstOrNull { it.kind == ConnectionPreferenceKind.REQUIRE_H3 }
        if (h3Opt == null || !h3Opt.enabled) {
            incompatibleNotice = h3Opt?.disabledReason
                ?: "HTTP/3 only is not supported for the current protocol or endpoint."
            suggestedFix = ConnectionPreferenceKind.PREFER_H3
        }
    }

    val policyShort = when (effective) {
        ConnectionPreferenceKind.ADAPTIVE -> "Auto"
        ConnectionPreferenceKind.REQUIRE_H2 -> "HTTP/2 only"
        ConnectionPreferenceKind.PREFER_H3 -> "Prefer HTTP/3"
        ConnectionPreferenceKind.REQUIRE_H3 -> "HTTP/3 only"
        ConnectionPreferenceKind.HTTP1 -> "HTTP/1.1"
    }

    val secondaryLine = when (effective) {
        ConnectionPreferenceKind.ADAPTIVE -> if (h3BlockedReason != null) {
            "Auto · HTTP/2 endpoint"
        } else {
            "Auto · HTTP/2 fallback allowed"
        }
        ConnectionPreferenceKind.REQUIRE_H2 -> "HTTP/2 only · TCP"
        ConnectionPreferenceKind.PREFER_H3 -> "Prefer HTTP/3 · HTTP/2 fallback allowed"
        ConnectionPreferenceKind.REQUIRE_H3 -> when {
            h3BlockedReason != null -> "HTTP/3 only · incompatible endpoint"
            incompatibleNotice != null -> "HTTP/3 only · incompatible with $engineName"
            else -> "HTTP/3 only · strict QUIC"
        }
        ConnectionPreferenceKind.HTTP1 -> if (engine == "spectra" || engine == "quanta") {
            "HTTP/1.1 · incompatible with $engineName"
        } else {
            "HTTP/1.1 framing"
        }
    }

    return TransportPolicyCapability(
        engine = engine,
        isFixedTransport = false,
        fixedSummary = null,
        options = options,
        effectiveKind = effective,
        incompatibleNotice = incompatibleNotice,
        suggestedFixKind = suggestedFix,
        policyShortLabel = policyShort,
        policySecondaryLine = secondaryLine
    )
}
