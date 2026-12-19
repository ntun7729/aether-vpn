package com.aether.vpn

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Canonicalizes a URL for route matching: lowercases ONLY scheme and host (authority),
 * preserving exact path, query, and fragment case so case-sensitive origins (e.g. /Live vs /live)
 * never collapse onto the same route identity.
 */
fun canonicalRouteUrl(rawUrl: String): String {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return ""
    val schemeIdx = trimmed.indexOf("://")
    if (schemeIdx <= 0) return trimmed
    val scheme = trimmed.substring(0, schemeIdx).lowercase(Locale.US)
    val rest = trimmed.substring(schemeIdx + 3)
    val authEnd = rest.indexOfFirst { it == '/' || it == '?' || it == '#' }
        .let { if (it < 0) rest.length else it }
    val authority = rest.substring(0, authEnd)
    val suffix = rest.substring(authEnd)
    val atIdx = authority.lastIndexOf('@')
    val userInfo = if (atIdx >= 0) authority.substring(0, atIdx + 1) else ""
    val hostPort = if (atIdx >= 0) authority.substring(atIdx + 1) else authority
    return "$scheme://$userInfo${hostPort.lowercase(Locale.US)}$suffix"
}

/**
 * Compares two endpoint URLs using scheme+host case-insensitive, path+query case-sensitive equality.
 */
fun routeUrlsEqual(a: String, b: String): Boolean {
    val ca = canonicalRouteUrl(a)
    val cb = canonicalRouteUrl(b)
    return ca.isNotEmpty() && ca == cb
}

/**
 * Looks up a saved node by explicit node ID first, falling back to case-preserving canonical URL
 * matching only when unambiguous (unique URL match).
 */
fun findSavedNodeForRoute(
    savedNodes: List<ServerNode>,
    rawUrl: String,
    preferredNodeId: String = ""
): ServerNode? {
    val prefId = preferredNodeId.trim()
    if (prefId.isNotEmpty()) {
        savedNodes.firstOrNull { it.id.trim() == prefId }?.let { return it }
    }
    val canon = canonicalRouteUrl(rawUrl)
    if (canon.isEmpty()) return null
    val matches = savedNodes.filter { canonicalRouteUrl(it.url) == canon }
    return if (matches.size == 1) matches[0] else null
}

/**
 * Returns an opaque route identity for the given endpoint URL without exposing raw URLs or credentials.
 * Prefers the explicit node ID, then an unambiguous case-preserving canonical URL match in savedNodes,
 * falling back to a deterministic 12-hex SHA-256 prefix over the canonical URL.
 */
fun opaqueRouteIdForUrl(
    savedNodes: List<ServerNode>,
    rawUrl: String,
    preferredNodeId: String = ""
): String {
    val u = rawUrl.trim()
    if (u.isEmpty()) return ""
    val prefId = preferredNodeId.trim()
    if (prefId.isNotEmpty()) {
        savedNodes.firstOrNull { it.id.trim() == prefId }?.id?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
    }
    val canon = canonicalRouteUrl(u)
    val matches = savedNodes.filter { canonicalRouteUrl(it.url) == canon }
    if (matches.size == 1) {
        val matchedId = matches[0].id.trim()
        if (matchedId.isNotEmpty()) return matchedId
    }
    return try {
        val digest = MessageDigest.getInstance("SHA-256").digest(canon.toByteArray(Charsets.UTF_8))
        val hex = digest.take(6).joinToString("") { "%02x".format(it) }
        "route_$hex"
    } catch (_: Throwable) {
        "route_${canon.hashCode().toUInt().toString(16)}"
    }
}

/**
 * Computes the stealth PSK-HMAC signature for /cfg HTTP config sync requests.
 * Exact wire contract shared with cmd/aether-server/main.go and mobile/mobile.go:
 *   "aether-http-sync-v1:<METHOD>:<ts>:<sha256HexLower(body)>:<nonce>"
 */
fun buildHttpSyncSignature(
    method: String,
    ts: String,
    nonce: String,
    body: ByteArray,
    psk: String
): String {
    val bodyDigest = MessageDigest.getInstance("SHA-256").digest(body)
    val bodyHex = buildString(bodyDigest.size * 2) {
        for (b in bodyDigest) append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
    }
    val msg = "aether-http-sync-v1:${method.trim().uppercase(Locale.US)}:${ts.trim()}:$bodyHex:${nonce.trim()}"
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(psk.trim().toByteArray(Charsets.UTF_8), "HmacSHA256"))
    val raw = mac.doFinal(msg.toByteArray(Charsets.UTF_8))
    return buildString(raw.size * 2) {
        for (b in raw) append(String.format(Locale.US, "%02x", b.toInt() and 0xff))
    }
}

data class ServerNode(
    val id: String,
    val name: String,
    val url: String,
    val cfCleanIp: String = "",
    val sniHost: String = "",
    val hostHeader: String = "",
    val transport: String = "",    // optional per-node transport override (blank = inherit global)
    val customPath: String = "",   // optional per-node camouflage path override
    val fingerprint: String = "",  // optional per-node uTLS fingerprint override
    val spectraMode: String = "auto", // Aether-Spectra mode: auto | edge | direct
    val realitySni: String = "",   // optional REALITY cover SNI for Direct VPS (e.g. www.microsoft.com)
    val directPort: Int = 0        // optional Direct VPS UDP/TCP port (0 = inherit URL port / 443)
)

private val RULE_SPLIT_REGEX = Regex("[,;\\s]+")

fun JSONObject.optNonNullString(key: String, fallback: String = ""): String =
    if (isNull(key)) fallback else optString(key, fallback)

fun JSONObject.parseStringOrArray(key: String, fallback: String): String {
    if (isNull(key)) return fallback
    val arr = optJSONArray(key)
    if (arr != null) {
        return (0 until arr.length())
            .mapNotNull { idx -> if (arr.isNull(idx)) null else arr.optString(idx, "").trim().takeIf { it.isNotBlank() } }
            .joinToString(", ")
    }
    return optString(key, fallback).trim()
}

private fun normalizeRuleTokens(raw: String): List<String> =
    raw.split(RULE_SPLIT_REGEX).map { it.trim() }.filter { it.isNotEmpty() }

private fun normalizeDomainSet(raw: String): Set<String> =
    normalizeRuleTokens(raw).map { it.lowercase(Locale.US) }.toSet()

private fun normalizeCustomPath(raw: String, fallback: String = "/ws/sync"): String {
    val clean = raw.trim().trimEnd('/')
    if (clean.isBlank() || clean.equals("/health", ignoreCase = true)) return fallback
    return if (clean.startsWith("/")) clean else "/$clean"
}

private fun isPaasDirectHost(url: String): Boolean =
    url.contains("railway.app", ignoreCase = true) || url.contains("onrender.com", ignoreCase = true)

fun defaultSavedNodes(
    primaryUrl: String = "",
    fallbackUrl: String = "",
    cfCleanIp: String = ""
): List<ServerNode> {
    val list = mutableListOf<ServerNode>()
    if (primaryUrl.isNotBlank()) {
        val u = primaryUrl.trim()
        val label = try { java.net.URI(u).host?.takeIf { it.isNotBlank() } ?: "Primary Node" } catch (_: Exception) { "Primary Node" }
        list.add(
            ServerNode(
                id = "node_primary",
                name = label,
                url = u,
                cfCleanIp = if (!isPaasDirectHost(u)) cfCleanIp.trim() else ""
            )
        )
    }
    if (fallbackUrl.isNotBlank() && !routeUrlsEqual(fallbackUrl, primaryUrl)) {
        val u = fallbackUrl.trim()
        val label = try { java.net.URI(u).host?.takeIf { it.isNotBlank() } ?: "Fallback Node" } catch (_: Exception) { "Fallback Node" }
        list.add(
            ServerNode(
                id = "node_fallback",
                name = label,
                url = u,
                cfCleanIp = if (!isPaasDirectHost(u)) cfCleanIp.trim() else ""
            )
        )
    }
    return list
}

fun encodeSavedNodes(nodes: List<ServerNode>): String {
    val arr = JSONArray()
    nodes.forEachIndexed { idx, n ->
        if (n.url.isNotBlank()) {
            arr.put(JSONObject().apply {
                put("id", n.id.ifBlank { "node_${n.url.hashCode().toUInt().toString(16)}_$idx" })
                put("name", n.name.ifBlank { n.url })
                put("url", n.url.trim())
                if (n.cfCleanIp.isNotBlank()) put("cf_clean_ip", n.cfCleanIp.trim())
                if (n.sniHost.isNotBlank()) put("sni_host", n.sniHost.trim())
                if (n.hostHeader.isNotBlank()) put("host_header", n.hostHeader.trim())
                val normTr = normalizeTransport(n.transport, allowBlank = true)
                if (normTr.isNotBlank()) put("transport", normTr)
                if (n.customPath.isNotBlank()) put("custom_path", n.customPath.trim())
                if (n.fingerprint.isNotBlank()) put("fingerprint", n.fingerprint.trim())
                if (n.spectraMode.isNotBlank() && !n.spectraMode.equals("auto", ignoreCase = true)) {
                    put("spectra_mode", n.spectraMode.trim().lowercase(Locale.US))
                }
                if (n.realitySni.isNotBlank()) put("reality_sni", n.realitySni.trim())
                if (n.directPort in 1..65535) put("direct_port", n.directPort)
            })
        }
    }
    return arr.toString()
}

// Never resurrects deleted nodes: an explicit "[]" JSON array stays empty so users can freely delete every node.
fun decodeSavedNodes(raw: String?, primaryUrl: String, fallbackUrl: String, cfCleanIp: String): List<ServerNode> {
    if (raw == null) return defaultSavedNodes(primaryUrl, fallbackUrl, cfCleanIp)
    if (raw.isBlank()) return emptyList()
    return try {
        val arr = JSONArray(raw)
        val out = mutableListOf<ServerNode>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val u = o.optNonNullString("url", "").trim()
            if (u.isBlank()) continue
            out.add(
                ServerNode(
                    id = o.optNonNullString("id", "node_$i").ifBlank { "node_$i" },
                    name = o.optNonNullString("name", u).ifBlank { u },
                    url = u,
                    cfCleanIp = o.optNonNullString("cf_clean_ip", o.optNonNullString("resolve_ip", "")).trim(),
                    sniHost = o.optNonNullString("sni_host", "").trim(),
                    hostHeader = o.optNonNullString("host_header", "").trim(),
                    transport = normalizeTransport(o.optNonNullString("transport", ""), allowBlank = true),
                    customPath = o.optNonNullString("custom_path", "").trim(),
                    fingerprint = o.optNonNullString("fingerprint", "").trim(),
                    spectraMode = o.optNonNullString("spectra_mode", "auto").trim().lowercase(Locale.US).ifBlank { "auto" },
                    realitySni = o.optNonNullString("reality_sni", "").trim(),
                    directPort = o.optInt("direct_port", 0).coerceIn(0, 65535)
                )
            )
        }
        out
    } catch (_: Exception) {
        emptyList()
    }
}

fun normalizeTransport(raw: String, allowBlank: Boolean = false): String {
    val t = raw.trim().lowercase(Locale.US)
    if (t.isEmpty()) return if (allowBlank) "" else "auto"
    return when (t) {
        "auto" -> "auto"
        "spectra", "sp", "spectra-quic", "spectra-reality", "spectra-h3", "spectra-h3-dgram", "spectra-h2" -> "spectra"
        "quanta", "q", "quanta-h3", "quanta-h2" -> "quanta"
        "strata", "prism", "multi_alpn", "multialpn", "media", "video", "stream" -> "strata"
        "phantom", "hybrid" -> "phantom"
        "vortex", "xhttp", "h2", "grpc", "rpc", "wsh2", "ws_h2", "asset" -> "vortex"
        "helix", "range", "sse", "pulse", "doh" -> "helix"
        "ws" -> "ws"
        "h3", "http3", "http/3", "quic", "quic_multi" -> "h3"
        else -> if (allowBlank) "" else "auto"
    }
}

fun normalizeUiStyleKey(raw: String?): String = when (raw?.trim()?.lowercase(Locale.US)) {
    "bloom" -> "bloom"
    "horizon" -> "horizon"
    "legacy" -> "legacy"
    else -> "bloom"
}

/**
 * Resolves the effective device-local UI style from stored preferences on load:
 * - Preserves existing `use_legacy_ui == true` installations as `"legacy"` when `ui_style` is absent.
 * - Defaults non-legacy installations to `"bloom"`.
 * - Avoids contradictory flags when both keys exist.
 */
fun resolveLoadedUiStyle(storedUiStyle: String?, storedUseLegacyUi: Boolean): String {
    val clean = storedUiStyle?.trim()?.lowercase(Locale.US).orEmpty()
    return when (clean) {
        "bloom", "horizon", "legacy" -> clean
        else -> if (storedUseLegacyUi) "legacy" else "bloom"
    }
}

fun resolveUiStylePreference(uiStyle: String?, useLegacyUi: Boolean): String {
    val clean = uiStyle?.trim()?.lowercase(Locale.US).orEmpty()
    if (useLegacyUi && clean != "bloom" && clean != "horizon") return "legacy"
    if (useLegacyUi && clean == "legacy") return "legacy"
    if (clean == "horizon" && !useLegacyUi) return "horizon"
    if (clean == "bloom" && !useLegacyUi) return "bloom"
    return if (useLegacyUi) "legacy" else "bloom"
}

fun decodeRouteArtOverrides(raw: String?): Map<String, String> {
    val clean = raw?.trim().orEmpty()
    if (clean.isEmpty()) return emptyMap()
    return try {
        val j = JSONObject(clean)
        val out = linkedMapOf<String, String>()
        val keys = j.keys()
        while (keys.hasNext()) {
            val k = keys.next().trim()
            val v = j.optNonNullString(k, "").trim().lowercase(Locale.US)
            if (k.isNotEmpty() && v.isNotEmpty()) {
                out[k] = v
            }
        }
        out
    } catch (_: Throwable) {
        emptyMap()
    }
}

fun encodeRouteArtOverrides(overrides: Map<String, String>): String {
    if (overrides.isEmpty()) return ""
    val j = JSONObject()
    overrides.forEach { (k, v) ->
        val ck = k.trim()
        val cv = v.trim().lowercase(Locale.US)
        if (ck.isNotEmpty() && cv.isNotEmpty()) {
            j.put(ck, cv)
        }
    }
    return if (j.length() == 0) "" else j.toString()
}

data class AetherConfig(
    val psk: String = "",
    val primaryUrl: String = "",
    val fallbackUrl: String = "",
    val primaryNodeId: String = "",
    val fallbackNodeId: String = "",
    val cfCleanIp: String = "",
    val domainMode: String = "main", // main | split (1-domain vs Upload+Download 2-domain across all protocols)
    val uploadDomain: String = "",   // Upload-leg domain/URL when domainMode == "split"
    val downloadDomain: String = "", // Download-leg domain/URL when domainMode == "split"
    val autoHealIp: Boolean = true,  // Silent Clean-IP Auto-Heal on RTT spike/stall
    val shadowProbe: Boolean = true, // Bounded internal background H3/H2 shadow probing (Spectra & Quanta)
    val h2CwndReuse: Boolean = true, // Reuse idle clean-EOF HTTP/2 lane CWND for sequential downloads
    val protocolProfile: String = "mux", // quanta | strata | phantom | mux | fast | ghost | custom
    val transport: String = "auto", // quanta | strata | phantom | auto | vortex | helix | ws | h3
    val echEnabled: Boolean = false, // Genuine TLS 1.3 Encrypted Client Hello (RFC 9849)
    val echDomain: String = "auto", // Third-party public ECH domain (auto | cloudflare-ech.com | steamdb.info | ...)
    val pqEnabled: Boolean = true, // Post-Quantum Hybrid handshake (X25519 + ML-KEM-768/1024, NIST FIPS 203)
    val pqLevel: String = "768", // 768 | 1024 | off
    val fakeIp: Boolean = true, // FakeIP zero-latency local DNS (<0.5ms -> 1-RTT stream open)
    val autoConnectBoot: Boolean = false, // Auto-connect VPN on device boot
    val autoFastestNode: Boolean = false, // Auto-select lowest-latency healthy saved node on connect
    val cipher: String = "xchacha20-poly1305", // xchacha20-poly1305 | aes-256-gcm | aes-128-gcm | chacha20-poly1305 | none
    val fingerprint: String = "chrome", // chrome | firefox | safari | ios | randomized
    val paddingMode: String = "balanced", // balanced | stealth | off
    val fragmentMode: String = "off", // off | balanced | record | strict
    val fragDelayMs: Int = 0, // 0 | 5 | 20
    val recordSplit: Boolean = false, // SNI-targeted TLS ClientHello record splitting
    val wireMask: Boolean = false, // PSK-derived ChaCha20 outer frame masking
    val morphMode: String = "off", // off | https | video | phantom
    val redundantCtrl: Boolean = false, // Mirror tiny control/DNS frames across 2 fast carriers
    val fecMode: String = "auto", // auto | off | always (PHANTOM v5 adaptive cross-carrier XOR-FEC)
    val totpPaths: Boolean = false, // HMAC-TOTP 5-min rotating camouflage paths
    val zeroRtt: Boolean = true, // PHANTOM v5 0-RTT encrypted resumption tickets
    val asymmetricSwarm: Boolean = true, // Split UL/DL across separate swarm carriers in phantom transport
    val directZeroCopy: Boolean = false, // Opt-in Spectra Direct VPS Vision zero-copy (Edge always enforces E2E AEAD)
    val uaProfile: String = "auto", // auto | chrome | firefox | safari | ios | api_sdk | random
    val customReferer: String = "",
    val alpnMode: String = "auto", // auto | http/1.1 | h2 | h3
    val outerPolicy: String = "", // "" (legacy/auto) | adaptive | require_h2 | prefer_h3 | require_h3
    val quicMode: String = "auto", // auto | full | force_tcp | dns_only
    val windowProfile: String = "auto", // auto | max | balanced | gaming
    val stripedMode: String = "smart", // smart | pinned | striped
    val customPath: String = "/ws/sync", // e.g. /ws/sync, /api/v2/events, /cdn/assets/sync
    val sniHost: String = "", // optional custom TLS SNI hostname
    val hostHeader: String = "", // optional custom HTTP Host header
    val rotatePaths: Boolean = false, // cycle 9 realistic HTTPS camouflage paths per carrier
    val chaffMode: String = "off", // off | light | heavy
    val connRotateSec: Int = 0, // 0=off, 75|180|300=all stateful protocols
    val pingIntervalSec: Int = 15, // 10 | 15 | 30 | 60
    val rekeyIntervalMin: Int = 10, // -1=off, 2 | 5 | 10 | 30
    val dialTimeoutSec: Int = 8, // 5 | 8 | 15
    val autoReturnPrimary: Boolean = true,
    val filterAaaa: Boolean = true,
    val sessionTtlSec: Int = 90, // 60 | 90 | 180
    val decoyUrl: String = "",
    val idlePower: Boolean = false,
    val carriers: Int = 4, // 1..8
    val dnsPreset: String = "adguard", // adguard | cloudflare | google | adguard_doh | cloudflare_doh | quad9_doh | adguard_doq | custom
    val customDns: String = "",
    val blockDot: Boolean = true,
    val adblockSni: Boolean = true,
    val adblockPreset: String = "hagezi_light", // off | hagezi_light | hagezi_pro | oisd_small | oisd_big
    val adblockCustomUrls: String = "", // optional custom server-side filter list URLs
    val adblockDomainsCount: Int = 0, // read-only server AdBlock active domain count
    val adblockBlockedCount: Long = 0L, // read-only server AdBlock blocked counter
    val adblockBlock: String = "", // comma/newline-separated custom blocked domains
    val adblockAllow: String = "", // comma/newline-separated custom allowlisted domains
    val gamingMode: Boolean = false, // 1-tap Gaming / Anti-Bufferbloat QoS mode
    val autoSync: Boolean = true,
    val configUpdatedAt: Long = 0L,
    val bypassLan: Boolean = true,
    val splitAppMode: String = "exclude", // exclude | include
    val bypassApps: String = "", // comma-separated Android package names
    val directDomains: String = "", // comma/newline-separated domains routed DIRECT
    val proxyDomains: String = "", // comma/newline-separated domains forced PROXY
    val blockDomains: String = "", // comma/newline-separated domains BLOCKED locally (0ms)
    val directCidrs: String = "", // comma/newline-separated IP/CIDRs routed DIRECT
    val proxyCidrs: String = "", // comma/newline-separated IP/CIDRs forced PROXY
    val blockCidrs: String = "", // comma/newline-separated IP/CIDRs BLOCKED locally
    val savedNodes: List<ServerNode> = emptyList(),
    val pinnedRouteIds: String = "", // comma-separated opaque route IDs pinned by user
    val cfScanCidrs: String = "", // optional custom CIDRs for CF scanner (blank = all 14 official CF CIDRs)
    val cfScanCount: Int = 50,    // number of IPs to sample across CIDRs (10..500)
    val accentTheme: String = "emerald", // emerald | cyan | amber | violet | crimson | titanium | dynamic | monochrome
    val amoledBlack: Boolean = false,
    val reducedMotion: Boolean = false,
    val themeMode: String = "dark", // system | dark | light
    val uiStyle: String = "bloom", // bloom | horizon | legacy (device-local only, never synced/exported)
    val bloomSceneryMotion: Boolean = true, // device-local Bloom clouds/birds/reflections toggle
    val bloomScheduleTheme: Boolean = false, // device-local optional 6pm-6am day/night schedule (separate from system theme)
    val routeArtOverrides: String = "", // device-local JSON map of routeKey -> cityKey
    val useLegacyUi: Boolean = false // synchronized with uiStyle == "legacy"
) {
    fun resolvedUiStyle(): String = resolveUiStylePreference(uiStyle, useLegacyUi)

    fun withUiStyle(target: String): AetherConfig {
        val norm = normalizeUiStyleKey(target)
        return copy(
            uiStyle = norm,
            useLegacyUi = norm == "legacy"
        )
    }

    fun routeArtOverrideMap(): Map<String, String> = decodeRouteArtOverrides(routeArtOverrides)

    fun withRouteArtOverride(routeKey: String, cityKey: String?): AetherConfig {
        val cleanKey = routeKey.trim()
        if (cleanKey.isEmpty()) return this
        val next = routeArtOverrideMap().toMutableMap()
        val cleanCity = cityKey?.trim()?.lowercase(Locale.US).orEmpty()
        if (cleanCity.isEmpty() || cleanCity == "auto") {
            next.remove(cleanKey)
        } else {
            next[cleanKey] = cleanCity
        }
        return copy(routeArtOverrides = encodeRouteArtOverrides(next))
    }
    fun withProtocolProfile(profile: String): AetherConfig = when (profile) {
        "spectra" -> copy(
            protocolProfile = "spectra",
            cipher = "xchacha20-poly1305",
            transport = "spectra",
            pqEnabled = true,
            pqLevel = "1024",
            fingerprint = "chrome",
            paddingMode = "balanced",
            fragmentMode = "off",
            recordSplit = false,
            wireMask = false,
            morphMode = "off",
            fecMode = "off",
            totpPaths = false,
            zeroRtt = true,
            asymmetricSwarm = false,
            windowProfile = "auto",
            stripedMode = "pinned",
            carriers = 1
        )
        "quanta" -> copy(
            protocolProfile = "quanta",
            cipher = "xchacha20-poly1305",
            transport = "quanta",
            pqEnabled = true,
            pqLevel = "1024",
            fingerprint = "chrome",
            paddingMode = "balanced",
            fragmentMode = "off",
            recordSplit = false,
            wireMask = false,
            morphMode = "off",
            fecMode = "off",
            totpPaths = false,
            zeroRtt = true,
            asymmetricSwarm = false,
            windowProfile = "auto",
            stripedMode = "pinned",
            carriers = 1
        )
        "strata", "prism" -> copy(
            protocolProfile = "strata",
            cipher = "xchacha20-poly1305",
            transport = "strata",
            pqEnabled = true,
            pqLevel = "1024",
            fingerprint = "chrome",
            paddingMode = "balanced",
            fragmentMode = "off",
            recordSplit = false,
            wireMask = true,
            morphMode = "off",
            fecMode = "auto",
            totpPaths = false,
            zeroRtt = true,
            asymmetricSwarm = true,
            windowProfile = "auto",
            stripedMode = "smart",
            carriers = 4
        )
        "phantom" -> copy(
            protocolProfile = "phantom",
            cipher = "xchacha20-poly1305",
            transport = "phantom",
            pqEnabled = true,
            pqLevel = "1024",
            fingerprint = "randomized",
            paddingMode = "balanced",
            fragmentMode = "record",
            recordSplit = true,
            wireMask = true,
            morphMode = "phantom",
            fecMode = "auto",
            totpPaths = true,
            zeroRtt = true,
            asymmetricSwarm = true,
            windowProfile = "auto",
            stripedMode = "smart",
            carriers = 4
        )
        "fast" -> copy(
            protocolProfile = "fast",
            cipher = "none",
            transport = "ws",
            pqEnabled = false,
            pqLevel = "off",
            fingerprint = "chrome",
            paddingMode = "off",
            fragmentMode = "off",
            recordSplit = false,
            wireMask = false,
            morphMode = "off",
            redundantCtrl = false,
            fecMode = "off",
            totpPaths = false,
            zeroRtt = true,
            asymmetricSwarm = false,
            windowProfile = "max",
            stripedMode = "pinned",
            carriers = 4
        )
        "ghost" -> copy(
            protocolProfile = "ghost",
            cipher = "xchacha20-poly1305",
            transport = "vortex",
            pqEnabled = true,
            pqLevel = "768",
            fingerprint = "randomized",
            paddingMode = "stealth",
            fragmentMode = "strict",
            recordSplit = true,
            wireMask = true,
            morphMode = "https",
            redundantCtrl = false,
            fecMode = "auto",
            totpPaths = false,
            zeroRtt = true,
            asymmetricSwarm = false,
            windowProfile = "balanced",
            stripedMode = "smart",
            carriers = 4
        )
        "mux" -> copy(
            protocolProfile = "mux",
            cipher = "xchacha20-poly1305",
            transport = "auto",
            pqEnabled = true,
            pqLevel = "768",
            fingerprint = "chrome",
            paddingMode = "balanced",
            fragmentMode = "off",
            recordSplit = false,
            wireMask = false,
            morphMode = "off",
            redundantCtrl = false,
            fecMode = "auto",
            totpPaths = false,
            zeroRtt = true,
            asymmetricSwarm = true,
            windowProfile = "auto",
            stripedMode = "smart",
            carriers = 4
        )
        else -> copy(protocolProfile = "custom")
    }

    private fun hostLabel(rawUrl: String, fallbackLabel: String): String {
        return try {
            val host = java.net.URI(rawUrl.trim()).host
            if (!host.isNullOrBlank()) host else fallbackLabel
        } catch (_: Exception) {
            fallbackLabel
        }
    }

    fun toCoreJson(): String {
        val endpoints = JSONArray()
        val fp = fingerprint.trim().ifBlank { "chrome" }
        val tr = transport.trim().ifBlank { "auto" }
        val fm = fragmentMode.trim().ifBlank { "off" }
        val ua = uaProfile.trim().ifBlank { "auto" }
        val alpn = alpnMode.trim().ifBlank { "auto" }
        val outer = outerPolicy.trim().lowercase(Locale.US)
        val ref = customReferer.trim()
        val cp = customPath.trim()
            .let { if (it.isNotBlank() && !it.startsWith("/")) "/$it" else it }
            .trimEnd('/')
            .let { if (it == "/health") "" else it }
        val globalSni = sniHost.trim()
        val globalHost = hostHeader.trim()

        fun buildEndpoint(rawUrl: String, fallbackLabel: String, priority: Int, preferredNodeId: String = ""): JSONObject {
            val u = rawUrl.trim()
            val matchedNode = findSavedNodeForRoute(savedNodes, u, preferredNodeId)
            val effectiveCleanIp = (matchedNode?.cfCleanIp?.ifBlank { cfCleanIp } ?: cfCleanIp).trim()
            val effectiveSni = (matchedNode?.sniHost?.ifBlank { globalSni } ?: globalSni).trim()
            val effectiveHost = (matchedNode?.hostHeader?.ifBlank { globalHost } ?: globalHost).trim()
            val nodeTr = normalizeTransport(matchedNode?.transport.orEmpty(), allowBlank = true)
            val effectiveTr = nodeTr.ifBlank { normalizeTransport(tr) }
            val effectiveFp = (matchedNode?.fingerprint?.ifBlank { fp } ?: fp).trim()
            val nodePathRaw = matchedNode?.customPath?.trim().orEmpty()
                .let { if (it.isNotBlank() && !it.startsWith("/")) "/$it" else it }
                .trimEnd('/')
                .let { if (it == "/health") "" else it }
            val effectivePath = nodePathRaw.ifBlank { cp }
            return JSONObject().apply {
                put("route_id", opaqueRouteIdForUrl(savedNodes, u, preferredNodeId))
                put("name", matchedNode?.name?.ifBlank { hostLabel(u, fallbackLabel) } ?: hostLabel(u, fallbackLabel))
                put("url", u)
                val nodeHasOwnIp = !matchedNode?.cfCleanIp.isNullOrBlank()
                if (effectiveCleanIp.isNotBlank() && (nodeHasOwnIp || (!u.contains("railway.app", ignoreCase = true) && !u.contains("onrender.com", ignoreCase = true)))) {
                    put("resolve_ip", effectiveCleanIp)
                }
                if (effectiveSni.isNotBlank()) put("sni_host", effectiveSni)
                if (effectiveHost.isNotBlank()) put("host_header", effectiveHost)
                put("transport", effectiveTr)
                if (echEnabled) {
                    put("ech_enabled", true)
                    put("ech_domain", echDomain.trim().ifBlank { "auto" })
                }
                put("fingerprint", effectiveFp)
                put("fragment_mode", fm)
                if (fragDelayMs > 0) put("frag_delay_ms", fragDelayMs)
                if (recordSplit) put("record_split", true)
                if (wireMask) put("wire_mask", true)
                if (ua != "auto") put("ua_profile", ua)
                if (ref.isNotBlank()) put("custom_referer", ref)
                if (alpn != "auto") put("alpn_mode", alpn)
                if (outer.isNotBlank()) put("outer_policy", outer)
                if (effectivePath.isNotBlank()) put("custom_path", effectivePath)
                val nodeSpectraMode = matchedNode?.spectraMode?.trim()?.lowercase(Locale.US).orEmpty()
                if (nodeSpectraMode.isNotBlank() && nodeSpectraMode != "auto") {
                    put("spectra_mode", nodeSpectraMode)
                }
                val nodeRealitySni = matchedNode?.realitySni?.trim().orEmpty()
                if (nodeRealitySni.isNotBlank()) put("reality_sni", nodeRealitySni)
                val nodeDirectPort = matchedNode?.directPort ?: 0
                if (nodeDirectPort in 1..65535) put("direct_port", nodeDirectPort)
                if (directZeroCopy) put("direct_zero_copy", true)
                if (domainMode.equals("split", ignoreCase = true) && priority == 0) {
                    put("domain_mode", "split")
                    if (uploadDomain.isNotBlank()) put("upload_url", uploadDomain.trim())
                    if (downloadDomain.isNotBlank()) put("download_url", downloadDomain.trim())
                }
                put("priority", priority)
            }
        }

        if (primaryUrl.isNotBlank()) {
            endpoints.put(buildEndpoint(primaryUrl, "primary", 0, preferredNodeId = primaryNodeId))
        }
        val fallbackDistinctFromPrimary = fallbackUrl.isNotBlank() && (
            !routeUrlsEqual(fallbackUrl, primaryUrl) ||
                (fallbackNodeId.isNotBlank() && fallbackNodeId.trim() != primaryNodeId.trim())
            )
        if (fallbackDistinctFromPrimary) {
            endpoints.put(buildEndpoint(fallbackUrl, "fallback", 1, preferredNodeId = fallbackNodeId))
        }
        fun splitRules(raw: String): JSONArray =
            JSONArray(normalizeRuleTokens(raw))

        return JSONObject().apply {
            put("psk", psk.trim())
            put("carriers", carriers.coerceIn(1, 8))
            put("cipher", cipher.trim().ifBlank { "xchacha20-poly1305" })
            put("padding_mode", paddingMode.trim().ifBlank { "balanced" })
            put("window_profile", windowProfile.trim().ifBlank { "auto" })
            put("striped_mode", stripedMode.trim().ifBlank { "smart" })
            put("morph_mode", morphMode.trim().ifBlank { "off" })
            put("redundant_ctrl", redundantCtrl)
            put("fec_mode", fecMode.trim().ifBlank { "auto" })
            put("totp_paths", totpPaths)
            put("zero_rtt", zeroRtt)
            put("asymmetric_swarm", domainMode.equals("split", ignoreCase = true))
            if (directZeroCopy) put("direct_zero_copy", true)
            put("quic_mode", quicMode.trim().ifBlank { "auto" })
            put("chaff_mode", chaffMode.trim().ifBlank { "off" })
            put("rotate_paths", rotatePaths)
            put("conn_rotate_sec", connRotateSec)
            put("ping_interval_sec", pingIntervalSec.coerceIn(5, 120))
            put("rekey_interval_min", rekeyIntervalMin)
            put("dial_timeout_sec", dialTimeoutSec.coerceIn(3, 30))
            put("auto_return_primary", autoReturnPrimary)
            put("auto_heal_ip", autoHealIp)
            put("shadow_probe", shadowProbe)
            put("h2_cwnd_reuse", h2CwndReuse)
            put("pq_enabled", pqEnabled)
            put("pq_level", pqLevel.trim().ifBlank { if (pqEnabled) "768" else "off" })
            put("fake_ip", fakeIp)
            put("filter_aaaa", filterAaaa)
            put("block_dot", blockDot)
            put("adblock_sni", adblockSni)
            put("adblock_block", splitRules(adblockBlock))
            put("adblock_allow", splitRules(adblockAllow))
            put("direct_domains", splitRules(directDomains))
            put("proxy_domains", splitRules(proxyDomains))
            put("block_domains", splitRules(blockDomains))
            put("direct_cidrs", splitRules(directCidrs))
            put("proxy_cidrs", splitRules(proxyCidrs))
            put("block_cidrs", splitRules(blockCidrs))
            put("idle_power", idlePower)
            put("gaming_mode", gamingMode)
            put("auto_sync", autoSync)
            put("endpoints", endpoints)
        }.toString()
    }

    fun toSyncPatchJson(includeFallback: Boolean = true): String = JSONObject().apply {
        put("protocol_profile", protocolProfile.ifBlank { "mux" })
        put("dns_preset", dnsPreset.ifBlank { "adguard" })
        if (customDns.isNotBlank()) put("custom_dns", customDns.trim())
        put("block_dot", blockDot)
        put("adblock_sni", adblockSni)
        put("adblock_preset", adblockPreset.ifBlank { if (adblockSni) "hagezi_light" else "off" })
        put("adblock_custom_urls", JSONArray(normalizeRuleTokens(adblockCustomUrls)))
        put("adblock_block", JSONArray(normalizeRuleTokens(adblockBlock)))
        put("adblock_allow", JSONArray(normalizeRuleTokens(adblockAllow)))
        put("gaming_mode", gamingMode)
        put("filter_aaaa", filterAaaa)
        put("cipher", cipher.ifBlank { "xchacha20-poly1305" })
        put("transport", transport.ifBlank { "auto" })
        put("ech_enabled", echEnabled)
        put("ech_domain", echDomain.trim().ifBlank { "auto" })
        put("pq_enabled", pqEnabled)
        put("pq_level", pqLevel.ifBlank { if (pqEnabled) "768" else "off" })
        put("fake_ip", fakeIp)
        put("fingerprint", fingerprint.ifBlank { "chrome" })
        put("padding_mode", paddingMode.ifBlank { "balanced" })
        put("fragment_mode", fragmentMode.ifBlank { "off" })
        put("frag_delay_ms", fragDelayMs.coerceIn(0, 100))
        put("record_split", recordSplit)
        put("wire_mask", wireMask)
        put("morph_mode", morphMode.ifBlank { "off" })
        put("redundant_ctrl", redundantCtrl)
        put("fec_mode", fecMode.ifBlank { "auto" })
        put("totp_paths", totpPaths)
        put("zero_rtt", zeroRtt)
        put("asymmetric_swarm", domainMode.equals("split", ignoreCase = true))
        put("direct_zero_copy", directZeroCopy)
        put("ua_profile", uaProfile.ifBlank { "auto" })
        put("custom_referer", customReferer.trim())
        put("alpn_mode", alpnMode.ifBlank { "auto" })
        put("outer_policy", outerPolicy.trim().lowercase(Locale.US))
        put("quic_mode", quicMode.ifBlank { "auto" })
        put("window_profile", windowProfile.ifBlank { "auto" })
        put("striped_mode", stripedMode.ifBlank { "smart" })
        val cleanPath = customPath.trim().trimEnd('/').let { if (it.isBlank() || it == "/health") "/ws/sync" else if (it.startsWith("/")) it else "/$it" }
        put("custom_path", cleanPath)
        put("sni_host", sniHost.trim())
        put("host_header", hostHeader.trim())
        put("rotate_paths", rotatePaths)
        put("chaff_mode", chaffMode.ifBlank { "off" })
        put("conn_rotate_sec", connRotateSec)
        put("ping_interval_sec", pingIntervalSec.coerceIn(5, 120))
        put("rekey_interval_min", rekeyIntervalMin)
        put("dial_timeout_sec", dialTimeoutSec.coerceIn(3, 30))
        put("auto_return_primary", autoReturnPrimary)
        put("auto_heal_ip", autoHealIp)
        put("shadow_probe", shadowProbe)
        put("h2_cwnd_reuse", h2CwndReuse)
        put("domain_mode", if (domainMode.equals("split", ignoreCase = true)) "split" else "main")
        put("upload_domain", uploadDomain.trim())
        put("download_domain", downloadDomain.trim())
        put("session_ttl_sec", sessionTtlSec.coerceIn(30, 600))
        put("idle_power", idlePower)
        put("carriers", carriers.coerceIn(1, 8))
        if (includeFallback) {
            val cleanFb = fallbackUrl.trim()
            if (cleanFb.isBlank() || !isPaasDirectHost(cleanFb)) {
                put("fallback_url", cleanFb)
            }
        }
    }.toString()

    fun sameEffectiveSettings(other: AetherConfig): Boolean =
        protocolProfile == other.protocolProfile &&
            cipher == other.cipher &&
            transport == other.transport &&
            echEnabled == other.echEnabled &&
            echDomain == other.echDomain &&
            pqEnabled == other.pqEnabled &&
            pqLevel == other.pqLevel &&
            fakeIp == other.fakeIp &&
            fingerprint == other.fingerprint &&
            paddingMode == other.paddingMode &&
            fragmentMode == other.fragmentMode &&
            fragDelayMs == other.fragDelayMs &&
            recordSplit == other.recordSplit &&
            wireMask == other.wireMask &&
            morphMode == other.morphMode &&
            redundantCtrl == other.redundantCtrl &&
            fecMode == other.fecMode &&
            totpPaths == other.totpPaths &&
            zeroRtt == other.zeroRtt &&
            asymmetricSwarm == other.asymmetricSwarm &&
            directZeroCopy == other.directZeroCopy &&
            uaProfile == other.uaProfile &&
            customReferer == other.customReferer &&
            alpnMode == other.alpnMode &&
            outerPolicy == other.outerPolicy &&
            quicMode == other.quicMode &&
            windowProfile == other.windowProfile &&
            stripedMode == other.stripedMode &&
            customPath == other.customPath &&
            sniHost == other.sniHost &&
            hostHeader == other.hostHeader &&
            rotatePaths == other.rotatePaths &&
            chaffMode == other.chaffMode &&
            connRotateSec == other.connRotateSec &&
            pingIntervalSec == other.pingIntervalSec &&
            rekeyIntervalMin == other.rekeyIntervalMin &&
            dialTimeoutSec == other.dialTimeoutSec &&
            autoReturnPrimary == other.autoReturnPrimary &&
            autoHealIp == other.autoHealIp &&
            shadowProbe == other.shadowProbe &&
            h2CwndReuse == other.h2CwndReuse &&
            domainMode == other.domainMode &&
            uploadDomain == other.uploadDomain &&
            downloadDomain == other.downloadDomain &&
            filterAaaa == other.filterAaaa &&
            sessionTtlSec == other.sessionTtlSec &&
            decoyUrl == other.decoyUrl &&
            idlePower == other.idlePower &&
            carriers == other.carriers &&
            dnsPreset == other.dnsPreset &&
            customDns == other.customDns &&
            blockDot == other.blockDot &&
            adblockSni == other.adblockSni &&
            adblockPreset == other.adblockPreset &&
            normalizeDomainSet(adblockCustomUrls) == normalizeDomainSet(other.adblockCustomUrls) &&
            normalizeDomainSet(adblockBlock) == normalizeDomainSet(other.adblockBlock) &&
            normalizeDomainSet(adblockAllow) == normalizeDomainSet(other.adblockAllow) &&
            gamingMode == other.gamingMode &&
            fallbackUrl == other.fallbackUrl

    fun mergeFromServerSync(rawJson: String, force: Boolean = false): Pair<AetherConfig, Boolean> {
        return try {
            val j = JSONObject(rawJson)
            val srvUpdated = j.optLong("updated_at", 0L)
            // Monotonic guard: ALWAYS reject strictly older server snapshots (even on manual pull so
            // Android UI and Go runtime never diverge); on passive broadcasts (!force) also ignore equal timestamps.
            if (srvUpdated > 0L && configUpdatedAt > 0L) {
                if (srvUpdated < configUpdatedAt || (!force && srvUpdated == configUpdatedAt)) {
                    return this to false
                }
            }
            val nextProfile = j.optNonNullString("protocol_profile", protocolProfile).ifBlank { protocolProfile }
                .let { if (it.equals("prism", ignoreCase = true)) "strata" else it }
            val nextCipher = j.optNonNullString("cipher", cipher).ifBlank { cipher }
            val rawTransport = j.optNonNullString("transport", transport).ifBlank { transport }
            val nextTransport = normalizeTransport(rawTransport)
            val nextEchEnabled = if (!j.isNull("ech_enabled")) j.optBoolean("ech_enabled", echEnabled) else echEnabled
            val nextEchDomain = if (!j.isNull("ech_domain")) j.optNonNullString("ech_domain", echDomain).trim().ifBlank { "auto" } else echDomain
            val nextPqEnabled = if (!j.isNull("pq_enabled")) j.optBoolean("pq_enabled", pqEnabled) else pqEnabled
            val nextPqLevel = when {
                !j.isNull("pq_level") -> j.optNonNullString("pq_level", pqLevel).trim().ifBlank { if (nextPqEnabled) "768" else "off" }
                !j.isNull("pq_enabled") -> if (nextPqEnabled) pqLevel.takeIf { it != "off" && it.isNotBlank() } ?: "768" else "off"
                else -> pqLevel
            }
            val nextFakeIp = if (!j.isNull("fake_ip")) j.optBoolean("fake_ip", fakeIp) else fakeIp
            val nextFingerprint = j.optNonNullString("fingerprint", fingerprint).ifBlank { fingerprint }
            val nextPadding = j.optNonNullString("padding_mode", paddingMode).ifBlank { paddingMode }
            val nextFragment = j.optNonNullString("fragment_mode", fragmentMode).ifBlank { fragmentMode }
            val nextFragDelay = if (!j.isNull("frag_delay_ms")) j.optInt("frag_delay_ms", fragDelayMs).coerceIn(0, 100) else fragDelayMs
            val nextRecordSplit = if (!j.isNull("record_split")) j.optBoolean("record_split", recordSplit) else recordSplit
            val nextWireMask = if (!j.isNull("wire_mask")) j.optBoolean("wire_mask", wireMask) else wireMask
            val nextMorphMode = if (!j.isNull("morph_mode")) j.optNonNullString("morph_mode", morphMode).ifBlank { "off" } else morphMode
            val nextRedundantCtrl = if (!j.isNull("redundant_ctrl")) j.optBoolean("redundant_ctrl", redundantCtrl) else redundantCtrl
            val nextFecMode = if (!j.isNull("fec_mode")) j.optNonNullString("fec_mode", fecMode).ifBlank { "auto" } else fecMode
            val nextTotpPaths = if (!j.isNull("totp_paths")) j.optBoolean("totp_paths", totpPaths) else totpPaths
            val nextZeroRtt = if (!j.isNull("zero_rtt")) j.optBoolean("zero_rtt", zeroRtt) else zeroRtt
            val nextAsymmetricSwarm = if (!j.isNull("asymmetric_swarm")) j.optBoolean("asymmetric_swarm", asymmetricSwarm) else asymmetricSwarm
            val nextDirectZeroCopy = if (!j.isNull("direct_zero_copy")) j.optBoolean("direct_zero_copy", directZeroCopy) else directZeroCopy
            val nextUa = j.optNonNullString("ua_profile", uaProfile).ifBlank { uaProfile }
            val nextRef = if (!j.isNull("custom_referer")) j.optNonNullString("custom_referer", customReferer).trim() else customReferer
            val nextAlpn = j.optNonNullString("alpn_mode", alpnMode).ifBlank { alpnMode }
            val hasRemoteOuterPolicy = !j.isNull("outer_policy") && j.optNonNullString("outer_policy", "").isNotBlank()
            val nextOuterPolicy = when {
                hasRemoteOuterPolicy -> j.optNonNullString("outer_policy", "").trim().lowercase(Locale.US)
                nextAlpn != alpnMode -> ""
                else -> outerPolicy
            }
            val nextQuic = j.optNonNullString("quic_mode", quicMode).ifBlank { quicMode }
            val nextWindow = j.optNonNullString("window_profile", windowProfile).ifBlank { windowProfile }
            val nextStriped = j.optNonNullString("striped_mode", stripedMode).ifBlank { stripedMode }
            val nextPath = normalizeCustomPath(j.optNonNullString("custom_path", customPath), fallback = customPath)
            val nextSni = if (!j.isNull("sni_host")) j.optNonNullString("sni_host", sniHost).trim() else sniHost
            val nextHostHeader = if (!j.isNull("host_header")) j.optNonNullString("host_header", hostHeader).trim() else hostHeader
            val nextRotatePaths = if (!j.isNull("rotate_paths")) j.optBoolean("rotate_paths", rotatePaths) else rotatePaths
            val nextChaff = j.optNonNullString("chaff_mode", chaffMode).ifBlank { chaffMode }
            val nextConnRotate = if (!j.isNull("conn_rotate_sec")) j.optInt("conn_rotate_sec", connRotateSec) else connRotateSec
            val nextPing = if (!j.isNull("ping_interval_sec")) j.optInt("ping_interval_sec", pingIntervalSec).coerceIn(5, 120) else pingIntervalSec
            val nextRekey = if (!j.isNull("rekey_interval_min")) j.optInt("rekey_interval_min", rekeyIntervalMin) else rekeyIntervalMin
            val nextDialTimeout = if (!j.isNull("dial_timeout_sec")) j.optInt("dial_timeout_sec", dialTimeoutSec).coerceIn(3, 30) else dialTimeoutSec
            val nextAutoReturn = if (!j.isNull("auto_return_primary")) j.optBoolean("auto_return_primary", autoReturnPrimary) else autoReturnPrimary
            val nextAutoHealIp = if (!j.isNull("auto_heal_ip")) j.optBoolean("auto_heal_ip", autoHealIp) else autoHealIp
            val nextShadowProbe = if (!j.isNull("shadow_probe")) j.optBoolean("shadow_probe", shadowProbe) else shadowProbe
            val nextH2CwndReuse = if (!j.isNull("h2_cwnd_reuse")) j.optBoolean("h2_cwnd_reuse", h2CwndReuse) else h2CwndReuse
            val nextDomainMode = if (!j.isNull("domain_mode")) {
                if (j.optNonNullString("domain_mode", domainMode).equals("split", ignoreCase = true)) "split" else "main"
            } else domainMode
            val nextUploadDomain = if (!j.isNull("upload_domain")) j.optNonNullString("upload_domain", uploadDomain).trim() else uploadDomain
            val nextDownloadDomain = if (!j.isNull("download_domain")) j.optNonNullString("download_domain", downloadDomain).trim() else downloadDomain
            val nextFilterAaaa = if (!j.isNull("filter_aaaa")) j.optBoolean("filter_aaaa", filterAaaa) else filterAaaa
            val nextSessionTtl = if (!j.isNull("session_ttl_sec")) j.optInt("session_ttl_sec", sessionTtlSec).coerceIn(30, 600) else sessionTtlSec
            val nextDecoy = if (!j.isNull("decoy_url")) j.optNonNullString("decoy_url", decoyUrl).trim() else decoyUrl
            val nextIdlePower = if (!j.isNull("idle_power")) j.optBoolean("idle_power", idlePower) else idlePower
            val nextCarriers = j.optInt("carriers", carriers).coerceIn(1, 8)
            val nextDns = j.optNonNullString("dns_preset", dnsPreset).ifBlank { dnsPreset }
            val nextCustomDns = when {
                !j.isNull("custom_dns") -> j.optNonNullString("custom_dns", "").trim()
                nextDns != "custom" -> ""
                else -> customDns
            }
            val nextBlockDot = if (!j.isNull("block_dot")) j.optBoolean("block_dot", blockDot) else blockDot
            val nextAdblockSni = if (!j.isNull("adblock_sni")) j.optBoolean("adblock_sni", adblockSni) else adblockSni
            val nextAdblockPreset = if (!j.isNull("adblock_preset")) {
                j.optNonNullString("adblock_preset", adblockPreset).trim().ifBlank { if (nextAdblockSni) "hagezi_light" else "off" }
            } else adblockPreset
            val nextAdblockCustomUrls = j.parseStringOrArray("adblock_custom_urls", adblockCustomUrls)
            val nextAdblockDomainsCount = if (!j.isNull("adblock_domains")) j.optInt("adblock_domains", adblockDomainsCount) else adblockDomainsCount
            val nextAdblockBlockedCount = if (!j.isNull("adblock_blocked")) j.optLong("adblock_blocked", adblockBlockedCount) else adblockBlockedCount
            val nextAdblockBlock = j.parseStringOrArray("adblock_block", adblockBlock)
            val nextAdblockAllow = j.parseStringOrArray("adblock_allow", adblockAllow)
            val nextGamingMode = if (!j.isNull("gaming_mode")) j.optBoolean("gaming_mode", gamingMode) else gamingMode
            // Single-endpoint Cloudflare Tunnel support: allow clearing fallback_url to "" and never set fallback == primary
            // or silently resurrect dead URLs into savedNodes!
            val nextFallback = if (!j.isNull("fallback_url")) {
                val rawFb = j.optNonNullString("fallback_url", "").trim()
                when {
                    // Server with unset FALLBACK_URL echoes "fallback_url":"" in SyncAck;
                    // preserve the phone's locally configured failover route instead of wiping it.
                    rawFb.isBlank() -> fallbackUrl
                    routeUrlsEqual(rawFb, primaryUrl) -> ""
                    else -> rawFb
                }
            } else {
                fallbackUrl
            }
            val nextSavedNodes = savedNodes

            val curPathNorm = normalizeCustomPath(customPath)
            val nextPathNorm = normalizeCustomPath(nextPath)
	// Note: Do NOT trigger reconnect on server-echoed fallback_url differences (breaks non-admin sync double-reconnect loop!).
	val needsReconnect = nextCipher != cipher ||
                nextTransport != transport ||
                nextEchEnabled != echEnabled ||
                nextEchDomain != echDomain ||
                nextPqEnabled != pqEnabled ||
                nextPqLevel != pqLevel ||
                nextFingerprint != fingerprint ||
                nextFragment != fragmentMode ||
                nextFragDelay != fragDelayMs ||
                nextRecordSplit != recordSplit ||
                nextWireMask != wireMask ||
                nextUa != uaProfile ||
                nextRef != customReferer ||
                nextAlpn != alpnMode ||
                nextOuterPolicy != outerPolicy ||
                nextPathNorm != curPathNorm ||
                nextSni != sniHost ||
                nextHostHeader != hostHeader ||
                nextRotatePaths != rotatePaths ||
                nextTotpPaths != totpPaths ||
                nextZeroRtt != zeroRtt ||
                nextDirectZeroCopy != directZeroCopy ||
                nextDialTimeout != dialTimeoutSec ||
                nextDomainMode != domainMode ||
                nextUploadDomain != uploadDomain ||
                nextDownloadDomain != downloadDomain ||
                nextCarriers != carriers

            val updated = copy(
                protocolProfile = nextProfile,
                cipher = nextCipher,
                transport = nextTransport,
                echEnabled = nextEchEnabled,
                echDomain = nextEchDomain,
                pqEnabled = nextPqEnabled,
                pqLevel = nextPqLevel,
                fakeIp = nextFakeIp,
                fingerprint = nextFingerprint,
                paddingMode = nextPadding,
                fragmentMode = nextFragment,
                fragDelayMs = nextFragDelay,
                recordSplit = nextRecordSplit,
                wireMask = nextWireMask,
                morphMode = nextMorphMode,
                redundantCtrl = nextRedundantCtrl,
                fecMode = nextFecMode,
                totpPaths = nextTotpPaths,
                zeroRtt = nextZeroRtt,
                asymmetricSwarm = nextAsymmetricSwarm,
                directZeroCopy = nextDirectZeroCopy,
                uaProfile = nextUa,
                customReferer = nextRef,
                alpnMode = nextAlpn,
                outerPolicy = nextOuterPolicy,
                quicMode = nextQuic,
                windowProfile = nextWindow,
                stripedMode = nextStriped,
                customPath = nextPath,
                sniHost = nextSni,
                hostHeader = nextHostHeader,
                rotatePaths = nextRotatePaths,
                chaffMode = nextChaff,
                connRotateSec = nextConnRotate,
                pingIntervalSec = nextPing,
                rekeyIntervalMin = nextRekey,
                dialTimeoutSec = nextDialTimeout,
                autoReturnPrimary = nextAutoReturn,
                autoHealIp = nextAutoHealIp,
                shadowProbe = nextShadowProbe,
                h2CwndReuse = nextH2CwndReuse,
                domainMode = nextDomainMode,
                uploadDomain = nextUploadDomain,
                downloadDomain = nextDownloadDomain,
                filterAaaa = nextFilterAaaa,
                sessionTtlSec = nextSessionTtl,
                decoyUrl = nextDecoy,
                idlePower = nextIdlePower,
                carriers = nextCarriers,
                dnsPreset = nextDns,
                customDns = nextCustomDns,
                blockDot = nextBlockDot,
                adblockSni = nextAdblockSni,
                adblockPreset = nextAdblockPreset,
                adblockCustomUrls = nextAdblockCustomUrls,
                adblockDomainsCount = nextAdblockDomainsCount,
                adblockBlockedCount = nextAdblockBlockedCount,
                adblockBlock = nextAdblockBlock,
                adblockAllow = nextAdblockAllow,
                gamingMode = nextGamingMode,
                fallbackUrl = nextFallback,
                savedNodes = nextSavedNodes,
                configUpdatedAt = if (srvUpdated > 0L) srvUpdated else System.currentTimeMillis()
            )
            updated to needsReconnect
        } catch (_: Exception) {
            this to false
        }
    }

    fun toSharePayloadJson(): String {
        val epsArr = JSONArray()
        val ordered = mutableListOf<ServerNode>()
        fun addUnique(u: String, fallbackName: String, preferredId: String = "") {
            val clean = u.trim()
            if (clean.isBlank()) return
            val existing = findSavedNodeForRoute(savedNodes, clean, preferredId)
            val existingId = existing?.id?.trim().orEmpty()
            if (ordered.any { o ->
                    if (existingId.isNotEmpty() && o.id.trim() == existingId) true
                    else routeUrlsEqual(o.url, clean) && (existingId.isEmpty() || o.id.trim() == existingId)
                }
            ) return
            ordered.add(existing ?: ServerNode(id = "node_${ordered.size}", name = hostLabel(clean, fallbackName), url = clean))
        }
        addUnique(primaryUrl, "Primary", primaryNodeId)
        addUnique(fallbackUrl, "Fallback", fallbackNodeId)
        savedNodes.forEach { n -> addUnique(n.url, n.name, n.id) }
        ordered.forEachIndexed { idx, n ->
            epsArr.put(JSONObject().apply {
                put("name", n.name.ifBlank { hostLabel(n.url, "Node ${idx + 1}") })
                put("url", n.url.trim())
                if (n.cfCleanIp.isNotBlank()) put("resolve_ip", n.cfCleanIp.trim())
                if (n.sniHost.isNotBlank()) put("sni_host", n.sniHost.trim())
                if (n.hostHeader.isNotBlank()) put("host_header", n.hostHeader.trim())
                if (n.transport.isNotBlank()) put("transport", n.transport.trim())
                if (n.customPath.isNotBlank()) put("custom_path", n.customPath.trim())
                if (n.fingerprint.isNotBlank()) put("fingerprint", n.fingerprint.trim())
                if (n.spectraMode.isNotBlank() && !n.spectraMode.equals("auto", ignoreCase = true)) {
                    put("spectra_mode", n.spectraMode.trim().lowercase(Locale.US))
                }
                if (n.realitySni.isNotBlank()) put("reality_sni", n.realitySni.trim())
                if (n.directPort in 1..65535) put("direct_port", n.directPort)
                put("priority", idx)
            })
        }

        val j = JSONObject().apply {
            put("psk", psk.trim())
            if (primaryUrl.isNotBlank()) put("primary_url", primaryUrl.trim())
            if (fallbackUrl.isNotBlank()) put("fallback_url", fallbackUrl.trim())
            if (epsArr.length() > 0) put("endpoints", epsArr)
            if (cfCleanIp.isNotBlank()) put("cf_clean_ip", cfCleanIp.trim())
            put("protocol_profile", protocolProfile)
            put("transport", transport)
            put("ech_enabled", echEnabled)
            put("ech_domain", echDomain.trim().ifBlank { "auto" })
            put("pq_enabled", pqEnabled)
            put("pq_level", pqLevel)
            put("record_split", recordSplit)
            put("wire_mask", wireMask)
            put("morph_mode", morphMode)
            put("redundant_ctrl", redundantCtrl)
            put("fec_mode", fecMode)
            put("totp_paths", totpPaths)
            put("zero_rtt", zeroRtt)
            put("asymmetric_swarm", domainMode.equals("split", ignoreCase = true))
            if (directZeroCopy) put("direct_zero_copy", true)
            put("fake_ip", fakeIp)
            put("filter_aaaa", filterAaaa)
            put("block_dot", blockDot)
            put("adblock_sni", adblockSni)
            put("adblock_preset", adblockPreset)
            if (adblockCustomUrls.isNotBlank()) put("adblock_custom_urls", adblockCustomUrls.trim())
            if (adblockBlock.isNotBlank()) put("adblock_block", adblockBlock.trim())
            if (adblockAllow.isNotBlank()) put("adblock_allow", adblockAllow.trim())
            put("gaming_mode", gamingMode)
            put("dns_preset", dnsPreset)
            if (customDns.isNotBlank()) put("custom_dns", customDns.trim())
            put("cipher", cipher)
            put("fingerprint", fingerprint)
            put("padding_mode", paddingMode)
            put("fragment_mode", fragmentMode)
            put("frag_delay_ms", fragDelayMs)
            put("ua_profile", uaProfile)
            if (customReferer.isNotBlank()) put("custom_referer", customReferer.trim())
            put("alpn_mode", alpnMode)
            if (outerPolicy.isNotBlank()) put("outer_policy", outerPolicy.trim().lowercase(Locale.US))
            put("quic_mode", quicMode)
            put("window_profile", windowProfile)
            put("striped_mode", stripedMode)
            put("custom_path", customPath)
            if (sniHost.isNotBlank()) put("sni_host", sniHost.trim())
            if (hostHeader.isNotBlank()) put("host_header", hostHeader.trim())
            put("rotate_paths", rotatePaths)
            put("chaff_mode", chaffMode)
            put("conn_rotate_sec", connRotateSec)
            put("ping_interval_sec", pingIntervalSec)
            put("rekey_interval_min", rekeyIntervalMin)
            put("dial_timeout_sec", dialTimeoutSec)
            put("auto_return_primary", autoReturnPrimary)
            put("auto_heal_ip", autoHealIp)
            put("shadow_probe", shadowProbe)
            put("h2_cwnd_reuse", h2CwndReuse)
            put("domain_mode", if (domainMode.equals("split", ignoreCase = true)) "split" else "main")
            if (uploadDomain.isNotBlank()) put("upload_domain", uploadDomain.trim())
            if (downloadDomain.isNotBlank()) put("download_domain", downloadDomain.trim())
            put("session_ttl_sec", sessionTtlSec)
            put("idle_power", idlePower)
            put("carriers", carriers)
            if (directDomains.isNotBlank()) put("direct_domains", directDomains.trim())
            if (proxyDomains.isNotBlank()) put("proxy_domains", proxyDomains.trim())
            if (blockDomains.isNotBlank()) put("block_domains", blockDomains.trim())
            if (directCidrs.isNotBlank()) put("direct_cidrs", directCidrs.trim())
            if (proxyCidrs.isNotBlank()) put("proxy_cidrs", proxyCidrs.trim())
            if (blockCidrs.isNotBlank()) put("block_cidrs", blockCidrs.trim())
        }.toString()
        return j
    }

    fun toShareUri(): String {
        val j = toSharePayloadJson()
        val encoded = Base64.encodeToString(
            j.toByteArray(Charsets.UTF_8),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        return "aether://$encoded"
    }

    fun bypassSet(): Set<String> = bypassApps
        .split(",")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .toSet()

    fun pinnedRouteSet(): Set<String> = pinnedRouteIds
        .split(",")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .toSet()

    /**
     * Compact non-secret signature of protocol/privacy settings that require a tunnel reconnect
     * to take effect when changed while connected.
     */
    fun protocolSignature(): String = listOf(
        normalizeTransport(transport),
        outerPolicy.trim().lowercase(Locale.US),
        alpnMode.trim().lowercase(Locale.US),
        cipher.trim().lowercase(Locale.US),
        pqEnabled.toString(),
        pqLevel.trim().lowercase(Locale.US),
        echEnabled.toString(),
        echDomain.trim().lowercase(Locale.US),
        fingerprint.trim().lowercase(Locale.US),
        fragmentMode.trim().lowercase(Locale.US),
        fragDelayMs.toString(),
        recordSplit.toString(),
        wireMask.toString(),
        uaProfile.trim().lowercase(Locale.US),
        customReferer.trim(),
        normalizeCustomPath(customPath),
        sniHost.trim(),
        hostHeader.trim(),
        rotatePaths.toString(),
        totpPaths.toString(),
        zeroRtt.toString(),
        directZeroCopy.toString(),
        domainMode.trim().lowercase(Locale.US),
        uploadDomain.trim(),
        downloadDomain.trim(),
        carriers.toString()
    ).joinToString("|")

    companion object {
        fun fromShareUri(uri: String, current: AetherConfig): AetherConfig? {
            val trimmed = uri.trim()
            if (!trimmed.startsWith("aether://", ignoreCase = true)) return null
            return try {
                val b64 = trimmed.substring(9)
                    .substringBefore('#')
                    .substringBefore('?')
                    .replace(Regex("\\s+"), "")
                    .replace('+', '-')
                    .replace('/', '_')
                val raw = String(
                    Base64.decode(b64, Base64.URL_SAFE or Base64.NO_WRAP),
                    Charsets.UTF_8
                )
                val j = JSONObject(raw)
                val importedPsk = j.optNonNullString("psk", "").trim()

                // Parse unified endpoints[] (Desktop/v7) AND legacy primary_url / fallback_url
                val importedNodes = mutableListOf<ServerNode>()
                val epsArr = j.optJSONArray("endpoints")
                if (epsArr != null) {
                    for (i in 0 until epsArr.length()) {
                        val o = epsArr.optJSONObject(i) ?: continue
                        val u = o.optNonNullString("url", "").trim()
                        if (u.isBlank()) continue
                        val hostLabel = try { java.net.URI(u).host?.takeIf { it.isNotBlank() } ?: u } catch (_: Exception) { u }
                        val rawNodeTr = o.optNonNullString("transport", "").trim()
                        val normNodeTr = normalizeTransport(rawNodeTr, allowBlank = true)
                        importedNodes.add(
                            ServerNode(
                                id = "node_imp_${System.currentTimeMillis()}_$i",
                                name = o.optNonNullString("name", hostLabel).ifBlank { hostLabel },
                                url = u,
                                cfCleanIp = o.optNonNullString("resolve_ip", o.optNonNullString("cf_clean_ip", "")).trim(),
                                sniHost = o.optNonNullString("sni_host", "").trim(),
                                hostHeader = o.optNonNullString("host_header", "").trim(),
                                transport = normNodeTr,
                                customPath = o.optNonNullString("custom_path", "").trim(),
                                fingerprint = o.optNonNullString("fingerprint", "").trim(),
                                spectraMode = o.optNonNullString("spectra_mode", "auto").trim().lowercase(Locale.US).ifBlank { "auto" },
                                realitySni = o.optNonNullString("reality_sni", "").trim(),
                                directPort = o.optInt("direct_port", 0).coerceIn(0, 65535)
                            )
                        )
                    }
                }
                val rawPrimary = j.optNonNullString("primary_url", "").trim()
                val rawFallback = j.optNonNullString("fallback_url", "").trim()
                val importedCleanIp = when {
                    !j.isNull("cf_clean_ip") -> j.optNonNullString("cf_clean_ip", "").trim()
                    importedNodes.isNotEmpty() -> ""
                    else -> current.cfCleanIp
                }

                val hasImportedEndpoints = importedNodes.isNotEmpty() || rawPrimary.isNotBlank()
                val nextPrimary = when {
                    rawPrimary.isNotBlank() -> rawPrimary
                    importedNodes.isNotEmpty() -> importedNodes[0].url
                    else -> current.primaryUrl
                }
                val rawNextFallback = when {
                    rawFallback.isNotBlank() -> rawFallback
                    importedNodes.size > 1 -> importedNodes[1].url
                    hasImportedEndpoints || !j.isNull("fallback_url") -> ""
                    else -> current.fallbackUrl
                }
                val nextFallback = if (routeUrlsEqual(rawNextFallback, nextPrimary)) "" else rawNextFallback

                // Merge imported nodes with primary/fallback so Saved Nodes list stays in sync immediately!
                val mergedNodes = mutableListOf<ServerNode>()
                fun appendNode(n: ServerNode) {
                    if (n.url.isBlank()) return
                    if (mergedNodes.none { routeUrlsEqual(it.url, n.url) }) {
                        mergedNodes.add(n)
                    }
                }
                if (importedNodes.isNotEmpty()) {
                    importedNodes.forEach { appendNode(it) }
                }
                if (rawPrimary.isNotBlank()) {
                    val lbl = try { java.net.URI(rawPrimary).host?.takeIf { it.isNotBlank() } ?: "Primary" } catch (_: Exception) { "Primary" }
                    val pCleanIp = if (!isPaasDirectHost(rawPrimary)) importedCleanIp else ""
                    appendNode(ServerNode(id = "node_imp_p_${System.currentTimeMillis()}", name = lbl, url = rawPrimary, cfCleanIp = pCleanIp))
                }
                if (rawFallback.isNotBlank()) {
                    val lbl = try { java.net.URI(rawFallback).host?.takeIf { it.isNotBlank() } ?: "Fallback" } catch (_: Exception) { "Fallback" }
                    val fCleanIp = if (!isPaasDirectHost(rawFallback)) importedCleanIp else ""
                    appendNode(ServerNode(id = "node_imp_f_${System.currentTimeMillis()}", name = lbl, url = rawFallback, cfCleanIp = fCleanIp))
                }
                current.savedNodes.forEach { appendNode(it) }

                val parsedPqEnabled = if (!j.isNull("pq_enabled")) j.optBoolean("pq_enabled", current.pqEnabled) else current.pqEnabled
                val parsedPqLevel = when {
                    !j.isNull("pq_level") -> j.optNonNullString("pq_level", current.pqLevel).trim().ifBlank { if (parsedPqEnabled) "768" else "off" }
                    !j.isNull("pq_enabled") -> if (parsedPqEnabled) current.pqLevel.takeIf { it != "off" && it.isNotBlank() } ?: "768" else "off"
                    else -> current.pqLevel
                }
                val parsedAdblockBlock = j.parseStringOrArray("adblock_block", current.adblockBlock)
                val parsedAdblockAllow = j.parseStringOrArray("adblock_allow", current.adblockAllow)

                current.copy(
                    psk = if (importedPsk.isNotBlank()) importedPsk else current.psk,
                    primaryUrl = nextPrimary,
                    fallbackUrl = nextFallback,
                    savedNodes = mergedNodes,
                    cfCleanIp = importedCleanIp,
                    protocolProfile = j.optNonNullString("protocol_profile", current.protocolProfile)
                        .ifBlank { current.protocolProfile }
                        .let { if (it.equals("prism", ignoreCase = true)) "strata" else it },
                    transport = normalizeTransport(j.optNonNullString("transport", current.transport).ifBlank { current.transport }),
                    echEnabled = if (!j.isNull("ech_enabled")) j.optBoolean("ech_enabled", current.echEnabled) else current.echEnabled,
                    echDomain = if (!j.isNull("ech_domain")) j.optNonNullString("ech_domain", current.echDomain).trim().ifBlank { "auto" } else current.echDomain,
                    pqEnabled = parsedPqEnabled,
                    pqLevel = parsedPqLevel,
                    recordSplit = if (!j.isNull("record_split")) j.optBoolean("record_split", current.recordSplit) else current.recordSplit,
                    wireMask = if (!j.isNull("wire_mask")) j.optBoolean("wire_mask", current.wireMask) else current.wireMask,
                    morphMode = if (!j.isNull("morph_mode")) j.optNonNullString("morph_mode", current.morphMode).trim().ifBlank { "off" } else current.morphMode,
                    redundantCtrl = if (!j.isNull("redundant_ctrl")) j.optBoolean("redundant_ctrl", current.redundantCtrl) else current.redundantCtrl,
                    fecMode = if (!j.isNull("fec_mode")) j.optNonNullString("fec_mode", current.fecMode).trim().ifBlank { "auto" } else current.fecMode,
                    totpPaths = if (!j.isNull("totp_paths")) j.optBoolean("totp_paths", current.totpPaths) else current.totpPaths,
                    zeroRtt = if (!j.isNull("zero_rtt")) j.optBoolean("zero_rtt", current.zeroRtt) else current.zeroRtt,
                    asymmetricSwarm = if (!j.isNull("asymmetric_swarm")) j.optBoolean("asymmetric_swarm", current.asymmetricSwarm) else current.asymmetricSwarm,
                    directZeroCopy = if (!j.isNull("direct_zero_copy")) j.optBoolean("direct_zero_copy", current.directZeroCopy) else current.directZeroCopy,
                    fakeIp = if (!j.isNull("fake_ip")) j.optBoolean("fake_ip", current.fakeIp) else current.fakeIp,
                    filterAaaa = if (!j.isNull("filter_aaaa")) j.optBoolean("filter_aaaa", current.filterAaaa) else current.filterAaaa,
                    blockDot = if (!j.isNull("block_dot")) j.optBoolean("block_dot", current.blockDot) else current.blockDot,
                    adblockSni = if (!j.isNull("adblock_sni")) j.optBoolean("adblock_sni", current.adblockSni) else current.adblockSni,
                    adblockPreset = if (!j.isNull("adblock_preset")) j.optNonNullString("adblock_preset", current.adblockPreset).trim().ifBlank { "hagezi_light" } else current.adblockPreset,
                    adblockCustomUrls = j.parseStringOrArray("adblock_custom_urls", current.adblockCustomUrls),
                    adblockBlock = parsedAdblockBlock,
                    adblockAllow = parsedAdblockAllow,
                    gamingMode = if (!j.isNull("gaming_mode")) j.optBoolean("gaming_mode", current.gamingMode) else current.gamingMode,
                    dnsPreset = j.optNonNullString("dns_preset", current.dnsPreset).ifBlank { current.dnsPreset },
                    customDns = if (!j.isNull("custom_dns")) j.optNonNullString("custom_dns", "").trim() else current.customDns,
                    cipher = j.optNonNullString("cipher", current.cipher).ifBlank { current.cipher },
                    fingerprint = j.optNonNullString("fingerprint", current.fingerprint).ifBlank { current.fingerprint },
                    paddingMode = j.optNonNullString("padding_mode", current.paddingMode).ifBlank { current.paddingMode },
                    fragmentMode = j.optNonNullString("fragment_mode", current.fragmentMode).ifBlank { current.fragmentMode },
                    fragDelayMs = j.optInt("frag_delay_ms", current.fragDelayMs).coerceIn(0, 100),
                    uaProfile = j.optNonNullString("ua_profile", current.uaProfile).ifBlank { current.uaProfile },
                    customReferer = if (!j.isNull("custom_referer")) j.optNonNullString("custom_referer", current.customReferer).trim() else current.customReferer,
                    alpnMode = j.optNonNullString("alpn_mode", current.alpnMode).ifBlank { current.alpnMode },
                    outerPolicy = when {
                        !j.isNull("outer_policy") && j.optNonNullString("outer_policy", "").isNotBlank() ->
                            j.optNonNullString("outer_policy", "").trim().lowercase(Locale.US)
                        !j.isNull("alpn_mode") -> ""
                        else -> current.outerPolicy
                    },
                    quicMode = j.optNonNullString("quic_mode", current.quicMode).ifBlank { current.quicMode },
                    windowProfile = j.optNonNullString("window_profile", current.windowProfile).ifBlank { current.windowProfile },
                    stripedMode = j.optNonNullString("striped_mode", current.stripedMode).ifBlank { current.stripedMode },
                    customPath = normalizeCustomPath(j.optNonNullString("custom_path", current.customPath), fallback = current.customPath),
                    sniHost = if (!j.isNull("sni_host")) j.optNonNullString("sni_host", current.sniHost).trim() else current.sniHost,
                    hostHeader = if (!j.isNull("host_header")) j.optNonNullString("host_header", current.hostHeader).trim() else current.hostHeader,
                    rotatePaths = if (!j.isNull("rotate_paths")) j.optBoolean("rotate_paths", current.rotatePaths) else current.rotatePaths,
                    chaffMode = j.optNonNullString("chaff_mode", current.chaffMode).ifBlank { current.chaffMode },
                    connRotateSec = j.optInt("conn_rotate_sec", current.connRotateSec),
                    pingIntervalSec = j.optInt("ping_interval_sec", current.pingIntervalSec).coerceIn(5, 120),
                    rekeyIntervalMin = j.optInt("rekey_interval_min", current.rekeyIntervalMin),
                    dialTimeoutSec = j.optInt("dial_timeout_sec", current.dialTimeoutSec).coerceIn(3, 30),
                    autoReturnPrimary = j.optBoolean("auto_return_primary", current.autoReturnPrimary),
                    autoHealIp = j.optBoolean("auto_heal_ip", current.autoHealIp),
                    shadowProbe = j.optBoolean("shadow_probe", current.shadowProbe),
                    h2CwndReuse = j.optBoolean("h2_cwnd_reuse", current.h2CwndReuse),
                    domainMode = if (!j.isNull("domain_mode")) {
                        if (j.optNonNullString("domain_mode", current.domainMode).equals("split", ignoreCase = true)) "split" else "main"
                    } else current.domainMode,
                    uploadDomain = if (!j.isNull("upload_domain")) j.optNonNullString("upload_domain", current.uploadDomain).trim() else current.uploadDomain,
                    downloadDomain = if (!j.isNull("download_domain")) j.optNonNullString("download_domain", current.downloadDomain).trim() else current.downloadDomain,
                    sessionTtlSec = j.optInt("session_ttl_sec", current.sessionTtlSec).coerceIn(30, 600),
                    idlePower = j.optBoolean("idle_power", current.idlePower),
                    carriers = j.optInt("carriers", current.carriers).coerceIn(1, 8),
                    directDomains = j.parseStringOrArray("direct_domains", current.directDomains),
                    proxyDomains = j.parseStringOrArray("proxy_domains", current.proxyDomains),
                    blockDomains = j.parseStringOrArray("block_domains", current.blockDomains),
                    directCidrs = j.parseStringOrArray("direct_cidrs", current.directCidrs),
                    proxyCidrs = j.parseStringOrArray("proxy_cidrs", current.proxyCidrs),
                    blockCidrs = j.parseStringOrArray("block_cidrs", current.blockCidrs),
                    configUpdatedAt = System.currentTimeMillis()
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}

object ConfigStore {
    private const val PREFS = "aether_vpn_prefs"

    fun load(context: Context): AetherConfig {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val primary = p.getString("primary_url", "") ?: ""
        val fallback = p.getString("fallback_url", "") ?: ""
        val cleanIp = p.getString("cf_clean_ip", "") ?: ""
        val rawNodes = if (p.contains("saved_nodes_json")) p.getString("saved_nodes_json", "[]") else null
        val savedNodes = decodeSavedNodes(rawNodes, primary, fallback, cleanIp)
        return AetherConfig(
            psk = p.getString("psk", "") ?: "",
            primaryUrl = primary,
            fallbackUrl = fallback,
            primaryNodeId = p.getString("primary_node_id", "") ?: "",
            fallbackNodeId = p.getString("fallback_node_id", "") ?: "",
            cfCleanIp = cleanIp,
            domainMode = if ((p.getString("domain_mode", "main") ?: "main").equals("split", ignoreCase = true)) "split" else "main",
            uploadDomain = p.getString("upload_domain", "") ?: "",
            downloadDomain = p.getString("download_domain", "") ?: "",
            autoHealIp = p.getBoolean("auto_heal_ip", true),
            shadowProbe = p.getBoolean("shadow_probe", true),
            h2CwndReuse = p.getBoolean("h2_cwnd_reuse", true),
            protocolProfile = (p.getString("protocol_profile", "mux") ?: "mux").let {
                if (it.equals("prism", ignoreCase = true)) "strata" else it
            },
            transport = normalizeTransport(p.getString("transport", "auto") ?: "auto"),
            echEnabled = p.getBoolean("ech_enabled", false),
            echDomain = p.getString("ech_domain", "auto") ?: "auto",
            pqEnabled = p.getBoolean("pq_enabled", true),
            pqLevel = p.getString("pq_level", "768") ?: "768",
            fakeIp = p.getBoolean("fake_ip", true),
            autoConnectBoot = p.getBoolean("auto_connect_boot", false),
            autoFastestNode = p.getBoolean("auto_fastest_node", false),
            cipher = p.getString("cipher", "xchacha20-poly1305") ?: "xchacha20-poly1305",
            fingerprint = p.getString("fingerprint", "chrome") ?: "chrome",
            paddingMode = p.getString("padding_mode", "balanced") ?: "balanced",
            fragmentMode = p.getString("fragment_mode", "off") ?: "off",
            fragDelayMs = p.getInt("frag_delay_ms", 0).coerceIn(0, 100),
            recordSplit = p.getBoolean("record_split", false),
            wireMask = p.getBoolean("wire_mask", false),
            morphMode = p.getString("morph_mode", "off") ?: "off",
            redundantCtrl = p.getBoolean("redundant_ctrl", false),
            fecMode = p.getString("fec_mode", "auto") ?: "auto",
            totpPaths = p.getBoolean("totp_paths", false),
            zeroRtt = p.getBoolean("zero_rtt", true),
            asymmetricSwarm = p.getBoolean("asymmetric_swarm", true),
            directZeroCopy = p.getBoolean("direct_zero_copy", false),
            uaProfile = p.getString("ua_profile", "auto") ?: "auto",
            customReferer = p.getString("custom_referer", "") ?: "",
            alpnMode = p.getString("alpn_mode", "auto") ?: "auto",
            outerPolicy = p.getString("outer_policy", "") ?: "",
            quicMode = p.getString("quic_mode", "auto") ?: "auto",
            windowProfile = p.getString("window_profile", "auto") ?: "auto",
            stripedMode = p.getString("striped_mode", "smart") ?: "smart",
            customPath = p.getString("custom_path", "/ws/sync") ?: "/ws/sync",
            sniHost = p.getString("sni_host", "") ?: "",
            hostHeader = p.getString("host_header", "") ?: "",
            rotatePaths = p.getBoolean("rotate_paths", false),
            chaffMode = p.getString("chaff_mode", "off") ?: "off",
            connRotateSec = p.getInt("conn_rotate_sec", 0),
            pingIntervalSec = p.getInt("ping_interval_sec", 15).coerceIn(5, 120),
            rekeyIntervalMin = p.getInt("rekey_interval_min", 10),
            dialTimeoutSec = p.getInt("dial_timeout_sec", 8).coerceIn(3, 30),
            autoReturnPrimary = p.getBoolean("auto_return_primary", true),
            filterAaaa = p.getBoolean("filter_aaaa", true),
            sessionTtlSec = p.getInt("session_ttl_sec", 90).coerceIn(30, 600),
            decoyUrl = p.getString("decoy_url", "") ?: "",
            idlePower = p.getBoolean("idle_power", false),
            carriers = p.getInt("carriers", 4).coerceIn(1, 8),
            dnsPreset = p.getString("dns_preset", "adguard") ?: "adguard",
            customDns = p.getString("custom_dns", "") ?: "",
            blockDot = p.getBoolean("block_dot", true),
            adblockSni = p.getBoolean("adblock_sni", true),
            adblockPreset = p.getString("adblock_preset", "hagezi_light") ?: "hagezi_light",
            adblockCustomUrls = p.getString("adblock_custom_urls", "") ?: "",
            adblockDomainsCount = p.getInt("adblock_domains_count", 0),
            adblockBlockedCount = p.getLong("adblock_blocked_count", 0L),
            adblockBlock = p.getString("adblock_block", "") ?: "",
            adblockAllow = p.getString("adblock_allow", "") ?: "",
            gamingMode = p.getBoolean("gaming_mode", false),
            autoSync = p.getBoolean("auto_sync", true),
            configUpdatedAt = p.getLong("config_updated_at", 0L),
            bypassLan = p.getBoolean("bypass_lan", true),
            splitAppMode = (p.getString("split_app_mode", "exclude") ?: "exclude").let { if (it == "include") "include" else "exclude" },
            bypassApps = p.getString("bypass_apps", "") ?: "",
            directDomains = p.getString("direct_domains", "") ?: "",
            proxyDomains = p.getString("proxy_domains", "") ?: "",
            blockDomains = p.getString("block_domains", "") ?: "",
            directCidrs = p.getString("direct_cidrs", "") ?: "",
            proxyCidrs = p.getString("proxy_cidrs", "") ?: "",
            blockCidrs = p.getString("block_cidrs", "") ?: "",
            savedNodes = savedNodes,
            pinnedRouteIds = p.getString("pinned_route_ids", "") ?: "",
            cfScanCidrs = p.getString("cf_scan_cidrs", "") ?: "",
            cfScanCount = p.getInt("cf_scan_count", 50).coerceIn(10, 500),
            accentTheme = p.getString("accent_theme", "emerald") ?: "emerald",
            amoledBlack = p.getBoolean("amoled_black", false),
            reducedMotion = p.getBoolean("reduced_motion", false),
            themeMode = (p.getString("theme_mode", "dark") ?: "dark").lowercase(Locale.US).let {
                if (it in setOf("system", "dark", "light")) it else "dark"
            },
            uiStyle = run {
                val legacyFlag = p.getBoolean("use_legacy_ui", false)
                val stored = if (p.contains("ui_style")) p.getString("ui_style", null) else null
                resolveLoadedUiStyle(stored, legacyFlag)
            },
            bloomSceneryMotion = p.getBoolean("bloom_scenery_motion", true),
            bloomScheduleTheme = p.getBoolean("bloom_schedule_theme", false),
            routeArtOverrides = p.getString("route_art_overrides", "") ?: "",
            useLegacyUi = run {
                val legacyFlag = p.getBoolean("use_legacy_ui", false)
                val stored = if (p.contains("ui_style")) p.getString("ui_style", null) else null
                resolveLoadedUiStyle(stored, legacyFlag) == "legacy"
            }
        )
    }

    private val routePairLock = Any()

    fun loadConfirmedRoutePair(context: Context): ConfirmedRoutePair? = synchronized(routePairLock) {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("confirmed_route_pair_json", null)
        decodeConfirmedRoutePair(raw)
    }

    fun saveConfirmedRoutePair(context: Context, pair: ConfirmedRoutePair?) = synchronized(routePairLock) {
        val editor = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        if (pair == null) {
            editor.remove("confirmed_route_pair_json")
        } else {
            editor.putString("confirmed_route_pair_json", encodeConfirmedRoutePair(pair))
        }
        editor.apply()
    }

    fun loadPendingRouteSwitch(context: Context): PendingRouteSwitch? = synchronized(routePairLock) {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("pending_route_switch_json", null)
        decodePendingRouteSwitch(raw)
    }

    fun savePendingRouteSwitch(context: Context, pending: PendingRouteSwitch?) = synchronized(routePairLock) {
        val editor = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        if (pending == null) {
            editor.remove("pending_route_switch_json")
        } else {
            editor.putString("pending_route_switch_json", encodePendingRouteSwitch(pending))
        }
        editor.apply()
    }

    /**
     * Single-owner atomic route-switch confirmation: verifies the stored pending switch matches
     * expectedPending (command token, network generation, target ID, and pending revision) and
     * reconciles CONFIRMED_TARGET, then persists the snapshotted verified pair and clears the
     * matching pending switch in a single SharedPreferences transaction without touching newer drafts.
     */
    fun commitVerifiedRouteSwitch(
        context: Context,
        expectedPending: PendingRouteSwitch,
        service: ServiceStateSnapshot,
        telemetry: HorizonTelemetrySample
    ): RoutePersistenceState = synchronized(routePairLock) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val cur = RoutePersistenceState(
            confirmedPair = decodeConfirmedRoutePair(prefs.getString("confirmed_route_pair_json", null)),
            pendingSwitch = decodePendingRouteSwitch(prefs.getString("pending_route_switch_json", null))
        )
        val (next, changed) = applyVerifiedRouteConfirmation(cur, expectedPending, service, telemetry)
        if (changed) {
            val editor = prefs.edit()
            if (next.confirmedPair == null) {
                editor.remove("confirmed_route_pair_json")
            } else {
                editor.putString("confirmed_route_pair_json", encodeConfirmedRoutePair(next.confirmedPair))
            }
            if (next.pendingSwitch == null) {
                editor.remove("pending_route_switch_json")
            } else {
                editor.putString("pending_route_switch_json", encodePendingRouteSwitch(next.pendingSwitch))
            }
            editor.apply()
        }
        next
    }

    /**
     * Atomically retires a superseded pending switch only if the currently stored pending switch
     * still has the exact same commandId and pendingRevision.
     */
    fun retireSupersededPendingRouteSwitch(context: Context, expectedPending: PendingRouteSwitch): PendingRouteSwitch? =
        synchronized(routePairLock) {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val stored = decodePendingRouteSwitch(prefs.getString("pending_route_switch_json", null))
                ?: return@synchronized null
            if (stored.commandId != expectedPending.commandId ||
                stored.pendingRevision != expectedPending.pendingRevision ||
                stored.retiredSuperseded
            ) {
                return@synchronized stored
            }
            val retired = stored.copy(retiredSuperseded = true)
            prefs.edit().putString("pending_route_switch_json", encodePendingRouteSwitch(retired)).apply()
            retired
        }

    fun save(context: Context, cfg: AetherConfig) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("psk", cfg.psk)
            .putString("primary_url", cfg.primaryUrl)
            .putString("fallback_url", cfg.fallbackUrl)
            .putString("primary_node_id", cfg.primaryNodeId)
            .putString("fallback_node_id", cfg.fallbackNodeId)
            .putString("cf_clean_ip", cfg.cfCleanIp)
            .putString("domain_mode", if (cfg.domainMode.equals("split", ignoreCase = true)) "split" else "main")
            .putString("upload_domain", cfg.uploadDomain.trim())
            .putString("download_domain", cfg.downloadDomain.trim())
            .putBoolean("auto_heal_ip", cfg.autoHealIp)
            .putBoolean("shadow_probe", cfg.shadowProbe)
            .putBoolean("h2_cwnd_reuse", cfg.h2CwndReuse)
            .putString("protocol_profile", cfg.protocolProfile)
            .putString("transport", cfg.transport)
            .putBoolean("ech_enabled", cfg.echEnabled)
            .putString("ech_domain", cfg.echDomain.trim().ifBlank { "auto" })
            .putBoolean("pq_enabled", cfg.pqEnabled)
            .putString("pq_level", cfg.pqLevel)
            .putBoolean("fake_ip", cfg.fakeIp)
            .putBoolean("auto_connect_boot", cfg.autoConnectBoot)
            .putBoolean("auto_fastest_node", cfg.autoFastestNode)
            .putString("cipher", cfg.cipher)
            .putString("fingerprint", cfg.fingerprint)
            .putString("padding_mode", cfg.paddingMode)
            .putString("fragment_mode", cfg.fragmentMode)
            .putInt("frag_delay_ms", cfg.fragDelayMs.coerceIn(0, 100))
            .putBoolean("record_split", cfg.recordSplit)
            .putBoolean("wire_mask", cfg.wireMask)
            .putString("morph_mode", cfg.morphMode)
            .putBoolean("redundant_ctrl", cfg.redundantCtrl)
            .putString("fec_mode", cfg.fecMode)
            .putBoolean("totp_paths", cfg.totpPaths)
            .putBoolean("zero_rtt", cfg.zeroRtt)
            .putBoolean("asymmetric_swarm", cfg.asymmetricSwarm)
            .putBoolean("direct_zero_copy", cfg.directZeroCopy)
            .putString("ua_profile", cfg.uaProfile)
            .putString("custom_referer", cfg.customReferer)
            .putString("alpn_mode", cfg.alpnMode)
            .putString("outer_policy", cfg.outerPolicy.trim().lowercase(Locale.US))
            .putString("quic_mode", cfg.quicMode)
            .putString("window_profile", cfg.windowProfile)
            .putString("striped_mode", cfg.stripedMode)
            .putString("custom_path", cfg.customPath)
            .putString("sni_host", cfg.sniHost)
            .putString("host_header", cfg.hostHeader)
            .putBoolean("rotate_paths", cfg.rotatePaths)
            .putString("chaff_mode", cfg.chaffMode)
            .putInt("conn_rotate_sec", cfg.connRotateSec)
            .putInt("ping_interval_sec", cfg.pingIntervalSec.coerceIn(5, 120))
            .putInt("rekey_interval_min", cfg.rekeyIntervalMin)
            .putInt("dial_timeout_sec", cfg.dialTimeoutSec.coerceIn(3, 30))
            .putBoolean("auto_return_primary", cfg.autoReturnPrimary)
            .putBoolean("filter_aaaa", cfg.filterAaaa)
            .putInt("session_ttl_sec", cfg.sessionTtlSec.coerceIn(30, 600))
            .putString("decoy_url", cfg.decoyUrl)
            .putBoolean("idle_power", cfg.idlePower)
            .putInt("carriers", cfg.carriers.coerceIn(1, 8))
            .putString("dns_preset", cfg.dnsPreset)
            .putString("custom_dns", cfg.customDns)
            .putBoolean("block_dot", cfg.blockDot)
            .putBoolean("adblock_sni", cfg.adblockSni)
            .putString("adblock_preset", cfg.adblockPreset)
            .putString("adblock_custom_urls", cfg.adblockCustomUrls)
            .putInt("adblock_domains_count", cfg.adblockDomainsCount)
            .putLong("adblock_blocked_count", cfg.adblockBlockedCount)
            .putString("adblock_block", cfg.adblockBlock)
            .putString("adblock_allow", cfg.adblockAllow)
            .putBoolean("gaming_mode", cfg.gamingMode)
            .putBoolean("auto_sync", cfg.autoSync)
            .putLong("config_updated_at", cfg.configUpdatedAt)
            .putBoolean("bypass_lan", cfg.bypassLan)
            .putString("split_app_mode", if (cfg.splitAppMode == "include") "include" else "exclude")
            .putString("bypass_apps", cfg.bypassApps)
            .putString("direct_domains", cfg.directDomains)
            .putString("proxy_domains", cfg.proxyDomains)
            .putString("block_domains", cfg.blockDomains)
            .putString("direct_cidrs", cfg.directCidrs)
            .putString("proxy_cidrs", cfg.proxyCidrs)
            .putString("block_cidrs", cfg.blockCidrs)
            .putString("saved_nodes_json", encodeSavedNodes(cfg.savedNodes))
            .putString("pinned_route_ids", cfg.pinnedRouteIds)
            .putString("cf_scan_cidrs", cfg.cfScanCidrs)
            .putInt("cf_scan_count", cfg.cfScanCount.coerceIn(10, 500))
            .putString("accent_theme", cfg.accentTheme)
            .putBoolean("amoled_black", cfg.amoledBlack)
            .putBoolean("reduced_motion", cfg.reducedMotion)
            .putString("theme_mode", cfg.themeMode)
            .putString("ui_style", cfg.resolvedUiStyle())
            .putBoolean("bloom_scenery_motion", cfg.bloomSceneryMotion)
            .putBoolean("bloom_schedule_theme", cfg.bloomScheduleTheme)
            .putString("route_art_overrides", cfg.routeArtOverrides)
            .putBoolean("use_legacy_ui", cfg.resolvedUiStyle() == "legacy")
            .apply()
    }
}
