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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

data class DiagPalette(
    val accent: Color,
    val accentBright: Color,
    val card: Color,
    val recessed: Color,
    val border: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textDim: Color,
    val onAccent: Color,
    val amber: Color,
    val rose: Color
)

private data class SpeedTestState(
    val ok: Boolean = false,
    val error: String = "",
    val downMbps: Double = 0.0,
    val upMbps: Double = 0.0,
    val pingMs: Long = 0,
    val jitterMs: Long = 0,
    val loadedPingMs: Long = 0,
    val bloatMs: Long = 0,
    val bloatGrade: String = "",
    val burstOk: Int = 0,
    val burstTotal: Int = 24,
    val burstMs: Long = 0,
    val externalIp: String = "",
    val country: String = "",
    val colo: String = "",
    val transport: String = "",
    val pqActive: Boolean = false,
    val echAccepted: Boolean = false,
    val fakeIpActive: Boolean = false,
    val cipher: String = "",
    val pqLevel: String = "",
    val carriersActive: Int = 0,
    val carriersTarget: Int = 0,
    val windowProfile: String = "",
    val windowBdpKb: Long = 0,
    val stripedMode: String = "",
    val paddingMode: String = "",
    val morphMode: String = "",
    val fecMode: String = "",
    val fecActiveK: Int = 0,
    val serverSynced: Boolean = true
)

private data class ProtoRankItem(
    val transport: String,
    val ok: Boolean,
    val dialMs: Long,
    val pq: Boolean,
    val ech: Boolean,
    val error: String
)

private data class ConnInspectItem(
    val id: Long,
    val host: String,
    val port: Int,
    val transport: String,
    val status: String,
    val txBytes: Long,
    val rxBytes: Long
)

private data class CarrierHealthItem(
    val id: Long,
    val transport: String,
    val rttMs: Long,
    val jitterMs: Long,
    val queueLen: Int,
    val degraded: Boolean,
    val txBytes: Long,
    val rxBytes: Long
)

private data class SecurityCheckState(
    val ok: Boolean = false,
    val error: String = "",
    val exitIp: String = "",
    val country: String = "",
    val colo: String = "",
    val tlsVersion: String = "",
    val dnsOk: Boolean = false,
    val dnsMode: String = "",
    val dnsLatencyMs: Long = 0,
    val fakeIpActive: Boolean = false,
    val blockDotActive: Boolean = false,
    val cipher: String = "",
    val activeTransport: String = "",
    val pqActive: Boolean = false,
    val pqLevel: String = "",
    val transcriptBound: Boolean = false,
    val echAccepted: Boolean = false,
    val echOuterSni: String = "",
    val rttMs: Long = 0,
    val jitterMs: Long = 0
)

private fun diagFmtBytes(b: Long): String = when {
    b >= 1_000_000_000L -> String.format(Locale.US, "%.2f GB", b / 1e9)
    b >= 1_000_000L -> String.format(Locale.US, "%.1f MB", b / 1e6)
    b >= 1_000L -> String.format(Locale.US, "%.0f KB", b / 1e3)
    else -> "${b}B"
}

@Composable
fun DiagnosticsSubScreen(
    cfg: AetherConfig,
    isRunning: Boolean,
    palette: DiagPalette,
    onSelectTransport: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current

    var testingSpeed by remember { mutableStateOf(false) }
    var speedResult by remember { mutableStateOf<SpeedTestState?>(null) }

    var checkingSecurity by remember { mutableStateOf(false) }
    var secResult by remember { mutableStateOf<SecurityCheckState?>(null) }
    var liveCarriers by remember { mutableStateOf<List<CarrierHealthItem>>(emptyList()) }

    var benchingProtos by remember { mutableStateOf(false) }
    var protoRankings by remember { mutableStateOf<List<ProtoRankItem>>(emptyList()) }

    var liveConns by remember { mutableStateOf<List<ConnInspectItem>>(emptyList()) }

    // Auto-refresh Live Connection Inspector + Per-Carrier Health Telemetry every 2s ONLY while STARTED
    LaunchedEffect(isRunning, lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                if (isRunning) {
                    val (parsedConns, parsedCarriers) = withContext(Dispatchers.IO) {
                        val conns = try {
                            val raw = Aethermobile.getConnectionsJSON()
                            val arr = JSONArray(raw)
                            List(arr.length()) { i ->
                                val o = arr.getJSONObject(i)
                                ConnInspectItem(
                                    id = o.optLong("id"),
                                    host = o.optString("host", ""),
                                    port = o.optInt("port", 0),
                                    transport = o.optString("transport", ""),
                                    status = o.optString("status", "OPEN"),
                                    txBytes = o.optLong("tx_bytes", 0L),
                                    rxBytes = o.optLong("rx_bytes", 0L)
                                )
                            }
                        } catch (_: Throwable) {
                            emptyList()
                        }
                        val carriers = try {
                            val st = JSONObject(Aethermobile.getStatsJSON())
                            val carr = st.optJSONArray("carriers")
                            if (carr != null) {
                                List(carr.length()) { i ->
                                    val o = carr.getJSONObject(i)
                                    CarrierHealthItem(
                                        id = o.optLong("id"),
                                        transport = o.optString("transport", "ws"),
                                        rttMs = o.optLong("rtt_ms", 0L),
                                        jitterMs = o.optLong("jitter_ms", 0L),
                                        queueLen = o.optInt("queue_len", 0),
                                        degraded = o.optBoolean("degraded", false),
                                        txBytes = o.optLong("tx_bytes", 0L),
                                        rxBytes = o.optLong("rx_bytes", 0L)
                                    )
                                }
                            } else emptyList()
                        } catch (_: Throwable) {
                            emptyList()
                        }
                        conns to carriers
                    }
                    liveConns = parsedConns
                    liveCarriers = parsedCarriers
                } else {
                    liveConns = emptyList()
                    liveCarriers = emptyList()
                }
                delay(2000L)
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // 0. LIVE EXIT IP / DNS LEAK / ECH & POST-QUANTUM VERIFICATION + PER-CARRIER TELEMETRY
        DiagCard(
            title = "SECURITY, LEAK & CARRIER HEALTH",
            badge = if (isRunning) "${liveCarriers.size} CARRIERS" else "OFFLINE",
            palette = palette
        ) {
            Text(
                text = "Verifies live Exit IP & region, DNS leak protection, Post-Quantum ML-KEM-768/1024 + Transcript-v4 binding, TLS 1.3 ECH outer SNI, and per-carrier RTT/jitter.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = palette.textSecondary
            )
            Button(
                enabled = isRunning && !checkingSecurity,
                onClick = {
                    checkingSecurity = true
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            try {
                                val j = JSONObject(Aethermobile.runSecurityCheck())
                                SecurityCheckState(
                                    ok = j.optBoolean("ok", false),
                                    error = j.optString("error", ""),
                                    exitIp = j.optString("exit_ip", ""),
                                    country = j.optString("country", ""),
                                    colo = j.optString("colo", ""),
                                    tlsVersion = j.optString("tls_version", ""),
                                    dnsOk = j.optBoolean("dns_ok", false),
                                    dnsMode = j.optString("dns_mode", ""),
                                    dnsLatencyMs = j.optLong("dns_latency_ms", 0L),
                                    fakeIpActive = j.optBoolean("fake_ip_active", false),
                                    blockDotActive = j.optBoolean("block_dot_active", false),
                                    cipher = j.optString("cipher", ""),
                                    activeTransport = j.optString("active_transport", ""),
                                    pqActive = j.optBoolean("pq_active", false),
                                    pqLevel = j.optString("pq_level", ""),
                                    transcriptBound = j.optBoolean("transcript_bound", false),
                                    echAccepted = j.optBoolean("ech_accepted", false),
                                    echOuterSni = j.optString("ech_outer_sni", ""),
                                    rttMs = j.optLong("rtt_ms", 0L),
                                    jitterMs = j.optLong("jitter_ms", 0L)
                                )
                            } catch (t: Throwable) {
                                SecurityCheckState(ok = false, error = t.message ?: "Security check failed")
                            }
                        }
                        secResult = res
                        checkingSecurity = false
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(40.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = palette.accent,
                    contentColor = palette.onAccent,
                    disabledContainerColor = palette.recessed,
                    disabledContentColor = palette.textDim
                )
            ) {
                if (checkingSecurity) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(15.dp),
                        strokeWidth = 2.dp,
                        color = palette.accentBright
                    )
                    Text(
                        text = "  Verifying Exit IP, DNS, ECH & PQ...",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = palette.textPrimary
                    )
                } else {
                    Text(
                        text = "Verify Exit IP, DNS Leak, ECH & PQ",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }

            val sec = secResult
            if (sec != null) {
                if (!sec.ok) {
                    Text(
                        text = sec.error.ifBlank { "Verification failed" },
                        fontSize = 11.sp,
                        color = palette.rose
                    )
                } else {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(palette.recessed)
                            .border(1.dp, palette.border, RoundedCornerShape(10.dp))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "Exit IP: ${sec.exitIp.ifBlank { "--" }}",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = palette.accentBright
                            )
                            Text(
                                text = listOf(sec.country, sec.colo).filter { it.isNotBlank() }.joinToString(" · ").ifBlank { "--" },
                                fontSize = 10.5.sp,
                                fontFamily = FontFamily.Monospace,
                                color = palette.textSecondary
                            )
                        }
                        val pqLabel = when {
                            sec.pqActive && (sec.pqLevel == "mlkem1024" || sec.pqLevel == "1024") -> "ML-KEM-1024"
                            sec.pqActive -> "ML-KEM-768"
                            else -> "X25519 Only"
                        } + if (sec.transcriptBound) " + v5 Transcript" else ""
                        Text(
                            text = "Crypto: ${sec.cipher.ifBlank { "xchacha20" }} · $pqLabel",
                            fontSize = 10.5.sp,
                            fontFamily = FontFamily.Monospace,
                            color = if (sec.pqActive) palette.accentBright else palette.amber
                        )
                        val echLabel = if (sec.echAccepted) {
                            "TLS 1.3 ECH ACTIVE" + if (sec.echOuterSni.isNotBlank()) " (outer: ${sec.echOuterSni})" else ""
                        } else {
                            "ECH: Inactive (uTLS stealth)"
                        }
                        Text(
                            text = echLabel,
                            fontSize = 10.5.sp,
                            fontFamily = FontFamily.Monospace,
                            color = if (sec.echAccepted) palette.accentBright else palette.textSecondary
                        )
                        val dnsStatusLabel = sec.dnsMode.ifBlank {
                            if (sec.dnsOk) "OK (${sec.dnsLatencyMs}ms)" else "FAIL"
                        }
                        Text(
                            text = "DNS Shield: $dnsStatusLabel${if (sec.dnsLatencyMs > 0) " · ${sec.dnsLatencyMs}ms" else ""} · FakeIP=${if (sec.fakeIpActive) "ON" else "OFF"} · DoT Block=${if (sec.blockDotActive) "ON" else "OFF"}",
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            color = if (sec.dnsOk) palette.textPrimary else palette.rose
                        )
                    }
                }
            }

            if (liveCarriers.isNotEmpty()) {
                HorizontalDivider(color = palette.border)
                Text(
                    text = "LIVE PER-CARRIER TELEMETRY",
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.8.sp,
                    color = palette.textDim
                )
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    liveCarriers.forEach { c ->
                        val statusColor = when {
                            c.degraded -> palette.rose
                            c.rttMs > 180L -> palette.amber
                            else -> palette.accentBright
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(palette.recessed)
                                .border(1.dp, palette.border, RoundedCornerShape(8.dp))
                                .padding(horizontal = 9.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(statusColor)
                                )
                                Text(
                                    text = "#${c.id} ${c.transport.uppercase(Locale.US)}",
                                    fontSize = 10.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = palette.textPrimary
                                )
                            }
                            Text(
                                text = "${if (c.rttMs > 0) "${c.rttMs}ms" else "--"} ±${c.jitterMs}ms · Q=${c.queueLen} · ${diagFmtBytes(c.rxBytes)}↓/${diagFmtBytes(c.txBytes)}↑",
                                fontSize = 9.8.sp,
                                fontFamily = FontFamily.Monospace,
                                color = if (c.degraded) palette.rose else palette.textSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }

        // 1. SCIENTIFIC TUNNEL SPEEDTEST v2 & 24-IMAGE MANHUA BURST TESTER
        DiagCard(
            title = "SPEEDTEST v2, BUFFERBLOAT & MANHUA BURST",
            badge = if (isRunning) "TUNNEL LIVE" else "DISCONNECTED",
            palette = palette
        ) {
            Text(
                text = "Waits for carrier convergence, discards cold TLS warmup, measures sustained Download + Loaded Ping Bufferbloat Grade (A+–F), wire-flushed Upload, 6-conn 24-image Manhua burst, and verifies active tunnel settings.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = palette.textSecondary
            )
            Button(
                enabled = isRunning && !testingSpeed,
                onClick = {
                    testingSpeed = true
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            try {
                                val j = JSONObject(Aethermobile.runSpeedTest())
                                SpeedTestState(
                                    ok = j.optBoolean("ok", false),
                                    error = j.optString("error", ""),
                                    downMbps = j.optDouble("down_mbps", 0.0),
                                    upMbps = j.optDouble("up_mbps", 0.0),
                                    pingMs = j.optLong("ping_ms", 0L),
                                    jitterMs = j.optLong("jitter_ms", 0L),
                                    loadedPingMs = j.optLong("loaded_ping_ms", 0L),
                                    bloatMs = j.optLong("bloat_ms", 0L),
                                    bloatGrade = j.optString("bloat_grade", ""),
                                    burstOk = j.optInt("burst_ok", 0),
                                    burstTotal = j.optInt("burst_total", 24),
                                    burstMs = j.optLong("burst_ms", 0L),
                                    externalIp = j.optString("external_ip", ""),
                                    country = j.optString("country", ""),
                                    colo = j.optString("colo", ""),
                                    transport = j.optString("transport", ""),
                                    pqActive = j.optBoolean("pq_active", false),
                                    echAccepted = j.optBoolean("ech_accepted", false),
                                    fakeIpActive = j.optBoolean("fake_ip_active", false),
                                    cipher = j.optString("cipher", ""),
                                    pqLevel = j.optString("pq_level", ""),
                                    carriersActive = j.optInt("carriers_active", 0),
                                    carriersTarget = j.optInt("carriers_target", 0),
                                    windowProfile = j.optString("window_profile", ""),
                                    windowBdpKb = j.optLong("window_bdp_kb", 0L),
                                    stripedMode = j.optString("striped_mode", ""),
                                    paddingMode = j.optString("padding_mode", ""),
                                    morphMode = j.optString("morph_mode", ""),
                                    fecMode = j.optString("fec_mode", ""),
                                    fecActiveK = j.optInt("fec_active_k", 0),
                                    serverSynced = j.optBoolean("server_synced", true)
                                )
                            } catch (t: Throwable) {
                                SpeedTestState(ok = false, error = t.message ?: "Speedtest failed")
                            }
                        }
                        speedResult = res
                        testingSpeed = false
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(42.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = palette.accent,
                    contentColor = palette.onAccent,
                    disabledContainerColor = palette.recessed,
                    disabledContentColor = palette.textDim
                )
            ) {
                if (testingSpeed) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = palette.accentBright
                    )
                    Text(
                        text = "  Measuring DL + Bloat + UL + 24-Img...",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = palette.textPrimary
                    )
                } else {
                    Text(
                        text = if (isRunning) "Run Speedtest v2" else "Connect VPN First",
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }

            speedResult?.let { sr ->
                if (!sr.ok) {
                    Text(
                        text = sr.error.ifBlank { "Speedtest failed" },
                        fontSize = 11.sp,
                        color = palette.rose
                    )
                } else {
                    val bloatColor = when (sr.bloatGrade) {
                        "A+", "A" -> palette.accentBright
                        "B", "C" -> palette.amber
                        else -> palette.rose
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricMiniTile("DOWNLOAD", String.format(Locale.US, "%.1f Mbps", sr.downMbps), palette.accentBright, palette, Modifier.weight(1f))
                        MetricMiniTile("UPLOAD", String.format(Locale.US, "%.1f Mbps", sr.upMbps), Color(0xFF38BDF8), palette, Modifier.weight(1f))
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricMiniTile("IDLE PING / JITTER", "${sr.pingMs}ms / ±${sr.jitterMs}ms", palette.textPrimary, palette, Modifier.weight(1f))
                        MetricMiniTile("LOADED / BLOAT", "${sr.loadedPingMs}ms (+${sr.bloatMs}ms · ${sr.bloatGrade.ifBlank { "A+" }})", bloatColor, palette, Modifier.weight(1f))
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricMiniTile("24-IMG BURST (6-CONN)", "${sr.burstOk}/${sr.burstTotal} (${sr.burstMs}ms)", palette.accentBright, palette, Modifier.weight(1f))
                        val winSummary = buildString {
                            append("${sr.carriersActive}/${sr.carriersTarget.coerceAtLeast(1)}")
                            if (sr.windowProfile.isNotBlank()) append(" · ${sr.windowProfile.replaceFirstChar { it.uppercase() }}")
                            if (sr.windowBdpKb > 0) append(" (${sr.windowBdpKb}K)")
                        }
                        MetricMiniTile("SWARM / WINDOW", winSummary, palette.textPrimary, palette, Modifier.weight(1f))
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(palette.recessed)
                            .border(1.dp, palette.border, RoundedCornerShape(10.dp))
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "IP ${sr.externalIp.ifBlank { "-" }} (${sr.country}/${sr.colo})",
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                                color = palette.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = buildString {
                                    append(sr.transport.uppercase(Locale.US).ifBlank { "AUTO" })
                                    if (sr.pqActive) append(" · PQ-${sr.pqLevel.ifBlank { "768" }}")
                                    if (sr.echAccepted) append(" · ECH✓")
                                    if (sr.fakeIpActive) append(" · 0msDNS")
                                },
                                fontSize = 9.5.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = palette.accentBright
                            )
                        }
                        val shortCip = when (sr.cipher.lowercase(Locale.US)) {
                            "aes-256-gcm" -> "AES-256"
                            "aes-128-gcm" -> "AES-128"
                            "chacha20-poly1305" -> "ChaCha20"
                            "none" -> "TLS-Only"
                            else -> "XChaCha20"
                        }
                        val fecLabel = if (sr.fecActiveK > 0) "${sr.fecMode}(1:${sr.fecActiveK})" else "${sr.fecMode.ifBlank { "auto" }}(0%)"
                        val receipt = buildString {
                            append(shortCip)
                            if (sr.stripedMode.isNotBlank()) append(" · Strip:${sr.stripedMode}")
                            if (sr.paddingMode.isNotBlank()) append(" · Pad:${sr.paddingMode}")
                            if (sr.morphMode.isNotBlank() && sr.morphMode != "off") append(" · Morph:${sr.morphMode}")
                            append(" · FEC:$fecLabel")
                            append(if (sr.serverSynced) " · Synced ✓" else " · Sync Pending")
                        }
                        Text(
                            text = receipt,
                            fontSize = 9.sp,
                            fontFamily = FontFamily.Monospace,
                            color = if (sr.serverSynced) palette.textSecondary else palette.amber,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        // 2. 1-TAP LIVE PROTOCOL BENCHMARKER & RANKER
        val protoTotal = if (protoRankings.isNotEmpty()) protoRankings.size else 7
        DiagCard(
            title = "1-TAP LIVE PROTOCOL BENCHMARKER",
            badge = "${protoRankings.count { it.ok }}/$protoTotal OK",
            palette = palette
        ) {
            Text(
                text = "Dials and handshakes all $protoTotal Aether protocols (Quanta, Strata, PHANTOM v2.2, Vortex, Helix v2.1, WS, H3) against your primary server, ranks them by real handshake RTT, and lets you switch with 1 tap.",
                fontSize = 10.5.sp,
                lineHeight = 14.5.sp,
                color = palette.textSecondary
            )
            Button(
                enabled = !benchingProtos && cfg.psk.isNotBlank() && (cfg.primaryUrl.isNotBlank() || cfg.fallbackUrl.isNotBlank()),
                onClick = {
                    benchingProtos = true
                    scope.launch {
                        val ranked = withContext(Dispatchers.IO) {
                            try {
                                val raw = Aethermobile.benchmarkProtocols(cfg.toCoreJson())
                                val arr = JSONArray(raw)
                                List(arr.length()) { i ->
                                    val o = arr.getJSONObject(i)
                                    ProtoRankItem(
                                        transport = o.optString("transport", ""),
                                        ok = o.optBoolean("ok", false),
                                        dialMs = o.optLong("dial_ms", -1L),
                                        pq = o.optBoolean("pq", false),
                                        ech = o.optBoolean("ech", false),
                                        error = o.optString("error", "")
                                    )
                                }
                            } catch (_: Throwable) {
                                emptyList()
                            }
                        }
                        protoRankings = ranked
                        benchingProtos = false
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(40.dp),
                shape = RoundedCornerShape(11.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = palette.recessed,
                    contentColor = palette.textPrimary
                )
            ) {
                if (benchingProtos) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(15.dp),
                        strokeWidth = 2.dp,
                        color = palette.accentBright
                    )
                    Text(
                        text = "  Benchmarking all $protoTotal protocols...",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = palette.textPrimary
                    )
                } else {
                    Text(
                        text = "Benchmark All $protoTotal Protocols Live",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = palette.accentBright
                    )
                }
            }

            if (protoRankings.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    protoRankings.forEachIndexed { idx, item ->
                        val activeNow = cfg.transport.equals(item.transport, ignoreCase = true)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (activeNow) palette.accent.copy(alpha = 0.12f) else palette.recessed)
                                .border(
                                    1.dp,
                                    if (activeNow) palette.accent.copy(alpha = 0.45f) else palette.border,
                                    RoundedCornerShape(10.dp)
                                )
                                .padding(horizontal = 10.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    text = "#${idx + 1}",
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = if (idx == 0 && item.ok) palette.accentBright else palette.textDim
                                )
                                Text(
                                    text = item.transport.uppercase(Locale.US),
                                    fontSize = 11.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = palette.textPrimary
                                )
                                if (item.ok) {
                                    val flags = buildList {
                                        if (item.pq) add("PQ")
                                        if (item.ech) add("ECH")
                                    }.joinToString("+")
                                    if (flags.isNotBlank()) {
                                        Text(
                                            text = flags,
                                            fontSize = 9.sp,
                                            fontFamily = FontFamily.Monospace,
                                            color = palette.accentBright
                                        )
                                    }
                                }
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = if (item.ok) "${item.dialMs} ms" else "FAIL",
                                    fontSize = 10.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = when {
                                        !item.ok -> palette.rose
                                        item.dialMs < 350 -> palette.accentBright
                                        item.dialMs < 900 -> palette.amber
                                        else -> palette.textSecondary
                                    }
                                )
                                if (item.ok) {
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(7.dp))
                                            .background(if (activeNow) palette.accent else palette.card)
                                            .border(1.dp, palette.border, RoundedCornerShape(7.dp))
                                            .clickable { onSelectTransport(item.transport) }
                                            .padding(horizontal = 9.dp, vertical = 4.dp)
                                    ) {
                                        Text(
                                            text = if (activeNow) "ACTIVE" else "USE",
                                            fontSize = 9.5.sp,
                                            fontFamily = FontFamily.Monospace,
                                            fontWeight = FontWeight.Bold,
                                            color = if (activeNow) palette.onAccent else palette.accentBright
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. LIVE CONNECTION INSPECTOR (Auto-refreshing every 2s)
        DiagCard(
            title = "LIVE CONNECTION INSPECTOR",
            badge = "${liveConns.size} RECENT",
            palette = palette
        ) {
            if (!isRunning) {
                Text(
                    text = "Connect the VPN to inspect real-time domains, transports, FakeIP resolutions, and byte counts.",
                    fontSize = 11.sp,
                    color = palette.textDim
                )
            } else if (liveConns.isEmpty()) {
                Text(
                    text = "Waiting for tunnel traffic...",
                    fontSize = 11.sp,
                    color = palette.textDim
                )
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    liveConns.take(35).forEachIndexed { idx, conn ->
                        val stColor = when (conn.status) {
                            "OPEN" -> palette.accentBright
                            "BLOCKED" -> palette.rose
                            else -> palette.textDim
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "${conn.host}:${conn.port}",
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Medium,
                                    color = palette.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${conn.transport.uppercase(Locale.US).ifBlank { "MUX" }} · ↓${diagFmtBytes(conn.rxBytes)} ↑${diagFmtBytes(conn.txBytes)}",
                                    fontSize = 9.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = palette.textDim
                                )
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(stColor.copy(alpha = 0.14f))
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(5.dp)
                                        .clip(CircleShape)
                                        .background(stColor)
                                )
                                Text(
                                    text = conn.status,
                                    fontSize = 8.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = stColor
                                )
                            }
                        }
                        if (idx < minOf(liveConns.size, 35) - 1) {
                            HorizontalDivider(color = palette.border, thickness = 0.7.dp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DiagCard(
    title: String,
    badge: String,
    palette: DiagPalette,
    content: @Composable () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(palette.card)
            .border(1.dp, palette.border, RoundedCornerShape(16.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = title,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.9.sp,
                color = palette.textDim
            )
            Text(
                text = badge,
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = palette.accentBright
            )
        }
        content()
    }
}

@Composable
private fun MetricMiniTile(
    label: String,
    value: String,
    valueColor: Color,
    palette: DiagPalette,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(palette.recessed)
            .border(1.dp, palette.border, RoundedCornerShape(10.dp))
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Text(
            text = label,
            fontSize = 8.5.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            color = palette.textDim
        )
        Text(
            text = value,
            fontSize = 13.sp,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            color = valueColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
