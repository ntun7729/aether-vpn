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
    val burstOk: Int = 0,
    val burstTotal: Int = 24,
    val burstMs: Long = 0,
    val externalIp: String = "",
    val country: String = "",
    val colo: String = "",
    val transport: String = "",
    val pqActive: Boolean = false,
    val echAccepted: Boolean = false,
    val fakeIpActive: Boolean = false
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

    var benchingProtos by remember { mutableStateOf(false) }
    var protoRankings by remember { mutableStateOf<List<ProtoRankItem>>(emptyList()) }

    var liveConns by remember { mutableStateOf<List<ConnInspectItem>>(emptyList()) }

    // Auto-refresh Live Connection Inspector every 2s ONLY while Activity is STARTED (saves battery)
    LaunchedEffect(isRunning, lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                if (isRunning) {
                    val parsed = withContext(Dispatchers.IO) {
                        try {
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
                    }
                    liveConns = parsed
                } else {
                    liveConns = emptyList()
                }
                delay(2000L)
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // 1. IN-APP TUNNEL SPEEDTEST & 24-IMAGE MANHUA BURST TESTER
        DiagCard(
            title = "IN-APP SPEEDTEST & MANHUA BURST",
            badge = if (isRunning) "TUNNEL LIVE" else "DISCONNECTED",
            palette = palette
        ) {
            Text(
                text = "Tests your active encrypted tunnel: Download (4 MB), Upload (1.5 MB), Ping/Jitter, 24 simultaneous image burst, external IP, PQ ML-KEM-768, and TLS 1.3 ECH status.",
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
                                    burstOk = j.optInt("burst_ok", 0),
                                    burstTotal = j.optInt("burst_total", 24),
                                    burstMs = j.optLong("burst_ms", 0L),
                                    externalIp = j.optString("external_ip", ""),
                                    country = j.optString("country", ""),
                                    colo = j.optString("colo", ""),
                                    transport = j.optString("transport", ""),
                                    pqActive = j.optBoolean("pq_active", false),
                                    echAccepted = j.optBoolean("ech_accepted", false),
                                    fakeIpActive = j.optBoolean("fake_ip_active", false)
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
                        text = "  Running DL + UL + 24-Image Burst...",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = palette.textPrimary
                    )
                } else {
                    Text(
                        text = if (isRunning) "Run Tunnel Speedtest" else "Connect VPN First",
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
                        MetricMiniTile("PING / JITTER", "${sr.pingMs}ms / ±${sr.jitterMs}ms", palette.textPrimary, palette, Modifier.weight(1f))
                        MetricMiniTile("24-IMG BURST", "${sr.burstOk}/${sr.burstTotal} (${sr.burstMs}ms)", palette.accentBright, palette, Modifier.weight(1f))
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(palette.recessed)
                            .border(1.dp, palette.border, RoundedCornerShape(10.dp))
                            .padding(horizontal = 10.dp, vertical = 8.dp),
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
                                if (sr.pqActive) append(" · PQ✓")
                                if (sr.echAccepted) append(" · ECH✓")
                                if (sr.fakeIpActive) append(" · 0msDNS")
                            },
                            fontSize = 9.5.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = palette.accentBright
                        )
                    }
                }
            }
        }

        // 2. 1-TAP LIVE 13-PROTOCOL BENCHMARKER & RANKER
        DiagCard(
            title = "1-TAP LIVE PROTOCOL BENCHMARKER",
            badge = "${protoRankings.count { it.ok }}/13 OK",
            palette = palette
        ) {
            Text(
                text = "Dials and handshakes all 13 Aether protocols against your primary server, ranks them by real handshake RTT, and lets you switch with 1 tap.",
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
                        text = "  Benchmarking all 13 protocols...",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = palette.textPrimary
                    )
                } else {
                    Text(
                        text = "Benchmark All 13 Protocols Live",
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
