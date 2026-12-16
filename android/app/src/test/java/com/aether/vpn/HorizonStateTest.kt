package com.aether.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HorizonStateTest {

    private fun baseConfig(): AetherConfig = AetherConfig(
        psk = "test-secret-psk-123456",
        primaryUrl = "https://edge.example.com/ws/sync",
        savedNodes = listOf(
            ServerNode(id = "n1", name = "Singapore 01", url = "https://edge.example.com/ws/sync")
        ),
        transport = "spectra",
        quicMode = "auto",
        bypassLan = true,
        splitAppMode = "exclude",
        bypassApps = ""
    )

    @Test
    fun noProfileStateShowsExactSetupContract() {
        val cfg = AetherConfig(psk = "", primaryUrl = "", fallbackUrl = "")
        val st = resolveDisplayState(cfg, ServiceStateSnapshot(), HorizonTelemetrySample(), nowElapsedMs = 1000L)
        assertEquals(ConnectionPhase.NO_PROFILE, st.phase)
        assertEquals("Add your first server", st.headline)
        assertEquals("Import connection", st.primaryActionLabel)
        assertEquals("—", st.downRateText)
        assertEquals("—", st.upRateText)
    }

    @Test
    fun disconnectedAndPermissionDeclinedContract() {
        val cfg = baseConfig()
        val ready = resolveDisplayState(cfg, ServiceStateSnapshot(), HorizonTelemetrySample(), nowElapsedMs = 1000L)
        assertEquals(ConnectionPhase.DISCONNECTED, ready.phase)
        assertEquals("Disconnected", ready.headline)
        assertEquals("Connect", ready.primaryActionLabel)

        val declined = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(),
            HorizonTelemetrySample(),
            nowElapsedMs = 1000L,
            permissionDeclined = true
        )
        assertEquals(ConnectionPhase.DISCONNECTED, declined.phase)
        assertEquals("VPN permission was declined.", declined.subtitle)
    }

    @Test
    fun connectingConnectedReconnectingOfflineFailedDisconnectingStates() {
        val cfg = baseConfig()

        val connecting = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(connecting = true),
            HorizonTelemetrySample(running = false),
            nowElapsedMs = 5000L
        )
        assertEquals(ConnectionPhase.CONNECTING, connecting.phase)
        assertEquals("Connecting", connecting.headline)
        assertEquals("Cancel", connecting.primaryActionLabel)

        // Connected with unknown readiness shows Checking connection instead of falsely claiming success from bytes
        val checking = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(serviceRunning = true, tunnelReady = true, connectedSinceElapsedMs = 1000L),
            HorizonTelemetrySample(running = true, activeTransport = "", carriers = 0, rttMs = 0L),
            nowElapsedMs = 6000L
        )
        assertEquals(ConnectionPhase.CONNECTED, checking.phase)
        assertEquals("Checking connection", checking.headline)

        // Confirmed connected with measured idle zero vs unknown
        val connectedIdle = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(serviceRunning = true, tunnelReady = true, connectedSinceElapsedMs = 1000L),
            HorizonTelemetrySample(
                running = true,
                activeTransport = "spectra-h2",
                carriers = 1,
                rttMs = 48L,
                downMbps = 0.0,
                upMbps = 0.0
            ),
            nowElapsedMs = 61_000L
        )
        assertEquals(ConnectionPhase.CONNECTED, connectedIdle.phase)
        assertEquals("Connected", connectedIdle.headline)
        assertEquals("Disconnect", connectedIdle.primaryActionLabel)
        assertEquals("00:01:00", connectedIdle.subtitle)
        assertEquals("0", connectedIdle.downRateText)
        assertEquals("0", connectedIdle.upRateText)
        assertEquals("Singapore 01", connectedIdle.routeAlias)
        assertEquals("Spectra · HTTP/2", connectedIdle.routeSubtitle)
        assertEquals("48 ms", connectedIdle.routeRttText)

        // Reconnecting clears stale rates & keeps previous route visible
        val reconnecting = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(
                reconnecting = true,
                networkHandoffConfirmed = true,
                previousEndpointAlias = "Singapore 01"
            ),
            HorizonTelemetrySample(running = true, downMbps = 25.0, upMbps = 4.0, downHistory60 = listOf(10f, 20f)),
            nowElapsedMs = 70_000L
        )
        assertEquals(ConnectionPhase.RECONNECTING, reconnecting.phase)
        assertEquals("Reconnecting", reconnecting.headline)
        assertEquals("Cancel", reconnecting.primaryActionLabel)
        assertEquals("Switching networks", reconnecting.subtitle)
        assertEquals("—", reconnecting.downRateText)
        assertTrue(reconnecting.downHistory60.isEmpty())

        // Offline
        val offline = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(serviceRunning = true, networkOffline = true, autoRetryActive = true),
            HorizonTelemetrySample(running = true),
            nowElapsedMs = 80_000L
        )
        assertEquals(ConnectionPhase.OFFLINE, offline.phase)
        assertEquals("Waiting for network", offline.headline)
        assertEquals("Stop", offline.primaryActionLabel)

        // Failed
        val failed = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(lastError = "dial tcp: i/o timeout"),
            HorizonTelemetrySample(running = false),
            nowElapsedMs = 90_000L
        )
        assertEquals(ConnectionPhase.FAILED, failed.phase)
        assertEquals("Couldn't connect", failed.headline)
        assertEquals("Retry", failed.primaryActionLabel)
        assertEquals("Choose server", failed.secondaryActionLabel)

        // Disconnecting
        val disconnecting = resolveDisplayState(
            cfg,
            ServiceStateSnapshot(disconnecting = true),
            HorizonTelemetrySample(running = true),
            nowElapsedMs = 95_000L
        )
        assertEquals(ConnectionPhase.DISCONNECTING, disconnecting.phase)
        assertEquals("Disconnecting", disconnecting.headline)
        assertFalse(disconnecting.primaryActionEnabled)
    }

    @Test
    fun staleCallbackFencingRejectsCanceledCommandAndOldNetworkGen() {
        assertTrue(AetherServiceStateStore.shouldAcceptCallback(5L, 5L, 2L, 2L))
        assertFalse(AetherServiceStateStore.shouldAcceptCallback(4L, 5L, 2L, 2L))
        assertFalse(AetherServiceStateStore.shouldAcceptCallback(5L, 5L, 1L, 2L))
        assertFalse(AetherServiceStateStore.shouldAcceptCallback(0L, 0L, 1L, 1L))
    }

    @Test
    fun compatibilityResolverProducesExactRound12Explanations() {
        val cfg = baseConfig()

        // 1. Spectra over H2 with app QUIC Auto and no native datagrams
        val h2Compat = resolveCompatibility(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(
                running = true,
                activeTransport = "spectra-h2",
                nativeDatagramsActive = false,
                effectiveAppQuicMode = "force_tcp"
            ),
            isConnected = true
        )
        assertTrue(
            h2Compat.notices.any {
                it.detail == "The tunnel uses HTTP/2. Apps using the VPN can fall back to TCP on port 443."
            }
        )

        // 2. HTTP/3 carrier active but app datagrams unavailable
        val h3Compat = resolveCompatibility(
            cfg = cfg.copy(transport = "quanta"),
            telemetry = HorizonTelemetrySample(
                running = true,
                activeTransport = "quanta-h3",
                nativeDatagramsActive = false
            ),
            isConnected = true
        )
        assertTrue(
            h3Compat.notices.any {
                it.detail == "HTTP/3 is active for the tunnel. This route doesn't support native app datagrams."
            }
        )

        // 3. Split domain with only one leg confirmed
        val splitCompat = resolveCompatibility(
            cfg = cfg.copy(domainMode = "split", uploadDomain = "https://u.example.com", downloadDomain = "https://d.example.com"),
            telemetry = HorizonTelemetrySample(
                running = true,
                activeTransport = "spectra-h2",
                splitUploadConfirmed = true,
                splitDownloadConfirmed = false
            ),
            isConnected = true
        )
        assertTrue(splitCompat.notices.any { it.title == "Waiting for the second connection." })

        // 4. Include-only empty disables Apply
        val includeEmpty = resolveCompatibility(
            cfg = cfg.copy(splitAppMode = "include", bypassApps = ""),
            telemetry = HorizonTelemetrySample(),
            isConnected = false
        )
        assertEquals("Select at least one installed app.", includeEmpty.applyDisabledReason)

        // 5. Local edit saved, server sync failed
        val syncFailed = resolveCompatibility(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(),
            isConnected = false,
            serverSyncFailed = true
        )
        assertTrue(syncFailed.notices.any { it.title == "Saved on this phone. Server sync failed." })
    }

    @Test
    fun parserRespectsRealHistorySampleCountWithoutInventingData() {
        val raw = """
            {
              "active_transport": "spectra-h2",
              "active_carriers": 1,
              "rtt_ms": 42,
              "down_mbps": 18.6,
              "up_mbps": 1.24,
              "selected_app_quic_mode": "auto",
              "effective_app_quic_mode": "force_tcp",
              "native_datagrams_active": false,
              "tun_backlog_us": 450,
              "client_admission_us": 120,
              "udp_send_errors": {"policy_suppressed": 7},
              "down_history_60": [12.5, 18.6],
              "up_history_60": [0.9, 1.24],
              "history_samples": 2
            }
        """.trimIndent()
        val parsed = parseHorizonTelemetryJson(raw, running = true)
        assertEquals(2, parsed.historySamples)
        assertEquals(2, parsed.downHistory60.size)
        assertEquals(450L, parsed.tunBacklogUs)
        assertEquals(7L, parsed.udpSendErrors["policy_suppressed"])
        assertEquals("18.6", formatHorizonRateMbps(parsed.downMbps))
        assertEquals("1.24", formatHorizonRateMbps(parsed.upMbps))
    }

    @Test
    fun redactedImportPreviewNeverLeaksRawPsk() {
        val json = """{"psk":"super-secret-token-999999","primary_url":"https://sg01.example.com/ws/sync","transport":"spectra"}"""
        val b64 = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray(Charsets.UTF_8))
        val preview = parseRedactedImportPreview("aether://$b64")
        assertNotNull(preview)
        assertEquals(listOf("sg01.example.com"), preview!!.serverHosts)
        assertEquals("Spectra", preview.transport)
        assertTrue(preview.hasPsk)
        assertFalse(preview.maskedPsk.contains("super-secret-token"))
        assertNull(parseRedactedImportPreview("https://not-aether.example.com"))
    }

    @Test
    fun trafficScopeSummarizesModesAndPendingChanges() {
        assertEquals("All apps · LAN bypassed", summarizeTrafficScope("exclude", "", true))
        assertEquals("3 apps bypass VPN · LAN bypassed", summarizeTrafficScope("exclude", "a,b,c", true))
        assertEquals("Only 4 apps use VPN", summarizeTrafficScope("include", "a,b,c,d", false))

        val cfg = baseConfig().copy(bypassApps = "com.example.one")
        val st = resolveDisplayState(
            cfg = cfg,
            service = ServiceStateSnapshot(serviceRunning = true, tunnelReady = true, connectedSinceElapsedMs = 100L),
            telemetry = HorizonTelemetrySample(running = true, activeTransport = "spectra-h2"),
            nowElapsedMs = 5000L,
            appliedBypassApps = "",
            appliedSplitAppMode = "exclude",
            appliedBypassLan = true
        )
        assertTrue(st.hasPendingConfigChanges)
        // Must show currently APPLIED scope until service confirms replacement!
        assertEquals("All apps · LAN bypassed", st.trafficScopeSummary)
    }
}
