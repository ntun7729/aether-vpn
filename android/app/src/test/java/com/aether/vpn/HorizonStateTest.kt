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

    private fun serializedEndpointUrls(cfg: AetherConfig): List<String> {
        val j = org.json.JSONObject(cfg.toCoreJson())
        val eps = j.getJSONArray("endpoints")
        return List(eps.length()) { i -> eps.getJSONObject(i).getString("url") }
    }

    @Test
    fun routeRollbackRestoresBothEndpointsAndOrderAcrossAllEdgeCases() {
        val nodeA = ServerNode(id = "id_a", name = "Node A", url = "https://a.example.com/ws/sync")
        val nodeB = ServerNode(id = "id_b", name = "Node B", url = "https://b.example.com/ws/sync")
        val nodeC = ServerNode(id = "id_c", name = "Node C", url = "https://c.example.com/ws/sync")
        val initialAB = AetherConfig(
            psk = "test-secret-psk-123456",
            primaryUrl = nodeA.url,
            fallbackUrl = nodeB.url,
            savedNodes = listOf(nodeA, nodeB, nodeC),
            cipher = "xchacha20-poly1305",
            dnsPreset = "adguard"
        )
        assertEquals(listOf(nodeA.url, nodeB.url), serializedEndpointUrls(initialAB))

        // 1. A/B -> C/A -> rollback restores A/B in exact order!
        val (switchedC, pendingC) = beginRouteSwitch(initialAB, nodeC, commandId = 10L)
        assertEquals(listOf(nodeC.url, nodeA.url), serializedEndpointUrls(switchedC))
        val restoredAB = rollbackRouteSwitch(switchedC, pendingC)
        assertEquals(listOf(nodeA.url, nodeB.url), serializedEndpointUrls(restoredAB))

        // 2. Switching directly to B: A/B -> B/A -> rollback restores A/B!
        val (switchedB, pendingB) = beginRouteSwitch(initialAB, nodeB, commandId = 11L)
        assertEquals(listOf(nodeB.url, nodeA.url), serializedEndpointUrls(switchedB))
        val restoredFromB = rollbackRouteSwitch(switchedB, pendingB)
        assertEquals(listOf(nodeA.url, nodeB.url), serializedEndpointUrls(restoredFromB))

        // 3. Blank fallback: A/"" -> C/A -> rollback restores A/"" (single endpoint, no duplicate!)
        val initialBlankFb = initialAB.copy(fallbackUrl = "")
        val (switchedBlank, pendingBlank) = beginRouteSwitch(initialBlankFb, nodeC, commandId = 12L)
        assertEquals(listOf(nodeC.url, nodeA.url), serializedEndpointUrls(switchedBlank))
        val restoredBlank = rollbackRouteSwitch(switchedBlank, pendingBlank)
        assertEquals("", restoredBlank.fallbackUrl)
        assertEquals(listOf(nodeA.url), serializedEndpointUrls(restoredBlank))

        // 4. Activity recreation / rotation during failure persists pending switch and resolves IDs!
        val persistedJson = encodePendingRouteSwitch(pendingC)
        val rehydrated = decodePendingRouteSwitch(persistedJson)
        assertNotNull(rehydrated)
        val prevNode = resolvePreviousConfirmedNode(switchedC, rehydrated)
        assertEquals("Node A", prevNode?.name)
        val restoredAfterRotation = rollbackRouteSwitch(switchedC, rehydrated!!)
        assertEquals(listOf(nodeA.url, nodeB.url), serializedEndpointUrls(restoredAfterRotation))

        // 5. Newer remote revision arriving during failed switch is preserved while restoring A/B!
        val withRemoteRev = switchedC.copy(
            cipher = "aes-256-gcm",
            dnsPreset = "cloudflare_doh",
            configUpdatedAt = 999_999L
        )
        val restoredPreservingRemote = rollbackRouteSwitch(withRemoteRev, rehydrated)
        assertEquals(listOf(nodeA.url, nodeB.url), serializedEndpointUrls(restoredPreservingRemote))
        assertEquals("aes-256-gcm", restoredPreservingRemote.cipher)
        assertEquals("cloudflare_doh", restoredPreservingRemote.dnsPreset)
        assertEquals(999_999L, restoredPreservingRemote.configUpdatedAt)

        // 6. If fallback connected instead of primary, display shows actual connected route alias!
        val dispFallback = resolveDisplayState(
            cfg = switchedC,
            service = ServiceStateSnapshot(serviceRunning = true, tunnelReady = true, connectedSinceElapsedMs = 100L),
            telemetry = HorizonTelemetrySample(
                running = true,
                endpoint = nodeA.url,
                activeTransport = "spectra-h2",
                carriers = 1,
                rttMs = 45L,
                pathReady = true
            ),
            nowElapsedMs = 5000L
        )
        assertEquals("Node A", dispFallback.routeAlias)
    }

    @Test
    fun delayedHandoffNeverReportsConnectedUntilMatchingGenerationConfirms() {
        val cfg = baseConfig()

        // Step 1: Roam accepted (gen=2), replacement handshake blocked; old instance still alive with stale telemetry!
        val blockedTelemetry = parseHorizonTelemetryJson(
            """
            {
              "active_transport": "spectra-h2",
              "active_carriers": 1,
              "rtt_ms": 48,
              "down_mbps": 22.4,
              "up_mbps": 3.1,
              "roam_command_id": 50,
              "roam_generation": 2,
              "roam_confirmed_generation": 1,
              "roam_state": "reconnecting",
              "path_ready": false,
              "down_history_60": [15.0, 22.4],
              "up_history_60": [2.0, 3.1],
              "history_samples": 2
            }
            """.trimIndent(),
            running = true
        )
        val dispBlocked = resolveDisplayState(
            cfg = cfg,
            service = ServiceStateSnapshot(
                commandId = 50L,
                pendingRoamGen = 2L,
                confirmedRoamGen = 1L,
                serviceRunning = true,
                tunnelReady = false,
                reconnecting = true,
                networkHandoffConfirmed = true
            ),
            telemetry = blockedTelemetry,
            nowElapsedMs = 10_000L
        )
        assertEquals(ConnectionPhase.RECONNECTING, dispBlocked.phase)
        assertEquals("Reconnecting", dispBlocked.headline)
        assertEquals("Switching networks", dispBlocked.subtitle)
        assertEquals("—", dispBlocked.downRateText)
        assertTrue(dispBlocked.downHistory60.isEmpty())
        assertEquals("RECONNECTING", dispBlocked.widgetStatus)
        assertEquals("Reconnecting", dispBlocked.tileSubtitle)

        // Step 2: Matching generation 2 confirms path_ready=true -> transitions cleanly to Connected!
        val confirmedTelemetry = parseHorizonTelemetryJson(
            """
            {
              "active_transport": "spectra-h3",
              "active_carriers": 1,
              "rtt_ms": 39,
              "down_mbps": 14.5,
              "up_mbps": 1.8,
              "roam_command_id": 50,
              "roam_generation": 2,
              "roam_confirmed_generation": 2,
              "roam_state": "connected",
              "path_ready": true,
              "tun_inbound_inject_us": {"available": true, "count": 4, "p95_us": 180},
              "tun_outbound_write_us": {"available": true, "count": 4, "p95_us": 260}
            }
            """.trimIndent(),
            running = true
        )
        val dispConfirmed = resolveDisplayState(
            cfg = cfg,
            service = ServiceStateSnapshot(
                commandId = 50L,
                pendingRoamGen = 2L,
                confirmedRoamGen = 2L,
                serviceRunning = true,
                tunnelReady = true,
                reconnecting = false,
                connectedSinceElapsedMs = 1000L
            ),
            telemetry = confirmedTelemetry,
            nowElapsedMs = 15_000L
        )
        assertEquals(ConnectionPhase.CONNECTED, dispConfirmed.phase)
        assertEquals("Connected", dispConfirmed.headline)
        assertEquals("14.5", dispConfirmed.downRateText)
        assertEquals(180L, confirmedTelemetry.tunInboundInjectUs)
        assertEquals(260L, confirmedTelemetry.tunOutboundWriteUs)

        // Step 3: Failed roam while old instance still alive reports Failed, never Connected!
        val failedRoamTelemetry = parseHorizonTelemetryJson(
            """
            {
              "active_transport": "spectra-h2",
              "active_carriers": 1,
              "rtt_ms": 48,
              "roam_generation": 3,
              "roam_confirmed_generation": 2,
              "roam_state": "failed",
              "path_ready": false
            }
            """.trimIndent(),
            running = true
        )
        val dispRoamFailed = resolveDisplayState(
            cfg = cfg,
            service = ServiceStateSnapshot(
                commandId = 51L,
                pendingRoamGen = 3L,
                confirmedRoamGen = 2L,
                serviceRunning = true,
                tunnelReady = false
            ),
            telemetry = failedRoamTelemetry,
            nowElapsedMs = 20_000L
        )
        assertEquals(ConnectionPhase.FAILED, dispRoamFailed.phase)
        assertEquals("Couldn't connect", dispRoamFailed.headline)
    }

    @Test
    fun pendingRouteSwitchConfirmsOnlyMatchingCommandGenerationAndOpaqueRouteId() {
        val nodeA = ServerNode(id = "id_a", name = "Node A", url = "https://a.example.com/ws/sync")
        val nodeB = ServerNode(id = "id_b", name = "Node B", url = "https://b.example.com/ws/sync")
        val nodeC = ServerNode(id = "id_sg01", name = "Singapore 01", url = "https://sg.example.net/tunnel")
        val sameAliasNode = ServerNode(id = "id_sg02", name = "Singapore 01", url = "https://sg2.example.net/tunnel")
        val sameHostPortA = ServerNode(id = "id_hp_a", name = "Edge 443", url = "https://edge.example.net:443/pathA")
        val sameHostPortB = ServerNode(id = "id_hp_b", name = "Edge 8443", url = "https://edge.example.net:8443/pathB")

        val initialAB = AetherConfig(
            psk = "test-secret-psk-123456",
            primaryUrl = nodeA.url,
            fallbackUrl = nodeB.url,
            savedNodes = listOf(nodeA, nodeB, nodeC, sameAliasNode, sameHostPortA, sameHostPortB)
        )

        // 1. Serialization-to-stats contract: toCoreJson() emits opaque route_id + display name.
        val (switchedC, pendingC) = beginRouteSwitch(initialAB, nodeC, commandId = 40L, networkGen = 2L)
        val coreJson = org.json.JSONObject(switchedC.toCoreJson())
        val eps = coreJson.getJSONArray("endpoints")
        assertEquals("id_sg01", eps.getJSONObject(0).getString("route_id"))
        assertEquals("Singapore 01", eps.getJSONObject(0).getString("name"))
        assertEquals("id_a", eps.getJSONObject(1).getString("route_id"))
        assertEquals("Node A", eps.getJSONObject(1).getString("name"))

        val svc40Ready = ServiceStateSnapshot(
            commandId = 40L,
            networkGen = 2L,
            serviceRunning = true,
            tunnelReady = true,
            connectedSinceElapsedMs = 100L
        )
        // Production Go stats returns display name in endpoint ("Singapore 01") AND opaque route_id ("id_sg01")!
        val statsC = parseHorizonTelemetryJson(
            """{"endpoint":"Singapore 01","route_id":"id_sg01","active_transport":"spectra-h2","active_carriers":1,"rtt_ms":42,"path_ready":true}""",
            running = true
        )
        assertEquals(RouteSwitchOutcome.CONFIRMED_TARGET, reconcilePendingRouteSwitch(pendingC, svc40Ready, statsC))

        // 2. Two nodes with the SAME display alias ("Singapore 01"): connecting to sibling id_sg02 must NOT confirm id_sg01!
        val statsSiblingSameAlias = statsC.copy(routeId = "id_sg02")
        assertEquals(RouteSwitchOutcome.USING_FALLBACK, reconcilePendingRouteSwitch(pendingC, svc40Ready, statsSiblingSameAlias))

        // 3. Two nodes with different ports/paths on ONE host: connecting to id_hp_b must NOT confirm id_hp_a!
        val (_, pendingPortA) = beginRouteSwitch(initialAB, sameHostPortA, commandId = 45L, networkGen = 2L)
        val svc45 = svc40Ready.copy(commandId = 45L)
        val statsPortB = statsC.copy(endpoint = "Edge 8443", routeId = "id_hp_b")
        assertEquals(RouteSwitchOutcome.USING_FALLBACK, reconcilePendingRouteSwitch(pendingPortA, svc45, statsPortB))
        val statsPortA = statsC.copy(endpoint = "Edge 443", routeId = "id_hp_a")
        assertEquals(RouteSwitchOutcome.CONFIRMED_TARGET, reconcilePendingRouteSwitch(pendingPortA, svc45, statsPortA))

        // 4. Missing route_id is treated as UNKNOWN (PENDING), never falsely reported as fallback!
        val statsMissingId = statsC.copy(routeId = "")
        assertEquals(RouteSwitchOutcome.PENDING, reconcilePendingRouteSwitch(pendingC, svc40Ready, statsMissingId))

        // 5. Verified fallback A (route_id="id_a") returns USING_FALLBACK, displays "Using fallback Node A",
        //    retains recovery, and rollback restores exact serialized [A, B]!
        val statsFallbackA = statsC.copy(endpoint = "Node A", routeId = "id_a")
        assertEquals(RouteSwitchOutcome.USING_FALLBACK, reconcilePendingRouteSwitch(pendingC, svc40Ready, statsFallbackA))
        val dispFallback = resolveDisplayState(
            cfg = switchedC,
            service = svc40Ready,
            telemetry = statsFallbackA,
            nowElapsedMs = 5000L,
            pendingRouteSwitch = pendingC
        )
        assertEquals("Using fallback Node A", dispFallback.usingFallbackLabel)
        assertTrue(dispFallback.routeSubtitle.contains("Using fallback Node A"))
        assertEquals(listOf(nodeA.url, nodeB.url), serializedEndpointUrls(rollbackRouteSwitch(switchedC, pendingC)))

        // 6. Later unrelated command (commandId=41 > 40) retires pending switch without promoting C;
        //    activity recreation preserves retiredSuperseded and rollback still restores [A, B]!
        assertEquals(RouteSwitchOutcome.SUPERSEDED, reconcilePendingRouteSwitch(pendingC, svc40Ready.copy(commandId = 41L), statsC))
        val rehydrated = decodePendingRouteSwitch(encodePendingRouteSwitch(pendingC.copy(retiredSuperseded = true)))!!
        assertTrue(rehydrated.retiredSuperseded)
        assertEquals(listOf(nodeA.url, nodeB.url), serializedEndpointUrls(rollbackRouteSwitch(switchedC, rehydrated)))

        // 7. Zero commandId is never a wildcard!
        assertEquals(RouteSwitchOutcome.PENDING, reconcilePendingRouteSwitch(pendingC.copy(commandId = 0L), svc40Ready, statsC))
    }

    @Test
    fun disconnectedSelectionStaysDraftUntilStartAndCommitsEffectivePairOnSuccess() {
        val nodeA = ServerNode(id = "id_a", name = "Node A", url = "https://a.example.com/ws/sync")
        val nodeB = ServerNode(id = "id_b", name = "Node B", url = "https://b.example.com/ws/sync")
        val nodeC = ServerNode(id = "id_c", name = "Node C", url = "https://c.example.com/ws/sync")
        val nodeD = ServerNode(id = "id_d", name = "Node D", url = "https://d.example.com/ws/sync")

        val initialAB = AetherConfig(
            psk = "test-secret-psk-123456",
            primaryUrl = nodeA.url,
            fallbackUrl = nodeB.url,
            savedNodes = listOf(nodeA, nodeB, nodeC, nodeD)
        )
        var confirmedPair: ConfirmedRoutePair? = confirmedRoutePairFromConfig(initialAB)
        var pendingSwitch: PendingRouteSwitch? = null

        // 1. Disconnected: select C -> draft becomes C/A, confirmedPair stays A/B, NO zero-token pendingSwitch!
        val draftC = applyDisconnectedRouteSelection(initialAB, nodeC, confirmedPair)
        assertEquals(listOf(nodeC.url, nodeA.url), serializedEndpointUrls(draftC))
        assertEquals(nodeA.url, confirmedPair!!.primaryUrl)
        assertEquals(nodeB.url, confirmedPair!!.fallbackUrl)
        assertNull(pendingSwitch)

        // 2. VPN consent denied before Start -> bindPendingSwitchForStart is NOT called (zero commandId returns null);
        //    confirmedPair stays A/B and no pendingSwitch is created!
        assertNull(bindPendingSwitchForStart(draftC, confirmedPair, commandId = 0L))
        assertEquals(nodeA.url, confirmedPair!!.primaryUrl)
        assertEquals(nodeB.url, confirmedPair!!.fallbackUrl)

        // 3. Tile / Connect start binds draft C to real service command token 60 (survives restart via encode/decode)!
        pendingSwitch = bindPendingSwitchForStart(draftC, confirmedPair, commandId = 60L, networkGen = 1L)
        assertNotNull(pendingSwitch)
        val rehydratedPending = decodePendingRouteSwitch(encodePendingRouteSwitch(pendingSwitch))!!
        val rehydratedConfirmed = decodeConfirmedRoutePair(encodeConfirmedRoutePair(confirmedPair))!!
        assertEquals(60L, rehydratedPending.commandId)
        assertEquals("id_c", rehydratedPending.targetId)
        assertEquals(nodeA.url, rehydratedConfirmed.primaryUrl)
        assertEquals(nodeB.url, rehydratedConfirmed.fallbackUrl)

        // 4. C connects cleanly on command 60 with route_id="id_c" -> commits C/A as new ConfirmedRoutePair and clears pending!
        val svc60 = ServiceStateSnapshot(commandId = 60L, networkGen = 1L, serviceRunning = true, tunnelReady = true, connectedSinceElapsedMs = 100L)
        val teleC = HorizonTelemetrySample(running = true, endpoint = "Node C", routeId = "id_c", activeTransport = "spectra-h2", carriers = 1, pathReady = true)
        assertEquals(RouteSwitchOutcome.CONFIRMED_TARGET, reconcilePendingRouteSwitch(rehydratedPending, svc60, teleC))
        confirmedPair = confirmedRoutePairFromConfig(draftC)
        pendingSwitch = null
        assertEquals("id_c", confirmedPair!!.primaryId)
        assertEquals("id_a", confirmedPair!!.fallbackId)

        // 5. Now switch to D on command 61 and let D fail -> rollback restores C/A (NOT stale A/B)!
        val (switchedD, pendingD) = beginRouteSwitch(draftC, nodeD, commandId = 61L, networkGen = 1L, confirmedPair = confirmedPair)
        assertEquals(listOf(nodeD.url, nodeC.url), serializedEndpointUrls(switchedD))
        val rolledBackFromFailedD = rollbackRouteSwitch(switchedD, pendingD)
        assertEquals(listOf(nodeC.url, nodeA.url), serializedEndpointUrls(rolledBackFromFailedD))
    }

    @Test
    fun httpSyncSignatureMatchesServerGoldenVectors() {
        val psk = "test-golden-psk-0123456789"
        val ts = "1797418800"
        val nonce = "0123456789abcdef"
        val emptyGetSig = buildHttpSyncSignature("GET", ts, nonce, ByteArray(0), psk)
        assertEquals("5e05e45825a90b3b06a06129065a6915119504e971b256ba57e9fa0f4ba13487", emptyGetSig)

        val postBody = """{"gaming_mode":true,"sync_seq":7}""".toByteArray(Charsets.UTF_8)
        val postSig = buildHttpSyncSignature("POST", ts, nonce, postBody, psk)
        assertEquals("dbace4750e5eb62cc4e279d23cf544e3cd681b149da90340bdc2f12f5b041b49", postSig)
    }

    @Test
    fun caseSensitiveUrlPathsPreserveDistinctRouteIdsAndNodeOverrides() {
        val nodeUpper = ServerNode(
            id = "id_upper_live",
            name = "Edge Upper",
            url = "https://EDGE.EXAMPLE/Live",
            sniHost = "upper.sni.example",
            customPath = "/UpperPath",
            transport = "spectra"
        )
        val nodeLower = ServerNode(
            id = "id_lower_live",
            name = "Edge Lower",
            url = "https://edge.example/live",
            sniHost = "lower.sni.example",
            customPath = "/LowerPath",
            transport = "quanta"
        )
        // Host/scheme case-insensitive equality still holds while path case stays distinct!
        assertTrue(routeUrlsEqual("HTTPS://EDGE.EXAMPLE/Live", "https://edge.example/Live"))
        assertFalse(routeUrlsEqual(nodeUpper.url, nodeLower.url))

        // Select nodeLower as primary with nodeUpper as fallback (differing ONLY by path case!).
        val cfg = AetherConfig(
            psk = "test-secret-psk-123456",
            primaryUrl = nodeLower.url,
            fallbackUrl = nodeUpper.url,
            primaryNodeId = nodeLower.id,
            fallbackNodeId = nodeUpper.id,
            savedNodes = listOf(nodeUpper, nodeLower)
        )
        val core = org.json.JSONObject(cfg.toCoreJson())
        val eps = core.getJSONArray("endpoints")
        assertEquals(2, eps.length())

        val ep0 = eps.getJSONObject(0)
        val ep1 = eps.getJSONObject(1)
        assertEquals("id_lower_live", ep0.getString("route_id"))
        assertEquals("lower.sni.example", ep0.getString("sni_host"))
        assertEquals("/LowerPath", ep0.getString("custom_path"))
        assertEquals("quanta", ep0.getString("transport"))

        assertEquals("id_upper_live", ep1.getString("route_id"))
        assertEquals("upper.sni.example", ep1.getString("sni_host"))
        assertEquals("/UpperPath", ep1.getString("custom_path"))
        assertEquals("spectra", ep1.getString("transport"))

        // Switching from nodeUpper to nodeLower must keep nodeUpper as fallback and distinguish active ID on failover.
        val confirmedUpper = ConfirmedRoutePair(primaryId = nodeUpper.id, primaryUrl = nodeUpper.url)
        val (switchedLower, pendingLower) = beginRouteSwitch(
            cfg = cfg.copy(primaryUrl = nodeUpper.url, fallbackUrl = "", primaryNodeId = nodeUpper.id, fallbackNodeId = ""),
            targetNode = nodeLower,
            commandId = 77L,
            networkGen = 2L,
            confirmedPair = confirmedUpper
        )
        assertEquals(listOf(nodeLower.url, nodeUpper.url), serializedEndpointUrls(switchedLower))
        assertEquals("id_lower_live", pendingLower.targetId)
        assertEquals("id_upper_live", pendingLower.appliedFallbackId)

        val svc77 = ServiceStateSnapshot(commandId = 77L, networkGen = 2L, serviceRunning = true, tunnelReady = true, connectedSinceElapsedMs = 100L)
        val teleFailoverToUpper = HorizonTelemetrySample(running = true, endpoint = "Edge Upper", routeId = "id_upper_live", activeTransport = "spectra-h2", carriers = 1, pathReady = true)
        assertEquals(RouteSwitchOutcome.USING_FALLBACK, reconcilePendingRouteSwitch(pendingLower, svc77, teleFailoverToUpper))

        val teleConfirmedLower = teleFailoverToUpper.copy(endpoint = "Edge Lower", routeId = "id_lower_live")
        assertEquals(RouteSwitchOutcome.CONFIRMED_TARGET, reconcilePendingRouteSwitch(pendingLower, svc77, teleConfirmedLower))
    }

    @Test
    fun verifiedRouteConfirmationCommitsSnapshottedPairWithoutPersistingNewerDraft() {
        val nodeA = ServerNode(id = "id_a", name = "Node A", url = "https://a.example.com/ws/sync")
        val nodeB = ServerNode(id = "id_b", name = "Node B", url = "https://b.example.com/ws/sync")
        val nodeC = ServerNode(id = "id_c", name = "Node C", url = "https://c.example.com/ws/sync")
        val nodeD = ServerNode(id = "id_d", name = "Node D", url = "https://d.example.com/ws/sync")

        val initialAB = AetherConfig(
            psk = "test-secret-psk-123456",
            primaryUrl = nodeA.url,
            fallbackUrl = nodeB.url,
            primaryNodeId = nodeA.id,
            fallbackNodeId = nodeB.id,
            savedNodes = listOf(nodeA, nodeB, nodeC, nodeD)
        )
        val initialConfirmed = confirmedRoutePairFromConfig(initialAB)!!

        // 1. Start route switch from A/B -> C/A on command 90 (snapshotting applied pair C/A).
        val (cfgCA, pendingCA) = beginRouteSwitch(
            cfg = initialAB,
            targetNode = nodeC,
            commandId = 90L,
            networkGen = 3L,
            confirmedPair = initialConfirmed
        )
        // Rehydrate across simulated process recreation.
        val storedPendingCA = decodePendingRouteSwitch(encodePendingRouteSwitch(pendingCA))!!
        assertEquals("id_c", storedPendingCA.appliedPrimaryId)
        assertEquals("id_a", storedPendingCA.appliedFallbackId)

        // 2. While C/A confirmation is still held, user edits a newer disconnected draft D/C WITHOUT replacing command 90!
        val newerDraftDC = applyDisconnectedRouteSelection(cfgCA, nodeD, confirmedPair = ConfirmedRoutePair(primaryId = "id_c", primaryUrl = nodeC.url))
        assertEquals(nodeD.url, newerDraftDC.primaryUrl)

        // 3. Telemetry now confirms C (route_id="id_c") for original command 90!
        val svc90 = ServiceStateSnapshot(commandId = 90L, networkGen = 3L, serviceRunning = true, tunnelReady = true, connectedSinceElapsedMs = 200L)
        val teleC = HorizonTelemetrySample(running = true, endpoint = "Node C", routeId = "id_c", activeTransport = "spectra-h2", carriers = 1, pathReady = true)

        val stateBefore = RoutePersistenceState(confirmedPair = initialConfirmed, pendingSwitch = storedPendingCA)
        val (stateAfter, committed) = applyVerifiedRouteConfirmation(stateBefore, storedPendingCA, svc90, teleC)
        assertTrue(committed)
        // MUST commit C/A (the verified snapshotted pair) — NEVER D/C from newerDraftDC!
        assertEquals("id_c", stateAfter.confirmedPair?.primaryId)
        assertEquals(nodeC.url, stateAfter.confirmedPair?.primaryUrl)
        assertEquals("id_a", stateAfter.confirmedPair?.fallbackId)
        assertEquals(nodeA.url, stateAfter.confirmedPair?.fallbackUrl)
        assertNull(stateAfter.pendingSwitch)
        // Newer draft D/C remains intact independently.
        assertEquals(nodeD.url, newerDraftDC.primaryUrl)

        // 4. Delayed UI poll attempting to re-commit stale pendingCA after service cleared pending MUST be a no-op!
        val (stateAfterDelayedPoll, committedAgain) = applyVerifiedRouteConfirmation(stateAfter, storedPendingCA, svc90, teleC)
        assertFalse(committedAgain)
        assertNull(stateAfterDelayedPoll.pendingSwitch)
        assertEquals("id_c", stateAfterDelayedPoll.confirmedPair?.primaryId)

        // 5. Subsequent Tile start binds the preserved D/C draft against confirmed C/A cleanly!
        val tilePendingD = bindPendingSwitchForStart(newerDraftDC, stateAfter.confirmedPair, commandId = 91L, networkGen = 3L)!!
        assertEquals("id_c", tilePendingD.confirmedPrimaryId)
        assertEquals("id_a", tilePendingD.confirmedFallbackId)
        assertEquals("id_d", tilePendingD.appliedPrimaryId)
    }

    @Test
    fun serverSyncEmptyFallbackPreservesLocalFallbackUrl() {
        val local = baseConfig().copy(
            primaryUrl = "https://primary.example.com/ws/sync",
            fallbackUrl = "https://local-backup.example.com/ws/sync",
            configUpdatedAt = 100L
        )
        // Server with unset FALLBACK_URL echoes "fallback_url":"" in SyncAck — must preserve local fallback.
        val (mergedEmpty, _) = local.mergeFromServerSync(
            """{"updated_at":200,"fallback_url":"","transport":"spectra"}"""
        )
        assertEquals("https://local-backup.example.com/ws/sync", mergedEmpty.fallbackUrl)

        // Distinct non-empty server fallback still applies normally.
        val (mergedNew, _) = local.mergeFromServerSync(
            """{"updated_at":201,"fallback_url":"https://srv-backup.example.com/ws/sync","transport":"spectra"}"""
        )
        assertEquals("https://srv-backup.example.com/ws/sync", mergedNew.fallbackUrl)

        // Fallback matching primary URL is still de-duplicated to empty.
        val (mergedDup, _) = local.mergeFromServerSync(
            """{"updated_at":202,"fallback_url":"https://PRIMARY.example.com/ws/sync","transport":"spectra"}"""
        )
        assertEquals("", mergedDup.fallbackUrl)
    }

    @Test
    fun tileAndWidgetTelemetryResolveConnectedAfterConfirmedRoam() {
        val cfg = baseConfig()
        val svcConfirmed = ServiceStateSnapshot(
            serviceRunning = true,
            tunnelReady = true,
            reconnecting = false,
            pendingRoamGen = 3L,
            confirmedRoamGen = 3L,
            activeTransport = "spectra-h2",
            connectedSinceElapsedMs = 1_000L
        )
        val tileTeleConfirmed = HorizonTelemetrySample(
            running = true,
            activeTransport = svcConfirmed.activeTransport,
            roamConfirmedGeneration = svcConfirmed.confirmedRoamGen,
            roamState = "connected",
            pathReady = true
        )
        val dispConfirmed = resolveDisplayState(cfg, svcConfirmed, tileTeleConfirmed, nowElapsedMs = 10_000L)
        assertEquals(ConnectionPhase.CONNECTED, dispConfirmed.phase)
        assertEquals("Disconnect", dispConfirmed.primaryActionLabel)
        assertEquals("CONNECTED", dispConfirmed.widgetStatus)
        assertEquals("DISCONNECT", dispConfirmed.widgetAction)

        // Negative control: unconfirmed roam stays RECONNECTING.
        val svcPending = svcConfirmed.copy(reconnecting = true, tunnelReady = false, confirmedRoamGen = 2L)
        val tileTelePending = HorizonTelemetrySample(
            running = true,
            activeTransport = svcPending.activeTransport,
            roamConfirmedGeneration = svcPending.confirmedRoamGen,
            roamState = "reconnecting",
            pathReady = false
        )
        val dispPending = resolveDisplayState(cfg, svcPending, tileTelePending, nowElapsedMs = 10_500L)
        assertEquals(ConnectionPhase.RECONNECTING, dispPending.phase)
        assertEquals("CANCEL", dispPending.widgetAction)

        // Failed roam surfaces FAILED ("RETRY") on Tile and Widget rather than staying stuck in RECONNECTING.
        val svcFailed = svcConfirmed.copy(reconnecting = false, roamFailed = true, tunnelReady = false, confirmedRoamGen = 2L)
        val tileTeleFailed = HorizonTelemetrySample(
            running = true,
            activeTransport = svcFailed.activeTransport,
            roamConfirmedGeneration = svcFailed.confirmedRoamGen,
            roamState = "failed",
            pathReady = false
        )
        val dispFailed = resolveDisplayState(cfg, svcFailed, tileTeleFailed, nowElapsedMs = 11_000L)
        assertEquals(ConnectionPhase.FAILED, dispFailed.phase)
        assertEquals("RETRY", dispFailed.widgetAction)
        assertEquals("Couldn't connect", dispFailed.tileSubtitle)
    }

    @Test
    fun appQuicModesAndReasonsRenderHumanReadableCopyAndClearConfirmedSplitNotice() {
        val modes = listOf("native_datagrams", "tcp_fallback", "full", "force_tcp", "dns_only")
        for (m in modes) {
            val label = humanAppQuicMode(m)
            assertTrue("Expected non-blank label for $m", label.isNotBlank())
            assertFalse("Raw snake_case leaked for mode $m -> $label", label.contains("_"))
        }

        val reasons = listOf(
            "udp_non_dns_disabled",
            "udp_443_blocked_by_user",
            "udp_443_tunneled_explicit",
            "native_quic_datagrams_active",
            "h3_tunnel_without_app_datagrams",
            "h2_or_tcp_tunnel_no_datagrams"
        )
        val cfg = baseConfig()
        for (r in reasons) {
            val report = resolveCompatibility(
                cfg = cfg.copy(quicMode = "full"),
                telemetry = HorizonTelemetrySample(
                    running = true,
                    activeTransport = "spectra-h2",
                    effectiveAppQuicMode = "native_datagrams",
                    effectiveAppQuicReason = r,
                    nativeDatagramsActive = true
                ),
                isConnected = true
            )
            assertFalse("Raw snake_case leaked in activeNowRow: ${report.activeNowRow}", report.activeNowRow.contains("_"))
            assertFalse("Raw snake_case leaked in whySummary for $r: ${report.whyThisConnectionSummary}", report.whyThisConnectionSummary.contains("_"))
        }

        // Confirmed split upload & download legs in JSON telemetry must NOT trigger "Waiting for the second connection."
        val splitCfg = cfg.copy(
            domainMode = "split",
            uploadDomain = "https://ul.example.com",
            downloadDomain = "https://dl.example.com"
        )
        val parsed = parseHorizonTelemetryJson(
            """{"active_transport":"spectra-h2","active_carriers":1,"split_upload_confirmed":true,"split_download_confirmed":true,"path_ready":true}""",
            running = true
        )
        assertTrue(parsed.splitUploadConfirmed)
        assertTrue(parsed.splitDownloadConfirmed)
        val splitReport = resolveCompatibility(splitCfg, parsed, isConnected = true)
        assertFalse(splitReport.notices.any { it.title == "Waiting for the second connection." })
    }

    @Test
    fun transportPolicyCapabilityMatrixAndStrictH3Preservation() {
        val cfCfg = baseConfig().copy(
            transport = "spectra",
            primaryUrl = "https://edge.example.com/ws/sync",
            outerPolicy = "",
            alpnMode = "auto"
        )
        // Spectra on HTTPS edge exposes exact 4 choices, omits HTTP/1.1, enables HTTP/3 only.
        val spectraCap = resolveTransportPolicyCapability(cfCfg)
        assertFalse(spectraCap.isFixedTransport)
        assertEquals(
            listOf(
                ConnectionPreferenceKind.ADAPTIVE,
                ConnectionPreferenceKind.REQUIRE_H2,
                ConnectionPreferenceKind.PREFER_H3,
                ConnectionPreferenceKind.REQUIRE_H3
            ),
            spectraCap.options.map { it.kind }
        )
        assertTrue(spectraCap.options.first { it.kind == ConnectionPreferenceKind.REQUIRE_H3 }.enabled)

        // Legacy alpn_mode=h3 preserves prefer_h3; explicit outer_policy takes precedence!
        val legacyH3Cap = resolveTransportPolicyCapability(cfCfg.copy(outerPolicy = "", alpnMode = "h3"))
        assertEquals(ConnectionPreferenceKind.PREFER_H3, legacyH3Cap.effectiveKind)
        val explicitStrictCap = resolveTransportPolicyCapability(cfCfg.copy(outerPolicy = "require_h3", alpnMode = "h2"))
        assertEquals(ConnectionPreferenceKind.REQUIRE_H3, explicitStrictCap.effectiveKind)

        // Inherited HTTP/1.1 on Spectra is flagged for correction without silent mutation.
        val inheritedH1 = cfCfg.copy(outerPolicy = "", alpnMode = "http/1.1")
        val inheritedCap = resolveTransportPolicyCapability(inheritedH1)
        assertEquals(ConnectionPreferenceKind.HTTP1, inheritedCap.effectiveKind)
        assertTrue(!inheritedCap.incompatibleNotice.isNullOrBlank())
        assertEquals(ConnectionPreferenceKind.ADAPTIVE, inheritedCap.suggestedFixKind)
        assertEquals("http/1.1", inheritedH1.alpnMode)

        // TCP-only PaaS (Railway) disables HTTP/3 only with a permanent reason.
        val railwayCfg = cfCfg.copy(primaryUrl = "https://my-app.up.railway.app/ws/sync")
        val railwayCap = resolveTransportPolicyCapability(railwayCfg)
        val railwayStrict = railwayCap.options.first { it.kind == ConnectionPreferenceKind.REQUIRE_H3 }
        assertFalse(railwayStrict.enabled)
        assertTrue(!railwayStrict.disabledReason.isNullOrBlank())

        // Split leg on TCP-only PaaS also disables strict HTTP/3.
        val splitPaaSCfg = cfCfg.copy(
            domainMode = "split",
            uploadDomain = "https://ul.example.com/ws/sync",
            downloadDomain = "https://dl.up.railway.app/ws/sync"
        )
        val splitPaaSCap = resolveTransportPolicyCapability(splitPaaSCfg)
        assertFalse(splitPaaSCap.options.first { it.kind == ConnectionPreferenceKind.REQUIRE_H3 }.enabled)

        // Fixed transports (Helix, WS) hide meaningless override rows.
        val helixCap = resolveTransportPolicyCapability(cfCfg.copy(transport = "helix"))
        assertTrue(helixCap.isFixedTransport)
        assertTrue(helixCap.options.isEmpty())
        val wsCap = resolveTransportPolicyCapability(cfCfg.copy(transport = "ws"))
        assertTrue(wsCap.isFixedTransport)
        assertTrue(wsCap.options.isEmpty())

        // Vortex keeps HTTP/1.1 selectable; Strata & PHANTOM disable strict HTTP/3.
        val vortexCap = resolveTransportPolicyCapability(cfCfg.copy(transport = "vortex"))
        assertTrue(vortexCap.options.any { it.kind == ConnectionPreferenceKind.HTTP1 && it.enabled })
        val strataCap = resolveTransportPolicyCapability(cfCfg.copy(transport = "strata"))
        assertFalse(strataCap.options.first { it.kind == ConnectionPreferenceKind.REQUIRE_H3 }.enabled)
        val phantomCap = resolveTransportPolicyCapability(cfCfg.copy(transport = "phantom"))
        assertFalse(phantomCap.options.first { it.kind == ConnectionPreferenceKind.REQUIRE_H3 }.enabled)

        // Strict require_h3 survives toCoreJson(), toSyncPatchJson(), and server sync from older Build 69 servers omitting outer_policy!
        val strictCfg = applyConnectionPreference(cfCfg, ConnectionPreferenceKind.REQUIRE_H3)
        assertEquals("require_h3", strictCfg.outerPolicy)
        assertEquals("h3", strictCfg.alpnMode)
        assertTrue(strictCfg.toCoreJson().contains("\"outer_policy\":\"require_h3\""))
        assertTrue(strictCfg.toSyncPatchJson().contains("\"outer_policy\":\"require_h3\""))
        val (mergedFromOlderServer, _) = strictCfg.mergeFromServerSync(
            """{"transport":"spectra","alpn_mode":"h3","updated_at":999999999}""",
            force = true
        )
        assertEquals("require_h3", mergedFromOlderServer.outerPolicy)
        assertEquals("h3", mergedFromOlderServer.alpnMode)
    }

    @Test
    fun liveTransportSnapshotCoversAllSevenEvidenceWordingRowsAndClearsOnRoam() {
        val cfg = baseConfig().copy(
            transport = "spectra",
            primaryUrl = "https://edge.example.com/ws/sync",
            outerPolicy = "adaptive",
            alpnMode = "auto"
        )
        val nowMs = 1_750_000_120_000L

        // 1. H3 carrying traffic
        val snapH3 = resolveLiveTransportSnapshot(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(
                running = true, pathReady = true, activeTransport = "spectra-h3",
                dataTransport = "h3", activeH3Streams = 3, statsAtMs = nowMs
            ),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("Spectra · HTTP/3 (QUIC)", snapH3.primaryWording)
        assertEquals("Auto · HTTP/2 fallback allowed", snapH3.policySecondaryLine)

        // 2. H2 carrying traffic
        val snapH2 = resolveLiveTransportSnapshot(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(
                running = true, pathReady = true, activeTransport = "spectra-h2",
                dataTransport = "h2", activeH2Streams = 2, statsAtMs = nowMs
            ),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("Spectra · HTTP/2", snapH2.primaryWording)

        // 3. Both simultaneously carrying traffic
        val snapBoth = resolveLiveTransportSnapshot(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(
                running = true, pathReady = true, activeTransport = "spectra-h3",
                dataTransport = "h3+h2", activeH3Streams = 1, activeH2Streams = 2, statsAtMs = nowMs
            ),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("Spectra · HTTP/3 + HTTP/2", snapBoth.primaryWording)

        // 4. Confirmed H3 failure and fallback (NEVER claims "QUIC blocked"!)
        val snapFail = resolveLiveTransportSnapshot(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(
                running = true, pathReady = true, activeTransport = "spectra-h2",
                dataTransport = "h2", activeH2Streams = 1, h3FallbackReason = "h3_dial_failed", statsAtMs = nowMs
            ),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("Spectra · HTTP/2 · QUIC attempt failed", snapFail.primaryWording)
        assertFalse(snapFail.primaryWording.contains("blocked", ignoreCase = true))
        assertFalse((snapFail.fallbackExplanation ?: "").contains("blocked", ignoreCase = true))

        // 5. Connected, no current streams
        val snapIdle = resolveLiveTransportSnapshot(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(
                running = true, pathReady = true, activeTransport = "spectra-h3",
                dataTransport = "idle", statsAtMs = nowMs
            ),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("Connected · Idle", snapIdle.primaryWording)

        // 6. Only prior sample known
        val snapPrior = resolveLiveTransportSnapshot(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(
                running = true, pathReady = true, activeTransport = "spectra-h3",
                dataTransport = "idle", lastDataTransport = "h3", lastDataAtMs = nowMs - 120_000L, statsAtMs = nowMs
            ),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("Last used HTTP/3 · 2 min ago", snapPrior.primaryWording)

        // 7. Missing evidence
        val snapMissing = resolveLiveTransportSnapshot(
            cfg = cfg,
            telemetry = HorizonTelemetrySample(running = true, pathReady = true, activeTransport = "spectra-h3"),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("Transport unavailable", snapMissing.primaryWording)

        // Obsolete evidence cleared when pathReady=false (roaming) or disconnected
        val parsedRoam = parseHorizonTelemetryJson(
            """{"active_transport":"spectra-h3","data_transport":"h3","last_data_transport":"h3","h3_fallback_reason":"h3_dial_failed","path_ready":false,"roam_state":"reconnecting"}""",
            running = true
        )
        assertEquals("", parsedRoam.dataTransport)
        assertEquals("", parsedRoam.lastDataTransport)
        assertEquals("", parsedRoam.h3FallbackReason)

        // Independent split upload / download legs
        val splitSnap = resolveLiveTransportSnapshot(
            cfg = cfg.copy(domainMode = "split", uploadDomain = "https://ul.example.com", downloadDomain = "https://dl.example.com"),
            telemetry = HorizonTelemetrySample(
                running = true, pathReady = true, activeTransport = "spectra-h3",
                dataTransport = "h3", splitUploadConfirmed = true, splitDownloadConfirmed = true,
                splitUploadTransport = "h3", splitDownloadTransport = "h2", statsAtMs = nowMs
            ),
            isConnected = true,
            nowWallMs = nowMs
        )
        assertEquals("HTTP/3 (QUIC) · confirmed", splitSnap.splitUploadStatus)
        assertEquals("HTTP/2 · confirmed", splitSnap.splitDownloadStatus)
    }

    @Test
    fun timelineDeduplicationHistoryGapsAndSettingsSearchAliasesWork() {
        var events = emptyList<SessionTimelineEvent>()
        events = appendSessionTimelineEvent(events, TimelineEventKind.CONNECTED, "Connected", "SG · HTTP/3", timestampMs = 1000L)
        // Duplicate retry must be deduplicated
        events = appendSessionTimelineEvent(events, TimelineEventKind.CONNECTED, "Connected", "SG · HTTP/3", timestampMs = 2000L)
        assertEquals(1, events.size)
        events = appendSessionTimelineEvent(events, TimelineEventKind.FALLBACK, "Fallback to HTTP/2", "QUIC attempt failed", timestampMs = 3000L)
        assertEquals(2, events.size)
        assertEquals(TimelineEventKind.FALLBACK, events.first().kind)

        // Bounded history keeps maxPoints and preserves null gaps separate from measured 0f
        var hist = emptyList<ThroughputHistoryPoint>()
        hist = appendBoundedThroughputHistory(hist, ThroughputHistoryPoint(1000L, 0f, 0f), maxPoints = 3)
        hist = appendBoundedThroughputHistory(hist, ThroughputHistoryPoint(2000L, null, null), maxPoints = 3)
        hist = appendBoundedThroughputHistory(hist, ThroughputHistoryPoint(3000L, 12.5f, 1.2f), maxPoints = 3)
        hist = appendBoundedThroughputHistory(hist, ThroughputHistoryPoint(4000L, 14.0f, 1.5f), maxPoints = 3)
        assertEquals(3, hist.size)
        assertEquals(null, hist[0].downMbps)
        assertEquals(12.5f, hist[1].downMbps)

        // Settings search aliases
        assertTrue(HorizonSettingsDestination.PROTOCOL in filterSettingsDestinations("ALPN"))
        assertTrue(HorizonSettingsDestination.PROTOCOL in filterSettingsDestinations("QUIC"))
        assertTrue(HorizonSettingsDestination.PROTOCOL in filterSettingsDestinations("http/3"))
        assertTrue(HorizonSettingsDestination.APPS_ROUTING in filterSettingsDestinations("split"))
        assertTrue(HorizonSettingsDestination.DNS_ADBLOCK in filterSettingsDestinations("adblock"))
        assertTrue(HorizonSettingsDestination.ENCRYPTION in filterSettingsDestinations("SNI"))
        assertTrue(HorizonSettingsDestination.ACCESS_KEYS in filterSettingsDestinations("PSK"))
        assertTrue(HorizonSettingsDestination.APPEARANCE in filterSettingsDestinations("motion"))
        // Distinguish Tunnel HTTP/3 from App QUIC & verify auto-connect search
        assertEquals(listOf(HorizonSettingsDestination.PROTOCOL), filterSettingsDestinations("tunnel http/3"))
        assertEquals(listOf(HorizonSettingsDestination.DNS_ADBLOCK), filterSettingsDestinations("app quic"))
        assertTrue(HorizonSettingsDestination.DNS_ADBLOCK in filterSettingsDestinations("auto-connect"))
    }

    @Test
    fun quietLakePresentationHelpersPreserveIdentityScopeAndSaveVerbs() {
        // Scope exception banner appears only when routing is restricted
        assertNull(resolveScopeExceptionNotice("exclude", ""))
        assertEquals("1 app bypasses Aether", resolveScopeExceptionNotice("exclude", "com.bank.app"))
        assertEquals("3 apps bypass Aether", resolveScopeExceptionNotice("exclude", "a,b,c"))
        assertEquals("Only 4 apps use Aether", resolveScopeExceptionNotice("include", "a,b,c,d"))
        assertEquals("No apps selected to use Aether", resolveScopeExceptionNotice("include", ""))

        // Duplicate route aliases get safe disambiguator without leaking secrets
        val dupA = ServerNode(id = "sg_1", name = "Singapore", url = "https://sg1.example.com/ws/sync")
        val dupB = ServerNode(id = "sg_2", name = "Singapore", url = "https://sg2.example.com:8443/ws/sync")
        val unique = ServerNode(id = "tyo_1", name = "Tokyo", url = "https://tyo.example.com/ws/sync")
        val nodes = listOf(dupA, dupB, unique)
        assertEquals("sg1.example.com", resolveRouteDisambiguator(dupA, nodes))
        assertEquals("sg2.example.com:8443", resolveRouteDisambiguator(dupB, nodes))
        assertNull(resolveRouteDisambiguator(unique, nodes))

        // Deterministic thumbnail palette derived from stable identity
        val pal1 = resolveRouteThumbnailPalette("sg_1")
        val pal2 = resolveRouteThumbnailPalette("sg_1")
        assertEquals(pal1, pal2)

        // Complete engine catalog includes every supported engine
        val engineKeys = resolveProtocolEngineCatalog().map { it.key }.toSet()
        assertTrue(setOf("spectra", "quanta", "strata", "auto", "phantom", "vortex", "helix", "ws", "h3").all { it in engineKeys })

        // Dynamic save bar verbs
        assertEquals("Save", resolveSaveBarActionLabel(isConnected = false, requiresReconnect = true))
        assertEquals("Apply now", resolveSaveBarActionLabel(isConnected = true, requiresReconnect = false))
        assertEquals("Save and reconnect", resolveSaveBarActionLabel(isConnected = true, requiresReconnect = true))

        // Dusk / Daylight / AMOLED tokens
        val dusk = buildHorizonColors(isDark = true, amoledBlack = false)
        assertEquals(androidx.compose.ui.graphics.Color(0xFF10131E), dusk.background)
        val amoled = buildHorizonColors(isDark = true, amoledBlack = true)
        assertEquals(androidx.compose.ui.graphics.Color(0xFF000000), amoled.background)
        val day = buildHorizonColors(isDark = false)
        assertEquals(androidx.compose.ui.graphics.Color(0xFFFAF8F4), day.background)
    }
}
