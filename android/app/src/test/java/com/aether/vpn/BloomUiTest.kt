package com.aether.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class BloomUiTest {

    private fun sampleConfig(): AetherConfig = AetherConfig(
        psk = "bloom-test-psk-0123456789abcdef",
        primaryUrl = "https://sgp.example.net/ws/sync",
        fallbackUrl = "https://fra.example.net/ws/sync",
        primaryNodeId = "n-sgp",
        fallbackNodeId = "n-fra",
        savedNodes = listOf(
            ServerNode(id = "n-sgp", name = "Singapore 01", url = "https://sgp.example.net/ws/sync"),
            ServerNode(id = "n-fra", name = "Frankfurt Edge", url = "https://fra.example.net/ws/sync"),
            ServerNode(id = "n-custom", name = "Work Tunnel", url = "https://203.0.113.10/ws/sync")
        ),
        transport = "spectra"
    )

    @Test
    fun uiStyleFallbackMigrationAndLocalOnlyExclusion() {
        // Fresh installs and upgraded non-legacy users land on Bloom; explicit legacy users stay on Legacy.
        assertEquals("bloom", resolveLoadedUiStyle(storedUiStyle = null, storedUseLegacyUi = false))
        assertEquals("legacy", resolveLoadedUiStyle(storedUiStyle = null, storedUseLegacyUi = true))
        assertEquals("horizon", resolveLoadedUiStyle(storedUiStyle = "horizon", storedUseLegacyUi = false))
        assertEquals("bloom", resolveLoadedUiStyle(storedUiStyle = "unknown_junk", storedUseLegacyUi = false))
        assertEquals("legacy", resolveLoadedUiStyle(storedUiStyle = "unknown_junk", storedUseLegacyUi = true))

        val base = sampleConfig()
        val bloomCfg = base.withUiStyle("bloom")
        assertEquals("bloom", bloomCfg.resolvedUiStyle())
        assertFalse(bloomCfg.useLegacyUi)

        val horizonCfg = bloomCfg.withUiStyle("horizon")
        assertEquals("horizon", horizonCfg.resolvedUiStyle())
        assertFalse(horizonCfg.useLegacyUi)

        val legacyCfg = horizonCfg.withUiStyle("legacy")
        assertEquals("legacy", legacyCfg.resolvedUiStyle())
        assertTrue(legacyCfg.useLegacyUi)

        // Device-local Bloom appearance settings MUST NOT leak into core JSON, server sync patch,
        // share URI, effective settings comparison, or protocol signature.
        val customized = bloomCfg.copy(
            uiStyle = "horizon",
            themeMode = "dark",
            amoledBlack = true,
            reducedMotion = true,
            bloomSceneryMotion = false,
            bloomScheduleTheme = true
        ).withRouteArtOverride("n-custom", "tokyo")

        assertTrue(base.sameEffectiveSettings(customized))
        assertEquals(base.toCoreJson(), customized.toCoreJson())
        assertEquals(base.toSyncPatchJson(), customized.toSyncPatchJson())
        assertEquals(base.toSharePayloadJson(), customized.toSharePayloadJson())
        assertEquals(base.protocolSignature(), customized.protocolSignature())

        // Core JSON, sync patch, and share payload must never serialize Bloom UI-local keys.
        for (payload in listOf(customized.toCoreJson(), customized.toSyncPatchJson(), customized.toSharePayloadJson())) {
            assertFalse(payload.contains("ui_style"))
            assertFalse(payload.contains("bloom_"))
            assertFalse(payload.contains("route_art_overrides"))
        }

        // Server config sync must preserve device-local Bloom UI preferences untouched.
        val serverJson = """{"updated_at":9999999999999,"dns_preset":"cloudflare_doh","ui_style":"legacy"}"""
        val (merged, _) = customized.mergeFromServerSync(serverJson, force = true)
        assertEquals("horizon", merged.resolvedUiStyle())
        assertFalse(merged.bloomSceneryMotion)
        assertTrue(merged.bloomScheduleTheme)
        assertEquals("tokyo", merged.routeArtOverrideMap()["n-custom"])
    }

    @Test
    fun bloomThemeScheduleAndSystemResolution() {
        // Schedule OFF -> exact System / Light / Dark semantics
        assertFalse(resolveBloomDarkModePure("system", scheduleTheme = false, systemDark = false, hourOfDay24 = 22))
        assertTrue(resolveBloomDarkModePure("system", scheduleTheme = false, systemDark = true, hourOfDay24 = 12))
        assertFalse(resolveBloomDarkModePure("light", scheduleTheme = false, systemDark = true, hourOfDay24 = 23))
        assertTrue(resolveBloomDarkModePure("dark", scheduleTheme = false, systemDark = false, hourOfDay24 = 10))

        // Schedule ON -> Night from 18:00 through 05:59, Day from 06:00 through 17:59
        assertTrue(resolveBloomDarkModePure("light", scheduleTheme = true, systemDark = false, hourOfDay24 = 18))
        assertTrue(resolveBloomDarkModePure("light", scheduleTheme = true, systemDark = false, hourOfDay24 = 23))
        assertTrue(resolveBloomDarkModePure("light", scheduleTheme = true, systemDark = false, hourOfDay24 = 0))
        assertTrue(resolveBloomDarkModePure("light", scheduleTheme = true, systemDark = false, hourOfDay24 = 5))
        assertFalse(resolveBloomDarkModePure("dark", scheduleTheme = true, systemDark = true, hourOfDay24 = 6))
        assertFalse(resolveBloomDarkModePure("dark", scheduleTheme = true, systemDark = true, hourOfDay24 = 12))
        assertFalse(resolveBloomDarkModePure("dark", scheduleTheme = true, systemDark = true, hourOfDay24 = 17))
    }

    @Test
    fun routePreviewCommitGuardsAndCityIllustrationMapping() {
        val cfg = sampleConfig()
        val routes = dedupeBloomSavedRoutes(cfg)
        assertEquals(3, routes.size)
        val activeKey = stableBloomRouteKey(routes[0]) // n-sgp

        // Step forward cycles cleanly without mutating config and returns to null on active route
        var preview = BloomRoutePreviewState()
        preview = stepBloomRoutePreview(preview, routes, activeKey, delta = +1, isBusy = false)
        assertEquals("n-fra", preview.previewRouteId)
        assertTrue(preview.isPreviewing(activeKey))

        preview = stepBloomRoutePreview(preview, routes, activeKey, delta = +1, isBusy = false)
        assertEquals("n-custom", preview.previewRouteId)

        preview = stepBloomRoutePreview(preview, routes, activeKey, delta = +1, isBusy = false)
        assertNull(preview.previewRouteId)
        assertFalse(preview.isPreviewing(activeKey))

        // Step backward wraps cleanly
        preview = stepBloomRoutePreview(preview, routes, activeKey, delta = -1, isBusy = false)
        assertEquals("n-custom", preview.previewRouteId)

        // Busy/connecting session blocks preview stepping and clears any stale preview on reconcile
        val unchangedWhileBusy = stepBloomRoutePreview(preview, routes, activeKey, delta = +1, isBusy = true)
        assertEquals(preview, unchangedWhileBusy)
        val clearedOnBusy = reconcileBloomRoutePreview(preview, routes, activeKey, isBusy = true)
        assertNull(clearedOnBusy.previewRouteId)

        // Deleting a previewed route clears preview cleanly
        val afterDelete = reconcileBloomRoutePreview(
            BloomRoutePreviewState("n-custom"),
            routes.filterNot { it.id == "n-custom" },
            activeKey,
            isBusy = false
        )
        assertNull(afterDelete.previewRouteId)

        // Single-route config never enters preview mode
        val singleRoute = listOf(routes.first())
        val singleStep = stepBloomRoutePreview(BloomRoutePreviewState(), singleRoute, activeKey, delta = +1, isBusy = false)
        assertNull(singleStep.previewRouteId)

        // City art mapping: explicit override wins, verified city words match, unknown/IP never guesses
        assertEquals(BloomCityArt.SINGAPORE, resolveBloomCityArtForNode(routes[0]))
        assertEquals(BloomCityArt.FRANKFURT, resolveBloomCityArtForNode(routes[1]))
        assertEquals(BloomCityArt.NEUTRAL, resolveBloomCityArtForNode(routes[2])) // IP / "Work Tunnel" -> NEUTRAL
        assertEquals(
            BloomCityArt.AMSTERDAM,
            resolveBloomCityArtForNode(routes[2], overrides = mapOf("n-custom" to "amsterdam"))
        )
        // Explicit neutral override suppresses keyword matching
        assertEquals(
            BloomCityArt.NEUTRAL,
            resolveBloomCityArtForNode(routes[0], overrides = mapOf("n-sgp" to "neutral"))
        )
    }

    @Test
    fun throughputTrackerHandlesMissingGapsRollbackAndActivityWindows() {
        var tracker = BloomThroughputTrackerState()
        val t0 = 1_700_000_000_000L

        // Empty history -> insufficientHistory = true
        val emptyWin = sliceBloomActivityWindow(tracker.history, BloomActivityRange.ONE_MIN, isDownload = true)
        assertTrue(emptyWin.insufficientHistory)
        assertEquals(0, emptyWin.validSampleCount)
        assertFalse(emptyWin.hasGaps)

        // Two valid samples in session gen 1
        tracker = updateBloomThroughputTracker(
            prev = tracker,
            sample = HorizonTelemetrySample(
                running = true,
                pathReady = true,
                sessionGeneration = 1L,
                txBytes = 1000L,
                rxBytes = 5000L,
                downMbps = 42.5,
                upMbps = 11.2
            ),
            nowWallMs = t0,
            maxPoints = 900
        )
        tracker = updateBloomThroughputTracker(
            prev = tracker,
            sample = HorizonTelemetrySample(
                running = true,
                pathReady = true,
                sessionGeneration = 1L,
                txBytes = 2000L,
                rxBytes = 15000L,
                downMbps = 55.0,
                upMbps = 14.0
            ),
            nowWallMs = t0 + 1000L,
            maxPoints = 900
        )

        // Path drop inserts an explicit null gap (never fabricated zero)
        tracker = updateBloomThroughputTracker(
            prev = tracker,
            sample = HorizonTelemetrySample(
                running = true,
                pathReady = false,
                sessionGeneration = 1L,
                txBytes = 2000L,
                rxBytes = 15000L
            ),
            nowWallMs = t0 + 2000L,
            maxPoints = 900
        )
        assertEquals(3, tracker.history.size)
        assertNull(tracker.history.last().downMbps)
        assertNull(tracker.history.last().upMbps)

        val winWithGap = sliceBloomActivityWindow(tracker.history, BloomActivityRange.ONE_MIN, isDownload = true)
        assertFalse(winWithGap.insufficientHistory)
        assertEquals(2, winWithGap.validSampleCount)
        assertTrue(winWithGap.hasGaps)
        assertEquals(2L, winWithGap.spanSeconds)

        // Session generation change resets history cleanly
        tracker = updateBloomThroughputTracker(
            prev = tracker,
            sample = HorizonTelemetrySample(
                running = true,
                pathReady = true,
                sessionGeneration = 2L,
                txBytes = 3000L,
                rxBytes = 20000L,
                downMbps = 18.0,
                upMbps = 3.5
            ),
            nowWallMs = t0 + 3000L,
            maxPoints = 900
        )
        assertEquals(1, tracker.history.size)
        assertEquals(18.0f, tracker.history.first().downMbps ?: -1f, 0.001f)

        // Counter rollback within same generation also resets stale history cleanly
        tracker = updateBloomThroughputTracker(
            prev = tracker,
            sample = HorizonTelemetrySample(
                running = true,
                pathReady = true,
                sessionGeneration = 2L,
                txBytes = 100L,
                rxBytes = 400L,
                downMbps = 9.0,
                upMbps = 1.5
            ),
            nowWallMs = t0 + 4000L,
            maxPoints = 900
        )
        assertEquals(1, tracker.history.size)
        assertEquals(9.0f, tracker.history.first().downMbps ?: -1f, 0.001f)

        // Disconnect clears everything
        tracker = updateBloomThroughputTracker(
            prev = tracker,
            sample = HorizonTelemetrySample(running = false),
            nowWallMs = t0 + 5000L,
            isConnecting = false,
            maxPoints = 900
        )
        assertTrue(tracker.history.isEmpty())
    }

    @Test
    fun connectionInspectorParsesActualAndSplitTransports() {
        val raw = """
            [
              {"id":1,"host":"cdn.example.com","port":443,"transport":"pending","control_transport":"spectra-h2","upload_transport":"","download_transport":"","status":"OPEN","tx_bytes":0,"rx_bytes":0},
              {"id":2,"host":"dl.example.com","port":443,"transport":"spectra-h2","control_transport":"spectra-h2","upload_transport":"spectra-h2","download_transport":"spectra-h2","status":"OPEN","tx_bytes":512,"rx_bytes":8388608},
              {"id":3,"host":"split.example.com","port":443,"transport":"spectra-h3","control_transport":"spectra-h2","upload_transport":"spectra-h3","download_transport":"spectra-h2","status":"OPEN","tx_bytes":4096,"rx_bytes":65536}
            ]
        """.trimIndent()
        val parsed = parseConnectionsJson(raw)
        assertEquals(3, parsed.size)
        assertEquals("PENDING", formatConnInspectTransport(parsed[0]))
        assertEquals("SPECTRA-H2", formatConnInspectTransport(parsed[1]))
        assertEquals("↑SPECTRA-H3 · ↓SPECTRA-H2", formatConnInspectTransport(parsed[2]))
        assertTrue(parseConnectionsJson("").isEmpty())
    }

    @Test
    fun deepSettingsSearchFindsNestedControlsAndExpandsCorrectSections() {
        val shadowHits = searchBloomSettings("shadow")
        assertTrue(shadowHits.any { it.destination == HorizonSettingsDestination.PROTOCOL && it.expandAdvanced })

        val cwndHits = searchBloomSettings("cwnd")
        assertTrue(cwndHits.any { it.destination == HorizonSettingsDestination.PROTOCOL && it.expandAdvanced })

        val quicHits = searchBloomSettings("quic")
        assertTrue(quicHits.any { it.destination == HorizonSettingsDestination.DNS_ADBLOCK })

        val allowHits = searchBloomSettings("allowlist")
        assertTrue(allowHits.any { it.destination == HorizonSettingsDestination.DNS_ADBLOCK && it.expandAdvanced })

        val sniHits = searchBloomSettings("host header")
        assertTrue(sniHits.any { it.destination == HorizonSettingsDestination.ENCRYPTION && it.expandAdvanced })

        for (styleTerm in listOf("bloom", "horizon", "legacy", "scenery")) {
            val hits = searchBloomSettings(styleTerm)
            assertTrue("Expected Appearance hit for $styleTerm", hits.any { it.destination == HorizonSettingsDestination.APPEARANCE })
        }

        assertTrue(searchBloomSettings("zzz-nonexistent-setting").isEmpty())
    }

    @Test
    fun svgPathParserAndAllTwelveBloomMotionJsonEntriesParseCleanly() {
        // Horizontal shine path: M46 474h22
        val shineCmds = parseBloomSvgPathCommands("M46 474h22")
        assertEquals(2, shineCmds.size)
        assertEquals(BloomPathCmd.MoveTo(46f, 474f), shineCmds[0])
        assertEquals(BloomPathCmd.LineTo(68f, 474f), shineCmds[1])

        // Relative quadratic bird gull path: M274 176q5-5 10 0q5-5 10 0
        val gullCmds = parseBloomSvgPathCommands("M274 176q5-5 10 0q5-5 10 0")
        assertEquals(3, gullCmds.size)
        assertEquals(BloomPathCmd.MoveTo(274f, 176f), gullCmds[0])
        assertEquals(BloomPathCmd.QuadTo(279f, 171f, 284f, 176f), gullCmds[1])
        assertEquals(BloomPathCmd.QuadTo(289f, 171f, 294f, 176f), gullCmds[2])

        // Load actual bundled res/raw/bloom_motion.json and verify all 12 city x day/night keys parse cleanly.
        val candidates = listOf(
            File("src/main/res/raw/bloom_motion.json"),
            File("app/src/main/res/raw/bloom_motion.json"),
            File("android/app/src/main/res/raw/bloom_motion.json")
        )
        val motionFile = candidates.firstOrNull { it.isFile }
        assertNotNull("Expected bloom_motion.json in res/raw", motionFile)
        val rawJson = motionFile!!.readText()

        val cities = listOf(
            BloomCityArt.SINGAPORE,
            BloomCityArt.TOKYO,
            BloomCityArt.FRANKFURT,
            BloomCityArt.AMSTERDAM,
            BloomCityArt.NEW_YORK,
            BloomCityArt.LONDON
        )
        for (city in cities) {
            for (isNight in listOf(false, true)) {
                val key = city.motionKey(isNight)!!
                val parsed = parseBloomSceneMotionForKey(rawJson, key)
                assertNotNull("Missing or invalid bloom_motion.json entry for $key", parsed)
                assertTrue("Expected clouds for $key", parsed!!.clouds.isNotEmpty())
                if (!isNight) {
                    assertTrue("Expected water shine or birds for day scene $key", parsed.shine.isNotEmpty() || parsed.gulls.isNotEmpty())
                }
            }
        }
        assertNull(BloomCityArt.NEUTRAL.motionKey(false))
        assertNull(BloomCityArt.NEUTRAL.motionKey(true))
    }
}
