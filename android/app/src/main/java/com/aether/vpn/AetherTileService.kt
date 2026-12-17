package com.aether.vpn

import aethermobile.Aethermobile
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import java.util.concurrent.Executors

class AetherTileService : TileService() {

    private val tileExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onStartListening() {
        super.onStartListening()
        syncTileStateAsync()
    }

    private fun runOnTileExecutor(block: () -> Unit) {
        if (tileExecutor.isShutdown) return
        try {
            tileExecutor.execute(block)
        } catch (_: Throwable) {
        }
    }

    override fun onClick() {
        super.onClick()
        val performToggle = {
            runOnTileExecutor {
                val running = try {
                    Aethermobile.isRunning()
                } catch (_: Throwable) {
                    false
                }
                val activeOrLinking = running || AetherVpnService.isConnecting
                if (activeOrLinking) {
                    val intent = Intent(this, AetherVpnService::class.java).apply {
                        action = AetherVpnService.ACTION_STOP
                    }
                    val ok = try {
                        startService(intent)
                        true
                    } catch (_: Throwable) {
                        false
                    }
                    if (ok) {
                        updateTileUi(active = false, subtitle = "Disconnected")
                    } else {
                        syncTileStateAsync()
                    }
                } else {
                    val cfg = ConfigStore.load(this)
                    val needsSetup = cfg.psk.isBlank() || (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank())
                    if (needsSetup || VpnService.prepare(this) != null) {
                        val ui = Intent(this, MainActivity::class.java).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                        mainHandler.post {
                            try {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                                    val pi = PendingIntent.getActivity(
                                        this,
                                        0,
                                        ui,
                                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                                    )
                                    startActivityAndCollapse(pi)
                                } else {
                                    @Suppress("DEPRECATION")
                                    startActivityAndCollapse(ui)
                                }
                            } catch (_: Throwable) {
                            }
                        }
                        return@runOnTileExecutor
                    }
                    val intent = Intent(this, AetherVpnService::class.java).apply {
                        action = AetherVpnService.ACTION_START
                    }
                    val ok = try {
                        startForegroundService(intent)
                        true
                    } catch (_: Throwable) {
                        false
                    }
                    if (ok) {
                        updateTileUi(active = true, subtitle = "Connecting...")
                    } else {
                        updateTileUi(active = false, subtitle = "Open app to start")
                    }
                }
            }
        }
        // Require device unlock before disconnecting VPN from the lockscreen Quick Settings shade!
        if (isLocked) {
            unlockAndRun { performToggle() }
        } else {
            performToggle()
        }
    }

    private fun syncTileStateAsync() {
        runOnTileExecutor {
            val running = try {
                Aethermobile.isRunning()
            } catch (_: Throwable) {
                false
            }
            val cfg = ConfigStore.load(this)
            val svc = AetherServiceStateStore.snapshot
            val display = resolveDisplayState(
                cfg = cfg,
                service = svc,
                telemetry = HorizonTelemetrySample(
                    running = running,
                    activeTransport = svc.activeTransport,
                    roamConfirmedGeneration = svc.confirmedRoamGen,
                    roamState = when {
                        svc.roamFailed -> "failed"
                        svc.reconnecting -> "reconnecting"
                        running && svc.tunnelReady -> "connected"
                        else -> ""
                    },
                    pathReady = running && svc.tunnelReady && !svc.reconnecting
                ),
                nowElapsedMs = android.os.SystemClock.elapsedRealtime()
            )
            val active = display.phase in setOf(
                ConnectionPhase.CONNECTED,
                ConnectionPhase.CONNECTING,
                ConnectionPhase.RECONNECTING,
                ConnectionPhase.OFFLINE
            )
            updateTileUi(active = active, subtitle = display.tileSubtitle)
        }
    }

    private fun updateTileUi(active: Boolean, subtitle: String) {
        mainHandler.post {
            try {
                val tile = qsTile ?: return@post
                tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
                tile.label = "AetherVPN"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = subtitle
                }
                tile.updateTile()
            } catch (_: Throwable) {
            }
        }
    }

    override fun onDestroy() {
        mainHandler.removeCallbacksAndMessages(null)
        tileExecutor.shutdownNow()
        super.onDestroy()
    }
}
