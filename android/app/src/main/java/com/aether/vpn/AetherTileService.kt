package com.aether.vpn

import aethermobile.Aethermobile
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import java.util.concurrent.Executors

class AetherTileService : TileService() {

    private val tileExecutor = Executors.newSingleThreadExecutor()

    override fun onStartListening() {
        super.onStartListening()
        syncTileStateAsync()
    }

    override fun onClick() {
        super.onClick()
        tileExecutor.execute {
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
                startService(intent)
                updateTileUi(active = false, subtitle = "Disconnected")
            } else {
                if (VpnService.prepare(this) != null) {
                    val ui = Intent(this, MainActivity::class.java).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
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
                    return@execute
                }
                val intent = Intent(this, AetherVpnService::class.java).apply {
                    action = AetherVpnService.ACTION_START
                }
                startForegroundService(intent)
                updateTileUi(active = true, subtitle = "Connecting...")
            }
        }
    }

    private fun syncTileStateAsync() {
        tileExecutor.execute {
            val running = try {
                Aethermobile.isRunning()
            } catch (_: Throwable) {
                false
            }
            val active = running || AetherVpnService.isConnecting
            val sub = when {
                AetherVpnService.isConnecting -> "Connecting..."
                running -> AetherVpnService.liveTileSubtitle.ifBlank { "Connected" }
                else -> "Tap to connect"
            }
            updateTileUi(active = active, subtitle = sub)
        }
    }

    private fun updateTileUi(active: Boolean, subtitle: String) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "AetherVPN"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitle
        }
        tile.updateTile()
    }

    override fun onDestroy() {
        tileExecutor.shutdownNow()
        super.onDestroy()
    }
}
