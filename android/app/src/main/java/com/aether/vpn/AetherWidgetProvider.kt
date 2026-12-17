package com.aether.vpn

import aethermobile.Aethermobile
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.VpnService
import android.widget.RemoteViews
import java.util.concurrent.Executors

class AetherWidgetProvider : AppWidgetProvider() {

    companion object {
        const val ACTION_WIDGET_TOGGLE = "com.aether.vpn.WIDGET_TOGGLE"
        private val widgetExecutor = Executors.newSingleThreadExecutor()

        fun updateAllWidgets(
            context: Context,
            running: Boolean? = null,
            connecting: Boolean = AetherVpnService.isConnecting,
            speedLine: String? = null
        ) {
            val appCtx = context.applicationContext
            widgetExecutor.execute {
                updateAllWidgetsSync(appCtx, running, connecting, speedLine)
            }
        }

        private fun updateAllWidgetsSync(
            context: Context,
            running: Boolean?,
            connecting: Boolean,
            speedLine: String?
        ) {
            try {
                val mgr = AppWidgetManager.getInstance(context)
                val ids = mgr.getAppWidgetIds(ComponentName(context, AetherWidgetProvider::class.java))
                if (ids.isEmpty()) return
                val isRun = running ?: try {
                    Aethermobile.isRunning()
                } catch (_: Throwable) {
                    false
                }
                val cfg = ConfigStore.load(context)
                val activeUrl = cfg.primaryUrl.trim().ifBlank { cfg.fallbackUrl.trim() }
                val matchedNode = cfg.savedNodes.firstOrNull {
                    it.url.trim().equals(activeUrl, ignoreCase = true)
                }
                val endpoint = matchedNode?.name?.takeIf { it.isNotBlank() } ?: try {
                    java.net.URI(activeUrl).host?.takeIf { it.isNotBlank() } ?: "No endpoint"
                } catch (_: Exception) {
                    activeUrl.ifBlank { "No endpoint" }
                }

                val openIntent = Intent(context, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
                val openPi = PendingIntent.getActivity(
                    context,
                    102,
                    openIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                val needsSetup = cfg.psk.isBlank() || (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank())
                val needsVpnPerm = try {
                    VpnService.prepare(context) != null
                } catch (_: Throwable) {
                    false
                }
                val togglePi = if (!isRun && !connecting && (needsSetup || needsVpnPerm)) {
                    openPi
                } else {
                    val toggleIntent = Intent(context, ToggleReceiver::class.java).apply {
                        action = ACTION_WIDGET_TOGGLE
                    }
                    PendingIntent.getBroadcast(
                        context,
                        101,
                        toggleIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                    )
                }

                val svc = AetherServiceStateStore.snapshot
                val effectiveSvc = svc.copy(
                    connecting = connecting || svc.connecting,
                    liveRateLine = speedLine ?: svc.liveRateLine
                )
                val display = resolveDisplayState(
                    cfg = cfg,
                    service = effectiveSvc,
                    telemetry = HorizonTelemetrySample(
                        running = isRun,
                        activeTransport = effectiveSvc.activeTransport,
                        roamConfirmedGeneration = effectiveSvc.confirmedRoamGen,
                        roamState = when {
                            effectiveSvc.roamFailed -> "failed"
                            effectiveSvc.reconnecting -> "reconnecting"
                            isRun && effectiveSvc.tunnelReady -> "connected"
                            else -> ""
                        },
                        pathReady = isRun && effectiveSvc.tunnelReady && !effectiveSvc.reconnecting
                    ),
                    nowElapsedMs = android.os.SystemClock.elapsedRealtime()
                )
                val statusText = display.widgetStatus
                val statusColor = when (display.phase) {
                    ConnectionPhase.CONNECTED -> Color.parseColor("#8AF0D2")
                    ConnectionPhase.CONNECTING,
                    ConnectionPhase.RECONNECTING,
                    ConnectionPhase.OFFLINE,
                    ConnectionPhase.DISCONNECTING -> Color.parseColor("#FFCF84")
                    ConnectionPhase.FAILED -> Color.parseColor("#FFAB99")
                    else -> Color.parseColor("#A1C6FF")
                }
                val btnText = display.widgetAction
                val btnTextColor = when (display.phase) {
                    ConnectionPhase.CONNECTED -> Color.parseColor("#FFAB99")
                    ConnectionPhase.CONNECTING,
                    ConnectionPhase.RECONNECTING,
                    ConnectionPhase.OFFLINE,
                    ConnectionPhase.DISCONNECTING -> Color.parseColor("#FFCF84")
                    else -> Color.parseColor("#8AF0D2")
                }
                val resolvedSpeedLine = speedLine ?: when (display.phase) {
                    ConnectionPhase.CONNECTED -> svc.liveRateLine.ifBlank { display.routeSubtitle }
                    else -> display.subtitle
                }

                for (id in ids) {
                    val views = RemoteViews(context.packageName, R.layout.widget_aether)
                    views.setTextViewText(R.id.widget_status, statusText)
                    views.setTextColor(R.id.widget_status, statusColor)
                    views.setTextViewText(R.id.widget_endpoint, endpoint)
                    views.setTextViewText(R.id.widget_speed, resolvedSpeedLine)
                    views.setTextViewText(R.id.widget_toggle_btn, btnText)
                    views.setTextColor(R.id.widget_toggle_btn, btnTextColor)
                    views.setOnClickPendingIntent(R.id.widget_root, openPi)
                    views.setOnClickPendingIntent(R.id.widget_toggle_btn, togglePi)
                    mgr.updateAppWidget(id, views)
                }
            } catch (_: Throwable) {
            }
        }
    }

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        val pending = goAsync()
        val appCtx = context.applicationContext
        widgetExecutor.execute {
            try {
                updateAllWidgetsSync(appCtx, null, AetherVpnService.isConnecting, null)
            } finally {
                pending.finish()
            }
        }
    }

    /**
     * Non-exported receiver (android:exported="false") so external apps cannot spoof WIDGET_TOGGLE
     * to disconnect or start the user's VPN tunnel.
     */
    class ToggleReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != ACTION_WIDGET_TOGGLE) return
            val pending = goAsync()
            val appCtx = context.applicationContext
            widgetExecutor.execute {
                try {
                    val running = try {
                        Aethermobile.isRunning()
                    } catch (_: Throwable) {
                        false
                    }
                    val activeOrLinking = running || AetherVpnService.isConnecting
                    if (activeOrLinking) {
                        val stop = Intent(appCtx, AetherVpnService::class.java).apply {
                            action = AetherVpnService.ACTION_STOP
                        }
                        val ok = try {
                            appCtx.startService(stop)
                            true
                        } catch (_: Throwable) {
                            false
                        }
                        if (ok) {
                            updateAllWidgetsSync(appCtx, running = false, connecting = false, speedLine = "Disconnecting...")
                        } else {
                            updateAllWidgetsSync(appCtx, running = running, connecting = AetherVpnService.isConnecting, speedLine = null)
                        }
                    } else {
                        val cfg = ConfigStore.load(appCtx)
                        val needsSetup = cfg.psk.isBlank() || (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank())
                        if (needsSetup || VpnService.prepare(appCtx) != null) {
                            updateAllWidgetsSync(appCtx, running = false, connecting = false, speedLine = "Open app to authorize VPN")
                            return@execute
                        }
                        val start = Intent(appCtx, AetherVpnService::class.java).apply {
                            action = AetherVpnService.ACTION_START
                        }
                        val ok = try {
                            appCtx.startForegroundService(start)
                            true
                        } catch (_: Throwable) {
                            false
                        }
                        if (ok) {
                            val label = if (cfg.pqEnabled) "Establishing PQ tunnel..." else "Establishing tunnel..."
                            updateAllWidgetsSync(appCtx, running = false, connecting = true, speedLine = label)
                        } else {
                            updateAllWidgetsSync(appCtx, running = false, connecting = false, speedLine = "Open app to start")
                        }
                    }
                } finally {
                    pending.finish()
                }
            }
        }
    }
}
