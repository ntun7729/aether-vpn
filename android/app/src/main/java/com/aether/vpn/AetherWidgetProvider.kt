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
import android.os.Build
import android.widget.RemoteViews

class AetherWidgetProvider : AppWidgetProvider() {

    companion object {
        const val ACTION_WIDGET_TOGGLE = "com.aether.vpn.WIDGET_TOGGLE"

        fun updateAllWidgets(
            context: Context,
            running: Boolean? = null,
            connecting: Boolean = AetherVpnService.isConnecting,
            speedLine: String? = null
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
                val matchedNode = cfg.savedNodes.firstOrNull {
                    it.url.trim().equals(cfg.primaryUrl.trim(), ignoreCase = true)
                }
                val endpoint = matchedNode?.name?.takeIf { it.isNotBlank() } ?: try {
                    java.net.URI(cfg.primaryUrl.trim()).host?.takeIf { it.isNotBlank() } ?: "No endpoint"
                } catch (_: Exception) {
                    cfg.primaryUrl.trim().ifBlank { "No endpoint" }
                }

                for (id in ids) {
                    val views = RemoteViews(context.packageName, R.layout.widget_aether)
                    val (statusText, statusColor, btnText) = when {
                        connecting -> Triple("LINKING...", Color.parseColor("#FBBF24"), "CANCEL")
                        isRun -> Triple("ENCRYPTED", Color.parseColor("#34D399"), "STOP")
                        else -> Triple("DISCONNECTED", Color.parseColor("#A1A1AA"), "CONNECT")
                    }
                    views.setTextViewText(R.id.widget_status, statusText)
                    views.setTextColor(R.id.widget_status, statusColor)
                    views.setTextViewText(R.id.widget_endpoint, endpoint)
                    views.setTextViewText(
                        R.id.widget_speed,
                        speedLine ?: if (isRun) AetherVpnService.liveTileSubtitle.ifBlank { "Multi-Path Active" } else "Tap to secure traffic"
                    )
                    views.setTextViewText(R.id.widget_toggle_btn, btnText)

                    val openIntent = Intent(context, MainActivity::class.java).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    }
                    val openPi = PendingIntent.getActivity(
                        context,
                        102,
                        openIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                    )
                    views.setOnClickPendingIntent(R.id.widget_root, openPi)

                    val needsSetup = cfg.psk.isBlank() || (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank())
                    val needsVpnPerm = try {
                        VpnService.prepare(context) != null
                    } catch (_: Throwable) {
                        false
                    }
                    // On Android 14-16 BAL blocks startActivity() from BroadcastReceivers: bind directly to Activity PI when setup/permission is needed!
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
                    views.setOnClickPendingIntent(R.id.widget_toggle_btn, togglePi)

                    mgr.updateAppWidget(id, views)
                }
            } catch (_: Throwable) {
            }
        }
    }

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        updateAllWidgets(context)
    }

    /**
     * Non-exported receiver (android:exported="false") so external apps cannot spoof WIDGET_TOGGLE
     * to disconnect or start the user's VPN tunnel.
     */
    class ToggleReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != ACTION_WIDGET_TOGGLE) return
            val running = try {
                Aethermobile.isRunning()
            } catch (_: Throwable) {
                false
            }
            val activeOrLinking = running || AetherVpnService.isConnecting
            if (activeOrLinking) {
                val stop = Intent(context, AetherVpnService::class.java).apply {
                    action = AetherVpnService.ACTION_STOP
                }
                try {
                    context.startService(stop)
                } catch (_: Throwable) {
                }
                updateAllWidgets(context, running = false, connecting = false, speedLine = "Disconnecting...")
            } else {
                val cfg = ConfigStore.load(context)
                val needsSetup = cfg.psk.isBlank() || (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank())
                if (needsSetup || VpnService.prepare(context) != null) {
                    // Refresh widget PendingIntent to Activity launch for next tap (BAL-safe)
                    updateAllWidgets(context, running = false, connecting = false, speedLine = "Open app to authorize VPN")
                    return
                }
                val start = Intent(context, AetherVpnService::class.java).apply {
                    action = AetherVpnService.ACTION_START
                }
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        context.startForegroundService(start)
                    } else {
                        context.startService(start)
                    }
                } catch (_: Throwable) {
                }
                updateAllWidgets(context, running = false, connecting = true, speedLine = "Establishing PQ tunnel...")
            }
        }
    }
}
