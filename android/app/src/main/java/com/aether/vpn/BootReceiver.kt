package com.aether.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log

internal fun shouldStartAfterBroadcast(isBoot: Boolean, autoConnectBoot: Boolean, wasConnected: Boolean): Boolean =
    if (isBoot) autoConnectBoot else wasConnected

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val isBoot = action == Intent.ACTION_BOOT_COMPLETED
        val isUpdated = action == Intent.ACTION_MY_PACKAGE_REPLACED
        if (!isBoot && !isUpdated) {
            return
        }
        AetherWidgetProvider.updateAllWidgets(context)
        val cfg = ConfigStore.load(context)
        val wasConnected = try {
            context.getSharedPreferences("aether_vpn_prefs", Context.MODE_PRIVATE)
                .getBoolean("was_connected_before_update", false)
        } catch (_: Throwable) {
            false
        }
        val shouldStart = shouldStartAfterBroadcast(isBoot, cfg.autoConnectBoot, wasConnected)
        if (!shouldStart || cfg.psk.isBlank() || (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank())) {
            return
        }
        if (VpnService.prepare(context) != null) {
            return
        }
        val svcIntent = Intent(context, AetherVpnService::class.java).apply {
            this.action = if (isBoot) AetherVpnService.ACTION_BOOT_START else AetherVpnService.ACTION_START
        }
        try {
            context.startForegroundService(svcIntent)
        } catch (t: Throwable) {
            Log.w("AetherVPN", "BootReceiver could not start VPN service: ${t.message}")
        }
    }
}
