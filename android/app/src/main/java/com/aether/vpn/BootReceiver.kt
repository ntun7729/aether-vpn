package com.aether.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val cfg = ConfigStore.load(context)
        if (!cfg.autoConnectBoot || cfg.psk.isBlank() || (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank())) {
            return
        }
        if (VpnService.prepare(context) != null) {
            return
        }
        val svcIntent = Intent(context, AetherVpnService::class.java).apply {
            this.action = AetherVpnService.ACTION_BOOT_START
        }
        try {
            context.startForegroundService(svcIntent)
        } catch (_: Throwable) {
        }
    }
}
