package com.aether.vpn

import aethermobile.Aethermobile
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

class AetherVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.aether.vpn.START"
        const val ACTION_STOP = "com.aether.vpn.STOP"
        const val ACTION_RECONNECT = "com.aether.vpn.RECONNECT"
        private const val CHANNEL_ID = "aether_vpn_channel"
        private const val NOTIF_ID = 1001
        private const val MTU = 1500 // Full Ethernet MTU so 1350-1472B Google/Cloudflare QUIC packets never hit EMSGSIZE!

        // Process-wide single-threaded executor so quick stop/start cycles never hit RejectedExecutionException
        private val vpnExecutor = Executors.newSingleThreadExecutor()
        private val sessionGen = AtomicLong(0L)

        @Volatile
        var lastError: String? = null

        @Volatile
        var isConnecting: Boolean = false

        @Volatile
        var connectedSinceElapsedMs: Long = 0L

        @Volatile
        var appliedBypassApps: String? = null
    }

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastNetwork: Network? = null

    private fun startForegroundCompat(text: String) {
        val notif = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun cancelDialAsync(gen: Long) {
        // Cancel ONLY an in-flight dial off the Main Thread so onStartCommand never blocks on JNI
        // and a delayed thread can never kill a newer session!
        Thread {
            if (sessionGen.get() == gen) {
                try {
                    Aethermobile.cancelConnect()
                } catch (_: Throwable) {
                }
            }
        }.start()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        when (action) {
            ACTION_STOP -> {
                val gen = sessionGen.incrementAndGet()
                isConnecting = false
                lastError = null
                connectedSinceElapsedMs = 0L
                cancelDialAsync(gen)
                vpnExecutor.execute {
                    if (sessionGen.get() == gen) {
                        stopTunnelInternal(removeForeground = true)
                        stopSelf(startId)
                    }
                }
                return START_NOT_STICKY
            }

            ACTION_RECONNECT -> {
                val gen = sessionGen.incrementAndGet()
                isConnecting = true
                lastError = null
                connectedSinceElapsedMs = 0L
                startForegroundCompat("Reconnecting AetherVPN...")
                cancelDialAsync(gen)
                vpnExecutor.execute {
                    if (sessionGen.get() != gen) return@execute
                    stopTunnelInternal(removeForeground = false)
                    startTunnelInternal(gen, startId)
                }
                return START_STICKY
            }

            ACTION_START, VpnService.SERVICE_INTERFACE -> {
                val gen = sessionGen.incrementAndGet()
                isConnecting = true
                lastError = null
                startForegroundCompat("Connecting to AetherVPN...")
                vpnExecutor.execute {
                    if (sessionGen.get() != gen) return@execute
                    val alreadyRunning = try {
                        Aethermobile.isRunning()
                    } catch (_: Throwable) {
                        false
                    }
                    if (alreadyRunning) {
                        isConnecting = false
                        val cfg = ConfigStore.load(this)
                        updateNotificationIfCurrent(gen, "AetherVPN Connected (${cfg.transport.uppercase()} · ${cfg.carriers} carriers)")
                        refreshQuickTile()
                        return@execute
                    }
                    startTunnelInternal(gen, startId)
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startTunnelInternal(gen: Long, startId: Int) {
        var detachedFd = -1
        try {
            if (sessionGen.get() != gen) return
            lastError = null
            val cfg = ConfigStore.load(this)
            val builder = Builder()
                .setSession("AetherVPN")
                .setMtu(MTU)
                .addAddress("10.88.0.2", 30)
                .addAddress("fd00:ae7e::2", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDisallowedApplication(packageName)

            when (cfg.dnsPreset.lowercase()) {
                "cloudflare" -> {
                    builder.addDnsServer("1.1.1.1")
                    builder.addDnsServer("1.0.0.1")
                }
                "google" -> {
                    builder.addDnsServer("8.8.8.8")
                    builder.addDnsServer("8.8.4.4")
                }
                else -> {
                    builder.addDnsServer("94.140.14.14")
                    builder.addDnsServer("94.140.15.15")
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false) // Prevent Android from throttling background streaming/downloads
            }

            // Split tunneling: exclude private LAN ranges on Android 13+ so local traffic stays direct
            if (cfg.bypassLan && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val lanExcludes = listOf(
                    "10.0.0.0" to 8,
                    "172.16.0.0" to 12,
                    "192.168.0.0" to 16,
                    "fc00::" to 7,
                    "fe80::" to 10
                )
                for ((ip, prefix) in lanExcludes) {
                    try {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(ip), prefix))
                    } catch (_: Exception) {
                    }
                }
            }

            // Per-app bypass list (e.g. local banking apps)
            if (cfg.bypassApps.isNotBlank()) {
                cfg.bypassApps.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { pkg ->
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: Exception) {
                    }
                }
            }

            val pfd = builder.establish() ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            tunInterface = pfd

            detachedFd = pfd.detachFd()
            tunInterface = null

            Aethermobile.startVPN(detachedFd.toLong(), MTU.toLong(), cfg.toCoreJson())
            detachedFd = -1 // Ownership now held by Go core

            if (sessionGen.get() != gen) {
                stopTunnelInternal(removeForeground = false)
                return
            }

            isConnecting = false
            connectedSinceElapsedMs = SystemClock.elapsedRealtime()
            appliedBypassApps = cfg.bypassApps
            registerRoamingCallback()
            updateNotificationIfCurrent(gen, "AetherVPN Connected (${cfg.transport.uppercase()} · ${cfg.carriers} carriers)")
            refreshQuickTile()
        } catch (t: Throwable) {
            Log.e("AetherVPN", "Failed to start VPN", t)
            if (detachedFd >= 0) {
                try {
                    ParcelFileDescriptor.adoptFd(detachedFd).close()
                } catch (_: Throwable) {
                }
            }
            if (sessionGen.get() == gen) {
                isConnecting = false
                connectedSinceElapsedMs = 0L
                val msg = t.message ?: t.toString()
                if (!msg.contains("cancel", ignoreCase = true)) {
                    lastError = msg
                }
                stopTunnelInternal(removeForeground = true)
                stopSelf(startId)
            }
        }
    }

    private fun registerRoamingCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        unregisterRoamingCallback()
        lastNetwork = null
        // Strictly track ONLY real physical networks (NOT the VPN itself!) and NEVER call setUnderlyingNetworks
        // with a VPN network (which causes Android routing loops / blackholes!).
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prev = lastNetwork
                lastNetwork = network
                if (prev == null || prev == network) {
                    return
                }
                // Real Wi-Fi <-> 5G switch: seamlessly attach fresh carriers on the new physical interface
                try {
                    Aethermobile.onNetworkChanged()
                } catch (_: Throwable) {
                }
            }
        }
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun unregisterRoamingCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        lastNetwork = null
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun stopTunnelInternal(removeForeground: Boolean) {
        unregisterRoamingCallback()
        try {
            Aethermobile.stopVPN()
        } catch (_: Throwable) {
        }
        try {
            tunInterface?.close()
        } catch (_: Throwable) {
        }
        tunInterface = null
        connectedSinceElapsedMs = 0L
        if (removeForeground) {
            try {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } catch (_: Throwable) {
            }
        }
        refreshQuickTile()
    }

    private fun refreshQuickTile() {
        try {
            TileService.requestListeningState(this, ComponentName(this, AetherTileService::class.java))
        } catch (_: Exception) {
        }
    }

    override fun onRevoke() {
        val gen = sessionGen.incrementAndGet()
        isConnecting = false
        connectedSinceElapsedMs = 0L
        cancelDialAsync(gen)
        vpnExecutor.execute {
            if (sessionGen.get() == gen) {
                stopTunnelInternal(removeForeground = true)
                stopSelf()
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        val gen = sessionGen.incrementAndGet()
        isConnecting = false
        connectedSinceElapsedMs = 0L
        cancelDialAsync(gen)
        vpnExecutor.execute {
            if (sessionGen.get() == gen) {
                stopTunnelInternal(removeForeground = true)
            }
        }
        super.onDestroy()
    }

    private fun buildNotification(text: String): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "AetherVPN Tunnel", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("AetherVPN")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    private fun updateNotificationIfCurrent(gen: Long, text: String) {
        if (sessionGen.get() != gen) return
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }
}
