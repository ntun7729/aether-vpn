package com.aether.vpn

import aethermobile.Aethermobile
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class AetherVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.aether.vpn.START"
        const val ACTION_BOOT_START = "com.aether.vpn.BOOT_START"
        const val ACTION_STOP = "com.aether.vpn.STOP"
        const val ACTION_RECONNECT = "com.aether.vpn.RECONNECT"
        private const val CHANNEL_ID = "aether_vpn_channel"
        private const val NOTIF_ID = 1001

        private val vpnExecutor = Executors.newSingleThreadExecutor()
        private val notifScheduler = Executors.newSingleThreadScheduledExecutor()
        private val sessionGen = AtomicLong(0L)
        private val stopPending = AtomicBoolean(false)

        @Volatile
        var lastError: String? = null

        @Volatile
        var isConnecting: Boolean = false

        @Volatile
        var connectedSinceElapsedMs: Long = 0L

        @Volatile
        var appliedBypassApps: String? = null

        @Volatile
        var appliedSplitAppMode: String? = null

        @Volatile
        var appliedBypassLan: Boolean? = null

        @Volatile
        var liveTileSubtitle: String = ""

        @Volatile
        var systemLockdownEnabled: Boolean = false

        @Volatile
        var systemAlwaysOnEnabled: Boolean = false

        @Volatile
        var configReloadGen: Long = 0L

        // Non-RFC1918 IPv4 route table used when bypassLan=true on Android 8-12 (API 26-32),
        // where VpnService.Builder.excludeRoute() is unavailable.
        private val nonLanIpv4Routes = listOf(
            "0.0.0.0" to 5, "8.0.0.0" to 7, "11.0.0.0" to 8, "12.0.0.0" to 6,
            "16.0.0.0" to 4, "32.0.0.0" to 3, "64.0.0.0" to 2, "128.0.0.0" to 3,
            "160.0.0.0" to 5, "168.0.0.0" to 6, "172.0.0.0" to 12, "172.32.0.0" to 11,
            "172.64.0.0" to 10, "172.128.0.0" to 9, "173.0.0.0" to 8, "174.0.0.0" to 7,
            "176.0.0.0" to 4, "192.0.0.0" to 9, "192.128.0.0" to 11, "192.160.0.0" to 13,
            "192.169.0.0" to 16, "192.170.0.0" to 15, "192.172.0.0" to 14, "192.176.0.0" to 12,
            "192.192.0.0" to 10, "193.0.0.0" to 8, "194.0.0.0" to 7, "196.0.0.0" to 6,
            "200.0.0.0" to 5, "208.0.0.0" to 4
        )
    }

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "AetherVPN Tunnel", NotificationManager.IMPORTANCE_LOW).apply {
                    setShowBadge(false)
                }
            )
        }
    }

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastNetwork: Network? = null

    @Volatile
    private var hadActiveNetwork: Boolean = false

    @Volatile
    private var networkLostPending: Boolean = false

    @Volatile
    private var lastLinkSignature: String = ""

    @Volatile
    private var wakeReceiver: BroadcastReceiver? = null

    @Volatile
    private var lastWakeProbeMs: Long = 0L

    @Volatile
    private var notifTask: ScheduledFuture<*>? = null

    private var notifTickCount = 0
    private var prevNotifTx = 0L
    private var prevNotifRx = 0L
    private var prevNotifAt = 0L

    private fun startForegroundCompat(title: String, text: String) {
        val notif = buildNotification(title, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun cancelDialAsync(gen: Long) {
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
                stopPending.set(true)
                isConnecting = false
                lastError = null
                connectedSinceElapsedMs = 0L
                liveTileSubtitle = ""
                stopLiveNotifLoop()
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
                stopPending.set(false)
                isConnecting = true
                lastError = null
                connectedSinceElapsedMs = 0L
                liveTileSubtitle = "Reconnecting..."
                stopLiveNotifLoop()
                startForegroundCompat("AetherVPN", "Reconnecting tunnel...")
                cancelDialAsync(gen)
                vpnExecutor.execute {
                    if (sessionGen.get() != gen) return@execute
                    stopTunnelInternal(removeForeground = false)
                    startTunnelInternal(gen, startId)
                }
                return START_STICKY
            }

            ACTION_START, ACTION_BOOT_START, VpnService.SERVICE_INTERFACE -> {
                val isBootStart = action == ACTION_BOOT_START
                val gen = sessionGen.incrementAndGet()
                isConnecting = true
                lastError = null
                liveTileSubtitle = if (isBootStart) "Waiting for network..." else "Connecting..."
                startForegroundCompat("AetherVPN", if (isBootStart) "Waiting for network after boot..." else "Connecting encrypted tunnel...")
                vpnExecutor.execute {
                    if (sessionGen.get() != gen) return@execute
                    val alreadyRunning = try {
                        Aethermobile.isRunning()
                    } catch (_: Throwable) {
                        false
                    }
                    // Fix fast Disconnect->Reconnect race: if ACTION_STOP was superseded before running on vpnExecutor,
                    // ALWAYS tear down the old tunnel cleanly before starting the fresh session!
                    if (alreadyRunning && stopPending.getAndSet(false)) {
                        stopTunnelInternal(removeForeground = false)
                    } else if (alreadyRunning) {
                        isConnecting = false
                        startLiveNotifLoop(gen)
                        refreshQuickTile()
                        return@execute
                    }
                    stopPending.set(false)
                    if (isBootStart) {
                        waitForBootNetwork(gen)
                        if (sessionGen.get() != gen) return@execute
                    }
                    startTunnelInternal(gen, startId)
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun waitForBootNetwork(gen: Long) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val deadline = SystemClock.elapsedRealtime() + 25_000L
        while (sessionGen.get() == gen && SystemClock.elapsedRealtime() < deadline) {
            val net = cm.activeNetwork
            val caps = if (net != null) cm.getNetworkCapabilities(net) else null
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                return
            }
            try {
                Thread.sleep(1000L)
            } catch (_: InterruptedException) {
                return
            }
        }
    }

    private fun pickFastestConfigIfEnabled(cfg: AetherConfig): AetherConfig {
        if (!cfg.autoFastestNode || cfg.savedNodes.size < 2) return cfg
        return try {
            val arr = JSONArray()
            cfg.savedNodes.forEach { n ->
                arr.put(JSONObject().apply {
                    put("name", n.name)
                    put("url", n.url)
                    val effCleanIp = n.cfCleanIp.ifBlank {
                        if (!n.url.contains("railway.app", ignoreCase = true) && !n.url.contains("onrender.com", ignoreCase = true)) cfg.cfCleanIp else ""
                    }
                    val effSni = n.sniHost.ifBlank { cfg.sniHost }
                    val effHost = n.hostHeader.ifBlank { cfg.hostHeader }
                    if (effCleanIp.isNotBlank()) put("clean_ip", effCleanIp)
                    if (effSni.isNotBlank()) put("sni_host", effSni)
                    if (effHost.isNotBlank()) put("host_header", effHost)
                })
            }
            val raw = Aethermobile.pingNodes(arr.toString())
            val res = JSONArray(raw)
            val healthyUrls = mutableListOf<String>()
            for (i in 0 until res.length()) {
                val item = res.optJSONObject(i) ?: continue
                if (item.optBoolean("ok", false)) {
                    val u = item.optString("url", "").trim()
                    if (u.isNotBlank()) healthyUrls.add(u)
                }
            }
            val bestUrl = healthyUrls.firstOrNull().orEmpty()
            val secondUrl = healthyUrls.getOrNull(1) ?: cfg.primaryUrl
            if (bestUrl.isNotBlank() && (!bestUrl.equals(cfg.primaryUrl.trim(), ignoreCase = true) || !secondUrl.equals(cfg.fallbackUrl.trim(), ignoreCase = true))) {
                val nextCfg = cfg.copy(
                    primaryUrl = bestUrl,
                    fallbackUrl = if (secondUrl.equals(bestUrl, ignoreCase = true)) cfg.fallbackUrl else secondUrl
                )
                ConfigStore.save(this, nextCfg)
                configReloadGen += 1L
                nextCfg
            } else {
                cfg
            }
        } catch (_: Throwable) {
            cfg
        }
    }

    private fun startTunnelInternal(gen: Long, startId: Int) {
        var detachedFd = -1
        try {
            if (sessionGen.get() != gen) return
            lastError = null
            var cfg = ConfigStore.load(this)
            if (cfg.psk.isBlank()) {
                throw IllegalStateException("Set AETHER_PSK or import an aether:// link first")
            }
            if (cfg.primaryUrl.isBlank() && cfg.fallbackUrl.isBlank()) {
                throw IllegalStateException("Add a server endpoint or import an aether:// link first")
            }
            if (cfg.autoFastestNode && cfg.savedNodes.size >= 2) {
                updateNotificationIfCurrent(gen, "AetherVPN", "Selecting fastest server node...")
                cfg = pickFastestConfigIfEnabled(cfg)
            }

            val primaryNodeTr = cfg.savedNodes
                .firstOrNull { it.url.trim().equals(cfg.primaryUrl.trim(), ignoreCase = true) }
                ?.transport
                ?.trim()
                ?.takeIf { it.isNotBlank() }
                ?: cfg.transport
            val effMtu = when (primaryNodeTr.lowercase(Locale.US)) {
                "auto", "quanta", "q", "strata", "prism", "phantom", "vortex", "h3", "quic", "hybrid" -> 1360
                else -> 1420
            }

            val builder = Builder()
                .setSession("AetherVPN")
                .setMtu(effMtu)
                .addAddress("198.18.0.2", 30)
                .addAddress("fd00:ae7e::2", 126)
                .addRoute("::", 0)
                .addDnsServer("198.18.0.1")

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            if (cfg.bypassLan) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    builder.addRoute("0.0.0.0", 0)
                    val lanExcludes = listOf(
                        "10.0.0.0" to 8,
                        "100.64.0.0" to 10,
                        "169.254.0.0" to 16,
                        "172.16.0.0" to 12,
                        "192.168.0.0" to 16,
                        "224.0.0.0" to 4,
                        "255.255.255.255" to 32,
                        "fc00::" to 7,
                        "fe80::" to 10
                    )
                    for ((ip, prefix) in lanExcludes) {
                        try {
                            builder.excludeRoute(IpPrefix(InetAddress.getByName(ip), prefix))
                        } catch (_: Exception) {
                        }
                    }
                } else {
                    for ((ip, prefix) in nonLanIpv4Routes) {
                        builder.addRoute(ip, prefix)
                    }
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
            }

            // Android VpnService forbids mixing addAllowedApplication and addDisallowedApplication.
            // In Include-Only mode, only the selected apps (never our own VPN packageName) enter the TUN.
            val selectedPkgs = cfg.bypassApps.split(",").map { it.trim() }.filter { it.isNotEmpty() && it != packageName }
            if (cfg.splitAppMode.equals("include", ignoreCase = true) && selectedPkgs.isNotEmpty()) {
                var addedCount = 0
                for (pkg in selectedPkgs) {
                    try {
                        builder.addAllowedApplication(pkg)
                        addedCount++
                    } catch (_: Exception) {
                    }
                }
                if (addedCount == 0) {
                    builder.addDisallowedApplication(packageName)
                }
            } else {
                builder.addDisallowedApplication(packageName)
                for (pkg in selectedPkgs) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: Exception) {
                    }
                }
            }

            val pfd = builder.establish() ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            tunInterface = pfd
            try {
                val activeNet = getSystemService(ConnectivityManager::class.java)?.activeNetwork
                if (activeNet != null) setUnderlyingNetworks(arrayOf(activeNet))
            } catch (_: Throwable) {
            }

            detachedFd = pfd.detachFd()
            tunInterface = null

            Aethermobile.startVPN(detachedFd.toLong(), effMtu.toLong(), cfg.toCoreJson())
            detachedFd = -1

            if (sessionGen.get() != gen) {
                stopTunnelInternal(removeForeground = false)
                return
            }

            isConnecting = false
            connectedSinceElapsedMs = SystemClock.elapsedRealtime()
            appliedBypassApps = cfg.bypassApps
            appliedSplitAppMode = cfg.splitAppMode
            appliedBypassLan = cfg.bypassLan
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                systemLockdownEnabled = try { isLockdownEnabled } catch (_: Throwable) { false }
                systemAlwaysOnEnabled = try { isAlwaysOn } catch (_: Throwable) { false }
            }
            prevNotifTx = 0L
            prevNotifRx = 0L
            prevNotifAt = SystemClock.elapsedRealtime()
            registerRoamingCallback()
            startLiveNotifLoop(gen)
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
                liveTileSubtitle = ""
                stopLiveNotifLoop()
                val msg = t.message ?: t.toString()
                if (!msg.contains("cancel", ignoreCase = true)) {
                    lastError = msg
                }
                stopTunnelInternal(removeForeground = true)
                stopSelf(startId)
            }
        }
    }

    private fun formatShortRate(bytesPerSec: Double): String = when {
        bytesPerSec >= 125_000.0 -> String.format(Locale.US, "%.1f Mbps", bytesPerSec * 8.0 / 1_000_000.0)
        bytesPerSec >= 1_000.0 -> String.format(Locale.US, "%.0f Kbps", bytesPerSec * 8.0 / 1_000.0)
        else -> "0 Kbps"
    }

    private fun startLiveNotifLoop(gen: Long) {
        stopLiveNotifLoop()
        notifTickCount = 0
        val pm = getSystemService(PowerManager::class.java)
        notifTask = notifScheduler.scheduleAtFixedRate({
            if (sessionGen.get() != gen) return@scheduleAtFixedRate
            try {
                // Save battery: skip notification redraws while screen is off
                if (pm != null && !pm.isInteractive) return@scheduleAtFixedRate
                if (!Aethermobile.isRunning()) {
                    // Dead-TUN recovery: dispatch onto vpnExecutor so teardown never races with ACTION_START/RECONNECT!
                    if (!isConnecting && sessionGen.get() == gen) {
                        stopLiveNotifLoop()
                        vpnExecutor.execute {
                            if (sessionGen.get() == gen && !isConnecting && !Aethermobile.isRunning()) {
                                stopTunnelInternal(removeForeground = true)
                                stopSelf()
                            }
                        }
                    }
                    return@scheduleAtFixedRate
                }
                val j = JSONObject(Aethermobile.getStatsJSON())
                val rx = j.optLong("rx_bytes", 0L)
                val tx = j.optLong("tx_bytes", 0L)
                val rtt = j.optLong("rtt_ms", 0L)
                val carriers = j.optInt("active_carriers", 0)
                val tr = j.optString("active_transport", "").ifBlank { "auto" }.uppercase(Locale.US)
                val pq = j.optBoolean("pq_active", false)
                val ech = j.optBoolean("ech_accepted", false)
                val now = SystemClock.elapsedRealtime()
                val dt = ((now - prevNotifAt).coerceAtLeast(500L)) / 1000.0
                val dlBps = if (prevNotifAt > 0L && rx >= prevNotifRx) (rx - prevNotifRx) / dt else 0.0
                val ulBps = if (prevNotifAt > 0L && tx >= prevNotifTx) (tx - prevNotifTx) / dt else 0.0
                prevNotifRx = rx
                prevNotifTx = tx
                prevNotifAt = now

                val badges = buildList {
                    add("$tr · ${carriers}C")
                    if (pq) add("PQ")
                    if (ech) add("ECH")
                    if (rtt > 0) add("${rtt}ms")
                }.joinToString(" · ")
                val dlStr = formatShortRate(dlBps)
                val ulStr = formatShortRate(ulBps)
                liveTileSubtitle = "$tr · ↓$dlStr"
                updateNotificationIfCurrent(gen, "AetherVPN · $badges", "↓ $dlStr  ↑ $ulStr")
                notifTickCount++
                if (notifTickCount % 4 == 0) {
                    AetherWidgetProvider.updateAllWidgets(this, running = true, connecting = false, speedLine = "↓ $dlStr · ↑ $ulStr")
                }
            } catch (_: Throwable) {
            }
        }, 0L, 2500L, TimeUnit.MILLISECONDS)
    }

    private fun stopLiveNotifLoop() {
        notifTask?.cancel(false)
        notifTask = null
    }

    private fun registerRoamingCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        unregisterRoamingCallback()
        // Do NOT snapshot cm.activeNetwork here (right after builder.establish() it may be the VPN handle itself,
        // causing the first default-network onAvailable() callback to fire a bogus immediate roaming teardown!).
        lastNetwork = null
        hadActiveNetwork = false
        networkLostPending = false
        lastLinkSignature = ""
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prev = lastNetwork
                val wasActive = hadActiveNetwork
                val wasLost = networkLostPending
                lastNetwork = network
                hadActiveNetwork = true
                try {
                    setUnderlyingNetworks(arrayOf(network))
                } catch (_: Throwable) {
                }
                // Wait for NET_CAPABILITY_VALIDATED if capabilities aren't validated yet so captive portals
                // or associating Wi-Fi don't waste the roaming window; keep networkLostPending=true until validated!
                val caps = try { cm.getNetworkCapabilities(network) } catch (_: Throwable) { null }
                val validated = caps == null || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                if (!validated) {
                    if (wasActive && (wasLost || (prev != null && prev != network))) {
                        networkLostPending = true
                    }
                    return
                }
                networkLostPending = false
                val shouldRoam = wasActive && (wasLost || (prev != null && prev != network))
                if (!shouldRoam) return
                try {
                    Aethermobile.onNetworkChanged()
                } catch (_: Throwable) {
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (network == lastNetwork && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && networkLostPending) {
                    networkLostPending = false
                    try {
                        Aethermobile.onNetworkChanged()
                    } catch (_: Throwable) {
                    }
                }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                if (network != lastNetwork) return
                // Only watch interface + IPv4 changes so routine IPv6 SLAAC/privacy-address rotations never tear down active tunnels!
                val sig = (linkProperties.interfaceName ?: "") + "|" +
                    linkProperties.linkAddresses
                        .filter { it.address is Inet4Address }
                        .joinToString(",") { it.address.hostAddress ?: "" }
                val prevSig = lastLinkSignature
                lastLinkSignature = sig
                // Trigger roaming on DHCP renewal or LTE<->5G bearer IPv4 change on the same Network handle!
                if (prevSig.isNotEmpty() && prevSig != sig) {
                    try {
                        Aethermobile.onNetworkChanged()
                    } catch (_: Throwable) {
                    }
                }
            }

            override fun onLost(network: Network) {
                if (lastNetwork == network) {
                    lastNetwork = null
                    networkLostPending = true
                    lastLinkSignature = ""
                    try {
                        setUnderlyingNetworks(null)
                    } catch (_: Throwable) {
                    }
                }
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {
        }

        // Doze-exit carrier probe: NAT mappings can silently expire during deep Doze without firing
        // ConnectivityManager callbacks — NEVER nuke healthy pools on normal ACTION_SCREEN_ON!
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val act = intent?.action ?: return
                val pm = getSystemService(PowerManager::class.java)
                val exitingDoze = act == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED && (pm == null || !pm.isDeviceIdleMode)
                if (!exitingDoze) return
                val now = SystemClock.elapsedRealtime()
                if (now - lastWakeProbeMs < 60_000L) return
                lastWakeProbeMs = now
                try {
                    if (Aethermobile.isRunning()) {
                        Aethermobile.onNetworkChanged()
                    }
                } catch (_: Throwable) {
                }
            }
        }
        try {
            val filter = IntentFilter().apply {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(receiver, filter)
            }
            wakeReceiver = receiver
        } catch (_: Throwable) {
        }
    }

    private fun unregisterRoamingCallback() {
        val wr = wakeReceiver
        if (wr != null) {
            wakeReceiver = null
            try {
                unregisterReceiver(wr)
            } catch (_: Throwable) {
            }
        }
        val cb = networkCallback ?: return
        networkCallback = null
        lastNetwork = null
        hadActiveNetwork = false
        networkLostPending = false
        lastLinkSignature = ""
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun stopTunnelInternal(removeForeground: Boolean) {
        stopPending.set(false)
        stopLiveNotifLoop()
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
        liveTileSubtitle = ""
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
        AetherWidgetProvider.updateAllWidgets(this)
    }

    override fun onRevoke() {
        val gen = sessionGen.incrementAndGet()
        isConnecting = false
        connectedSinceElapsedMs = 0L
        liveTileSubtitle = ""
        stopLiveNotifLoop()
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
        liveTileSubtitle = ""
        stopLiveNotifLoop()
        try {
            Aethermobile.cancelConnect()
        } catch (_: Throwable) {
        }
        try {
            vpnExecutor.submit {
                if (sessionGen.get() == gen) {
                    stopTunnelInternal(removeForeground = true)
                }
            }.get(1500, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
        }
        super.onDestroy()
    }

    private fun buildNotification(title: String, text: String): Notification {
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = Intent(this, AetherVpnService::class.java).apply { action = ACTION_STOP }
        val stopPi = PendingIntent.getService(
            this, 1, stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val reconIntent = Intent(this, AetherVpnService::class.java).apply { action = ACTION_RECONNECT }
        val reconPi = PendingIntent.getService(
            this, 2, reconIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_aether_tile)
            .setContentIntent(pi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .addAction(android.R.drawable.ic_popup_sync, "Reconnect", reconPi)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", stopPi)
            .build()
    }

    private fun updateNotificationIfCurrent(gen: Long, title: String, text: String) {
        if (sessionGen.get() != gen) return
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(title, text))
    }
}
