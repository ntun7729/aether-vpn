package com.aether.vpn

import aethermobile.Aethermobile
import aethermobile.AppUidResolver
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
import java.net.InetSocketAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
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
        const val EXTRA_COMMAND_ID = "com.aether.vpn.EXTRA_COMMAND_ID"
        private const val CHANNEL_ID = "aether_vpn_channel"
        private const val NOTIF_ID = 1001

        private val vpnExecutor = Executors.newSingleThreadExecutor()
        private val notifScheduler = Executors.newSingleThreadScheduledExecutor()
        private val sessionGen = AtomicLong(0L)
        private val connectionPrefsLock = Any()
        private val stopPending = AtomicBoolean(false)
        private val configReloadGenAtomic = AtomicLong(0L)
        private const val PREF_WAS_CONNECTED = "was_connected_before_update"

        val configReloadGen: Long
            get() = configReloadGenAtomic.get()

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
        var appliedProtocolSignature: String? = null

        @Volatile
        var liveTileSubtitle: String = ""

        @Volatile
        var systemLockdownEnabled: Boolean = false

        @Volatile
        var systemAlwaysOnEnabled: Boolean = false

        @Volatile
        var activeDialedCommandId: Long = 0L

        @Volatile
        var activeDialedPair: ConfirmedRoutePair? = null

        // Non-RFC1918 IPv4 route table used when bypassLan=true on Android 8-12 (API 26-32),
        // where VpnService.Builder.excludeRoute() is unavailable (also excludes 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16).
        private val nonLanIpv4Routes = listOf(
            "0.0.0.0" to 5, "8.0.0.0" to 7, "11.0.0.0" to 8, "12.0.0.0" to 6,
            "16.0.0.0" to 4, "32.0.0.0" to 3,
            "64.0.0.0" to 3, "96.0.0.0" to 6, "100.0.0.0" to 10, "100.128.0.0" to 9,
            "101.0.0.0" to 8, "102.0.0.0" to 7, "104.0.0.0" to 5, "112.0.0.0" to 4,
            "128.0.0.0" to 3, "160.0.0.0" to 5,
            "168.0.0.0" to 8, "169.0.0.0" to 9, "169.128.0.0" to 10, "169.192.0.0" to 11,
            "169.224.0.0" to 12, "169.240.0.0" to 13, "169.248.0.0" to 14, "169.252.0.0" to 15,
            "169.255.0.0" to 16, "170.0.0.0" to 7,
            "172.0.0.0" to 12, "172.32.0.0" to 11, "172.64.0.0" to 10, "172.128.0.0" to 9,
            "173.0.0.0" to 8, "174.0.0.0" to 7, "176.0.0.0" to 4,
            "192.0.0.0" to 9, "192.128.0.0" to 11, "192.160.0.0" to 13,
            "192.169.0.0" to 16, "192.170.0.0" to 15, "192.172.0.0" to 14, "192.176.0.0" to 12,
            "192.192.0.0" to 10, "193.0.0.0" to 8, "194.0.0.0" to 7, "196.0.0.0" to 6,
            "200.0.0.0" to 5, "208.0.0.0" to 4
        )
    }

    private val uidLabelCache = ConcurrentHashMap<Int, String>()

    private fun buildNetworkProfileTag(cm: ConnectivityManager?, network: Network?): String {
        if (cm == null || network == null) return "default"
        val caps = try { cm.getNetworkCapabilities(network) } catch (_: Throwable) { null }
        val lp = try { cm.getLinkProperties(network) } catch (_: Throwable) { null }
        val kind = when {
            caps == null -> "net"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cell"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "eth"
            else -> "other"
        }
        val iface = lp?.interfaceName?.takeIf { it.isNotBlank() } ?: "default"
        val dnsHint = lp?.dnsServers?.firstOrNull()?.hostAddress?.take(16).orEmpty()
        return if (dnsHint.isNotBlank()) "$kind:$iface:$dnsHint" else "$kind:$iface"
    }

    private fun registerAppUidResolverIfSupported() {
        try {
            Aethermobile.configureCacheDir(filesDir.absolutePath)
        } catch (_: Throwable) {
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val pm = packageManager
        try {
            Aethermobile.registerAppResolver(object : AppUidResolver {
                override fun resolveApp(ipProto: Long, srcIP: String?, srcPort: Long, dstIP: String?, dstPort: Long): String {
                    if (srcIP.isNullOrBlank() || dstIP.isNullOrBlank() || srcPort <= 0L || dstPort <= 0L) return ""
                    return try {
                        val uid = cm.getConnectionOwnerUid(
                            ipProto.toInt(),
                            InetSocketAddress(InetAddress.getByName(srcIP), srcPort.toInt()),
                            InetSocketAddress(InetAddress.getByName(dstIP), dstPort.toInt())
                        )
                        if (uid <= 0) return ""
                        uidLabelCache.computeIfAbsent(uid) { u ->
                            try {
                                val pkgs = pm.getPackagesForUid(u)
                                val pkg = pkgs?.firstOrNull()
                                if (pkg.isNullOrBlank()) {
                                    "UID $u"
                                } else {
                                    val ai = pm.getApplicationInfo(pkg, 0)
                                    pm.getApplicationLabel(ai).toString().ifBlank { pkg }
                                }
                            } catch (_: Throwable) {
                                "UID $u"
                            }
                        }
                    } catch (_: Throwable) {
                        ""
                    }
                }
            })
        } catch (_: Throwable) {
        }
    }

    override fun onCreate() {
        super.onCreate()
        registerAppUidResolverIfSupported()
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

    @Volatile
    private var notifTickCount = 0

    @Volatile
    private var prevNotifTx = 0L

    @Volatile
    private var prevNotifRx = 0L

    @Volatile
    private var prevNotifAt = 0L

    @Volatile
    private var lastNotifTitle = ""

    @Volatile
    private var lastNotifText = ""

    private fun saveWasConnected(connected: Boolean, gen: Long) = synchronized(connectionPrefsLock) {
        if (sessionGen.get() != gen) return@synchronized
        try {
            getSharedPreferences("aether_vpn_prefs", Context.MODE_PRIVATE)
                .edit()
                .putBoolean(PREF_WAS_CONNECTED, connected)
                .apply()
        } catch (_: Throwable) {
        }
    }

    private fun startForegroundCompat(title: String, text: String): Boolean {
        return try {
            val notif = buildNotification(title, text)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notif)
            }
            lastNotifTitle = title
            lastNotifText = text
            true
        } catch (t: Throwable) {
            Log.w("AetherVPN", "startForeground rejected", t)
            lastError = t.message ?: "Foreground service start blocked"
            false
        }
    }

    private fun cancelOlderDialAsync(olderGen: Long) {
        if (olderGen <= 0L) return
        Thread {
            try {
                Aethermobile.cancelConnectThrough(olderGen)
            } catch (t: Throwable) {
                Log.w("AetherVPN", "Could not cancel pending connection", t)
            }
        }.start()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        when (action) {
            ACTION_STOP -> {
                if (AetherServiceStateStore.snapshot.disconnecting) {
                    return START_NOT_STICKY
                }
                val prevGen = sessionGen.get()
                val gen = sessionGen.incrementAndGet()
                val cmdId = AetherServiceStateStore.nextCommandId()
                stopPending.set(true)
                isConnecting = false
                lastError = null
                connectedSinceElapsedMs = 0L
                liveTileSubtitle = "Disconnecting"
                AetherServiceStateStore.update { cur ->
                    cur.copy(
                        commandId = cmdId,
                        connecting = false,
                        reconnecting = false,
                        disconnecting = true,
                        networkOffline = false,
                        networkHandoffConfirmed = false,
                        tunnelReady = false,
                        lastError = null,
                        liveRateLine = ""
                    )
                }
                refreshQuickTile()
                saveWasConnected(false, gen)
                stopLiveNotifLoop()
                cancelOlderDialAsync(prevGen)
                vpnExecutor.execute {
                    if (sessionGen.get() == gen) {
                        stopTunnelInternal(removeForeground = true)
                        stopSelf(startId)
                    }
                }
                return START_NOT_STICKY
            }

            ACTION_RECONNECT -> {
                val prevGen = sessionGen.get()
                val gen = sessionGen.incrementAndGet()
                val providedCmd = intent?.getLongExtra(EXTRA_COMMAND_ID, 0L) ?: 0L
                val cmdId = if (providedCmd > 0L) AetherServiceStateStore.adoptCommandId(providedCmd) else AetherServiceStateStore.nextCommandId()
                val prevAlias = AetherServiceStateStore.snapshot.activeEndpointAlias.takeIf { it.isNotBlank() }
                stopPending.set(false)
                isConnecting = true
                lastError = null
                connectedSinceElapsedMs = 0L
                liveTileSubtitle = "Reconnecting"
                AetherServiceStateStore.update { cur ->
                    cur.copy(
                        commandId = cmdId,
                        connecting = false,
                        reconnecting = true,
                        disconnecting = false,
                        networkOffline = false,
                        networkHandoffConfirmed = false,
                        tunnelReady = false,
                        connectedSinceElapsedMs = 0L,
                        lastError = null,
                        previousEndpointAlias = prevAlias ?: cur.previousEndpointAlias,
                        liveRateLine = ""
                    )
                }
                stopLiveNotifLoop()
                if (!startForegroundCompat("AetherVPN · Reconnecting", "Re-establishing tunnel")) {
                    isConnecting = false
                    AetherServiceStateStore.update { it.copy(reconnecting = false, lastError = lastError) }
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                refreshQuickTile()
                cancelOlderDialAsync(prevGen)
                vpnExecutor.execute {
                    if (sessionGen.get() != gen) return@execute
                    stopTunnelInternal(removeForeground = false)
                    startTunnelInternal(gen, startId, cmdId)
                }
                return START_STICKY
            }

            ACTION_START, ACTION_BOOT_START, VpnService.SERVICE_INTERFACE -> {
                val isBootStart = action == ACTION_BOOT_START
                // Ignore duplicate tap while already connecting (unless a STOP was pending)
                if (isConnecting && !stopPending.get()) {
                    startForegroundCompat("AetherVPN · Connecting", if (isBootStart) "Waiting for network after boot" else "Establishing encrypted tunnel")
                    return START_STICKY
                }
                val gen = sessionGen.incrementAndGet()
                val providedCmd = intent?.getLongExtra(EXTRA_COMMAND_ID, 0L) ?: 0L
                val cmdId = if (providedCmd > 0L) AetherServiceStateStore.adoptCommandId(providedCmd) else AetherServiceStateStore.nextCommandId()
                // Bind any disconnected draft route change (including Quick Settings tile or widget starts)
                // to this exact service command token while preserving the independently persisted confirmed pair.
                val startCfg = ConfigStore.load(this)
                val existingConfirmed = ConfigStore.loadConfirmedRoutePair(this)
                val existingPending = ConfigStore.loadPendingRouteSwitch(this)
                val boundPending = bindPendingSwitchForStart(
                    cfg = startCfg,
                    confirmedPair = existingConfirmed,
                    commandId = cmdId,
                    networkGen = AetherServiceStateStore.currentNetworkGen(),
                    existingPending = existingPending
                )
                if (boundPending != null) {
                    ConfigStore.savePendingRouteSwitch(this, boundPending)
                }
                isConnecting = true
                lastError = null
                liveTileSubtitle = if (isBootStart) "Waiting for network" else "Connecting"
                AetherServiceStateStore.update { cur ->
                    cur.copy(
                        commandId = cmdId,
                        connecting = true,
                        reconnecting = false,
                        roamFailed = false,
                        disconnecting = false,
                        networkOffline = isBootStart,
                        networkHandoffConfirmed = false,
                        tunnelReady = false,
                        lastError = null,
                        liveRateLine = ""
                    )
                }
                if (!startForegroundCompat("AetherVPN · Connecting", if (isBootStart) "Waiting for network after boot" else "Establishing encrypted tunnel")) {
                    isConnecting = false
                    AetherServiceStateStore.update { it.copy(connecting = false, lastError = lastError) }
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                refreshQuickTile()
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
                        prevNotifAt = SystemClock.elapsedRealtime()
                        prevNotifRx = 0L
                        prevNotifTx = 0L
                        liveTileSubtitle = "Connected"
                        AetherServiceStateStore.update { cur ->
                            cur.copy(
                                serviceRunning = true,
                                tunnelReady = true,
                                connecting = false,
                                reconnecting = false,
                                disconnecting = false,
                                networkOffline = false
                            )
                        }
                        startLiveNotifLoop(gen)
                        refreshQuickTile()
                        return@execute
                    }
                    stopPending.set(false)
                    if (isBootStart) {
                        waitForBootNetwork(gen)
                        if (sessionGen.get() != gen) return@execute
                    }
                    startTunnelInternal(gen, startId, cmdId)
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
            if (caps != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            ) {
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
                    val u = if (item.isNull("url")) "" else item.optString("url", "").trim()
                    if (u.isNotBlank()) healthyUrls.add(u)
                }
            }
            val bestUrl = healthyUrls.firstOrNull().orEmpty()
            val secondHealthy = healthyUrls.getOrNull(1).orEmpty()
            val nextPrimary = bestUrl.ifBlank { cfg.primaryUrl.trim() }
            val nextFallback = when {
                secondHealthy.isNotBlank() && !routeUrlsEqual(secondHealthy, nextPrimary) -> secondHealthy
                cfg.fallbackUrl.trim().isNotBlank() && !routeUrlsEqual(cfg.fallbackUrl, nextPrimary) -> cfg.fallbackUrl.trim()
                else -> ""
            }
            if (bestUrl.isNotBlank() && (!routeUrlsEqual(nextPrimary, cfg.primaryUrl) || !routeUrlsEqual(nextFallback, cfg.fallbackUrl))) {
                val nextPrimaryNode = findSavedNodeForRoute(cfg.savedNodes, nextPrimary)
                val nextFallbackNode = if (nextFallback.isNotBlank()) findSavedNodeForRoute(cfg.savedNodes, nextFallback) else null
                val nextCfg = cfg.copy(
                    primaryUrl = nextPrimary,
                    fallbackUrl = nextFallback,
                    primaryNodeId = nextPrimaryNode?.id?.trim().orEmpty(),
                    fallbackNodeId = nextFallbackNode?.id?.trim().orEmpty()
                )
                ConfigStore.save(this, nextCfg)
                configReloadGenAtomic.incrementAndGet()
                nextCfg
            } else {
                cfg
            }
        } catch (_: Throwable) {
            cfg
        }
    }

    private fun startTunnelInternal(gen: Long, startId: Int, cmdId: Long = AetherServiceStateStore.currentCommandId()) {
        val startNetGen = AetherServiceStateStore.currentNetworkGen()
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
                val prevPrimary = cfg.primaryUrl
                val prevPrimaryId = cfg.primaryNodeId
                cfg = pickFastestConfigIfEnabled(cfg)
                if (sessionGen.get() != gen) return
                // Keep PendingRouteSwitch aligned when autoFastestNode picks a faster node before dialing.
                if (!routeUrlsEqual(cfg.primaryUrl, prevPrimary) || cfg.primaryNodeId != prevPrimaryId) {
                    val reBound = bindPendingSwitchForStart(
                        cfg = cfg,
                        confirmedPair = ConfigStore.loadConfirmedRoutePair(this),
                        commandId = cmdId,
                        networkGen = startNetGen,
                        existingPending = ConfigStore.loadPendingRouteSwitch(this)
                    )
                    if (reBound != null) {
                        ConfigStore.savePendingRouteSwitch(this, reBound)
                    }
                }
            }
            activeDialedCommandId = cmdId
            activeDialedPair = confirmedRoutePairFromConfig(cfg)

            val primaryNodeTr = findSavedNodeForRoute(cfg.savedNodes, cfg.primaryUrl, cfg.primaryNodeId)
                ?.transport
                ?.trim()
                ?.takeIf { it.isNotBlank() }
                ?: cfg.transport
            val effMtu = when (normalizeTransport(primaryNodeTr)) {
                "auto", "spectra", "quanta", "strata", "phantom", "vortex", "h3" -> 1360
                else -> 1420
            }

            // Snapshot physical underlying network BEFORE builder.establish() so we never poison
            // setUnderlyingNetworks() with the VPN interface's own Network handle!
            val preCm = getSystemService(ConnectivityManager::class.java)
            val prePhysicalNet = preCm?.activeNetwork?.takeIf { net ->
                val c = try { preCm.getNetworkCapabilities(net) } catch (_: Throwable) { null }
                c != null && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            }
            try {
                Aethermobile.setNetworkProfile(buildNetworkProfileTag(preCm, prePhysicalNet))
            } catch (_: Throwable) {
            }

            val builder = Builder()
                .setSession("AetherVPN")
                .setMtu(effMtu)
                .addAddress("198.18.0.2", 30)
                .addAddress("fd00:ae7e::2", 126)
                .addDnsServer("198.18.0.1")

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            if (cfg.bypassLan) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    builder.addRoute("0.0.0.0", 0)
                    builder.addRoute("::", 0)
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
                    // On API 26-32 (no excludeRoute), route global unicast IPv6 only so fe80::/10 & fc00::/7 LAN keep working!
                    builder.addRoute("2000::", 3)
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute("::", 0)
            }

            // Android VpnService forbids mixing addAllowedApplication and addDisallowedApplication.
            // In Include-Only mode, fail fast if zero installed apps match instead of silently tunneling ALL apps!
            val selectedPkgs = cfg.bypassApps.split(",").map { it.trim() }.filter { it.isNotEmpty() && it != packageName }
            if (cfg.splitAppMode.equals("include", ignoreCase = true)) {
                var addedCount = 0
                for (pkg in selectedPkgs) {
                    try {
                        builder.addAllowedApplication(pkg)
                        addedCount++
                    } catch (_: Exception) {
                    }
                }
                if (addedCount == 0) {
                    throw IllegalStateException("Include-Only split mode requires at least one installed app")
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

            val coreJson = cfg.toCoreJson()
            if (sessionGen.get() != gen) return
            val pfd = builder.establish() ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            tunInterface = pfd
            if (prePhysicalNet != null) {
                try {
                    setUnderlyingNetworks(arrayOf(prePhysicalNet))
                } catch (_: Throwable) {
                }
            }

            if (sessionGen.get() != gen) {
                pfd.close()
                tunInterface = null
                return
            }
            detachedFd = pfd.detachFd()
            tunInterface = null
            Aethermobile.startVPNForSession(detachedFd.toLong(), effMtu.toLong(), coreJson, gen)
            detachedFd = -1

            val supersededByNewerGen = sessionGen.get() != gen
            val callbackAccepted = AetherServiceStateStore.shouldAcceptCallback(
                cmdId,
                AetherServiceStateStore.currentCommandId(),
                startNetGen,
                AetherServiceStateStore.currentNetworkGen()
            )
            if (supersededByNewerGen || !callbackAccepted) {
                if (!supersededByNewerGen) {
                    // Rejected by command/network fence without a superseding sessionGen:
                    // release foreground notification and clear connecting latch cleanly.
                    isConnecting = false
                    stopTunnelInternal(removeForeground = true)
                    stopSelf(startId)
                } else {
                    stopTunnelInternal(removeForeground = false)
                }
                return
            }

            isConnecting = false
            connectedSinceElapsedMs = SystemClock.elapsedRealtime()
            saveWasConnected(true, gen)
            appliedBypassApps = cfg.bypassApps
            appliedSplitAppMode = cfg.splitAppMode
            appliedBypassLan = cfg.bypassLan
            appliedProtocolSignature = cfg.protocolSignature()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                systemLockdownEnabled = try { isLockdownEnabled } catch (_: Throwable) { false }
                systemAlwaysOnEnabled = try { isAlwaysOn } catch (_: Throwable) { false }
            }
            prevNotifTx = 0L
            prevNotifRx = 0L
            prevNotifAt = SystemClock.elapsedRealtime()
            val alias = resolveSavedRouteAlias(cfg)
            liveTileSubtitle = "Connected"
            AetherServiceStateStore.update { cur ->
                cur.copy(
                    commandId = cmdId,
                    serviceRunning = true,
                    tunnelReady = true,
                    connecting = false,
                    reconnecting = false,
                    roamFailed = false,
                    disconnecting = false,
                    networkOffline = false,
                    networkHandoffConfirmed = false,
                    connectedSinceElapsedMs = connectedSinceElapsedMs,
                    lastError = null,
                    activeEndpointAlias = alias,
                    previousEndpointAlias = null
                )
            }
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
                AetherServiceStateStore.update { cur ->
                    cur.copy(
                        serviceRunning = false,
                        tunnelReady = false,
                        connecting = false,
                        reconnecting = false,
                        roamFailed = false,
                        disconnecting = false,
                        networkOffline = false,
                        networkHandoffConfirmed = false,
                        connectedSinceElapsedMs = 0L,
                        lastError = lastError,
                        liveRateLine = ""
                    )
                }
                stopTunnelInternal(removeForeground = true)
                stopSelf(startId)
            }
        }
    }

    private fun formatShortRate(bytesPerSec: Double): String {
        val bps = if (bytesPerSec.isFinite() && bytesPerSec > 0.0) bytesPerSec * 8.0 else 0.0
        return when {
            bps >= 1_000_000.0 -> String.format(Locale.US, "%.1f Mbps", bps / 1_000_000.0)
            bps >= 1_000.0 -> String.format(Locale.US, "%.0f Kbps", bps / 1_000.0)
            else -> "0 Kbps"
        }
    }

    private fun startLiveNotifLoop(gen: Long) {
        stopLiveNotifLoop()
        notifTickCount = 0
        val pm = getSystemService(PowerManager::class.java)
        notifTask = notifScheduler.scheduleAtFixedRate({
            if (sessionGen.get() != gen) return@scheduleAtFixedRate
            try {
                // ALWAYS check dead-TUN recovery first (even while screen is off!)
                if (!Aethermobile.isRunning()) {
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
                // Save battery: skip notification redraws while screen is off (core sampler still records live speed!)
                if (pm != null && !pm.isInteractive) return@scheduleAtFixedRate

                val j = JSONObject(Aethermobile.getStatsJSON())
                val rx = j.optLong("rx_bytes", 0L)
                val tx = j.optLong("tx_bytes", 0L)
                val rtt = j.optLong("rtt_ms", 0L)
                val carriers = j.optInt("active_carriers", 0)
                val tr = j.optString("active_transport", "").ifBlank { "auto" }.uppercase(Locale.US)
                val pq = j.optBoolean("pq_active", false)
                val ech = j.optBoolean("ech_accepted", false)
                val gaming = j.optBoolean("gaming_mode", false)
                val localBlocked = j.optLong("local_blocked_total", 0L)
                val now = SystemClock.elapsedRealtime()

                // Prefer core-sampled rx_bps/tx_bps (zero screen-wake distortion, zero tick-0 spikes!)
                val hasCoreBps = j.has("rx_bps") && !j.isNull("rx_bps")
                val dlBps: Double
                val ulBps: Double
                if (hasCoreBps) {
                    dlBps = j.optDouble("rx_bps", 0.0).coerceAtLeast(0.0)
                    ulBps = j.optDouble("tx_bps", 0.0).coerceAtLeast(0.0)
                } else {
                    val dtMs = now - prevNotifAt
                    if (prevNotifAt > 0L && dtMs in 500L..6_000L && rx >= prevNotifRx && tx >= prevNotifTx) {
                        val dt = dtMs / 1000.0
                        dlBps = (rx - prevNotifRx) / dt
                        ulBps = (tx - prevNotifTx) / dt
                    } else {
                        dlBps = 0.0
                        ulBps = 0.0
                    }
                }
                prevNotifRx = rx
                prevNotifTx = tx
                prevNotifAt = now

                val badges = buildList {
                    add("$tr · ${carriers}C")
                    if (gaming) add("GAME")
                    if (pq) add("PQ")
                    if (ech) add("ECH")
                    if (rtt > 0) add("${rtt}ms")
                }.joinToString(" · ")
                val dlStr = formatShortRate(dlBps)
                val ulStr = formatShortRate(ulBps)
                val nextTitle = "AetherVPN · $badges"
                val nextText = if (localBlocked > 0L) "↓ $dlStr  ↑ $ulStr · $localBlocked blocked" else "↓ $dlStr  ↑ $ulStr"
                val roamGen = j.optLong("roam_generation", 0L)
                val roamConfGen = j.optLong("roam_confirmed_generation", 0L)
                val roamState = j.optNonNullString("roam_state", "")
                val pathReady = if (j.has("path_ready") && !j.isNull("path_ready")) {
                    j.optBoolean("path_ready", false)
                } else {
                    !roamState.equals("reconnecting", ignoreCase = true) && roamConfGen >= roamGen
                }

                val prevSub = liveTileSubtitle
                val rateSummary = if (pathReady) "↓ $dlStr · ↑ $ulStr" else ""
                liveTileSubtitle = when {
                    roamState.equals("failed", ignoreCase = true) -> "Couldn't connect"
                    roamState.equals("reconnecting", ignoreCase = true) || !pathReady -> "Reconnecting"
                    else -> "$tr · ↓$dlStr"
                }
                AetherServiceStateStore.update { cur ->
                    if (cur.disconnecting || sessionGen.get() != gen) {
                        cur
                    } else if (pathReady && roamConfGen >= cur.pendingRoamGen) {
                        cur.copy(
                            serviceRunning = true,
                            tunnelReady = true,
                            reconnecting = false,
                            roamFailed = false,
                            networkHandoffConfirmed = false,
                            confirmedRoamGen = roamConfGen,
                            activeTransport = tr,
                            liveRateLine = rateSummary
                        )
                    } else {
                        val isFailed = roamState.equals("failed", ignoreCase = true)
                        cur.copy(
                            serviceRunning = true,
                            tunnelReady = false,
                            reconnecting = !isFailed && (roamState.equals("reconnecting", ignoreCase = true) || cur.reconnecting),
                            roamFailed = isFailed,
                            confirmedRoamGen = roamConfGen,
                            liveRateLine = ""
                        )
                    }
                }

                val cfgNow = ConfigStore.load(this)
                val svcSnap = AetherServiceStateStore.snapshot
                val parsedTele = parseHorizonTelemetryJson(j.toString(), running = true)
                val pendNow = ConfigStore.loadPendingRouteSwitch(this)
                if (pendNow != null) {
                    when (reconcilePendingRouteSwitch(pendNow, svcSnap, parsedTele)) {
                        RouteSwitchOutcome.CONFIRMED_TARGET -> {
                            // Single-owner atomic confirmation: persists ONLY the snapshotted applied pair
                            // for pendNow (never newer unverified drafts from cfgNow) and clears pendNow.
                            ConfigStore.commitVerifiedRouteSwitch(this, pendNow, svcSnap, parsedTele)
                        }
                        RouteSwitchOutcome.SUPERSEDED -> {
                            if (!pendNow.retiredSuperseded) {
                                ConfigStore.retireSupersededPendingRouteSwitch(this, pendNow)
                            }
                        }
                        RouteSwitchOutcome.USING_FALLBACK,
                        RouteSwitchOutcome.PENDING -> Unit
                    }
                } else if (parsedTele.pathReady && parsedTele.routeId.isNotBlank() &&
                    ConfigStore.loadConfirmedRoutePair(this) == null
                ) {
                    // Initial connect with no prior ConfirmedRoutePair: commit ONLY the exact pair dialed
                    // for this active commandId (never an unrelated newer draft edited in cfgNow).
                    val dialedPair = if (activeDialedCommandId == svcSnap.commandId) activeDialedPair else null
                    if (dialedPair != null && parsedTele.routeId == dialedPair.primaryId) {
                        ConfigStore.saveConfirmedRoutePair(this, dialedPair)
                    }
                }
                val dispNow = resolveDisplayState(
                    cfg = cfgNow,
                    service = svcSnap,
                    telemetry = parsedTele,
                    nowElapsedMs = now,
                    pendingRouteSwitch = ConfigStore.loadPendingRouteSwitch(this)
                )
                val effectiveNotifTitle = if (dispNow.phase == ConnectionPhase.CONNECTED) nextTitle else dispNow.notificationTitle
                val effectiveNotifText = if (dispNow.phase == ConnectionPhase.CONNECTED) nextText else dispNow.notificationText
                if (effectiveNotifTitle != lastNotifTitle || effectiveNotifText != lastNotifText) {
                    updateNotificationIfCurrent(gen, effectiveNotifTitle, effectiveNotifText)
                }
                notifTickCount++
                if (notifTickCount == 1 || notifTickCount % 3 == 0) {
                    AetherWidgetProvider.updateAllWidgets(this, running = true, connecting = !pathReady, speedLine = if (pathReady) rateSummary else dispNow.subtitle)
                    if (liveTileSubtitle != prevSub) {
                        try {
                            TileService.requestListeningState(this, ComponentName(this, AetherTileService::class.java))
                        } catch (_: Throwable) {
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }, 1000L, 2000L, TimeUnit.MILLISECONDS)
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
        val cbLock = Any()
        var lastRoamedHandle = -1L
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val shouldRoam: Boolean
                val netTag: String
                synchronized(cbLock) {
                    val prev = lastNetwork
                    val wasActive = hadActiveNetwork
                    val wasLost = networkLostPending
                    lastNetwork = network
                    hadActiveNetwork = true
                    if (prev != network) {
                        // Prevent onLinkPropertiesChanged on the new Network from triggering a duplicate roaming teardown!
                        lastLinkSignature = ""
                        lastRoamedHandle = -1L
                    }
                    try {
                        setUnderlyingNetworks(arrayOf(network))
                    } catch (_: Throwable) {
                    }
                    // Wait for NET_CAPABILITY_VALIDATED if capabilities aren't validated yet so captive portals
                    // or associating Wi-Fi don't waste the roaming window; treat null caps as unvalidated!
                    val caps = try { cm.getNetworkCapabilities(network) } catch (_: Throwable) { null }
                    val validated = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    if (!validated) {
                        if (wasActive && (wasLost || (prev != null && prev != network))) {
                            networkLostPending = true
                        }
                        return
                    }
                    networkLostPending = false
                    val handle = network.networkHandle
                    val wantRoam = wasActive && (wasLost || (prev != null && prev != network))
                    shouldRoam = wantRoam && lastRoamedHandle != handle
                    if (shouldRoam) {
                        lastRoamedHandle = handle
                    }
                    netTag = buildNetworkProfileTag(cm, network)
                }
                vpnExecutor.execute {
                    try {
                        Aethermobile.setNetworkProfile(netTag)
                        if (shouldRoam && Aethermobile.isRunning()) {
                            requestCoreNetworkHandoff()
                        } else if (Aethermobile.isRunning()) {
                            AetherServiceStateStore.update { it.copy(networkOffline = false) }
                        }
                    } catch (_: Throwable) {
                    }
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                var netTag: String? = null
                var shouldTriggerHandoff = false
                synchronized(cbLock) {
                    val handle = network.networkHandle
                    if (network == lastNetwork && validated) {
                        if (networkLostPending && lastRoamedHandle != handle) {
                            networkLostPending = false
                            lastRoamedHandle = handle
                            netTag = buildNetworkProfileTag(cm, network)
                            shouldTriggerHandoff = true
                        }
                    }
                }
                if (validated && AetherServiceStateStore.snapshot.networkOffline) {
                    AetherServiceStateStore.update { cur ->
                        if (cur.networkOffline) cur.copy(networkOffline = false) else cur
                    }
                    refreshQuickTile()
                }
                if (!shouldTriggerHandoff) return
                val tag = netTag ?: return
                vpnExecutor.execute {
                    try {
                        Aethermobile.setNetworkProfile(tag)
                        if (Aethermobile.isRunning()) {
                            requestCoreNetworkHandoff()
                        }
                    } catch (_: Throwable) {
                    }
                }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val changed: Boolean
                synchronized(cbLock) {
                    if (network != lastNetwork) return
                    // Only watch interface + sorted IPv4 changes so routine IPv6 SLAAC/privacy-address rotations never tear down active tunnels!
                    val sig = (linkProperties.interfaceName ?: "") + "|" +
                        linkProperties.linkAddresses
                            .filter { it.address is Inet4Address }
                            .mapNotNull { it.address.hostAddress }
                            .sorted()
                            .joinToString(",")
                    val prevSig = lastLinkSignature
                    lastLinkSignature = sig
                    changed = prevSig.isNotEmpty() && prevSig != sig
                }
                // Trigger roaming on DHCP renewal or LTE<->5G bearer IPv4 change on the same Network handle!
                if (changed) {
                    vpnExecutor.execute {
                        try {
                            if (Aethermobile.isRunning()) {
                                requestCoreNetworkHandoff()
                            }
                        } catch (_: Throwable) {
                        }
                    }
                }
            }

            override fun onLost(network: Network) {
                var lostActive = false
                synchronized(cbLock) {
                    if (lastNetwork == network) {
                        lastNetwork = null
                        networkLostPending = true
                        lastLinkSignature = ""
                        lastRoamedHandle = -1L
                        lostActive = true
                        try {
                            setUnderlyingNetworks(null)
                        } catch (_: Throwable) {
                        }
                    }
                }
                if (lostActive) {
                    val lostNetGen = AetherServiceStateStore.nextNetworkGen()
                    AetherServiceStateStore.update { cur ->
                        cur.copy(
                            networkGen = lostNetGen,
                            networkOffline = true,
                            networkHandoffConfirmed = false,
                            autoRetryActive = true,
                            liveRateLine = ""
                        )
                    }
                    refreshQuickTile()
                }
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
        registerDozeWakeReceiver()
    }

    /**
     * Submits a command-tagged network handoff transition to Go and updates AetherServiceStateStore
     * ONLY when Go accepts the transition (debounced duplicates leave active telemetry intact).
     * Never clears reconnecting immediately — readiness is confirmed asynchronously once Go reports
     * path_ready=true and roam_confirmed_generation >= pendingRoamGen.
     */
    private fun requestCoreNetworkHandoff() {
        if (AetherServiceStateStore.snapshot.disconnecting) return
        val cmdId = AetherServiceStateStore.nextCommandId()
        val raw = try {
            Aethermobile.onNetworkChangedJSON(cmdId)
        } catch (_: Throwable) {
            ""
        }
        if (raw.isBlank()) return
        val obj = try { JSONObject(raw) } catch (_: Throwable) { return }
        val accepted = obj.optBoolean("accepted", false)
        val debounced = obj.optBoolean("debounced", false)
        val roamGen = obj.optLong("generation", 0L)
        val confGen = obj.optLong("confirmed_generation", 0L)
        val state = obj.optNonNullString("state", "")
        if (debounced || !accepted) {
            // Even when Go debounces a rapid network flap, connectivity has returned:
            // never leave the service latched in OFFLINE.
            if (AetherServiceStateStore.snapshot.networkOffline) {
                AetherServiceStateStore.update { cur ->
                    if (cur.networkOffline) cur.copy(networkOffline = false) else cur
                }
                refreshQuickTile()
            }
            return
        }
        val roamNetGen = AetherServiceStateStore.nextNetworkGen()
        AetherServiceStateStore.update { cur ->
            if (cur.disconnecting) {
                cur
            } else {
                cur.copy(
                    commandId = cmdId,
                    networkGen = roamNetGen,
                    pendingRoamGen = roamGen,
                    confirmedRoamGen = confGen,
                    networkOffline = false,
                    reconnecting = state != "connected",
                    roamFailed = false,
                    tunnelReady = false,
                    networkHandoffConfirmed = true,
                    liveRateLine = ""
                )
            }
        }
        refreshQuickTile()
    }

    private fun registerDozeWakeReceiver() {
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
                // Dispatch JNI call off Main Thread so BroadcastReceiver never ANRs!
                vpnExecutor.execute {
                    try {
                        if (Aethermobile.isRunning()) {
                            requestCoreNetworkHandoff()
                        }
                    } catch (_: Throwable) {
                    }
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
        lastNotifTitle = ""
        lastNotifText = ""
        appliedBypassApps = null
        appliedSplitAppMode = null
        appliedBypassLan = null
        appliedProtocolSignature = null
        systemLockdownEnabled = false
        systemAlwaysOnEnabled = false
        if (removeForeground) {
            AetherServiceStateStore.update { cur ->
                cur.copy(
                    serviceRunning = false,
                    tunnelReady = false,
                    connecting = false,
                    reconnecting = false,
                    roamFailed = false,
                    disconnecting = false,
                    networkOffline = false,
                    networkHandoffConfirmed = false,
                    pendingRoamGen = 0L,
                    confirmedRoamGen = 0L,
                    connectedSinceElapsedMs = 0L,
                    liveRateLine = ""
                )
            }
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
        val prevGen = sessionGen.get()
        val gen = sessionGen.incrementAndGet()
        isConnecting = false
        connectedSinceElapsedMs = 0L
        liveTileSubtitle = ""
        saveWasConnected(false, gen)
        stopLiveNotifLoop()
        unregisterRoamingCallback()
        cancelOlderDialAsync(prevGen)
        vpnExecutor.execute {
            if (sessionGen.get() == gen) {
                stopTunnelInternal(removeForeground = true)
                stopSelf()
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        val prevGen = sessionGen.get()
        val gen = sessionGen.incrementAndGet()
        isConnecting = false
        connectedSinceElapsedMs = 0L
        liveTileSubtitle = ""
        stopLiveNotifLoop()
        // Always release THIS Service instance's BroadcastReceiver + NetworkCallback immediately on Main Thread
        // (fast, non-blocking, prevents IntentReceiverLeaked & TooManyRequestsException without blocking 1.5s!)
        unregisterRoamingCallback()
        try {
            tunInterface?.close()
        } catch (_: Throwable) {
        }
        tunInterface = null
        cancelOlderDialAsync(prevGen)
        vpnExecutor.execute {
            if (sessionGen.get() == gen) {
                stopTunnelInternal(removeForeground = true)
            }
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
        val reconPi = PendingIntent.getForegroundService(
            this, 2, reconIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_aether_tile)
            .setContentIntent(pi)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .addAction(android.R.drawable.ic_popup_sync, "Reconnect", reconPi)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", stopPi)
            .build()
    }

    private fun updateNotificationIfCurrent(gen: Long, title: String, text: String) {
        if (sessionGen.get() != gen) return
        lastNotifTitle = title
        lastNotifText = text
        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(NOTIF_ID, buildNotification(title, text))
    }
}
