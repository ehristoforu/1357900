package org.mimify.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.VpnService
import android.net.VpnService.Builder as VpnBuilder
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import kotlinx.coroutines.flow.MutableStateFlow
import java.net.InetAddress
import org.json.JSONObject
import org.mimify.client.core.MimifyNative
import java.io.File
import java.util.concurrent.Executors

class MimifyVpnService : VpnService() {

    private val worker = Executors.newSingleThreadExecutor()
    private var tunPfd: ParcelFileDescriptor? = null
    private var currentStrategy: String? = null
    private var autoMode: Boolean = true
    private var lastNetwork: Network? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private val networkListener = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val previous = lastNetwork
            lastNetwork = network
            if (previous != null && previous != network && running.value) {
                adaptToNetwork()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        createChannel()
        val connectivity = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        networkCallback = networkListener
        runCatching { connectivity?.registerDefaultNetworkCallback(networkListener) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val strategy = intent.getStringExtra(EXTRA_STRATEGY)?.takeIf { it.isNotBlank() }
                autoMode = strategy == null
                startTunnel(strategy)
            }
            else -> {
                if (!running.value) stopSelf()
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        runCatching { MimifyNative.nativeClearProtectTarget() }
        runCatching { MimifyNative.nativeStopTun() }
        closePfd()
        val connectivity = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        networkCallback?.let { runCatching { connectivity?.unregisterNetworkCallback(it) } }
        worker.shutdownNow()
        status.value = "Отключено"
        running.value = false
        activeStrategy.value = ""
        super.onDestroy()
    }

    fun protectSocket(fd: Int): Boolean = runCatching { protect(fd) }.getOrDefault(false)

    private fun startTunnel(strategy: String?) {
        status.value = "Подключение..."
        startForegroundNotification()
        worker.execute {
            stopNativeOnly()
            closePfd()
            val established = establishInterface()
            if (established == null) {
                status.value = "Не удалось создать VPN-интерфейс"
                running.value = false
                stopForegroundCompat()
                stopSelf()
                return@execute
            }
            tunPfd = established
            currentStrategy = strategy
            runCatching { MimifyNative.nativeSetProtectTarget(this) }
            val result = startNative(established.fd, strategy)
            if (result.ok) {
                running.value = true
                activeStrategy.value = strategy ?: "auto"
                status.value = "Защищённый туннель активен"
            } else {
                status.value = "Ошибка ядра: ${result.error}"
                running.value = false
                closePfd()
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun establishedStartConfig(strategy: String?): String {
        val settings = AppPrefs.load(this)
        val json = JSONObject()
            .put("config_dir", File(filesDir, "mimify").absolutePath)
            .put("mtu", 1500)
            .put("drop_quic", settings.dropQuic)
            .put("udp_fake", settings.udpFake)
            .put("udp_fake_repeats", 1)
            .put("udp_fake_payload", "stun_binding")
            .put("dns_mode", if (settings.doh) "doh" else "udp")
            .put("timeout_ms", 3000)
        if (strategy != null) json.put("strategy", strategy)
        return json.toString()
    }

    private fun startNative(fd: Int, strategy: String?): NativeResult {
        val raw = runCatching {
            MimifyNative.nativeStartTun(fd, establishedStartConfig(strategy))
        }.getOrElse { return NativeResult(false, it.message ?: "native error") }
        val parsed = runCatching { JSONObject(raw) }.getOrNull()
            ?: return NativeResult(false, "invalid native response")
        val ok = parsed.optBoolean("ok", false)
        return NativeResult(ok, parsed.optString("error"))
    }

    private fun establishInterface(): ParcelFileDescriptor? {
        return runCatching {
            val settings = AppPrefs.load(this)
            val builder = VpnBuilder()
                .setSession("mimify")
                .setMtu(1500)
                .addAddress("10.111.222.2", 32)
                .addAddress("fd00:1111::2", 128)
                .addDnsServer("10.111.222.1")
                .addDnsServer("fd00:1111::1")
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDisallowedApplication(packageName)
            for (pkg in settings.excludedPackages) {
                if (pkg == packageName) continue
                runCatching { builder.addDisallowedApplication(pkg) }
            }
            if (settings.excludeLan) {
                applyLanExclusion(builder)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            val pfd = builder.establish()
            if (pfd != null) {
                @Suppress("DEPRECATION")
                setUnderlyingNetworks(null)
            }
            pfd
        }.getOrNull()
    }

    private fun applyLanExclusion(builder: VpnBuilder) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val prefixes = listOf(
            "10.0.0.0" to 8,
            "172.16.0.0" to 12,
            "192.168.0.0" to 16,
            "169.254.0.0" to 16,
            "127.0.0.0" to 8,
        )
        for ((address, bits) in prefixes) {
            runCatching {
                builder.excludeRoute(IpPrefix(InetAddress.getByName(address), bits))
            }
        }
        runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName("fe80::"), 10)) }
    }

    private fun adaptToNetwork() {
        if (!autoMode) return
        val power = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val wakeLock = power?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "mimify:handover")
        runCatching { wakeLock?.acquire(15_000L) }
        worker.execute {
            val pfd = tunPfd ?: return@execute
            if (!running.value) return@execute
            val settings = AppPrefs.load(this)
            val networkProfile = NetworkProfile.fromKey(settings.networkProfile)
            val profile = NetworkProfileContext.profileJson(
                this,
                networkProfile,
                settings.networkInterface,
                settings.ssid,
            )
            val tuned = runCatching {
                MimifyNative.nativeTune(
                    profile,
                    JSONObject()
                        .put("timeout_ms", 3000)
                        .put("max_targets", 5)
                        .toString(),
                )
            }.getOrNull() ?: return@execute
            val best = runCatching {
                val report = JSONObject(tuned).optJSONObject("report")
                if (report == null || report.isNull("best")) "" else report.optString("best")
            }.getOrDefault("")
            val strategy = best.takeIf { it.isNotBlank() }
            val updateConfig = JSONObject()
                .put("config_dir", File(filesDir, "mimify").absolutePath)
            if (strategy != null) updateConfig.put("strategy", strategy)
            val updated = runCatching {
                JSONObject(MimifyNative.nativeUpdateStrategy(updateConfig.toString()))
            }.getOrNull()
            if (updated?.optBoolean("ok", false) == true && pfd.fd >= 0) {
                activeStrategy.value = strategy ?: "auto"
                status.value = "Сеть изменена, стратегия обновлена без разрыва сессии"
                notifyStrategyChange(strategy ?: "auto")
            } else {
                val result = startNative(pfd.fd, strategy)
                if (result.ok) {
                    activeStrategy.value = strategy ?: "auto"
                    status.value = "Сеть изменена, стратегия обновлена"
                    notifyStrategyChange(strategy ?: "auto")
                } else {
                    status.value = "Сеть изменена, ошибка ядра: ${result.error}"
                }
            }
            runCatching { wakeLock?.let { if (it.isHeld) it.release() } }
        }
    }

    private fun stopTunnel() {
        worker.execute {
            stopNativeOnly()
            closePfd()
            running.value = false
            activeStrategy.value = ""
            status.value = "Отключено"
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun stopNativeOnly() {
        runCatching { MimifyNative.nativeStopTun() }
        runCatching { MimifyNative.nativeClearProtectTarget() }
    }

    private fun closePfd() {
        runCatching { tunPfd?.close() }
        tunPfd = null
    }

    private fun startForegroundNotification() {
        val intent = Intent(this, MainActivity::class.java)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0
        val pending = PendingIntent.getActivity(this, 0, intent, flags)
        val notification = buildNotification(pending)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(pending: PendingIntent): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }
        val stopIntent = Intent(this, MimifyVpnService::class.java).setAction(ACTION_STOP)
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0,
        )
        return builder
            .setContentTitle("mimify")
            .setContentText("Локальный профиль активен: ${activeStrategy.value.ifBlank { "auto" }}")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pending)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Остановить", stopPending)
            .setOngoing(true)
            .build()
    }

    private fun notifyStrategyChange(strategy: String) {
        val manager = getSystemService(NotificationManager::class.java)
        val pending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("mimify")
            .setContentText("Стратегия обновлена: $strategy")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pending)
            .setAutoCancel(true)
            .build()
        runCatching { manager?.notify(NOTIFICATION_ID + 1, notification) }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_LOW,
        )
        manager.createNotificationChannel(channel)
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private data class NativeResult(val ok: Boolean, val error: String)

    companion object {
        const val ACTION_START = "org.mimify.client.action.START"
        const val ACTION_STOP = "org.mimify.client.action.STOP"
        const val EXTRA_STRATEGY = "strategy"
        private const val CHANNEL_ID = "mimify_vpn"
        private const val NOTIFICATION_ID = 41

        val running = MutableStateFlow(false)
        val status = MutableStateFlow("Отключено")
        val activeStrategy = MutableStateFlow("")

        fun isRunning(): Boolean = running.value

        fun start(context: Context, strategy: String?) {
            val intent = Intent(context, MimifyVpnService::class.java)
                .setAction(ACTION_START)
            if (!strategy.isNullOrBlank()) {
                intent.putExtra(EXTRA_STRATEGY, strategy)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, MimifyVpnService::class.java)
                .setAction(ACTION_STOP)
            runCatching { context.startService(intent) }
        }
    }
}
