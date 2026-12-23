package io.github.getmikan.citrus.example

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.Build
import io.github.getmikan.citrus.sdk.Sdk
import io.github.getmikan.citrus.sdk.SocketProtector
import java.io.File
import java.util.concurrent.Executors

/**
 * Minimal VpnService integration for a consuming app, not a standalone UI.
 * The activity must obtain user consent with VpnService.prepare() before
 * starting this foreground service. Use the manifest fragment in README.
 */
class ExampleVpnService : VpnService() {
    private val worker = Executors.newSingleThreadExecutor()
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val manager = getSystemService(NotificationManager::class.java)
        val notification = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel("citrus", "Citrus VPN", NotificationManager.IMPORTANCE_LOW)
            )
            Notification.Builder(this, "citrus")
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        startForeground(
            1, notification
                .setContentTitle("Powered by Citrus")
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setOngoing(true)
                .build()
        )
        worker.execute {
            try {
                if (tun != null) return@execute
                Sdk.initialize(File(filesDir, "citrus-sdk").absolutePath)
                Sdk.setSocketProtector(object : SocketProtector {
                    override fun protect(fd: Int): Boolean = this@ExampleVpnService.protect(fd)
                })
                Sdk.validateConfig(CONFIG)
                // Match fake-ip-range in YAML; Android owns routes and DNS.
                val descriptor = Builder()
                    .setSession("Citrus")
                    .setMtu(1500)
                    .setBlocking(false)
                    .addAddress("198.18.0.1", 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("198.18.0.2")
                    // Defense in depth: exclude the host app's own traffic,
                    // including any non-core socket outside the protect hook.
                    .addDisallowedApplication(packageName)
                    .establish() ?: error("VPN consent revoked or establish failed")
                tun = descriptor
                // The SDK duplicates the nonblocking raw-IP descriptor.
                // Keep the original open until Stop completes.
                Sdk.start(CONFIG, descriptor.fd)
            } catch (e: Exception) {
                android.util.Log.e("CitrusExample", "Could not start VPN", e)
                stopEngine()
                stopSelf()
            }
        }
        // Never restart a personal VPN automatically after process death.
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        worker.execute { stopEngine(); stopSelf() }
        super.onRevoke()
    }

    override fun onDestroy() {
        worker.execute { stopEngine() }
        worker.shutdown()
        super.onDestroy()
    }

    private fun stopEngine() {
        try {
            Sdk.stop()
        } catch (e: Exception) {
            android.util.Log.w("CitrusExample", "Core stop failed", e)
        } finally {
            try { tun?.close() } catch (e: Exception) {
                android.util.Log.w("CitrusExample", "Descriptor close failed", e)
            } finally { tun = null }
            try { Sdk.setSocketProtector(null) } catch (_: Exception) { }
        }
    }

    companion object {
        private val CONFIG = """
            mode: rule
            ipv6: false
            tun:
              enable: true
              stack: mips
              mtu: 1500
              auto-route: false
              auto-detect-interface: false
              dns-hijack:
                - any:53
            dns:
              enable: true
              ipv6: false
              enhanced-mode: fake-ip
              fake-ip-range: 198.18.0.1/16
              nameserver:
                - 1.1.1.1
            rules:
              - MATCH,DIRECT
        """.trimIndent()
    }
}
