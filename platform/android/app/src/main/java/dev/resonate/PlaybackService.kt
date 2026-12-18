package dev.resonate

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Binder
import android.os.IBinder
import android.util.Log
import dev.resonate.core.AirPlayBridge
import dev.resonate.core.AirPlayListener
import dev.resonate.core.SessionState

/**
 * Owns the AirPlay session for as long as audio is playing.
 *
 * Two things here exist specifically because of Android:
 *
 *  - the MulticastLock. Without it the Wi-Fi driver drops multicast frames
 *    once the screen turns off, and mDNS discovery stops finding anything
 *    with no error to show for it.
 *  - the foreground notification. A background service streaming audio is
 *    killed within minutes on recent releases.
 */
class PlaybackService : Service(), AirPlayListener {

    inner class LocalBinder : Binder() {
        val service: PlaybackService get() = this@PlaybackService
    }

    private val binder = LocalBinder()
    private var bridge: AirPlayBridge? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    var onStateChanged: ((SessionState, String) -> Unit)? = null
    var onReceiver: ((String, String, Int) -> Unit)? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
        startForeground(NOTIFICATION_ID, buildNotification("Idle"))

        val wifi = getSystemService(Context.WIFI_SERVICE) as WifiManager
        multicastLock = wifi.createMulticastLock("resonate-mdns").apply {
            setReferenceCounted(true)
            acquire()
        }

        // A stable per-install identifier: the receiver ties the stored
        // pairing to it, so regenerating it would force re-pairing.
        bridge = AirPlayBridge(DeviceIdentity.get(this), this)
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        bridge?.close()
        bridge = null
        runCatching { multicastLock?.release() }
        multicastLock = null
        super.onDestroy()
    }

    fun startDiscovery() = bridge?.startDiscovery() ?: false
    fun connect(address: String, port: Int) = bridge?.connect(address, port)
    fun pairWithPin(pin: String) = bridge?.pairWithPin(pin)
    fun setVolume(percent: Int) = bridge?.setVolumePercent(percent)

    /** Feeds decoded PCM to the sender. Returns frames accepted. */
    fun pushAudio(samples: ShortArray, frames: Int): Int =
        bridge?.pushAudio(samples, frames) ?: 0

    override fun onState(state: Int, detail: String) {
        val s = SessionState.fromOrdinal(state)
        Log.i(TAG, "state=$s $detail")
        updateNotification(
            when (s) {
                SessionState.STREAMING -> "Playing"
                SessionState.READY -> "Connected"
                SessionState.PAIRING_REQUIRED -> "Enter the PIN shown on the speaker"
                SessionState.ERROR -> detail.ifEmpty { "Error" }
                else -> s.name.lowercase().replaceFirstChar { it.uppercase() }
            }
        )
        onStateChanged?.invoke(s, detail)
    }

    override fun onReceiverFound(
        name: String,
        address: String,
        port: Int,
        deviceId: String,
        isHomePod: Boolean,
    ) {
        Log.i(TAG, "found $name at $address:$port homepod=$isHomePod")
        onReceiver?.invoke(name, address, port)
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                "Playback",
                NotificationManager.IMPORTANCE_LOW,
            )
        )
    }

    private fun buildNotification(text: String): Notification =
        Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Resonate")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_headset)
            .setOngoing(true)
            .build()

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java)
            .notify(NOTIFICATION_ID, buildNotification(text))
    }

    companion object {
        private const val TAG = "PlaybackService"
        private const val CHANNEL_ID = "resonate.playback"
        private const val NOTIFICATION_ID = 1
    }
}
