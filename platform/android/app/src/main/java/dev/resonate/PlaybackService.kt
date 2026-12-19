package dev.resonate

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.net.wifi.WifiManager
import android.os.Binder
import android.os.IBinder
import android.os.PowerManager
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
    private var feeder: AudioFeeder? = null
    private var capture: CaptureFeeder? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    var onStateChanged: ((SessionState, String) -> Unit)? = null
    var onReceiver: ((String, String, Int, String) -> Unit)? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
        // Only mediaPlayback here. The manifest also declares mediaProjection,
        // and the untyped startForeground() asserts *every* declared type --
        // which Android 14+ validates against a live screen-capture consent
        // token. At onCreate there is none, so that call threw a
        // SecurityException and the service died before it ever ran.
        startForeground(
            NOTIFICATION_ID,
            buildNotification("Idle"),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK,
        )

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
        releaseLocks()
        feeder?.stop()
        feeder = null
        capture?.stop()
        capture = null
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

    fun setAudioProfile(profile: AudioProfile) =
        bridge?.setAudioProfile(profile.ordinal)

    /** Transport counters for the diagnostics screen. */
    fun stats(): Map<String, String> = bridge?.stats() ?: emptyMap()

    /** Feeds decoded PCM to the sender. Returns frames accepted. */
    fun pushAudio(samples: ShortArray, frames: Int): Int =
        bridge?.pushAudio(samples, frames) ?: 0

    /**
     * Plays a test tone to the connected receiver. This is the end-to-end
     * check: it exercises the whole negotiation and the audio path with no
     * decoder or file access in the way.
     */
    /**
     * Held only while audio is actually flowing.
     *
     * The foreground notification keeps the process alive, and that is all it
     * does: it does not keep the CPU scheduled or the Wi-Fi radio out of power
     * save. With the screen off, the pacing thread stops being run often
     * enough and the radio starts batching frames; the receiver sees the
     * stream stall, closes the RTSP session, and our next write comes back
     * EPIPE -- which surfaces as "broken pipe".
     *
     * Acquired on demand rather than in onCreate: a wake lock held for the
     * life of the service is a battery complaint waiting to happen.
     */
    private fun holdLocks() {
        if (wakeLock != null) return
        wakeLock = getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "resonate:stream")
            .apply {
                setReferenceCounted(false)
                acquire()
            }

        // LOW_LATENCY rather than HIGH_PERF: it asks the driver to stop
        // batching as well as to stay awake, which is the half that was
        // adding delay before the connection dropped.
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        wifiLock = wifi.createWifiLock(
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY,
            "resonate:stream",
        ).apply {
            setReferenceCounted(false)
            acquire()
        }
        Log.i(TAG, "wake and wifi locks held")
    }

    private fun releaseLocks() {
        if (wakeLock == null && wifiLock == null) return
        runCatching { wakeLock?.release() }
        wakeLock = null
        runCatching { wifiLock?.release() }
        wifiLock = null
        Log.i(TAG, "wake and wifi locks released")
    }

    fun startTone(): Boolean {
        val b = bridge ?: return false
        holdLocks()
        if (feeder == null) feeder = AudioFeeder(b)
        feeder?.startTone()
        return true
    }

    fun stopTone() {
        feeder?.stop()
        feeder = null
        if (capture == null) releaseLocks()
    }

    /**
     * Streams whatever other apps are playing. [resultCode] and [data] come
     * straight from the MediaProjection consent dialog; the service must
     * already be in the foreground with the mediaProjection type before the
     * projection is created, which it is.
     */
    fun startCapture(resultCode: Int, data: Intent): Boolean {
        val b = bridge ?: return false
        stopCapture()
        holdLocks()
        // The user has just granted the projection, so the service may now
        // claim the mediaProjection type. It has to claim it *before* the
        // projection is used, or createVirtualDisplay/AudioRecord fails.
        setServiceType(
            "Capturing phone audio",
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK or
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION,
        )
        val mgr = getSystemService(MediaProjectionManager::class.java)
        val projection = mgr.getMediaProjection(resultCode, data) ?: run {
            demoteToPlayback()
            return false
        }
        // Android stops a projection when the user revokes it; without a
        // callback registered, newer releases throw on creation.
        projection.registerCallback(object : MediaProjection.Callback() {
            override fun onStop() {
                Log.i(TAG, "projection revoked")
                stopCapture()
            }
        }, null)
        capture = CaptureFeeder(projection, b)
        if (capture?.start() != true) {
            capture = null
            demoteToPlayback()
            return false
        }
        return true
    }

    fun stopCapture() {
        val had = capture != null
        capture?.stop()
        capture = null
        if (had) demoteToPlayback()
        if (feeder == null) releaseLocks()
    }

    /** Drops the mediaProjection claim once capture is over. */
    private fun demoteToPlayback() =
        setServiceType("Idle", ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK)

    private fun setServiceType(text: String, type: Int) {
        runCatching { startForeground(NOTIFICATION_ID, buildNotification(text), type) }
            .onFailure { Log.e(TAG, "startForeground(type=$type) failed", it) }
    }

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
        model: String,
    ) {
        Log.i(TAG, "found $name at $address:$port homepod=$isHomePod model=$model")
        // The route provider has its own lifecycle and may be running with
        // no Activity bound, so receivers go to the registry regardless of
        // whether anyone is listening on the callback below.
        RouteRegistry.put(Found(name, address, port, model))
        onReceiver?.invoke(name, address, port, model)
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
