package dev.resonate

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.media.MediaRoute2Info
import android.media.MediaRoute2ProviderService
import android.media.RouteDiscoveryPreference
import android.media.RoutingSessionInfo
import android.os.Bundle
import android.os.IBinder
import android.util.Log

/**
 * Publishes discovered AirPlay receivers as system media routes, so a HomePod
 * shows up in the normal output switcher next to Bluetooth devices rather
 * than only inside this app.
 *
 * What this does and does not buy, stated plainly because it is easy to
 * assume more:
 *
 *  - It DOES put the speaker in the system picker, and tells us when someone
 *    chooses it, so we can connect without the user opening this app.
 *  - It does NOT make Android hand us another app's audio. No such mechanism
 *    exists for a third-party provider. Spotify reaches a Chromecast because
 *    it links the Cast SDK, not because of this service. Getting its audio
 *    still means AudioPlaybackCapture, which still needs consent from an
 *    Activity — so selecting a route connects the speaker and then asks.
 *  - Android's "tap to transfer" chip is driven by
 *    `StatusBarManager#updateMediaTapToTransferSenderDisplay`, behind a
 *    signature permission. A third-party app cannot render it.
 */
class ResonateRouteProvider : MediaRoute2ProviderService() {

    private val sessions = mutableMapOf<String, RoutingSessionInfo>()
    private var service: PlaybackService? = null
    private var discoveryWanted = false

    private val onRoutesChanged: () -> Unit = { publishRoutes() }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            service = (binder as? PlaybackService.LocalBinder)?.service
            // The provider can be started by the system with our app closed,
            // in which case nothing is browsing yet.
            if (discoveryWanted) service?.startDiscovery()
            publishRoutes()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
        }
    }

    override fun onCreate() {
        super.onCreate()
        RouteRegistry.addListener(onRoutesChanged)
        bindService(
            Intent(this, PlaybackService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
        publishRoutes()
    }

    override fun onDestroy() {
        RouteRegistry.removeListener(onRoutesChanged)
        runCatching { unbindService(connection) }
        service = null
        super.onDestroy()
    }

    override fun onDiscoveryPreferenceChanged(preference: RouteDiscoveryPreference) {
        // Only browse while something is actually looking. mDNS on Wi-Fi is
        // cheap but not free, and this service can outlive the picker.
        discoveryWanted = preference.shouldPerformActiveScan() ||
            preference.preferredFeatures.contains(FEATURE_REMOTE_AUDIO_PLAYBACK)
        if (discoveryWanted) service?.startDiscovery()
        publishRoutes()
    }

    private fun publishRoutes() {
        val routes = RouteRegistry.all().map { device ->
            MediaRoute2Info.Builder(device.address, device.name)
                // REMOTE_AUDIO_PLAYBACK alone is what a Cast-style sender
                // looks for. The general output switcher filters on
                // LIVE_AUDIO, which is normally reserved for system routes
                // (speaker, Bluetooth) -- claiming it is the only lever a
                // third-party provider has to appear there.
                .addFeature(FEATURE_LIVE_AUDIO)
                .addFeature(FEATURE_REMOTE_AUDIO_PLAYBACK)
                .addFeature(FEATURE_REMOTE_PLAYBACK)
                .setDescription(device.subtitle)
                .setVolumeHandling(MediaRoute2Info.PLAYBACK_VOLUME_VARIABLE)
                .setVolumeMax(100)
                .setVolume(DEFAULT_VOLUME)
                .build()
        }
        notifyRoutes(routes)
    }

    override fun onCreateSession(
        requestId: Long,
        packageName: String,
        routeId: String,
        sessionHints: Bundle?,
    ) {
        val device = RouteRegistry.find(routeId)
        if (device == null) {
            notifyRequestFailed(requestId, REASON_ROUTE_NOT_AVAILABLE)
            return
        }

        val sessionId = SESSION_PREFIX + routeId
        val info = RoutingSessionInfo.Builder(sessionId, packageName)
            .addSelectedRoute(routeId)
            .setName(device.name)
            .setVolumeHandling(MediaRoute2Info.PLAYBACK_VOLUME_VARIABLE)
            .setVolumeMax(100)
            .setVolume(DEFAULT_VOLUME)
            .build()
        sessions[sessionId] = info
        notifySessionCreated(requestId, info)

        Log.i(TAG, "route selected: ${device.name} by $packageName")
        startPlayback(device)
    }

    /**
     * Connect, then ask for capture consent.
     *
     * The consent dialog needs an Activity, and a service cannot show one, so
     * the Activity is launched with an extra telling it to go straight to the
     * projection prompt. Without this the user picks a speaker in the system
     * UI and nothing audible happens, which is worse than not appearing.
     */
    private fun startPlayback(device: Found) {
        service?.connect(device.address, device.port)
        startActivity(
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra(MainActivity.EXTRA_AUTO_CAPTURE, true)
                .putExtra(MainActivity.EXTRA_ADDRESS, device.address)
                .putExtra(MainActivity.EXTRA_PORT, device.port)
        )
    }

    override fun onReleaseSession(requestId: Long, sessionId: String) {
        sessions.remove(sessionId) ?: return
        service?.stopCapture()
        service?.stopTone()
        notifySessionReleased(sessionId)
    }

    override fun onSelectRoute(requestId: Long, sessionId: String, routeId: String) {
        val device = RouteRegistry.find(routeId) ?: return
        val current = sessions[sessionId] ?: return
        val updated = RoutingSessionInfo.Builder(current)
            .clearSelectedRoutes()
            .addSelectedRoute(routeId)
            .setName(device.name)
            .build()
        sessions[sessionId] = updated
        notifySessionUpdated(updated)
        startPlayback(device)
    }

    override fun onDeselectRoute(requestId: Long, sessionId: String, routeId: String) {
        service?.stopCapture()
    }

    override fun onTransferToRoute(requestId: Long, sessionId: String, routeId: String) {
        // Moving between our own receivers: same path as selecting one.
        onSelectRoute(requestId, sessionId, routeId)
    }

    override fun onSetRouteVolume(requestId: Long, routeId: String, volume: Int) {
        service?.setVolume(volume)
        publishRoutes()
    }

    override fun onSetSessionVolume(requestId: Long, sessionId: String, volume: Int) {
        val current = sessions[sessionId] ?: return
        service?.setVolume(volume)
        val updated = RoutingSessionInfo.Builder(current).setVolume(volume).build()
        sessions[sessionId] = updated
        notifySessionUpdated(updated)
    }

    private companion object {
        const val TAG = "RouteProvider"
        const val SESSION_PREFIX = "resonate:"
        const val DEFAULT_VOLUME = 80
        const val FEATURE_LIVE_AUDIO = "android.media.route.feature.LIVE_AUDIO"
        const val FEATURE_REMOTE_PLAYBACK =
            "android.media.route.feature.REMOTE_PLAYBACK"
        const val FEATURE_REMOTE_AUDIO_PLAYBACK =
            "android.media.route.feature.REMOTE_AUDIO_PLAYBACK"
    }
}
