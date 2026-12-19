package dev.resonate

import android.media.MediaRoute2Info
import android.media.MediaRoute2ProviderService
import android.media.RouteDiscoveryPreference
import android.os.Bundle

/**
 * Publishes discovered AirPlay receivers as system media routes, so a HomePod
 * shows up in the normal output switcher next to Bluetooth devices rather
 * than only inside this app.
 *
 * Worth knowing what this does *not* buy: Android's "tap to transfer" chip —
 * the animated card that appears when you hold a phone near a speaker — is
 * driven by `StatusBarManager#updateMediaTapToTransferSenderDisplay`, which
 * is gated behind a system signature permission. A third-party app can
 * publish routes but cannot render that chip.
 */
class ResonateRouteProvider : MediaRoute2ProviderService() {

    private val routes = mutableMapOf<String, MediaRoute2Info>()

    override fun onDiscoveryPreferenceChanged(preference: RouteDiscoveryPreference) {
        // Discovery is driven by the playback service's mDNS browser; this
        // callback only tells us whether anything is listening.
    }

    fun publish(id: String, name: String) {
        val route = MediaRoute2Info.Builder(id, name)
            .addFeature(FEATURE_REMOTE_AUDIO_PLAYBACK)
            .setDescription("AirPlay")
            .setVolumeHandling(MediaRoute2Info.PLAYBACK_VOLUME_VARIABLE)
            .setVolumeMax(100)
            .build()
        routes[id] = route
        notifyRoutes(routes.values.toList())
    }

    // The framework signature is (requestId, sessionId, routeId) with both
    // strings non-null; getting the order or nullability wrong means this
    // overrides nothing and the class stays abstract.
    override fun onSelectRoute(requestId: Long, sessionId: String, routeId: String) {
        // Hand off to PlaybackService; see README for the binding sequence.
    }

    override fun onDeselectRoute(requestId: Long, sessionId: String, routeId: String) {}
    override fun onReleaseSession(requestId: Long, sessionId: String) {}
    override fun onCreateSession(
        requestId: Long,
        packageName: String,
        routeId: String,
        sessionHints: Bundle?,
    ) {
    }

    override fun onSetRouteVolume(requestId: Long, routeId: String, volume: Int) {}
    override fun onSetSessionVolume(requestId: Long, sessionId: String, volume: Int) {}
    override fun onTransferToRoute(requestId: Long, sessionId: String, routeId: String) {}

    private companion object {
        const val FEATURE_REMOTE_AUDIO_PLAYBACK =
            "android.media.route.feature.REMOTE_AUDIO_PLAYBACK"
    }
}
