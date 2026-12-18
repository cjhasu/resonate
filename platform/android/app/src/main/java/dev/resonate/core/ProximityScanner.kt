package dev.resonate.core

import android.annotation.SuppressLint
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.os.SystemClock
import android.util.Log

/**
 * Approximates Apple's tap-to-transfer with BLE signal strength.
 *
 * The real gesture uses U1 ultra-wideband ranging plus Apple's Continuity
 * advertisement, and the HomePod only accepts that handshake from an Apple
 * device, so it cannot be reproduced. What can be reproduced is the *intent*:
 * notice when the phone is near the speaker and offer to move playback.
 *
 * RSSI is noisy — reflections and body blocking swing it by 10 dB or more —
 * so a bare threshold fires constantly as you walk past. Two guards fix that:
 *
 *  - a median over a short window, which rejects single-sample spikes
 *  - hysteresis: entering requires a stronger signal than leaving, so the
 *    trigger cannot chatter at the boundary
 *
 * An NFC tag behind the speaker is more reliable than any of this, and the
 * two are complementary: the tag for deliberate taps, this for walking in.
 */
class ProximityScanner(
    private val scanner: BluetoothLeScanner,
    private val onNear: (address: String) -> Unit,
    private val onFar: (address: String) -> Unit,
) {
    private data class Track(
        val samples: ArrayDeque<Int> = ArrayDeque(),
        var near: Boolean = false,
        var lastSeenMs: Long = 0,
    )

    private val tracks = mutableMapOf<String, Track>()

    private val callback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            handle(result)
        }

        override fun onScanFailed(errorCode: Int) {
            Log.w(TAG, "BLE scan failed: $errorCode")
        }
    }

    @SuppressLint("MissingPermission")
    fun start() {
        val settings = ScanSettings.Builder()
            // Balanced rather than low-latency: this runs for hours and the
            // trigger does not need sub-second response.
            .setScanMode(ScanSettings.SCAN_MODE_BALANCED)
            .build()
        runCatching { scanner.startScan(null, settings, callback) }
            .onFailure { Log.w(TAG, "could not start scan", it) }
    }

    @SuppressLint("MissingPermission")
    fun stop() {
        runCatching { scanner.stopScan(callback) }
        tracks.clear()
    }

    private fun handle(result: ScanResult) {
        val address = result.device?.address ?: return
        val track = tracks.getOrPut(address) { Track() }
        track.lastSeenMs = SystemClock.elapsedRealtime()

        track.samples.addLast(result.rssi)
        while (track.samples.size > WINDOW) track.samples.removeFirst()
        if (track.samples.size < WINDOW) return

        val median = track.samples.sorted()[WINDOW / 2]

        if (!track.near && median >= NEAR_DBM) {
            track.near = true
            onNear(address)
        } else if (track.near && median <= FAR_DBM) {
            track.near = false
            onFar(address)
        }
    }

    companion object {
        private const val TAG = "ProximityScanner"
        private const val WINDOW = 7

        /** Roughly arm's length through open air. Tune per room. */
        private const val NEAR_DBM = -55

        /** Must be clearly weaker than [NEAR_DBM] or the trigger chatters. */
        private const val FAR_DBM = -70
    }
}
