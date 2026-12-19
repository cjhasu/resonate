package dev.resonate.core

interface AirPlayListener {
    /** @param state ordinal of the native SessionState enum. */
    fun onState(state: Int, detail: String)

    fun onReceiverFound(
        name: String,
        address: String,
        port: Int,
        deviceId: String,
        isHomePod: Boolean,
        model: String,
    )
}

enum class SessionState {
    IDLE, DISCOVERING, CONNECTING, PAIRING_REQUIRED, READY, STREAMING, ERROR;

    companion object {
        fun fromOrdinal(v: Int): SessionState = entries.getOrElse(v) { ERROR }
    }
}

class AirPlayBridge(deviceId: String, listener: AirPlayListener?) : AutoCloseable {
    private var handle: Long = nativeCreate(deviceId, listener)

    fun startDiscovery(): Boolean = nativeStartDiscovery(handle)

    /** Tone shaping, applied to every source. Index into AudioProfile. */
    fun setAudioProfile(profile: Int) = nativeSetAudioProfile(handle, profile)

    fun audioProfile(): Int = nativeAudioProfile(handle)

    /**
     * Transport counters as "key=value;key=value". A string rather than a
     * typed struct so a new counter needs no JNI signature change.
     */
    fun stats(): Map<String, String> =
        nativeStats(handle)
            .split(';')
            .filter { it.contains('=') }
            .associate { it.substringBefore('=') to it.substringAfter('=') }

    fun stopDiscovery() = nativeStopDiscovery(handle)

    fun connect(address: String, port: Int): SessionState =
        SessionState.fromOrdinal(nativeConnect(handle, address, port))

    fun pairWithPin(pin: String): SessionState =
        SessionState.fromOrdinal(nativePairWithPin(handle, pin))

    fun disconnect() = nativeDisconnect(handle)

    fun startStream(): Boolean = nativeStartStream(handle)
    fun stopStream() = nativeStopStream(handle)

    /** @return frames accepted; fewer than [frames] means the buffer is full. */
    fun pushAudio(samples: ShortArray, frames: Int): Int =
        nativePushAudio(handle, samples, frames)

    fun setVolumePercent(percent: Int): Boolean =
        nativeSetVolumePercent(handle, percent)

    fun lastError(): String = nativeLastError(handle)

    override fun close() {
        if (handle != 0L) {
            nativeDestroy(handle)
            handle = 0L
        }
    }

    private external fun nativeCreate(deviceId: String, listener: AirPlayListener?): Long
    private external fun nativeDestroy(handle: Long)
    private external fun nativeStats(handle: Long): String
    private external fun nativeSetAudioProfile(handle: Long, profile: Int)
    private external fun nativeAudioProfile(handle: Long): Int
    private external fun nativeStartDiscovery(handle: Long): Boolean
    private external fun nativeStopDiscovery(handle: Long)
    private external fun nativeConnect(handle: Long, address: String, port: Int): Int
    private external fun nativePairWithPin(handle: Long, pin: String): Int
    private external fun nativeDisconnect(handle: Long)
    private external fun nativeStartStream(handle: Long): Boolean
    private external fun nativeStopStream(handle: Long)
    private external fun nativePushAudio(handle: Long, samples: ShortArray, frames: Int): Int
    private external fun nativeSetVolumePercent(handle: Long, percent: Int): Boolean
    private external fun nativeLastError(handle: Long): String

    companion object {
        init { System.loadLibrary("resonate_jni") }
    }
}
