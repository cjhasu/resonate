package dev.resonate.core

/** Callbacks from the native AAP session. Invoked on the reader thread. */
interface AapListener {
    /**
     * @param noiseControl 0 unknown, 1 off, 2 ANC, 3 transparency, 4 adaptive
     * @param leftPercent  battery 0..100, or -1 when the bud did not report
     */
    fun onDeviceState(
        noiseControl: Int,
        leftPercent: Int,
        rightPercent: Int,
        casePercent: Int,
        inEar: Boolean,
    )
}

enum class NoiseControl(val wire: Int) {
    OFF(1), ANC(2), TRANSPARENCY(3), ADAPTIVE(4);

    companion object {
        fun fromWire(v: Int): NoiseControl? = entries.firstOrNull { it.wire == v }
    }
}

/**
 * Thin owner of the native AAP session. Holds no socket: [AirPodsConnection]
 * pumps frames in and out.
 */
class AapBridge(listener: AapListener?) : AutoCloseable {
    private var handle: Long = nativeCreate(listener)

    fun start() = nativeStart(handle)
    fun isReady() = nativeIsReady(handle)

    /** Drains queued frames. Write each to the L2CAP socket in order. */
    fun drainOutbound(): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        while (true) {
            val frame = nativeNextOutbound(handle) ?: break
            out += frame
        }
        return out
    }

    fun onInbound(data: ByteArray, length: Int) = nativeOnInbound(handle, data, length)

    fun setNoiseControl(mode: NoiseControl) = nativeSetNoiseControl(handle, mode.wire)

    fun cycleNoiseControl(): NoiseControl? =
        NoiseControl.fromWire(nativeCycleNoiseControl(handle))

    fun setConversationalAwareness(enabled: Boolean) =
        nativeSetConversationalAwareness(handle, enabled)

    override fun close() {
        if (handle != 0L) {
            nativeDestroy(handle)
            handle = 0L
        }
    }

    private external fun nativeCreate(listener: AapListener?): Long
    private external fun nativeDestroy(handle: Long)
    private external fun nativeStart(handle: Long)
    private external fun nativeNextOutbound(handle: Long): ByteArray?
    private external fun nativeOnInbound(handle: Long, data: ByteArray, length: Int)
    private external fun nativeSetNoiseControl(handle: Long, mode: Int)
    private external fun nativeCycleNoiseControl(handle: Long): Int
    private external fun nativeSetConversationalAwareness(handle: Long, enabled: Boolean)
    private external fun nativeIsReady(handle: Long): Boolean

    companion object {
        init { System.loadLibrary("resonate_jni") }
    }
}
