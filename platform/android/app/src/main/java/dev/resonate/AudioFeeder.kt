package dev.resonate

import dev.resonate.core.AirPlayBridge
import kotlin.concurrent.thread
import kotlin.math.PI
import kotlin.math.sin

/**
 * Feeds PCM into the native sender.
 *
 * The receiver paces playback itself, so this only has to keep the ring
 * buffer from running dry: push a little, sleep a little. Pushing as fast as
 * the buffer accepts would spin a core for nothing.
 *
 * A tone is deliberately the first source. It proved the path on desktop and
 * it removes every other variable -- no decoder, no file permissions, no
 * other app's audio -- so if the HomePod plays this, the Android path works.
 */
class AudioFeeder(private val bridge: AirPlayBridge) {

    @Volatile private var running = false
    private var worker: Thread? = null

    /** 44.1 kHz stereo, matching what the session negotiates. */
    fun startTone(hz: Double = 440.0) {
        // The stream is opened by PlaybackService before this is called: it
        // is the only place that knows whether the session is still alive and
        // can redial a stale one.
        if (running) return
        running = true
        worker = thread(name = "resonate-feeder", isDaemon = true) {
            val frames = 1024
            val buf = ShortArray(frames * 2)
            var phase = 0.0
            val step = 2.0 * PI * hz / SAMPLE_RATE
            while (running) {
                for (i in 0 until frames) {
                    val v = (sin(phase) * 0.25 * Short.MAX_VALUE).toInt().toShort()
                    buf[i * 2] = v
                    buf[i * 2 + 1] = v
                    phase += step
                    if (phase > 2.0 * PI) phase -= 2.0 * PI
                }
                val written = bridge.pushAudio(buf, frames)
                // The buffer is full: wait roughly the span we just wrote
                // rather than busy-looping on a full ring.
                if (written < frames) {
                    Thread.sleep(20)
                } else {
                    Thread.sleep((frames * 1000L / SAMPLE_RATE) / 2)
                }
            }
        }
    }

    fun stop() {
        running = false
        worker?.join(500)
        worker = null
        bridge.stopStream()
    }

    private companion object {
        const val SAMPLE_RATE = 44100
    }
}
