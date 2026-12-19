package dev.resonate

import android.annotation.SuppressLint
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioPlaybackCaptureConfiguration
import android.media.AudioRecord
import android.media.projection.MediaProjection
import android.util.Log
import dev.resonate.core.AirPlayBridge
import kotlin.concurrent.thread

/**
 * Captures what other apps are playing and feeds it to the AirPlay sender.
 *
 * This is Android's sanctioned route to another app's audio. Two things are
 * worth knowing before debugging silence:
 *
 *  - An app can refuse capture by setting `allowAudioPlaybackCapture=false`.
 *    Most music apps permit it; a few (SoundCloud, Audible, Pandora at the
 *    time of writing) do not, and a refusal looks exactly like silence --
 *    the AudioRecord simply reads zeroes.
 *  - Capture copies the stream, it does not intercept it, so the phone keeps
 *    playing too. Turn the phone's media volume down and let the speaker
 *    carry it.
 *
 * USAGE_MEDIA/GAME/UNKNOWN are the only usages capture is permitted for;
 * notifications and calls are excluded by the platform, which is why a
 * ringtone will not leak into the stream.
 */
class CaptureFeeder(
    private val projection: MediaProjection,
    private val bridge: AirPlayBridge,
) {
    @Volatile private var running = false
    private var worker: Thread? = null
    private var record: AudioRecord? = null

    @SuppressLint("MissingPermission")  // RECORD_AUDIO is requested by the UI
    fun start(): Boolean {
        // PlaybackService opens the stream before calling this: only it can
        // tell a live session from one the receiver closed while idle.
        if (running) return true

        val config = AudioPlaybackCaptureConfiguration.Builder(projection)
            .addMatchingUsage(AudioAttributes.USAGE_MEDIA)
            .addMatchingUsage(AudioAttributes.USAGE_GAME)
            .addMatchingUsage(AudioAttributes.USAGE_UNKNOWN)
            .build()

        val format = AudioFormat.Builder()
            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
            .setSampleRate(SAMPLE_RATE)
            .setChannelMask(AudioFormat.CHANNEL_IN_STEREO)
            .build()

        // A generous buffer: the sender has its own ring, and an underrun
        // here shows up as a gap in the music.
        val minBytes = AudioRecord.getMinBufferSize(
            SAMPLE_RATE, AudioFormat.CHANNEL_IN_STEREO, AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(FRAMES * 2 * 2)

        val rec = try {
            AudioRecord.Builder()
                .setAudioFormat(format)
                .setBufferSizeInBytes(minBytes * 4)
                .setAudioPlaybackCaptureConfig(config)
                .build()
        } catch (e: Exception) {
            Log.e(TAG, "could not build the capture AudioRecord", e)
            bridge.stopStream()
            return false
        }

        if (rec.state != AudioRecord.STATE_INITIALIZED) {
            Log.e(TAG, "capture AudioRecord did not initialise")
            rec.release()
            bridge.stopStream()
            return false
        }

        record = rec
        running = true
        rec.startRecording()

        worker = thread(name = "resonate-capture", isDaemon = true) {
            val buf = ShortArray(FRAMES * 2)
            var silentReads = 0
            while (running) {
                val got = rec.read(buf, 0, buf.size)
                if (got <= 0) {
                    Thread.sleep(5)
                    continue
                }
                val frames = got / 2          // interleaved stereo

                // An app that refuses capture yields a steady stream of
                // zeroes rather than an error; say so once instead of
                // leaving the user with unexplained silence.
                if (buf.take(got).all { it.toInt() == 0 }) {
                    if (++silentReads == 200) {
                        Log.w(TAG, "200 silent reads: the source app may be " +
                                "blocking capture, or nothing is playing")
                    }
                } else {
                    silentReads = 0
                }

                var offset = 0
                while (offset < frames && running) {
                    val written = bridge.pushAudio(
                        if (offset == 0) buf else buf.copyOfRange(offset * 2, got),
                        frames - offset,
                    )
                    if (written <= 0) {
                        Thread.sleep(5)        // ring full: let it drain
                    } else {
                        offset += written
                    }
                }
            }
        }
        Log.i(TAG, "capture started")
        return true
    }

    fun stop() {
        running = false
        worker?.join(500)
        worker = null
        record?.runCatching { stop() }
        record?.release()
        record = null
        bridge.stopStream()
        runCatching { projection.stop() }
        Log.i(TAG, "capture stopped")
    }

    private companion object {
        const val TAG = "resonate"
        const val SAMPLE_RATE = 44100
        const val FRAMES = 1024
    }
}
