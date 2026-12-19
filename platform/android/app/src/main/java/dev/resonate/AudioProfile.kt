package dev.resonate

/**
 * The tone profiles, in the same order as the native `Equalizer::Profile`
 * enum — `ordinal` is what crosses the JNI boundary, so do not reorder one
 * without the other.
 *
 * [curve] is a hand-drawn impression of the response from low to high, in
 * roughly -1..1, used only to draw the little shape on each card. It is not
 * the filter's actual magnitude response and is not used for audio.
 */
enum class AudioProfile(
    val label: String,
    val blurb: String,
    val curve: List<Float>,
) {
    FLAT("Flat", "No shaping at all", listOf(0f, 0f, 0f, 0f, 0f, 0f, 0f)),
    BASS("Bass", "Weight underneath", listOf(0.95f, 0.8f, 0.2f, -0.2f, 0f, 0.1f, 0.15f)),
    VOCAL("Vocal", "Voices forward", listOf(-0.4f, -0.35f, -0.1f, 0.35f, 0.75f, 0.5f, 0.3f)),
    WARM("Warm", "Softer on top", listOf(0.55f, 0.45f, 0.1f, -0.15f, -0.3f, -0.5f, -0.55f)),
    LATE_NIGHT("Late night", "Quiet, still clear", listOf(-0.85f, -0.6f, 0f, 0.4f, 0.55f, 0.2f, -0.15f)),
    SPEECH("Speech", "Podcasts, audiobooks", listOf(-0.95f, -0.7f, 0.1f, 0.6f, 0.8f, 0.4f, -0.2f)),
}
