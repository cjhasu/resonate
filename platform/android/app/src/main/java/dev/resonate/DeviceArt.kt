package dev.resonate

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke

/**
 * What kind of thing we are talking to. Taken from the "model" TXT key, which
 * every AirPlay receiver advertises, with the port as a fallback.
 */
enum class DeviceKind { HOMEPOD, APPLE_TV, TELEVISION, COMPUTER, SPEAKER }

fun deviceKindOf(model: String, port: Int, isHomePod: Boolean): DeviceKind = when {
    isHomePod || model.startsWith("AudioAccessory") -> DeviceKind.HOMEPOD
    model.startsWith("AppleTV") -> DeviceKind.APPLE_TV
    model.startsWith("Mac") || model.startsWith("iMac") -> DeviceKind.COMPUTER
    port == 8009 -> DeviceKind.TELEVISION
    model.isNotEmpty() -> DeviceKind.TELEVISION
    else -> DeviceKind.SPEAKER
}

/**
 * Devices drawn rather than shipped as bitmaps.
 *
 * Vectors stay sharp on a 1248-wide foldable and on a watch-sized preview
 * alike, weigh nothing in the APK, and recolour with the theme -- and they
 * sidestep using Apple's own product imagery, which is theirs, not ours.
 * These are honest generic silhouettes of a speaker, a set-top box and a
 * screen.
 */
@Composable
fun DeviceArt(kind: DeviceKind, tint: Color, modifier: Modifier = Modifier) {
    Canvas(modifier) {
        when (kind) {
            DeviceKind.HOMEPOD -> drawHomePod(tint)
            DeviceKind.APPLE_TV -> drawSetTopBox(tint)
            DeviceKind.TELEVISION -> drawTelevision(tint)
            DeviceKind.COMPUTER -> drawLaptop(tint)
            DeviceKind.SPEAKER -> drawHomePod(tint)
        }
    }
}

/** A rounded mesh cylinder with a lit top -- the shape of a smart speaker. */
private fun DrawScope.drawHomePod(tint: Color) {
    val w = size.width * 0.52f
    val h = size.height * 0.78f
    val left = (size.width - w) / 2f
    val top = (size.height - h) / 2f

    drawRoundRect(
        brush = Brush.verticalGradient(
            listOf(tint.copy(alpha = 0.30f), tint.copy(alpha = 0.10f)),
            startY = top,
            endY = top + h,
        ),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(w * 0.42f, w * 0.40f),
    )
    drawRoundRect(
        color = tint.copy(alpha = 0.55f),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(w * 0.42f, w * 0.40f),
        style = Stroke(width = size.minDimension * 0.018f),
    )

    // The illuminated touch surface on top.
    drawOval(
        brush = Brush.radialGradient(
            listOf(tint.copy(alpha = 0.75f), tint.copy(alpha = 0.05f)),
        ),
        topLeft = Offset(left + w * 0.18f, top + h * 0.10f),
        size = Size(w * 0.64f, h * 0.17f),
    )

    // Fabric mesh, suggested by rows of dots rather than drawn literally.
    val rows = 5
    val cols = 6
    val dot = size.minDimension * 0.012f
    repeat(rows) { r ->
        repeat(cols) { c ->
            val x = left + w * (0.18f + 0.128f * c)
            val y = top + h * (0.38f + 0.11f * r)
            drawCircle(tint.copy(alpha = 0.22f), dot, Offset(x, y))
        }
    }
}

/** A squat rounded box with a status light. */
private fun DrawScope.drawSetTopBox(tint: Color) {
    val w = size.width * 0.66f
    val h = size.height * 0.40f
    val left = (size.width - w) / 2f
    val top = (size.height - h) / 2f

    drawRoundRect(
        brush = Brush.verticalGradient(
            listOf(tint.copy(alpha = 0.26f), tint.copy(alpha = 0.08f)),
        ),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(h * 0.26f, h * 0.26f),
    )
    drawRoundRect(
        color = tint.copy(alpha = 0.55f),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(h * 0.26f, h * 0.26f),
        style = Stroke(width = size.minDimension * 0.018f),
    )
    drawCircle(
        tint.copy(alpha = 0.85f),
        size.minDimension * 0.022f,
        Offset(left + w * 0.5f, top + h * 1.28f),
    )
}

/** A screen on a stand. */
private fun DrawScope.drawTelevision(tint: Color) {
    val w = size.width * 0.80f
    val h = size.height * 0.52f
    val left = (size.width - w) / 2f
    val top = size.height * 0.20f

    drawRoundRect(
        brush = Brush.verticalGradient(
            listOf(tint.copy(alpha = 0.24f), tint.copy(alpha = 0.07f)),
        ),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(h * 0.10f, h * 0.10f),
    )
    drawRoundRect(
        color = tint.copy(alpha = 0.55f),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(h * 0.10f, h * 0.10f),
        style = Stroke(width = size.minDimension * 0.018f),
    )
    drawRoundRect(
        color = tint.copy(alpha = 0.45f),
        topLeft = Offset(size.width * 0.44f, top + h),
        size = Size(size.width * 0.12f, size.height * 0.12f),
        cornerRadius = CornerRadius(2f, 2f),
    )
    drawRoundRect(
        color = tint.copy(alpha = 0.45f),
        topLeft = Offset(size.width * 0.30f, top + h + size.height * 0.12f),
        size = Size(size.width * 0.40f, size.height * 0.035f),
        cornerRadius = CornerRadius(4f, 4f),
    )
}

/** A laptop, open. */
private fun DrawScope.drawLaptop(tint: Color) {
    val w = size.width * 0.62f
    val h = size.height * 0.42f
    val left = (size.width - w) / 2f
    val top = size.height * 0.24f

    drawRoundRect(
        brush = Brush.verticalGradient(
            listOf(tint.copy(alpha = 0.24f), tint.copy(alpha = 0.07f)),
        ),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(h * 0.08f, h * 0.08f),
    )
    drawRoundRect(
        color = tint.copy(alpha = 0.55f),
        topLeft = Offset(left, top),
        size = Size(w, h),
        cornerRadius = CornerRadius(h * 0.08f, h * 0.08f),
        style = Stroke(width = size.minDimension * 0.016f),
    )
    drawRoundRect(
        color = tint.copy(alpha = 0.40f),
        topLeft = Offset(size.width * 0.14f, top + h + size.height * 0.03f),
        size = Size(size.width * 0.72f, size.height * 0.045f),
        cornerRadius = CornerRadius(6f, 6f),
    )
}
