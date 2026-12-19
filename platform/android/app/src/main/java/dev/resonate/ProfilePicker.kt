package dev.resonate

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/**
 * The response shape, drawn as a smooth curve. A name alone makes someone
 * guess what "Warm" does; a line that dips on the right says it in one look.
 */
@Composable
private fun CurveGlyph(points: List<Float>, tint: Color, modifier: Modifier) {
    Canvas(modifier) {
        if (points.size < 2) return@Canvas
        val dx = size.width / (points.size - 1).toFloat()
        val mid = size.height / 2f
        val swing = size.height * 0.36f
        fun at(i: Int) = Offset(i * dx, mid - points[i] * swing)

        val path = Path().apply {
            moveTo(at(0).x, at(0).y)
            for (i in 0 until points.size - 1) {
                val a = at(i)
                val b = at(i + 1)
                // Horizontal control points keep the curve from overshooting
                // at the ends, which a Catmull-Rom spline would do here.
                cubicTo(a.x + dx / 2f, a.y, b.x - dx / 2f, b.y, b.x, b.y)
            }
        }

        drawLine(
            tint.copy(alpha = 0.18f),
            Offset(0f, mid),
            Offset(size.width, mid),
            strokeWidth = 1f,
        )
        drawPath(path, tint, style = Stroke(width = 2.dp.toPx()))
    }
}

@Composable
fun ProfileCard(
    profile: AudioProfile,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tint = if (selected) Ink.Amber else Ink.Muted
    val emphasis by animateFloatAsState(if (selected) 1f else 0f, label = "sel")

    Box(
        modifier
            .background(
                if (selected) Ink.Card else Ink.Raised,
                RoundedCornerShape(16.dp),
            )
            .border(
                1.dp,
                Ink.Amber.copy(alpha = 0.10f + 0.35f * emphasis),
                RoundedCornerShape(16.dp),
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Column {
            CurveGlyph(
                points = profile.curve,
                tint = tint,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(26.dp),
            )
            Spacer(Modifier.height(8.dp))
            Text(
                profile.label,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                color = if (selected) Ink.Amber else Ink.Text,
            )
            Text(
                profile.blurb,
                style = MaterialTheme.typography.labelSmall,
                color = Ink.Muted,
            )
        }
    }
}

/** Two rows of three. A scrolling strip hides options people never find. */
@Composable
fun ProfilePicker(current: AudioProfile, onPick: (AudioProfile) -> Unit) {
    val all = AudioProfile.entries
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        all.chunked(3).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                row.forEach { profile ->
                    ProfileCard(
                        profile = profile,
                        selected = profile == current,
                        onClick = { onPick(profile) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}
