package dev.resonate

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.resonate.core.SessionState
import kotlin.math.abs
import kotlin.math.sin

/** A small caps label that separates sections without a heavy divider. */
@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelMedium,
        color = Ink.Muted,
        letterSpacing = 1.6.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = modifier,
    )
}

/** A rounded pill for short status facts (battery, codec, a device kind). */
@Composable
fun Pill(text: String, tint: Color = Ink.Muted) {
    Surface(
        color = tint.copy(alpha = 0.12f),
        shape = CircleShape,
        modifier = Modifier.border(1.dp, tint.copy(alpha = 0.28f), CircleShape),
    ) {
        Text(
            text,
            style = MaterialTheme.typography.labelMedium,
            color = tint,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

/**
 * Twelve bars that breathe while audio is flowing and lie flat when it is
 * not. Driven by a single infinite transition rather than per-bar animations,
 * and phase-shifted per index so it reads as a travelling wave: cheap enough
 * to leave running without touching the audio thread's scheduling.
 */
@Composable
fun Waveform(active: Boolean, tint: Color, modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "wave")
    val t by transition.animateFloat(
        initialValue = 0f,
        targetValue = (2f * Math.PI).toFloat(),
        animationSpec = infiniteRepeatable(
            animation = tween(1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "phase",
    )

    Canvas(modifier) {
        val bars = 12
        val gap = size.width / (bars * 2f)
        val barWidth = gap
        repeat(bars) { i ->
            val phase = t + i * 0.55f
            val amplitude = if (active) 0.25f + 0.75f * abs(sin(phase)) else 0.08f
            val h = size.height * amplitude
            drawRoundRect(
                color = tint.copy(alpha = if (active) 0.55f + 0.45f * amplitude else 0.35f),
                topLeft = Offset(i * (barWidth + gap) + gap / 2f, (size.height - h) / 2f),
                size = Size(barWidth, h),
                cornerRadius = CornerRadius(barWidth / 2f, barWidth / 2f),
            )
        }
    }
}

/**
 * The one thing worth seeing from across the room: what we are connected to
 * and whether sound is moving. Everything else on the screen is a control.
 */
@Composable
fun StatusHero(
    state: SessionState,
    target: String,
    detail: String,
    kind: DeviceKind? = null,
) {
    val streaming = state == SessionState.STREAMING
    val connected = streaming || state == SessionState.READY
    val tint = when {
        streaming -> Ink.Amber
        connected -> Ink.Mint
        state == SessionState.ERROR -> Ink.Danger
        else -> Ink.Muted
    }

    Box(
        Modifier
            .fillMaxWidth()
            .background(
                Brush.verticalGradient(listOf(Ink.Card, Ink.Raised)),
                RoundedCornerShape(24.dp),
            )
            .border(1.dp, tint.copy(alpha = 0.22f), RoundedCornerShape(24.dp))
            .padding(20.dp)
    ) {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier
                        .size(8.dp)
                        .background(tint, CircleShape)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    when (state) {
                        SessionState.STREAMING -> "Playing"
                        SessionState.READY -> "Connected"
                        SessionState.CONNECTING -> "Connecting"
                        SessionState.DISCOVERING -> "Looking for speakers"
                        SessionState.PAIRING_REQUIRED -> "Needs pairing"
                        SessionState.ERROR -> "Problem"
                        else -> "Idle"
                    },
                    style = MaterialTheme.typography.labelLarge,
                    color = tint,
                )
            }

            Spacer(Modifier.height(10.dp))
            if (kind != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    DeviceArt(kind, tint, Modifier.size(52.dp))
                    Spacer(Modifier.width(12.dp))
                    Text(
                        target.ifBlank { "No speaker selected" },
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = Ink.Text,
                    )
                }
            } else Text(
                target.ifBlank { "No speaker selected" },
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
                color = Ink.Text,
            )

            if (detail.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(detail, style = MaterialTheme.typography.bodySmall, color = Ink.Muted)
            }

            Spacer(Modifier.height(18.dp))
            Waveform(
                active = streaming,
                tint = tint,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp),
            )
        }
    }
}

/** One discovered receiver: a small portrait, its name, and what it is. */
@Composable
fun ReceiverCard(
    device: Found,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val tint = if (selected) Ink.Amber else Ink.Muted
    Box(
        Modifier
            .fillMaxWidth()
            .background(if (selected) Ink.Card else Ink.Raised, RoundedCornerShape(20.dp))
            .border(
                1.dp,
                if (selected) Ink.Amber.copy(alpha = 0.45f) else Ink.Line,
                RoundedCornerShape(20.dp),
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            DeviceArt(
                kind = device.kind,
                tint = tint,
                modifier = Modifier.size(44.dp),
            )
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    device.name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Medium,
                    color = Ink.Text,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    device.subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = Ink.Muted,
                )
            }
            if (selected) Pill("connected", Ink.Amber)
        }
    }
}

/** A group of controls on its own surface. */
@Composable
fun Panel(content: @Composable () -> Unit) {
    Box(
        Modifier
            .fillMaxWidth()
            .background(Ink.Raised, RoundedCornerShape(18.dp))
            .border(1.dp, Ink.Line, RoundedCornerShape(18.dp))
            .padding(16.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) { content() }
    }
}

/**
 * Two destinations, as a segmented control rather than Material tabs.
 *
 * A tab bar implies peers of equal weight; this app is a player with a
 * diagnostics panel behind it, and a pill makes that hierarchy obvious while
 * taking a single line of height.
 */
@Composable
fun TabStrip(selected: Int, onSelect: (Int) -> Unit, modifier: Modifier = Modifier) {
    val labels = listOf("Player", "Diagnostics")
    Row(
        modifier
            .fillMaxWidth()
            .background(Ink.Raised, CircleShape)
            .border(1.dp, Ink.Line, CircleShape)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        labels.forEachIndexed { index, label ->
            val active = index == selected
            Box(
                Modifier
                    .weight(1f)
                    .background(
                        if (active) Ink.Amber.copy(alpha = 0.16f) else Color.Transparent,
                        CircleShape,
                    )
                    .clickable { onSelect(index) }
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                    color = if (active) Ink.Amber else Ink.Muted,
                )
            }
        }
    }
}
