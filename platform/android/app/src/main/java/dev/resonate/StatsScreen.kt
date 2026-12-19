package dev.resonate

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * The diagnostics screen.
 *
 * This protocol fails by going quiet rather than by returning an error -- a
 * receiver that dislikes one field in a SETUP body simply never answers. Most
 * of this project was spent discovering which silence meant what, so the
 * numbers that distinguish them are worth putting on screen: packets leaving,
 * timing probes answered, anything coming back on the control port.
 */
@Composable
fun StatsScreen(stats: Map<String, String>, history: List<Float>) {
    val sent = stats["packets_sent"]?.toLongOrNull() ?: 0L
    val replies = stats["timing_replies"]?.toLongOrNull() ?: 0L
    val controlRx = stats["control_rx"]?.toLongOrNull() ?: 0L
    val streaming = stats["transport"] == "realtime-udp" && sent > 0

    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        // ---- the headline: is audio actually moving ----
        Box(
            Modifier
                .fillMaxWidth()
                .background(
                    Brush.verticalGradient(listOf(Ink.Card, Ink.Raised)),
                    RoundedCornerShape(22.dp),
                )
                .border(
                    1.dp,
                    (if (streaming) Ink.Amber else Ink.Muted).copy(alpha = 0.2f),
                    RoundedCornerShape(22.dp),
                )
                .padding(18.dp)
        ) {
            Column {
                SectionLabel("Packets per second")
                Spacer(Modifier.height(6.dp))
                Row(verticalAlignment = Alignment.Bottom) {
                    Text(
                        history.lastOrNull()?.toInt()?.toString() ?: "0",
                        style = MaterialTheme.typography.displaySmall,
                        fontWeight = FontWeight.Bold,
                        color = if (streaming) Ink.Amber else Ink.Muted,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        "expected 125",
                        style = MaterialTheme.typography.bodySmall,
                        color = Ink.Muted,
                        modifier = Modifier.padding(bottom = 8.dp),
                    )
                }
                Spacer(Modifier.height(10.dp))
                Sparkline(
                    values = history,
                    tint = if (streaming) Ink.Amber else Ink.Muted,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(62.dp),
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    // 44100 / 352 = 125.28 packets a second. A rate well under
                    // that means the feeder is starving the sender.
                    "352 frames a packet at 44.1 kHz is 125 packets a second.",
                    style = MaterialTheme.typography.bodySmall,
                    color = Ink.Muted,
                )
            }
        }

        // ---- the three numbers that diagnose a silent receiver ----
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("Sent", sent.pretty(), Ink.Amber, Modifier.weight(1f))
            StatTile(
                "Timing",
                replies.toString(),
                if (replies > 0) Ink.Mint else Ink.Danger,
                Modifier.weight(1f),
            )
            StatTile(
                "Control",
                controlRx.toString(),
                if (controlRx > 0) Ink.Mint else Ink.Muted,
                Modifier.weight(1f),
            )
        }

        Text(
            when {
                replies == 0L && sent > 0L ->
                    "No timing replies. The receiver is ignoring us -- a " +
                        "precondition it never reports is unmet."
                controlRx == 0L && sent > 0L ->
                    "Packets are going out and nothing is coming back. The " +
                        "receiver may be discarding the stream."
                replies > 0L ->
                    "The receiver is answering timing probes, so it has " +
                        "accepted the stream."
                else -> "Idle. Connect and play something to populate this."
            },
            style = MaterialTheme.typography.bodySmall,
            color = Ink.Muted,
        )

        // ---- the full key/value dump ----
        SectionLabel("Session")
        Panel {
            StatRow("Receiver", stats["receiver"].orEmpty().ifBlank { "—" })
            StatRow("Model", stats["model"].orEmpty().ifBlank { "—" })
            StatRow(
                "Endpoint",
                if (stats["address"].isNullOrBlank()) "—"
                else "${stats["address"]}:${stats["port"]}",
            )
            StatRow("Transport", stats["transport"].orEmpty().ifBlank { "—" })
            StatRow("Codec", stats["codec"].orEmpty().ifBlank { "—" })
            StatRow("Latency", stats["latency_frames"]?.let { "$it frames" } ?: "—")
        }

        SectionLabel("Local ports")
        Panel {
            StatRow("Timing (NTP)", stats["timing_port"].orEmpty().ifBlank { "—" })
            StatRow("Control", stats["control_port"].orEmpty().ifBlank { "—" })
            StatRow("Data", stats["data_port"].orEmpty().ifBlank { "—" })
        }

        SectionLabel("Transport")
        Panel {
            StatRow("Audio packets", sent.pretty())
            StatRow("Sync packets", stats["sync_packets"].orEmpty().ifBlank { "0" })
            StatRow("Timing replies", replies.toString())
            StatRow("Control received", controlRx.toString())
            StatRow("Underruns", stats["underruns"].orEmpty().ifBlank { "0" })
            val activity = stats["control_activity"].orEmpty()
            if (activity.isNotBlank()) StatRow("Control activity", activity)
        }
    }
}

private fun Long.pretty(): String = when {
    this >= 1_000_000 -> "%.1fM".format(this / 1_000_000.0)
    this >= 1_000 -> "%.1fk".format(this / 1_000.0)
    else -> toString()
}

@Composable
private fun StatTile(label: String, value: String, tint: Color, modifier: Modifier) {
    Box(
        modifier
            .background(Ink.Raised, RoundedCornerShape(16.dp))
            .border(1.dp, Ink.Line, RoundedCornerShape(16.dp))
            .padding(vertical = 14.dp, horizontal = 12.dp)
    ) {
        Column {
            Text(
                label.uppercase(),
                style = MaterialTheme.typography.labelSmall,
                color = Ink.Muted,
                letterSpacing = 1.2.sp,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                value,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                color = tint,
            )
        }
    }
}

@Composable
private fun StatRow(label: String, value: String) {
    Row(
        Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodyMedium,
            color = Ink.Muted,
            modifier = Modifier.weight(1f),
        )
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
            color = Ink.Text,
        )
    }
}

/** A filled line chart of recent packet rate. No axes: the number is above. */
@Composable
private fun Sparkline(values: List<Float>, tint: Color, modifier: Modifier) {
    Canvas(modifier) {
        if (values.size < 2) return@Canvas
        val peak = (values.maxOrNull() ?: 1f).coerceAtLeast(1f)
        val dx = size.width / (values.size - 1).toFloat()
        fun pointAt(i: Int) = Offset(
            x = i * dx,
            y = size.height - (values[i] / peak) * size.height * 0.92f,
        )

        val line = Path().apply {
            moveTo(pointAt(0).x, pointAt(0).y)
            for (i in 1 until values.size) lineTo(pointAt(i).x, pointAt(i).y)
        }
        val filled = Path().apply {
            addPath(line)
            lineTo(size.width, size.height)
            lineTo(0f, size.height)
            close()
        }

        drawPath(
            filled,
            Brush.verticalGradient(
                listOf(tint.copy(alpha = 0.26f), tint.copy(alpha = 0f)),
            ),
        )
        drawPath(line, tint.copy(alpha = 0.9f), style = Stroke(width = 2.dp.toPx()))
    }
}
