package dev.resonate

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/**
 * A deliberate palette rather than Material's default purple.
 *
 * The app is for listening in a room, often in the dark, so the surfaces are
 * near-black with a warm amber accent -- the colour of an amplifier's dial --
 * and a cool mint for the secondary subsystem (AirPods) so the two never read
 * as the same control. Contrast of body text against surface stays above the
 * 4.5:1 that WCAG AA asks for.
 */
object Ink {
    val Base = Color(0xFF0A0E13)
    val Raised = Color(0xFF151C24)
    val Card = Color(0xFF1A232D)
    val Line = Color(0xFF26323F)

    val Amber = Color(0xFFFFB37A)
    val AmberDeep = Color(0xFF2A1708)
    val Mint = Color(0xFF6FD6C4)
    val MintDeep = Color(0xFF062420)

    val Text = Color(0xFFE6EDF3)
    val Muted = Color(0xFF8DA0B3)
    val Danger = Color(0xFFFF7A7A)
}

private val ResonateColors = darkColorScheme(
    primary = Ink.Amber,
    onPrimary = Ink.AmberDeep,
    primaryContainer = Ink.AmberDeep,
    onPrimaryContainer = Ink.Amber,
    secondary = Ink.Mint,
    onSecondary = Ink.MintDeep,
    secondaryContainer = Ink.MintDeep,
    onSecondaryContainer = Ink.Mint,
    background = Ink.Base,
    onBackground = Ink.Text,
    surface = Ink.Raised,
    onSurface = Ink.Text,
    surfaceVariant = Ink.Card,
    onSurfaceVariant = Ink.Muted,
    outline = Ink.Line,
    error = Ink.Danger,
    onError = Color(0xFF2A0A0A),
)

private val ResonateShapes = Shapes(
    extraSmall = androidx.compose.foundation.shape.RoundedCornerShape(8.dp),
    small = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
    medium = androidx.compose.foundation.shape.RoundedCornerShape(18.dp),
    large = androidx.compose.foundation.shape.RoundedCornerShape(24.dp),
)

@Composable
fun ResonateTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = ResonateColors,
        shapes = ResonateShapes,
        content = content,
    )
}
