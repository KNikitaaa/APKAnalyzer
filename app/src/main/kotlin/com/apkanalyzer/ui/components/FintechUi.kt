package com.apkanalyzer.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** Reusable visual tokens for the approved Fintech Security concept. */
object FintechInk {
    val Navy = Color(0xFF1B2944)
    val Blue = Color(0xFF4567E4)
    val PaleBlue = Color(0xFFE8EDFF)
    val Ivory = Color(0xFFF6F7F5)
    val Amber = Color(0xFFE9AA77)
}

@Composable
fun FintechEyebrow(text: String, modifier: Modifier = Modifier, color: Color = MaterialTheme.colorScheme.primary) {
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = color,
        modifier = modifier,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
    )
}

/** Angular document mark used for APK entries and file metadata. */
@Composable
fun ApkGlyph(modifier: Modifier = Modifier, size: Dp = 42.dp) {
    Box(
        modifier.size(size)
            .background(MaterialTheme.colorScheme.primaryContainer, CutCornerShape(topEnd = 11.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Text("APK", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary,
            fontWeight = FontWeight.Bold)
    }
}

/** Folder mark uses a tab-shaped silhouette rather than a stock folder icon. */
@Composable
fun FolderGlyph(letter: String, modifier: Modifier = Modifier, size: Dp = 42.dp) {
    Box(
        modifier.size(size)
            .background(MaterialTheme.colorScheme.primaryContainer, CutCornerShape(topStart = 7.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Text((letter.firstOrNull { it.isLetter() } ?: letter.firstOrNull() ?: '·').uppercase(),
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
    }
}

/** The main action mirrors the prototype's solid blue, clipped-corner button. */
@Composable
fun FintechAction(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    dark: Boolean = false,
    enabled: Boolean = true,
) {
    val color = if (dark) FintechInk.Navy else MaterialTheme.colorScheme.primary
    Surface(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.fillMaxWidth().heightIn(min = 50.dp),
        shape = CutCornerShape(topEnd = 10.dp),
        color = if (enabled) color else MaterialTheme.colorScheme.surfaceContainerHighest,
        contentColor = if (enabled) {
            if (dark) Color.White else MaterialTheme.colorScheme.onPrimary
        } else MaterialTheme.colorScheme.onSurfaceVariant,
    ) {
        Row(Modifier.padding(horizontal = 17.dp, vertical = 13.dp),
            horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text(label, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f))
            Text("↗", style = MaterialTheme.typography.titleLarge)
        }
    }
}

@Composable
fun FintechOutlineAction(label: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    Surface(
        onClick = onClick,
        modifier = modifier.fillMaxWidth().heightIn(min = 48.dp),
        shape = CutCornerShape(topEnd = 9.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Row(Modifier.padding(horizontal = 17.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text(label, style = MaterialTheme.typography.labelLarge)
            Text("↗", color = MaterialTheme.colorScheme.primary)
        }
    }
}
