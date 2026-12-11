package com.apkanalyzer.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/*
 * Дизайн-система APK AI Analyzer.
 *
 * Цвета Fintech Security: холодная светлая поверхность, чернильно-синий блок и кобальтовое действие.
 * Третичный цвет закреплён за текстом,
 * сгенерированным AI, — чтобы объяснение модели никогда не выглядело как вывод самого приложения.
 * Глубина передаётся тоном поверхностей (surfaceContainer*), а не тенями.
 */

private val LightColors: ColorScheme = lightColorScheme(
    primary = Color(0xFF4567E4),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE8EDFF),
    onPrimaryContainer = Color(0xFF1B2944),
    secondary = Color(0xFF4F6285),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE8ECF5),
    onSecondaryContainer = Color(0xFF1B2944),
    tertiary = Color(0xFF8A4F55),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFF5E9EB),
    onTertiaryContainer = Color(0xFF5F3038),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
    background = Color(0xFFF6F7F5),
    onBackground = Color(0xFF1A2841),
    surface = Color(0xFFF6F7F5),
    onSurface = Color(0xFF1A2841),
    surfaceVariant = Color(0xFFE8ECF5),
    onSurfaceVariant = Color(0xFF5E6F91),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFEEF1F7),
    surfaceContainerHigh = Color(0xFFE8ECF5),
    surfaceContainerHighest = Color(0xFFDCE3F0),
    outline = Color(0xFF74819B),
    outlineVariant = Color(0xFFDCE1E9),
    inverseSurface = Color(0xFF1B2944),
    inverseOnSurface = Color(0xFFF6F7F5),
    inversePrimary = Color(0xFFB8C6FF),
)

private val DarkColors: ColorScheme = darkColorScheme(
    primary = Color(0xFF91A9FF),
    onPrimary = Color(0xFF172648),
    primaryContainer = Color(0xFF293C74),
    onPrimaryContainer = Color(0xFFE4E9FF),
    secondary = Color(0xFFB6C5E6),
    onSecondary = Color(0xFF1B2944),
    secondaryContainer = Color(0xFF303F5A),
    onSecondaryContainer = Color(0xFFE3EAF8),
    tertiary = Color(0xFFE9B4BC),
    onTertiary = Color(0xFF4D2931),
    tertiaryContainer = Color(0xFF5A3640),
    onTertiaryContainer = Color(0xFFF8E3E6),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    background = Color(0xFF101827),
    onBackground = Color(0xFFF0F3F9),
    surface = Color(0xFF101827),
    onSurface = Color(0xFFF0F3F9),
    surfaceVariant = Color(0xFF2A3851),
    onSurfaceVariant = Color(0xFFB5C2D8),
    surfaceContainerLowest = Color(0xFF0B1220),
    surfaceContainerLow = Color(0xFF1B2944),
    surfaceContainer = Color(0xFF23314C),
    surfaceContainerHigh = Color(0xFF2A3A58),
    surfaceContainerHighest = Color(0xFF344566),
    outline = Color(0xFF9AABC7),
    outlineVariant = Color(0xFF435471),
    inverseSurface = Color(0xFFE3E2E9),
    inverseOnSurface = Color(0xFF2F3036),
    inversePrimary = Color(0xFF4567E4),
)

/** Цвета уровней риска: текстовый (контраст ≥ 4.5:1 на поверхностях) и фон-подложка. */
@Immutable
data class RiskPalette(
    val low: Color,
    val attention: Color,
    val high: Color,
    val insufficient: Color,
    val lowContainer: Color,
    val attentionContainer: Color,
    val highContainer: Color,
    val insufficientContainer: Color,
)

private val LightRisk = RiskPalette(
    low = Color(0xFF176846),
    attention = Color(0xFF8A550E),
    high = Color(0xFFAD3032),
    insufficient = Color(0xFF5B616E),
    lowContainer = Color(0xFFDDEFE2),
    attentionContainer = Color(0xFFF6E9D1),
    highContainer = Color(0xFFF7E0DB),
    insufficientContainer = Color(0xFFE5EAE5),
)

private val DarkRisk = RiskPalette(
    low = Color(0xFF8BD6A3),
    attention = Color(0xFFF1C279),
    high = Color(0xFFFFA09A),
    insufficient = Color(0xFFB2B8C4),
    lowContainer = Color(0xFF203C2D),
    attentionContainer = Color(0xFF433522),
    highContainer = Color(0xFF472D2A),
    insufficientContainer = Color(0xFF2A2D35),
)

private val LocalRiskPalette = staticCompositionLocalOf { LightRisk }

/** Семантические цвета риска для текущей темы. */
object RiskColors {
    val Low: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.low
    val Attention: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.attention
    val High: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.high
    val Insufficient: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.insufficient

    val LowBackground: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.lowContainer
    val AttentionBackground: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.attentionContainer
    val HighBackground: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.highContainer
    val InsufficientBackground: Color @Composable @ReadOnlyComposable get() = LocalRiskPalette.current.insufficientContainer
}

/** Шкала Material 3 (Roboto); крупные цифры балла — с моноширинными цифрами, чтобы не «прыгали». */
private val AppTypography = Typography(
    displayMedium = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 44.sp, lineHeight = 52.sp, fontFeatureSettings = "tnum"),
    headlineLarge = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 30.sp, lineHeight = 38.sp, letterSpacing = (-0.5).sp),
    headlineMedium = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 26.sp, lineHeight = 32.sp, letterSpacing = (-0.4).sp),
    headlineSmall = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 22.sp, lineHeight = 28.sp, letterSpacing = (-0.2).sp),
    titleLarge = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 20.sp, lineHeight = 28.sp),
    titleMedium = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = 0.1.sp),
    titleSmall = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = 0.1.sp),
    bodyLarge = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = 0.2.sp),
    bodyMedium = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = 0.2.sp),
    bodySmall = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.3.sp),
    labelLarge = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = 0.1.sp),
    labelMedium = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.4.sp, fontFeatureSettings = "tnum"),
    labelSmall = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 11.sp, lineHeight = 16.sp, letterSpacing = 0.4.sp),
)

/** Небольшие радиусы; угловые знаки и главные действия задаются отдельными Compose-компонентами. */
private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(2.dp),
    small = RoundedCornerShape(4.dp),
    medium = RoundedCornerShape(5.dp),
    large = RoundedCornerShape(8.dp),
    extraLarge = RoundedCornerShape(10.dp),
)

/** Шрифт для хешей и путей внутри APK — там, где важно различать символы. */
val CodeFont: FontFamily = FontFamily.Monospace

@Composable
fun ApkAnalyzerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    CompositionLocalProvider(LocalRiskPalette provides if (darkTheme) DarkRisk else LightRisk) {
        MaterialTheme(
            colorScheme = if (darkTheme) DarkColors else LightColors,
            typography = AppTypography,
            shapes = AppShapes,
            content = content,
        )
    }
}
