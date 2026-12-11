package com.apkanalyzer.ui.analysis

import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.apkanalyzer.R
import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.report.ReportDocument
import com.apkanalyzer.report.ReportFinding
import com.apkanalyzer.rules.SignerVerdict
import com.apkanalyzer.ui.components.SectionTitle
import com.apkanalyzer.ui.components.Tag
import com.apkanalyzer.ui.components.container
import com.apkanalyzer.ui.components.tint
import com.apkanalyzer.ui.theme.CodeFont
import com.apkanalyzer.ui.theme.RiskColors
import com.apkanalyzer.ui.components.FintechInk
import com.apkanalyzer.ui.components.FintechEyebrow

@Composable
fun RiskLevel.color(): Color = tint()

/**
 * Вердикт — главный элемент отчёта: шкала фактического балла, уровень риска цветом и словами,
 * причина выбора уровня, версия правил и полнота анализа.
 */
@Composable
fun RiskCard(doc: ReportDocument) {
    val risk = doc.risk
    var reasonExpanded by rememberSaveable(risk.reasonRu) { mutableStateOf(false) }
    val accent = when (risk.level) {
        RiskLevel.Low -> Color(0xFF9AD9B1)
        RiskLevel.Attention -> FintechInk.Amber
        RiskLevel.High -> Color(0xFFFF9B95)
        RiskLevel.Insufficient -> Color(0xFFB7C4DA)
    }
    val insufficient = risk.level == RiskLevel.Insufficient
    val a11y = stringResource(R.string.risk_a11y, risk.labelRu, risk.score)
    val animatedScore by animateFloatAsState(
        targetValue = if (insufficient) 0f else risk.score.coerceIn(0, 100) / 100f,
        label = "risk-scale",
    )
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text("РЕЗУЛЬТАТ АНАЛИЗА", style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(doc.title, style = MaterialTheme.typography.headlineMedium,
                maxLines = 2, overflow = TextOverflow.Ellipsis)
            doc.app?.packageName?.takeIf { it.isNotBlank() && it != doc.title }?.let {
                Text(it, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Surface(shape = CutCornerShape(topEnd = 18.dp), color = FintechInk.Navy, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(13.dp)) {
                FintechEyebrow("Оценка риска · ${if (insufficient) "—" else risk.score} из 100", color = Color(0xFFA7BBEC))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(18.dp),
                    modifier = Modifier.semantics(mergeDescendants = true) { contentDescription = a11y }) {
                    Box(Modifier.size(126.dp), contentAlignment = Alignment.Center) {
                        Canvas(Modifier.fillMaxSize()) {
                            val width = 10.dp.toPx()
                            drawCircle(Color(0xFF3B506D), style = Stroke(width))
                            if (!insufficient) drawArc(accent, startAngle = -90f,
                                sweepAngle = 360f * animatedScore, useCenter = false,
                                style = Stroke(width, cap = StrokeCap.Round))
                        }
                        Text(if (insufficient) "?" else risk.score.toString(),
                            style = MaterialTheme.typography.displayMedium, color = Color.White)
                    }
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(risk.labelRu, style = MaterialTheme.typography.headlineSmall,
                            color = Color.White, modifier = Modifier.semantics { heading() })
                        Text(risk.reasonRu, style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFFC3CEE4),
                            maxLines = if (reasonExpanded) Int.MAX_VALUE else 4,
                            overflow = TextOverflow.Ellipsis)
                    }
                }
                if (risk.reasonRu.length > 60) {
                    Text(if (reasonExpanded) "Свернуть пояснение ↑" else "Читать пояснение ↓",
                        style = MaterialTheme.typography.labelSmall,
                        color = Color(0xFFA7BBEC),
                        modifier = Modifier.clickable(role = Role.Button) { reasonExpanded = !reasonExpanded })
                }
                HorizontalDivider(color = Color(0xFF63718C))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Полнота анализа", style = MaterialTheme.typography.labelMedium, color = Color(0xFFC3CEE4))
                    Text("${(risk.coverage * 100).toInt()}%", style = MaterialTheme.typography.labelMedium, color = Color.White)
                }
                Text(stringResource(R.string.risk_rules_tag, doc.rulesVersion), style = MaterialTheme.typography.labelSmall,
                    color = Color(0xFFA7BBEC))
            }
        }
        doc.localRisk?.takeIf { it != risk }?.let { local ->
            Text("Локальная оценка: ${local.labelRu}, ${local.score}/100. Итог уточнён выбранными источниками.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        doc.sourceDecisions.forEach { decision ->
            Text("${decision.source}: " + (if (decision.applied) "учтено. " else "без поправки. ") + decision.reasonRu,
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Identity and behavior are separate claims: a valid developer signature can coexist with risk. */
@Composable
fun IdentitySummary(doc: ReportDocument) {
    val publicKey = doc.findings.any { it.ruleId == "AOSP_TEST_KEY" || it.ruleId == "DEBUG_CERTIFICATE" }
    val title = when {
        publicKey -> "Тестовая подпись"
        doc.signerVerdict == SignerVerdict.OFFICIAL -> "Подпись разработчика подтверждена"
        doc.signerVerdict == SignerVerdict.VERIFIED_REPOSITORY -> "Подпись F-Droid подтверждена"
        doc.signerVerdict == SignerVerdict.MISMATCH -> "Подпись отличается от эталона"
        else -> "Происхождение не подтверждено"
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(5.dp)) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Text("ПРОИСХОЖДЕНИЕ", style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
        Text(doc.identityReasonRu, style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** «Что делать» — упорядочено по важности, поэтому с номерами. */
@Composable
fun RecommendationsCard(items: List<String>) {
    if (items.isEmpty()) return
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        SectionTitle(stringResource(R.string.report_recommendations))
        items.forEachIndexed { i, r ->
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                Text("${i + 1}".padStart(2, '0'), style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 3.dp))
                Text(r, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                }
        }
    }
}

/** Причины вывода: каждое сработавшее правило раскрывается в доказательства. */
@Composable
fun EvidenceCard(findings: List<ReportFinding>) {
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp)) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        SectionTitle(stringResource(R.string.risk_evidence_title, findings.size), Modifier.padding(vertical = 14.dp))
        if (findings.isEmpty()) {
            Text(stringResource(R.string.risk_no_findings), style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 8.dp))
        }
        findings.forEachIndexed { i, f ->
            if (i > 0) HorizontalDivider(Modifier.padding(start = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            FindingRow(f)
        }
    }
}

@Composable
private fun FindingRow(f: ReportFinding) {
    var expanded by rememberSaveable(f.ruleId) { mutableStateOf(false) }
    val rotation by animateFloatAsState(if (expanded) 180f else 0f, label = "chevron")
    val accent = when {
        f.effectiveWeight >= 25f -> RiskColors.High
        f.effectiveWeight >= 8f -> RiskColors.Attention
        else -> MaterialTheme.colorScheme.outline
    }
    val stateText = stringResource(if (expanded) R.string.a11y_expanded else R.string.a11y_collapsed)
    Row(
        Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .clickable(role = Role.Button) { expanded = !expanded }
            .semantics { stateDescription = stateText }
            .padding(start = 16.dp, end = 12.dp, top = 12.dp, bottom = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Полоса силы признака: красная — весомый, янтарная — заметный, серая — слабый.
        Box(Modifier.width(4.dp).fillMaxHeight().background(accent, RoundedCornerShape(2.dp)))
        Column(
            Modifier.weight(1f).animateContentSize(),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    f.titleRu,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = if (f.combination) FontWeight.SemiBold else FontWeight.Normal,
                    modifier = Modifier.weight(1f),
                )
                Text("+${"%.0f".format(f.effectiveWeight)}", style = MaterialTheme.typography.labelMedium, color = accent)
                Icon(
                    painterResource(R.drawable.ic_expand_more),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp).rotate(rotation),
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(f.categoryRu, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (f.combination) {
                    Tag(stringResource(R.string.risk_combination), MaterialTheme.colorScheme.onSecondaryContainer, MaterialTheme.colorScheme.secondaryContainer)
                }
            }
            if (expanded) {
                Text(f.descriptionRu, style = MaterialTheme.typography.bodyMedium)
                f.mitigations.forEach {
                    Text(stringResource(R.string.risk_mitigation, it), style = MaterialTheme.typography.bodyMedium, color = RiskColors.Low)
                }
                SelectionContainer {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh, MaterialTheme.shapes.small)
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        f.evidence.forEach { e ->
                            Text(e.source, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(e.detail, style = MaterialTheme.typography.bodySmall, fontFamily = CodeFont)
                        }
                    }
                }
                Text(
                    stringResource(R.string.risk_rule_meta, f.ruleId, f.baseWeight) +
                        if (f.confidence < 1f) stringResource(R.string.risk_confidence, (f.confidence * 100).toInt()) else "",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
