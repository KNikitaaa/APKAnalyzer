package com.apkanalyzer.eval

import com.apkanalyzer.analyzer.AnalysisOutcome
import com.apkanalyzer.analyzer.ApkAnalyzer
import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.rules.RiskEngine
import com.apkanalyzer.rules.RuleCatalog
import com.apkanalyzer.rules.SignerVerdict
import java.io.File
import java.util.Locale
import java.security.MessageDigest

/**
 * Замер качества на размеченном наборе (критерий готовности MVP):
 * доля ложных срабатываний (FP), пропусков (FN) и файлов с неполным анализом.
 *
 * Provenance задаётся отдельными подпапками: benign, real-malware, synthetic,
 * benign-synthetic, malformed. Старый malicious/synthetic-* распознаётся для совместимости;
 * прочие файлы malicious имеют неизвестное происхождение, а не автоматически real malware.
 * Запуск: `./gradlew :core:evaluate -Psamples=<папка>`.
 */
enum class GroundTruth { MALICIOUS, BENIGN, INVALID }

enum class SampleKind { REAL_APP, REAL_MALWARE, SYNTHETIC, MALFORMED, UNSPECIFIED }

data class LabeledSample(val file: File, val truth: GroundTruth, val kind: SampleKind = SampleKind.UNSPECIFIED)

object LabeledSet {
    fun fromDirectory(root: File): List<LabeledSample> = listOf(
        Triple("benign", GroundTruth.BENIGN, SampleKind.REAL_APP),
        Triple("malicious", GroundTruth.MALICIOUS, SampleKind.UNSPECIFIED),
        Triple("real-malware", GroundTruth.MALICIOUS, SampleKind.REAL_MALWARE),
        Triple("synthetic", GroundTruth.MALICIOUS, SampleKind.SYNTHETIC),
        Triple("benign-synthetic", GroundTruth.BENIGN, SampleKind.SYNTHETIC),
        Triple("malformed", GroundTruth.INVALID, SampleKind.MALFORMED),
    ).flatMap { (folder, truth, kind) ->
        File(root, folder).listFiles().orEmpty()
            .filter { it.isFile && it.extension.equals("apk", ignoreCase = true) }
            .sortedBy { it.name }
            .map { LabeledSample(it, truth, if (folder == "malicious" && it.name.startsWith("synthetic-")) SampleKind.SYNTHETIC else kind) }
    }
}

data class SampleResult(
    val name: String,
    val truth: GroundTruth,
    /** null — файл отклонён до оценки (повреждён, не APK, сработал защитный лимит). */
    val level: RiskLevel?,
    val score: Int,
    val coverage: Float,
    val rejectedReason: String?,
    val topRules: List<String>,
    val signerVerdict: SignerVerdict = SignerVerdict.UNKNOWN,
    val kind: SampleKind = SampleKind.UNSPECIFIED,
    val sha256: String = "",
    val elapsedMillis: Long = 0,
) {
    val incomplete: Boolean get() = level == null || level is RiskLevel.Insufficient
}

/** Какой уровень риска считать «обнаружением». */
enum class DetectionPolicy(val labelRu: String) {
    HIGH_ONLY("Обнаружение = «Высокий риск»"),
    ATTENTION_OR_HIGH("Обнаружение = «Нужно внимание» или «Высокий риск»"),
    ;

    fun detects(level: RiskLevel): Boolean = when (this) {
        HIGH_ONLY -> level is RiskLevel.High
        ATTENTION_OR_HIGH -> level is RiskLevel.High || level is RiskLevel.Attention
    }
}

/** Файлы с неполным анализом в FP/FN не входят — они считаются отдельно. */
data class Metrics(
    val total: Int,
    val incomplete: Int,
    val truePositives: Int,
    val falsePositives: Int,
    val trueNegatives: Int,
    val falseNegatives: Int,
) {
    val falsePositiveRate: Double get() = ratio(falsePositives, falsePositives + trueNegatives)
    val falseNegativeRate: Double get() = ratio(falseNegatives, falseNegatives + truePositives)
    val precision: Double get() = ratio(truePositives, truePositives + falsePositives)
    val recall: Double get() = ratio(truePositives, truePositives + falseNegatives)
    val incompleteRate: Double get() = ratio(incomplete, total)

    companion object {
        fun of(results: List<SampleResult>, policy: DetectionPolicy): Metrics {
            val complete = results.filterNot { it.incomplete }
            fun count(truth: GroundTruth, detected: Boolean) =
                complete.count { it.truth == truth && policy.detects(it.level!!) == detected }
            return Metrics(
                total = results.size,
                incomplete = results.size - complete.size,
                truePositives = count(GroundTruth.MALICIOUS, true),
                falsePositives = count(GroundTruth.BENIGN, true),
                trueNegatives = count(GroundTruth.BENIGN, false),
                falseNegatives = count(GroundTruth.MALICIOUS, false),
            )
        }

        private fun ratio(a: Int, b: Int): Double = if (b == 0) Double.NaN else a.toDouble() / b
    }
}

data class EvaluationReport(
    val rulesVersion: String,
    val analyzerVersion: String,
    val results: List<SampleResult>,
) {
    // Mixed corpus metrics remain available to callers; the published report separates provenance.
    val metrics: Map<DetectionPolicy, Metrics> = DetectionPolicy.entries.associateWith { Metrics.of(results.filter { it.kind != SampleKind.MALFORMED }, it) }

    fun markdown(): String = buildString {
        appendLine("# Замер качества анализатора")
        appendLine()
        appendLine("Правила $rulesVersion · анализатор $analyzerVersion · файлов: ${results.size}")
        appendLine()
        appendLine("Синтетические сценарии проверяют регрессии правил, а не качество на реальном вредоносном ПО. Нулевая доля FP на небольшом наборе не гарантирует отсутствие FP в других приложениях.")
        appendLine("Интервал Wilson условен: предполагает независимые наблюдения; этот corpus неслучаен, а упаковочные варианты зависимы.")
        for (kind in SampleKind.entries) {
            val group = results.filter { it.kind == kind }
            if (group.isEmpty()) continue
            appendLine()
            appendLine("## ${kind.name} · ${group.size} файлов")
            val times = group.map { it.elapsedMillis }.sorted()
            appendLine()
            val median = (times[(times.size - 1) / 2] + times[times.size / 2]) / 2
            appendLine("Время на этом запуске: median $median мс; p95 ${times[(kotlin.math.ceil(times.size * .95).toInt() - 1).coerceAtLeast(0)]} мс. Включает чтение SHA-256; зависит от JVM, кэша и устройства.")
            if (kind == SampleKind.MALFORMED) {
                appendLine("Отклонено: ${group.count { it.level == null }}; неполный анализ: ${group.count { it.incomplete }}. Эти файлы исключены из FPR/FNR.")
                continue
            }
            for (policy in DetectionPolicy.entries) {
                val m = Metrics.of(group, policy)
            appendLine()
            appendLine("### ${policy.labelRu}")
            appendLine()
            appendLine("| Метрика | Значение |")
            appendLine("|---|---|")
            appendLine("| Ложные срабатывания (FPR) | ${pct(m.falsePositiveRate)} (${m.falsePositives} из ${m.falsePositives + m.trueNegatives}) |")
            appendLine("| FPR: 95% интервал Wilson | ${wilson(m.falsePositives, m.falsePositives + m.trueNegatives)} |")
            appendLine("| Пропуски (FNR) | ${pct(m.falseNegativeRate)} (${m.falseNegatives} из ${m.falseNegatives + m.truePositives}) |")
            appendLine("| Точность (precision) | ${pct(m.precision)} |")
            appendLine("| Полнота обнаружения (recall) | ${pct(m.recall)} |")
            appendLine("| Неполный анализ | ${pct(m.incompleteRate)} (${m.incomplete} из ${m.total}) |")
            }
        }
        if (results.none { it.kind == SampleKind.REAL_MALWARE }) {
            appendLine()
            appendLine("В этом запуске реальные вредоносные APK отсутствуют: FNR на реальном вредоносном ПО не измерен.")
        }
        val errors = results.filter { r ->
            r.incomplete || (r.truth == GroundTruth.BENIGN && DetectionPolicy.ATTENTION_OR_HIGH.detects(r.level!!)) ||
                (r.truth == GroundTruth.MALICIOUS && !DetectionPolicy.HIGH_ONLY.detects(r.level!!))
        }
        if (errors.isNotEmpty()) {
            appendLine()
            appendLine("## Файлы, на которые стоит посмотреть")
            appendLine()
            appendLine("| Файл | Разметка | Результат | Балл | Сработавшие правила |")
            appendLine("|---|---|---|---|---|")
            for (r in errors) {
                val result = r.level?.labelRu ?: "отклонён: ${r.rejectedReason}"
                appendLine("| ${r.name} | ${r.truth.name.lowercase()} | $result | ${r.score} | ${r.topRules.joinToString(", ").ifEmpty { "—" }} |")
            }
        }
    }

    fun csv(): String = buildString {
        appendLine("file,truth,level,score,coverage,rejected,top_rules,signer_verdict,kind,sha256,elapsed_ms")
        for (r in results) {
            appendLine(listOf(
                r.name, r.truth.name.lowercase(), r.level?.labelEn ?: "", r.score.toString(),
                "%.2f".format(Locale.ROOT, r.coverage), r.rejectedReason.orEmpty(), r.topRules.joinToString(" "),
                r.signerVerdict.name,
                r.kind.name, r.sha256, r.elapsedMillis.toString(),
            ).joinToString(",") { csvCell(it) })
        }
    }

    private fun pct(v: Double) = if (v.isNaN()) "—" else "%.1f%%".format(Locale.ROOT, v * 100)
    private fun wilson(events: Int, total: Int): String {
        if (total == 0) return "—"
        val z = 1.959963984540054
        val proportion = events.toDouble() / total
        val divisor = 1 + z * z / total
        val center = (proportion + z * z / (2 * total)) / divisor
        val half = z * kotlin.math.sqrt(proportion * (1 - proportion) / total + z * z / (4.0 * total * total)) / divisor
        return "${pct((center - half).coerceAtLeast(0.0))} – ${pct((center + half).coerceAtMost(1.0))}"
    }
    private fun csvCell(s: String) = if (s.any { it == ',' || it == '"' || it == '\n' }) "\"" + s.replace("\"", "\"\"") + "\"" else s
}

class Evaluator(
    private val analyzer: ApkAnalyzer = ApkAnalyzer(),
    private val engine: RiskEngine = RiskEngine(),
) {
    fun run(samples: List<LabeledSample>, onEach: (SampleResult) -> Unit = {}): EvaluationReport {
        val results = samples.map { s ->
            val started = System.nanoTime()
            val digest = MessageDigest.getInstance("SHA-256")
            s.file.inputStream().buffered().use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            val hash = digest.digest().joinToString("") { "%02x".format(it) }
            val result = when (val outcome = analyzer.analyze(s.file, s.file.name)) {
                is AnalysisOutcome.Rejected -> SampleResult(s.file.name, s.truth, null, 0, 0f, outcome.reason, emptyList())
                is AnalysisOutcome.Completed -> {
                    val a = engine.assess(outcome.report)
                    SampleResult(s.file.name, s.truth, a.level, a.score, a.coverage, null, a.triggeredRuleIds.take(5), a.signerVerdict)
                }
            }.copy(kind = s.kind, sha256 = hash, elapsedMillis = (System.nanoTime() - started) / 1_000_000)
            onEach(result)
            result
        }
        return EvaluationReport(RuleCatalog.VERSION, ApkAnalyzer.ANALYZER_VERSION, results)
    }
}

/** Точка входа для `./gradlew :core:evaluate`. Аргументы: папка с набором, папка для отчёта. */
fun main(args: Array<String>) {
    val root = File(args.getOrNull(0) ?: "samples/eval")
    val out = File(args.getOrNull(1) ?: "build/evaluation").apply { mkdirs() }
    val samples = LabeledSet.fromDirectory(root)
    require(samples.isNotEmpty()) { "В ${root.absolutePath} нет APK в подпапках malicious/ и benign/" }
    val report = Evaluator().run(samples) { r -> println("${r.truth.name.lowercase().padEnd(9)} ${r.level?.labelRu ?: "отклонён"}  ${r.name}") }
    File(out, "evaluation.md").writeText(report.markdown())
    File(out, "evaluation.csv").writeText(report.csv())
    println()
    println(report.markdown())
    println("Отчёт: ${File(out, "evaluation.md").absolutePath}")
}
