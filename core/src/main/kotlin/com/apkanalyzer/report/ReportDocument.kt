package com.apkanalyzer.report

import com.apkanalyzer.analyzer.report.FeatureSection
import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.rules.SignerVerdict

/**
 * Итоговый отчёт в «готовом к показу» виде. Один и тот же документ используется для экрана результата,
 * истории (хранится как JSON), экспорта в JSON и PDF. Локальные доказательства собирает само приложение;
 * внешние источники могут уточнить итог, сохраняя [localRisk] и локальные доказательства.
 */
data class ReportDocument(
    val schemaVersion: Int = SCHEMA_VERSION,
    val generatedAtMs: Long,
    val appVersion: String,
    val analyzerVersion: String,
    val rulesVersion: String,
    val file: ReportFile,
    val app: ReportApp?,
    val risk: ReportRisk,
    val findings: List<ReportFinding>,
    val recommendations: List<String>,
    val limitations: List<String>,
    val sections: List<FeatureSection>,
    /** Объяснение и ограниченная рекомендация модели. Не меняет [findings]. */
    val aiExplanation: ReportAi? = null,
    /** Части split APK, проанализированные вместе с основным файлом (у установленных приложений). */
    val splits: List<ReportFile> = emptyList(),
    /** Репутация по SHA-256 во внешнем сервисе (по запросу пользователя). */
    val reputation: com.apkanalyzer.reputation.HashReputation? = null,
    /** Исходная локальная оценка до уточнения внешними источниками. */
    val localRisk: ReportRisk? = null,
    /** Результат криптографической проверки сертификата по встроенному каталогу. */
    val signerVerdict: SignerVerdict = SignerVerdict.UNKNOWN,
    /** Почему каждый внешний источник повлиял или не повлиял на итог. */
    val sourceDecisions: List<SourceDecision> = emptyList(),
) {
    /** Название для заголовков: имя приложения из ресурсов, иначе пакет, иначе имя файла. */
    val title: String get() = app?.label?.takeIf { !it.startsWith("@") } ?: app?.packageName ?: file.name
    val identityReasonRu: String get() = when {
        findings.any { it.ruleId == "AOSP_TEST_KEY" } ->
            "Публичный тестовый ключ AOSP: такая подпись встречается в образах эмулятора и не подтверждает официального разработчика. Этим ключом может воспользоваться любой."
        findings.any { it.ruleId == "DEBUG_CERTIFICATE" } ->
            "Отладочный сертификат: это тестовая сборка, официальное происхождение не подтверждено."
        signerVerdict == SignerVerdict.OFFICIAL ->
            "Подлинность подтверждена: подпись APK проверена и совпадает с известным сертификатом разработчика для этого пакета. Это подтверждает происхождение сборки, но не отсутствие уязвимостей или установку именно из Google Play."
        signerVerdict == SignerVerdict.VERIFIED_REPOSITORY ->
            "Подпись сборки F-Droid подтверждена: APK соответствует сертификату этого пакета в подписанном каталоге репозитория. Это подтверждает происхождение сборки F-Droid, но не отсутствие уязвимостей и не версию из Google Play."
        signerVerdict == SignerVerdict.MISMATCH ->
            "Подпись отличается от известных сертификатов этого приложения. Возможны другая сборка, новый ключ или модификация; официальный источник не подтверждён."
        signerVerdict == SignerVerdict.UNVERIFIED ->
            "Приложение есть в каталоге, но его подлинность не подтверждена проверкой подписи."
        else -> "Разработчик не подтверждён: в каталоге нет эталона для этого пакета."
    }

    companion object {
        /** v5 — подпись и AI; v6 — решения источников; v7 — доверие сборке репозитория. Старые отчёты читаются. */
        const val SCHEMA_VERSION = 7
    }
}

data class SourceDecision(val source: String, val applied: Boolean, val reasonRu: String)

data class ReportFile(val name: String, val sizeBytes: Long, val sha256: String)

data class ReportApp(
    val packageName: String,
    val versionName: String?,
    val versionCode: Long?,
    val minSdk: Int?,
    val targetSdk: Int?,
    /** Название приложения (android:label, из resources.arsc). */
    val label: String? = null,
)

enum class RiskCode(val level: RiskLevel) {
    LOW(RiskLevel.Low),
    ATTENTION(RiskLevel.Attention),
    HIGH(RiskLevel.High),
    INSUFFICIENT(RiskLevel.Insufficient),
    ;

    companion object {
        fun of(level: RiskLevel): RiskCode = entries.first { it.level == level }
        fun parse(code: String?): RiskCode = entries.firstOrNull { it.name == code } ?: INSUFFICIENT
    }
}

data class ReportRisk(
    val code: RiskCode,
    val score: Int,
    val reasonRu: String,
    val coverage: Float,
) {
    val level: RiskLevel get() = code.level
    val labelRu: String get() = level.labelRu
}

data class ReportFinding(
    val ruleId: String,
    val titleRu: String,
    val descriptionRu: String,
    val categoryRu: String,
    val combination: Boolean,
    val baseWeight: Int,
    val confidence: Float,
    val effectiveWeight: Float,
    val mitigations: List<String>,
    val evidence: List<ReportEvidence>,
)

data class ReportEvidence(val source: String, val detail: String)
