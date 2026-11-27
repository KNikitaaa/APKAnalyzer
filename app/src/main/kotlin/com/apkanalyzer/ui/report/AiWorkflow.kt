package com.apkanalyzer.ui.report

import com.apkanalyzer.ai.*
import com.apkanalyzer.data.settings.AppSettings
import com.apkanalyzer.di.AppContainer
import com.apkanalyzer.report.*

/** Граница UI с настройками, сетью и историей; позволяет проверять отмену без внешнего API. */
interface AiWorkflow {
    suspend fun settings(): AppSettings
    fun hasKey(profile: AiProfileConfig): Boolean
    suspend fun consent(dontPreviewAgain: Boolean)
    suspend fun explain(profile: AiProfileConfig, facts: AiFacts): ReportAi
    suspend fun save(id: Long?, doc: ReportDocument, ai: ReportAi): ReportDocument
}

class AppAiWorkflow(private val c: AppContainer) : AiWorkflow {
    override suspend fun settings() = c.settings.current()
    override fun hasKey(profile: AiProfileConfig) = c.ai.hasKey(profile)
    override suspend fun consent(dontPreviewAgain: Boolean) {
        c.settings.setConsent(true)
        if (dontPreviewAgain) c.settings.setAlwaysPreview(false)
    }
    override suspend fun explain(profile: AiProfileConfig, facts: AiFacts) = c.ai.explain(profile, facts)
    override suspend fun save(id: Long?, doc: ReportDocument, ai: ReportAi) =
        c.history.transform(id, doc) { RiskFusion.withAi(it, ai) }
}
