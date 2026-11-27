package com.apkanalyzer

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import com.apkanalyzer.report.*
import com.apkanalyzer.rules.RuleCatalog
import com.apkanalyzer.ui.report.ReportContent
import com.apkanalyzer.ui.theme.ApkAnalyzerTheme
import org.junit.Rule
import org.junit.Test

class OldReportNoticeDeviceTest {
    @get:Rule val compose = createComposeRule()

    @Test fun oldHistoryReportAsksForNewAnalysisWithoutChangingSavedScore() {
        val doc = mutableStateOf(ReportDocument(generatedAtMs = 1, appVersion = "test", analyzerVersion = "test",
            rulesVersion = "2026.11.2", file = ReportFile("YouTube.apk", 1, "a".repeat(64)), app = null,
            risk = ReportRisk(RiskCode.ATTENTION, 55, "Старый результат", 1f), findings = emptyList(),
            recommendations = emptyList(), limitations = emptyList(), sections = emptyList()))
        compose.setContent {
            ApkAnalyzerTheme {
                ReportContent(doc.value, null, {}, null, { doc.value = it }, {})
            }
        }
        compose.onNodeWithText("Отчёт по прежним правилам").assertExists()
        compose.onNodeWithText("повторите анализ APK", substring = true).assertExists()
        compose.runOnIdle {
            org.junit.Assert.assertEquals(55, doc.value.risk.score)
            doc.value = doc.value.copy(rulesVersion = RuleCatalog.VERSION)
        }
        compose.onNodeWithText("Отчёт по прежним правилам").assertDoesNotExist()
    }
}
