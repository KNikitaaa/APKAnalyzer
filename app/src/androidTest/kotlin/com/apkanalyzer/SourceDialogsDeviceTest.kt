package com.apkanalyzer

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.ai.*
import com.apkanalyzer.data.settings.AppSettings
import com.apkanalyzer.report.*
import com.apkanalyzer.rules.RuleCatalog
import com.apkanalyzer.ui.report.*
import com.apkanalyzer.ui.theme.ApkAnalyzerTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class SourceDialogsDeviceTest {
    @get:Rule val compose = createComposeRule()
    private val store = ViewModelStore()
    @After fun clearStore() = InstrumentationRegistry.getInstrumentation().runOnMainSync { store.clear() }

    @Test fun vtConsentPrecedesAiAndNeitherRestartsAfterRestoration() {
        val doc = ReportDocument(generatedAtMs = 1, appVersion = "test", analyzerVersion = "test",
            rulesVersion = RuleCatalog.VERSION, file = ReportFile("test.apk", 1, "a".repeat(64)), app = null,
            risk = ReportRisk(RiskCode.LOW, 0, "test", 1f), findings = emptyList(),
            recommendations = emptyList(), limitations = emptyList(), sections = emptyList())
        var sent = 0
        val profile = AiProfileConfig("test", "test", AiProviderType.CUSTOM, "https://example.com/v1", "model", "test")
        val workflow = object : AiWorkflow {
            override suspend fun settings() = AppSettings(profiles = listOf(profile))
            override fun hasKey(profile: AiProfileConfig) = true
            override suspend fun consent(dontPreviewAgain: Boolean) = Unit
            override suspend fun explain(profile: AiProfileConfig, facts: AiFacts): ReportAi { sent++; error("No consent") }
            override suspend fun save(id: Long?, doc: ReportDocument, ai: ReportAi) = doc
        }
        store.put("ai-${doc.file.sha256}-${doc.generatedAtMs}", AiExplainViewModel(workflow))
        store.put("rep-${doc.file.sha256}-${doc.generatedAtMs}", ReputationViewModel({ true },
            { sent++; error("No consent") }, { _, d, _ -> d }))
        val owner = object : ViewModelStoreOwner { override val viewModelStore = store }
        val restoration = StateRestorationTester(compose)
        restoration.setContent {
            CompositionLocalProvider(LocalViewModelStoreOwner provides owner) {
                ApkAnalyzerTheme { ReportContent(doc, null, {}, null, {}, {}, autoVirusTotal = true, autoAi = true) }
            }
        }
        compose.onNodeWithText("Отправить хеш в VirusTotal?").assertExists()
        compose.onNodeWithText("Отправить факты в AI?").assertDoesNotExist()
        compose.onNodeWithText("Отмена").performClick()
        compose.onNodeWithText("Отправить факты в AI?").assertExists()
        compose.onNodeWithText("Отправить хеш в VirusTotal?").assertDoesNotExist()
        restoration.emulateSavedInstanceStateRestore()
        compose.onNodeWithText("Отправить факты в AI?").assertExists()
        compose.onNodeWithText("Отправить хеш в VirusTotal?").assertDoesNotExist()
        compose.onNodeWithText("Отмена").performClick()
        restoration.emulateSavedInstanceStateRestore()
        compose.onNodeWithText("Отправить факты в AI?").assertDoesNotExist()
        compose.onNodeWithText("Отправить хеш в VirusTotal?").assertDoesNotExist()
        compose.runOnIdle { assertEquals(0, sent) }
    }
}
