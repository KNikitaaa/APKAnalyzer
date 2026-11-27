package com.apkanalyzer

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.report.*
import com.apkanalyzer.rules.SignerVerdict
import com.apkanalyzer.ui.analysis.RiskCard
import com.apkanalyzer.ui.theme.ApkAnalyzerTheme
import org.junit.Rule
import org.junit.Test
import java.io.File

/** Layout fixtures only: these screenshots are not evidence of a real application's safety. */
class ReportLayoutDeviceTest {
    @get:Rule val compose = createComposeRule()

    private fun render(dark: Boolean, scale: Float, verdict: SignerVerdict, code: RiskCode, name: String) {
        val doc = ReportDocument(generatedAtMs = 1, appVersion = "layout-test", analyzerVersion = "test",
            rulesVersion = com.apkanalyzer.rules.RuleCatalog.VERSION, file = ReportFile("layout-fixture.apk", 1, "a".repeat(64)),
            app = ReportApp("org.example.layout", "1.0", 1, 24, 35, "Приложение с длинным названием для проверки интерфейса"),
            risk = ReportRisk(code, if (code == RiskCode.HIGH) 82 else 16,
                "Разрешения соответствуют возможностям приложения. Оценка описывает найденные признаки и не гарантирует безопасность.", 1f),
            findings = emptyList(), recommendations = emptyList(), limitations = emptyList(), sections = emptyList(), signerVerdict = verdict)
        renderDocument(doc, dark, scale, name)
    }

    private fun renderDocument(doc: ReportDocument, dark: Boolean, scale: Float, name: String) {
        compose.setContent {
            val density = LocalDensity.current.density
            CompositionLocalProvider(LocalDensity provides Density(density, scale)) {
                ApkAnalyzerTheme(darkTheme = dark) {
                    Surface(Modifier.fillMaxSize()) {
                        Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp)) { RiskCard(doc) }
                    }
                }
            }
        }
        val identity = when (doc.signerVerdict) {
            SignerVerdict.OFFICIAL -> "Подпись разработчика подтверждена"
            SignerVerdict.MISMATCH -> "Подпись отличается от эталона"
            else -> "Подпись F-Droid подтверждена"
        }
        compose.onNodeWithText(identity).performScrollTo().assertExists()
        compose.onNodeWithText(doc.risk.labelRu).assertExists()
        val directory = File(InstrumentationRegistry.getInstrumentation().targetContext.getExternalFilesDir(null), "ui-qa").apply { mkdirs() }
        File(directory, "$name.json").writeText(ReportJson.encode(doc))
        compose.onRoot().captureToImage().asAndroidBitmap().let { bitmap ->
            File(directory, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        }
    }

    @Test fun officialLight() = render(false, 1f, SignerVerdict.OFFICIAL, RiskCode.LOW, "report-official-light")
    @Test fun repositoryDarkLargeText() = render(true, 1.3f, SignerVerdict.VERIFIED_REPOSITORY, RiskCode.LOW, "report-repository-dark-large")
    @Test fun mismatchHighRisk() = render(false, 1f, SignerVerdict.MISMATCH, RiskCode.HIGH, "report-mismatch-high")

    @Test fun installedOfficialYoutubeUsesTheRealLocalReport() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val info = runCatching { context.packageManager.getApplicationInfo("com.google.android.youtube", 0) }.getOrNull()
        org.junit.Assume.assumeNotNull(info)
        val analysis = com.apkanalyzer.analyzer.ApkAnalyzer(tempDir = context.cacheDir)
            .analyze(File(info!!.sourceDir), splits = info.splitSourceDirs.orEmpty().map(::File))
            as com.apkanalyzer.analyzer.AnalysisOutcome.Completed
        val risk = com.apkanalyzer.rules.RiskEngine().assess(analysis.report)
        org.junit.Assume.assumeTrue(risk.signerVerdict == SignerVerdict.OFFICIAL)
        org.junit.Assert.assertEquals(com.apkanalyzer.domain.model.RiskLevel.Low, risk.level)
        renderDocument(ReportBuilder.build(analysis.report, risk, "device-ui-qa"), false, 1f, "report-real-youtube")
    }
}
