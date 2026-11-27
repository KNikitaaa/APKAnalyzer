package com.apkanalyzer

import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.data.export.PdfReportRenderer
import com.apkanalyzer.report.*
import com.apkanalyzer.reputation.*
import com.apkanalyzer.rules.*
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PdfReportDeviceTest {
    @Test fun rendersIdentityAndSourceDecisionsIntoReadablePdf() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val now = System.currentTimeMillis()
        val local = ReportDocument(generatedAtMs = now, appVersion = "test", analyzerVersion = "test",
            rulesVersion = RuleCatalog.VERSION, file = ReportFile("export-check.apk", 1234, "a".repeat(64)),
            app = ReportApp("example.export.check", "1.0", 1, 26, 36, "Проверка экспорта"),
            risk = ReportRisk(RiskCode.ATTENTION, 55, "Обычные возможности приложения", 1f),
            findings = emptyList(), recommendations = emptyList(), limitations = listOf("Статический анализ не гарантирует безопасность."),
            sections = emptyList(), signerVerdict = SignerVerdict.OFFICIAL)
        val rep = HashReputation("VirusTotal", now, ReputationStatus.FOUND, 0, 0, 0, 60, null, now, "", local.file.sha256)
        val ai = ReportAi("Тестовый провайдер", "test-model", now, emptyMap(), summary = "Тестовое объяснение модели.")
        val report = RiskFusion.withAi(RiskFusion.withReputation(local, rep), ai)
        val file = java.io.File(context.getExternalFilesDir(null), "export-qa.pdf")
        file.outputStream().use { PdfReportRenderer().render(report, it) }
        ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { fd ->
            PdfRenderer(fd).use { assertTrue(it.pageCount > 0) }
        }
        assertTrue(file.length() > 1000)
    }
}
