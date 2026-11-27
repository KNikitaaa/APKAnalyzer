package com.apkanalyzer

import android.graphics.Bitmap
import androidx.compose.material3.Surface
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.data.local.database.entity.AnalysisSummary
import com.apkanalyzer.ui.history.HistoryListContent
import com.apkanalyzer.ui.theme.ApkAnalyzerTheme
import org.junit.Rule
import org.junit.Test
import java.io.File

class HistorySearchDeviceTest {
    @get:Rule val compose = createComposeRule()

    @Test fun queryAndRiskSurviveRestorationAndCanBeReset() {
        val rows = listOf(
            AnalysisSummary(1, "camera.apk", "abc123", "org.example.camera", "Камера", 0, 7, "v", 1_795_821_000_000L),
            AnalysisSummary(2, "update.apk", "def456", "org.example.update", "Обновление", 2, 80, "v", 1_795_821_000_000L),
            AnalysisSummary(3, "browser.apk", "cba321", "org.example.browser", "Браузер", 0, 12, "v", 1_795_821_000_000L),
        )
        val restoration = StateRestorationTester(compose)
        restoration.setContent { ApkAnalyzerTheme { Surface { HistoryListContent(rows, {}, {}) } } }
        compose.onNode(hasSetTextAction()).performTextInput("DEF")
        compose.onNodeWithTag("history-risk-2").performClick()
        compose.onNodeWithText("Найдено 1 из 3").assertExists()
        compose.onNodeWithText("Обновление").assertExists()
        compose.onNodeWithText("Камера").assertDoesNotExist()
        restoration.emulateSavedInstanceStateRestore()
        compose.onNode(hasSetTextAction()).assertTextContains("DEF")
        compose.onNodeWithTag("history-risk-2").assertIsSelected()
        compose.onNode(hasSetTextAction()).performTextReplacement("not-found")
        compose.onNodeWithText("Нет проверок с такими условиями. Измените запрос или сбросьте фильтры.").assertExists()
        compose.onNodeWithText("Сбросить").performClick()
        compose.onNodeWithText("Найдено 3 из 3").assertExists()
        val directory = File(InstrumentationRegistry.getInstrumentation().targetContext.getExternalFilesDir(null), "ui-qa").apply { mkdirs() }
        compose.onRoot().captureToImage().asAndroidBitmap().let { bitmap ->
            File(directory, "history-fixture.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        }
    }
}
