package com.apkanalyzer

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.core.app.ActivityOptionsCompat
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import com.apkanalyzer.ui.home.HomeScreen
import com.apkanalyzer.ui.theme.ApkAnalyzerTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class SourceSelectionDeviceTest {
    @get:Rule val compose = createComposeRule()

    @Test fun homeCheckboxesPassAllFourSelectionsToInstalledAnalysis() {
        var selected: Pair<Boolean, Boolean>? = null
        val registry = object : ActivityResultRegistry() {
            override fun <I, O> onLaunch(requestCode: Int, contract: ActivityResultContract<I, O>, input: I, options: ActivityOptionsCompat?) {
                dispatchResult(requestCode, Activity.RESULT_OK, Intent().setData(Uri.parse("content://test/sample.apk")))
            }
        }
        val owner = object : ActivityResultRegistryOwner { override val activityResultRegistry = registry }
        val restoration = StateRestorationTester(compose)
        restoration.setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides owner) {
            ApkAnalyzerTheme {
                HomeScreen(onApkPicked = { _, vt, ai -> selected = vt to ai },
                    onOpenInstalled = { vt, ai -> selected = vt to ai },
                    onOpenHistory = {}, onOpenSettings = {}, onOpenReport = {})
            }
            }
        }
        fun assertSelection(vt: Boolean, ai: Boolean) {
            compose.onNodeWithText("Установленные приложения").performScrollTo().performClick()
            compose.runOnIdle { assertEquals(vt to ai, selected) }
            compose.runOnIdle { selected = null }
            compose.onNodeWithText("Проверить APK-файл").performScrollTo().performClick()
            compose.runOnIdle { assertEquals(vt to ai, selected) }
        }
        assertSelection(false, false)
        compose.onNodeWithText("VirusTotal — проверка SHA-256").performScrollTo().performClick()
        assertSelection(true, false)
        compose.onNodeWithText("Нейросеть — разбор находок").performScrollTo().performClick()
        assertSelection(true, true)
        restoration.emulateSavedInstanceStateRestore()
        assertSelection(true, true)
        compose.onNodeWithText("VirusTotal — проверка SHA-256").performScrollTo().performClick()
        assertSelection(false, true)
    }
}
