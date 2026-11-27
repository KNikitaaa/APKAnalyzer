package com.apkanalyzer

import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeNotNull
import org.junit.Rule
import org.junit.Test

class InstalledSearchDeviceTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    @Test fun preinstalledYoutubeCanBeFoundWithVisibleSystemSwitch() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assumeNotNull(runCatching { context.packageManager.getApplicationInfo("com.google.android.youtube", 0) }.getOrNull())
        compose.onNodeWithText("Установленные приложения").performScrollTo().performClick()
        compose.onNodeWithText(context.getString(R.string.installed_show_system)).assertExists().performClick()
        compose.onNode(hasSetTextAction()).performTextInput("com.google.android.youtube")
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText("YouTube").fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText("YouTube").assertExists()
    }
}
