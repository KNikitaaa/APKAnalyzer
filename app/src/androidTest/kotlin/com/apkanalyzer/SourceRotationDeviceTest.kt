package com.apkanalyzer

import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.assertIsOn
import org.junit.Rule
import org.junit.Test

class SourceRotationDeviceTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    @Test fun activityRecreationKeepsBothSelectedSources() {
        compose.onNodeWithText("VirusTotal — проверка SHA-256").performScrollTo().performClick()
        compose.onNodeWithText("Нейросеть — разбор находок").performScrollTo().performClick()
        compose.onAllNodes(isToggleable())[0].assertIsOn()
        compose.onAllNodes(isToggleable())[1].assertIsOn()
        compose.activityRule.scenario.recreate()
        compose.onAllNodes(isToggleable())[0].assertIsOn()
        compose.onAllNodes(isToggleable())[1].assertIsOn()
    }
}
