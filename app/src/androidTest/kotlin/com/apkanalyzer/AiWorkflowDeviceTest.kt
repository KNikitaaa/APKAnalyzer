package com.apkanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.apkanalyzer.ai.*
import com.apkanalyzer.data.settings.AppSettings
import com.apkanalyzer.report.*
import com.apkanalyzer.ui.report.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AiWorkflowDeviceTest {
    private val profile = AiProfileConfig("test", "test", AiProviderType.CUSTOM, "https://example.com/v1", "model", "test")
    private fun doc() = ReportDocument(generatedAtMs = 1, appVersion = "test", analyzerVersion = "test",
        rulesVersion = "test", file = ReportFile("test.apk", 1, "a".repeat(64)), app = null,
        risk = ReportRisk(RiskCode.LOW, 0, "test", 1f), findings = emptyList(),
        recommendations = emptyList(), limitations = emptyList(), sections = emptyList())
    private fun answer(text: String) = ReportAi("test", "model", 1, emptyMap(), summary = text)

    private inner class Fake : AiWorkflow {
        var config = AppSettings(profiles = listOf(profile), alwaysPreview = true)
        var keyed = true
        var calls = 0
        var saves = 0
        var consentCount = 0
        var consentFailure = false
        var respond: suspend () -> ReportAi = { answer("test") }
        override suspend fun settings() = config
        override fun hasKey(profile: AiProfileConfig) = keyed
        override suspend fun consent(dontPreviewAgain: Boolean) {
            consentCount++
            if (consentFailure) error("Не удалось сохранить согласие")
        }
        override suspend fun explain(profile: AiProfileConfig, facts: AiFacts): ReportAi { calls++; return respond() }
        override suspend fun save(id: Long?, doc: ReportDocument, ai: ReportAi): ReportDocument {
            saves++
            return RiskFusion.withAi(doc, ai)
        }
    }

    @Test fun missingSetupDismissAndWrongReportNeverSendFacts() = runBlocking {
        val fake = Fake()
        val vm = AiExplainViewModel(fake)
        fake.keyed = false
        withContext(Dispatchers.Main) { vm.request(doc(), null) }
        assertEquals(AiUiState.NeedsSetup, vm.state.value)
        fake.keyed = true
        withContext(Dispatchers.Main) { vm.request(doc(), null) }
        val preview = vm.state.value as AiUiState.Preview
        withContext(Dispatchers.Main) {
            vm.confirm(doc().copy(generatedAtMs = 2), preview, false)
            vm.dismiss()
            vm.confirm(doc(), preview, false)
        }
        assertEquals(0, fake.calls)
        assertEquals(0, fake.consentCount)
    }

    @Test fun lateCancelledResponseCannotResetOrReplaceNewRequest() = runBlocking {
        val fake = Fake()
        fake.config = fake.config.copy(alwaysPreview = false, aiConsentGiven = true)
        val old = CompletableDeferred<ReportAi>()
        val newer = CompletableDeferred<ReportAi>()
        val oldReturned = CompletableDeferred<Unit>()
        fake.respond = {
            if (fake.calls == 1) withContext(NonCancellable) { old.await().also { oldReturned.complete(Unit) } }
            else newer.await()
        }
        val vm = AiExplainViewModel(fake)
        withContext(Dispatchers.Main) {
            vm.request(doc(), null)
            vm.cancel()
            vm.request(doc(), null)
        }
        assertEquals(2, fake.calls)
        old.complete(answer("Старый ответ"))
        withTimeout(5_000) { oldReturned.await() }
        withContext(Dispatchers.Main) {
            assertTrue(vm.state.value is AiUiState.Running)
            assertNull(vm.updated.value)
            assertEquals(0, fake.saves)
        }
        newer.complete(answer("Новый ответ"))
        val result = withTimeout(5_000) { vm.updated.first { it != null } }!!
        assertEquals("Новый ответ", result.aiExplanation!!.summary)
        assertEquals(1, fake.saves)
    }

    @Test fun consentPersistenceFailureIsShownWithoutSendingFacts() = runBlocking {
        val fake = Fake().also { it.consentFailure = true }
        val vm = AiExplainViewModel(fake)
        withContext(Dispatchers.Main) { vm.request(doc(), null) }
        val preview = vm.state.value as AiUiState.Preview
        withContext(Dispatchers.Main) { vm.confirm(doc(), preview, false) }
        assertTrue(vm.state.value is AiUiState.Failed)
        assertEquals(0, fake.calls)
        assertEquals(0, fake.saves)
    }
}
