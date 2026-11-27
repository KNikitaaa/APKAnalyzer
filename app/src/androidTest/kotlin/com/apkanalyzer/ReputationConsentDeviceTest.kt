package com.apkanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.apkanalyzer.report.*
import com.apkanalyzer.reputation.*
import com.apkanalyzer.ui.report.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ReputationConsentDeviceTest {
    private fun doc() = ReportDocument(generatedAtMs = 1, appVersion = "test", analyzerVersion = "test",
        rulesVersion = "test", file = ReportFile("test.apk", 1, "a".repeat(64)), app = null,
        risk = ReportRisk(RiskCode.ATTENTION, 55, "Локально", 1f), findings = emptyList(),
        recommendations = emptyList(), limitations = emptyList(), sections = emptyList())

    @Test fun missingKeyAndDismissNeverSendHash() = runBlocking {
        var calls = 0
        var key = false
        val vm = ReputationViewModel({ key }, { calls++; error("Unexpected request") }, { _, d, _ -> d })
        withContext(Dispatchers.Main) {
            vm.request(doc())
            assertEquals(ReputationUiState.NeedsKey, vm.state.value)
            vm.confirm(doc(), null)
            assertEquals(0, calls)
            key = true // Возврат из настроек после добавления ключа.
            vm.request(doc())
            assertTrue(vm.state.value is ReputationUiState.Confirm)
            vm.dismiss()
            vm.confirm(doc(), null)
            assertEquals(0, calls)
        }
    }

    @Test fun consentIsBoundToHashAndRepeatedConfirmationDoesNotDuplicateRequest() = runBlocking {
        val response = CompletableDeferred<HashReputation>()
        var calls = 0
        val vm = ReputationViewModel({ true }, { calls++; response.await() },
            { _, d, r -> RiskFusion.withReputation(d, r) })
        val report = doc()
        withContext(Dispatchers.Main) {
            vm.request(report)
            vm.confirm(report.copy(file = report.file.copy(sha256 = "b".repeat(64))), null)
            assertEquals(0, calls)
            vm.confirm(report, null)
            vm.confirm(report, null)
            assertEquals(ReputationUiState.Running, vm.state.value)
            assertEquals(1, calls)
        }
        val now = System.currentTimeMillis()
        response.complete(HashReputation("VirusTotal", now, ReputationStatus.FOUND, 0, 0, 0, 60,
            null, now, "", report.file.sha256))
        withTimeout(5_000) { vm.state.first { it == ReputationUiState.Idle } }
        assertEquals(40, vm.updated.value!!.risk.score)
    }

    @Test fun networkFailureLeavesLocalReportAndAllowsNewConsent() = runBlocking {
        val vm = ReputationViewModel({ true }, { throw ReputationException("Нет сети") }, { _, d, _ -> d })
        withContext(Dispatchers.Main) { vm.request(doc()); vm.confirm(doc(), null) }
        withTimeout(5_000) { vm.state.first { it is ReputationUiState.Failed } }
        assertNull(vm.updated.value)
        withContext(Dispatchers.Main) { vm.request(doc()) }
        assertTrue(vm.state.value is ReputationUiState.Confirm)
    }
}
