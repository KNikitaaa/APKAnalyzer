package com.apkanalyzer.report

import org.junit.Assert.assertEquals
import org.junit.Test
import com.apkanalyzer.report.SourcePlan.Next.*

class SourcePlanTest {
    @Test fun offlineSelectionNeverStartsNetworkSources() {
        val plan = SourcePlan(false, false)
        repeat(3) { assertEquals(DONE, plan.next(false)) }
    }

    @Test fun aiOnlyStartsOnce() {
        val plan = SourcePlan(false, true)
        assertEquals(AI, plan.next(false))
        repeat(3) { assertEquals(DONE, plan.next(false)) }
    }

    @Test fun virusTotalOnlyWaitsForCompletionWithoutStartingAi() {
        val plan = SourcePlan(true, false)
        assertEquals(VIRUS_TOTAL, plan.next(false))
        repeat(3) { assertEquals(WAIT, plan.next(false)) }
        assertEquals(DONE, plan.next(true))
    }

    @Test fun bothSourcesWaitForVtConsentOrResultBeforeStartingAi() {
        val plan = SourcePlan(true, true)
        assertEquals(VIRUS_TOTAL, plan.next(false))
        repeat(3) { assertEquals(WAIT, plan.next(false)) }
        // Успех, отказ, отсутствие ключа и ошибка завершают ожидание одинаково.
        assertEquals(AI, plan.next(true))
        repeat(3) { assertEquals(DONE, plan.next(true)) }
    }
}
