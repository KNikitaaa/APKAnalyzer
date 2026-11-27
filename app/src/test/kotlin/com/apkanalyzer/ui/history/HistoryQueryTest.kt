package com.apkanalyzer.ui.history

import com.apkanalyzer.data.local.database.entity.AnalysisSummary
import org.junit.Assert.assertEquals
import org.junit.Test

class HistoryQueryTest {
    private val rows = listOf(
        AnalysisSummary(1, "camera.apk", "abc123", "org.example.camera", "Камера", 0, 7, "v", 1),
        AnalysisSummary(2, "update.apk", "def456", "org.example.update", "Обновление", 2, 80, "v", 2),
        AnalysisSummary(3, "unreadable.apk", "fed321", "", null, 99, 0, "old", 3),
    )

    @Test fun searchIsUnicodeAwareAndCombinesTermsAcrossFields() {
        assertEquals(listOf(1L), HistoryQuery(" КАМЕРА   example ").select(rows).map { it.id })
        assertEquals(listOf(2L), HistoryQuery("DEF456").select(rows).map { it.id })
        assertEquals(emptyList<Long>(), HistoryQuery("camera def456").select(rows).map { it.id })
    }

    @Test fun riskFilterCombinesWithSearchAndUnknownOrdinalsRemainInsufficient() {
        assertEquals(listOf(2L), HistoryQuery("apk", 2).select(rows).map { it.id })
        assertEquals(listOf(3L), HistoryQuery(riskOrdinal = 3).select(rows).map { it.id })
        assertEquals(rows, HistoryQuery(" \n ").select(rows))
    }
}
