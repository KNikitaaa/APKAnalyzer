package com.apkanalyzer

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.data.history.HistoryRepository
import com.apkanalyzer.data.local.database.AppDatabase
import com.apkanalyzer.report.*
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class HistorySummaryDeviceTest {
    @Test fun limitedSummariesStayOrderedAndFullReportsLoadIndependently() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        try {
            val repo = HistoryRepository(db.analysisDao())
            val ids = (1..5).map { index ->
                repo.save(ReportDocument(generatedAtMs = 1, appVersion = "test", analyzerVersion = "test", rulesVersion = "test",
                    file = ReportFile("report-$index.apk", 1, index.toString().repeat(64)), app = null,
                    risk = ReportRisk(RiskCode.LOW, index, "test", 1f), findings = emptyList(),
                    recommendations = emptyList(), limitations = emptyList(), sections = emptyList()))
            }
            assertEquals(ids.reversed().take(3), repo.observe(limit = 3).first().map { it.id })
            val full = repo.load(ids.last())!!
            assertEquals("report-5.apk", full.file.name)
            assertNotNull(db.analysisDao().getById(ids.last())!!.reportJson)
            repo.update(ids.last(), full.copy(risk = full.risk.copy(code = RiskCode.HIGH, score = 88)))
            assertEquals(88, repo.observe(limit = 3).first().first().riskScore)
            assertEquals(RiskCode.HIGH, repo.load(ids.last())!!.risk.code)
            repo.delete(ids.last())
            assertEquals(ids.dropLast(1).reversed().take(3), repo.observe(limit = 3).first().map { it.id })
        } finally { db.close() }
    }
}
