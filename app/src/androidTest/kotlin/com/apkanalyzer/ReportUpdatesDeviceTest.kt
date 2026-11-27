package com.apkanalyzer

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.data.history.HistoryRepository
import com.apkanalyzer.data.local.database.AppDatabase
import com.apkanalyzer.data.local.database.dao.AnalysisDao
import com.apkanalyzer.report.*
import com.apkanalyzer.reputation.*
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ReportUpdatesDeviceTest {
    @Test fun failedHistoryWriteKeepsResultsAndRecoversWithoutLosingOtherSource() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        try {
            var failWrites = true
            val actual = db.analysisDao()
            val faulty = object : AnalysisDao by actual {
                override suspend fun updateReport(id: Long, json: String, aiUsed: Boolean, provider: String?, riskLevel: Int, riskScore: Int): Int {
                    if (failWrites) error("Имитируем ошибку записи")
                    return actual.updateReport(id, json, aiUsed, provider, riskLevel, riskScore)
                }
            }
            val history = HistoryRepository(faulty)
            val doc = ReportDocument(generatedAtMs = 1L, appVersion = "test", analyzerVersion = "test",
                rulesVersion = "test", file = ReportFile("test.apk", 1, "a".repeat(64)), app = null,
                risk = ReportRisk(RiskCode.ATTENTION, 55, "test", 1f), findings = emptyList(),
                recommendations = emptyList(), limitations = emptyList(), sections = emptyList())
            val id = history.save(doc)
            val ai = ReportAi("test", "model", 1, emptyMap(), summary = "Ответ AI")
            val first = history.transform(id, doc) { RiskFusion.withAi(it, ai) }
            assertEquals(ai, first.aiExplanation)
            assertTrue(first.limitations.any { it.contains("Не удалось обновить историю") })
            val now = System.currentTimeMillis()
            val rep = HashReputation("VirusTotal", now, ReputationStatus.FOUND, 0, 0, 0, 60, null, now, "", doc.file.sha256)
            val second = history.transform(id, doc) { RiskFusion.withReputation(it, rep) }
            assertEquals(ai, second.aiExplanation)
            assertEquals(40, second.risk.score)
            failWrites = false
            val recovered = history.transform(id, doc) { it }
            assertEquals(ai, recovered.aiExplanation)
            assertEquals(rep, recovered.reputation)
            assertTrue(recovered.limitations.none { it.contains("Не удалось обновить историю") })
            assertEquals(recovered, history.load(id))
        } finally { db.close() }
    }

    @Test fun parallelSourcesPreserveBothResultsAndHistoryScore() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        try {
            val history = HistoryRepository(db.analysisDao())
            val doc = ReportDocument(generatedAtMs = 1L, appVersion = "test", analyzerVersion = "test",
                rulesVersion = "test", file = ReportFile("test.apk", 1, "a".repeat(64)), app = null,
                risk = ReportRisk(RiskCode.LOW, 0, "test", 1f), findings = emptyList(),
                recommendations = emptyList(), limitations = emptyList(), sections = emptyList())
            val id = history.save(doc)
            val now = System.currentTimeMillis()
            val rep = HashReputation("VirusTotal", now, ReputationStatus.FOUND, 8, 0, 0, 52,
                null, now, "", doc.file.sha256)
            val ai = ReportAi("test", "model", now, emptyMap(), summary = "Объяснение")
            coroutineScope {
                val vt = async(Dispatchers.Default) { history.transform(id, doc) { RiskFusion.withReputation(it, rep) } }
                val model = async(Dispatchers.Default) { history.transform(id, doc) { RiskFusion.withAi(it, ai) } }
                awaitAll(vt, model)
            }
            val saved = history.load(id)!!
            assertEquals(ai, saved.aiExplanation)
            assertEquals(rep, saved.reputation)
            assertEquals(RiskCode.HIGH, saved.risk.code)
            val row = db.analysisDao().getById(id)!!
            assertEquals(saved.risk.score, row.riskScore)
            assertEquals(saved.risk.level.ordinal, row.riskLevelOrdinal)
            history.transform(null, doc) { RiskFusion.withAi(it, ai) }
            val memory = history.transform(null, doc) { RiskFusion.withReputation(it, rep) }
            assertEquals(ai, memory.aiExplanation)
        } finally {
            db.close()
        }
    }
}
