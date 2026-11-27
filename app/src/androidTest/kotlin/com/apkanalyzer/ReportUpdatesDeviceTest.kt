package com.apkanalyzer

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.data.history.HistoryRepository
import com.apkanalyzer.data.local.database.AppDatabase
import com.apkanalyzer.report.*
import com.apkanalyzer.reputation.*
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ReportUpdatesDeviceTest {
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
