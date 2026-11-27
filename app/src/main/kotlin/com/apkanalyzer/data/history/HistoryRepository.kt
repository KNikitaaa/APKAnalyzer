package com.apkanalyzer.data.history

import com.apkanalyzer.data.local.database.dao.AnalysisDao
import com.apkanalyzer.data.local.database.entity.AnalysisEntity
import com.apkanalyzer.data.local.database.entity.AnalysisSummary
import com.apkanalyzer.report.ReportDocument
import com.apkanalyzer.report.ReportJson
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

private const val STORAGE_WARNING = "Не удалось обновить историю. Уточнённый результат доступен на экране и для экспорта; сохранённая запись может отличаться."

/**
 * История анализов на устройстве. Хранится только отчёт (JSON), сам APK — никогда.
 */
class HistoryRepository(private val dao: AnalysisDao) {
    private val reportUpdates = Mutex()
    private val recentUpdates = LinkedHashMap<Pair<String, Long>, ReportDocument>()

    /** Чтение и поправка выполняются под одним замком: VT и AI не стирают ответы друг друга. */
    suspend fun transform(id: Long?, fallback: ReportDocument, change: (ReportDocument) -> ReportDocument): ReportDocument =
        reportUpdates.withLock {
            val key = fallback.file.sha256 to fallback.generatedAtMs
            var storageFailed = false
            val stored = try { id?.let { load(it) } } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                storageFailed = true
                null
            }
            val latest = recentUpdates[key] ?: stored?.takeIf {
                it.file.sha256 == fallback.file.sha256 && it.generatedAtMs == fallback.generatedAtMs
            } ?: fallback
            var updated = change(latest.copy(limitations = latest.limitations.filterNot { it == STORAGE_WARNING }))
            if (id != null) try { update(id, updated) } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                storageFailed = true
            }
            if (storageFailed) updated = updated.copy(limitations =
                (updated.limitations + STORAGE_WARNING).distinct())
            recentUpdates[key] = updated
            while (recentUpdates.size > 8) recentUpdates.remove(recentUpdates.keys.first())
            updated
        }

    fun observe(limit: Int = Int.MAX_VALUE): Flow<List<AnalysisSummary>> {
        require(limit > 0)
        return dao.observeSummaries(limit)
    }

    suspend fun save(doc: ReportDocument): Long = withContext(Dispatchers.IO) {
        dao.insert(
            AnalysisEntity(
                fileName = doc.file.name,
                sha256 = doc.file.sha256,
                fileSizeBytes = doc.file.sizeBytes,
                packageName = doc.app?.packageName.orEmpty(),
                versionName = doc.app?.versionName,
                versionCode = doc.app?.versionCode,
                minSdk = doc.app?.minSdk,
                targetSdk = doc.app?.targetSdk,
                riskLevelOrdinal = doc.risk.level.ordinal,
                riskScore = doc.risk.score,
                rulesVersion = doc.rulesVersion,
                analyzedAtMs = doc.generatedAtMs,
                reportJson = ReportJson.encode(doc, pretty = false),
                aiUsed = doc.aiExplanation != null,
                aiProviderName = doc.aiExplanation?.provider,
                appLabel = doc.app?.label?.takeIf { !it.startsWith("@") },
            ),
        )
    }

    /** null — записи нет или отчёт не читается (например, создан будущей версией приложения). */
    suspend fun load(id: Long): ReportDocument? = withContext(Dispatchers.IO) {
        val json = dao.getById(id)?.reportJson ?: return@withContext null
        runCatching { ReportJson.decode(json) }.getOrNull()
    }

    /** Обновляет сохранённый отчёт (например, после получения AI-объяснения). */
    suspend fun update(id: Long, doc: ReportDocument) = withContext(Dispatchers.IO) {
        val rows = dao.updateReport(id, ReportJson.encode(doc, pretty = false), doc.aiExplanation != null,
            doc.aiExplanation?.provider, doc.risk.level.ordinal, doc.risk.score)
        check(rows == 1) { "Запись истории отсутствует" }
    }

    /** Удаляет записи старше [days] дней (0 — ничего не удаляет). */
    suspend fun purgeOlderThan(days: Int, nowMs: Long = System.currentTimeMillis()): Int = withContext(Dispatchers.IO) {
        if (days <= 0) 0 else dao.deleteOlderThan(nowMs - days * 24L * 60 * 60 * 1000)
    }

    suspend fun delete(id: Long) = withContext(Dispatchers.IO) { dao.deleteById(id) }

    suspend fun clear() = withContext(Dispatchers.IO) { dao.deleteAll() }
}
