package com.apkanalyzer.ui.history

import com.apkanalyzer.data.local.database.entity.AnalysisSummary
import com.apkanalyzer.domain.model.RiskLevel

/** Unicode-aware search over lightweight metadata, never over full report JSON. */
data class HistoryQuery(val text: String = "", val riskOrdinal: Int? = null) {
    fun select(items: List<AnalysisSummary>): List<AnalysisSummary> {
        val terms = text.trim().split(Regex("\\s+")).filter(String::isNotEmpty)
        return items.filter { item ->
            (riskOrdinal == null || RiskLevel.fromOrdinal(item.riskLevelOrdinal).ordinal == riskOrdinal) &&
                terms.all { term -> listOfNotNull(item.appLabel, item.packageName, item.fileName, item.sha256)
                    .any { it.contains(term, ignoreCase = true) } }
        }
    }
}
