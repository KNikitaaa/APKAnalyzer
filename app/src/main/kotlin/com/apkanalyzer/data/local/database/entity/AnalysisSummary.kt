package com.apkanalyzer.data.local.database.entity

import androidx.room.ColumnInfo

/** Lightweight list projection. Full JSON is loaded by ID only when a report is opened. */
data class AnalysisSummary(
    val id: Long,
    @ColumnInfo(name = "file_name") val fileName: String,
    val sha256: String,
    @ColumnInfo(name = "package_name") val packageName: String,
    @ColumnInfo(name = "app_label") val appLabel: String?,
    @ColumnInfo(name = "risk_level_ordinal") val riskLevelOrdinal: Int,
    @ColumnInfo(name = "risk_score") val riskScore: Int,
    @ColumnInfo(name = "rules_version") val rulesVersion: String,
    @ColumnInfo(name = "analyzed_at") val analyzedAtMs: Long,
)
