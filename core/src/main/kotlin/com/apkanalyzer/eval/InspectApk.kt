package com.apkanalyzer.eval

import com.apkanalyzer.analyzer.*
import com.apkanalyzer.report.*
import com.apkanalyzer.rules.RiskEngine
import java.io.File

/** Diagnostic report from the same local pipeline as the Android app, without network calls. */
object InspectApk {
    @JvmStatic fun main(args: Array<String>) {
        require(args.size == 2) { "Expected APK path and output JSON path" }
        val outcome = ApkAnalyzer().analyze(File(args[0]))
        require(outcome is AnalysisOutcome.Completed) { "APK rejected: $outcome" }
        val doc = ReportBuilder.build(outcome.report, RiskEngine().assess(outcome.report), "cli")
        val out = File(args[1])
        out.parentFile?.mkdirs()
        out.writeText(ReportJson.encode(doc))
        println("${doc.title}: ${doc.risk.labelRu} ${doc.risk.score}/100, ${doc.signerVerdict}")
    }
}
