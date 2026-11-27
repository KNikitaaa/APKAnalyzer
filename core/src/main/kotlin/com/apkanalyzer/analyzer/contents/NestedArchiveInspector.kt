package com.apkanalyzer.analyzer.contents

import com.apkanalyzer.analyzer.AnalysisCancelledException
import com.apkanalyzer.analyzer.AnalysisLimits
import com.apkanalyzer.analyzer.CancellationCheck
import com.apkanalyzer.analyzer.archive.SafeApkArchive
import com.apkanalyzer.analyzer.archive.ZipEntryInfo
import com.apkanalyzer.analyzer.throwIfCancelled
import java.io.File

enum class NestedArchiveKind { DATA, JAVA_CLASSES, EXECUTABLE, UNKNOWN }

/** Bounded, single-level inspection. A ZIP is not executable merely because its header says PK.
 * Only a completely inspected archive with no code indicators may soften the payload signal.
 * Errors, limits, nested containers and ambiguous structures retain the original suspicion.
 */
class NestedArchiveInspector(
    private val tempDir: File,
    private val limits: AnalysisLimits,
    private val cancel: CancellationCheck,
) {
    private var bytesExamined = 0L
    private var archivesExamined = 0
    private var inflatedBytes = 0L

    fun classify(outer: SafeApkArchive, entry: ZipEntryInfo): NestedArchiveKind {
        cancel.throwIfCancelled()
        if (entry.uncompressedSize > 32L * 1024 * 1024 ||
            bytesExamined + entry.uncompressedSize > 64L * 1024 * 1024 || archivesExamined >= 8) return NestedArchiveKind.UNKNOWN
        bytesExamined += entry.uncompressedSize
        archivesExamined++
        val file = File.createTempFile("nested-inspection-", ".zip", tempDir)
        return try {
            file.outputStream().use { outer.copyTo(entry, it, 32L * 1024 * 1024) }
            val budget = minOf(limits.maxTotalInflatedBytes, 128L * 1024 * 1024) - inflatedBytes
            if (budget <= 0) return NestedArchiveKind.UNKNOWN
            SafeApkArchive.open(file, limits.copy(maxApkBytes = 32L * 1024 * 1024,
                maxZipEntries = minOf(limits.maxZipEntries, 10_000), maxTotalInflatedBytes = budget), cancel).use { zip ->
                try {
                    if (zip.anomalies.isNotEmpty()) return NestedArchiveKind.UNKNOWN
                    var hasJavaClasses = false
                    for (inner in zip.entries) {
                        cancel.throwIfCancelled()
                        if (inner.isDirectory) continue
                        val name = inner.name.lowercase()
                        if (name == "androidmanifest.xml" || name.substringAfterLast('.', "") in CODE_EXTENSIONS) return NestedArchiveKind.EXECUTABLE
                        val head = zip.read(inner, 8, truncate = true)
                        if (ContentsInspector.isDex(head) || ContentsInspector.isElf(head) || ContentsInspector.isZip(head)) return NestedArchiveKind.EXECUTABLE
                        if (name.endsWith(".class") || head.take(4) == listOf(0xca.toByte(), 0xfe.toByte(), 0xba.toByte(), 0xbe.toByte())) hasJavaClasses = true
                    }
                    if (hasJavaClasses) NestedArchiveKind.JAVA_CLASSES else NestedArchiveKind.DATA
                } finally { inflatedBytes += zip.totalInflatedBytes }
            }
        } catch (cancelled: AnalysisCancelledException) {
            throw cancelled
        } catch (_: Exception) {
            NestedArchiveKind.UNKNOWN
        } finally {
            file.delete()
        }
    }

    companion object {
        private val CODE_EXTENSIONS = setOf("dex", "odex", "vdex", "oat", "jar", "apk", "so", "elf", "exe")
    }
}
