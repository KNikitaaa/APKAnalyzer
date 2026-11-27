package com.apkanalyzer.analyzer.strings

/** A direct access-denial statement plus recovery/payment demand in the same short text.
 * This is contextual evidence, not a verdict. Quoted tutorials and ordinary success messages
 * are deliberately excluded; behavior APIs and background entry points are checked separately.
 */
object RansomNoteDetector {
    private val claim = Regex("""(?im)^\s*(?:all (?:of )?)?your (?:personal )?files (?:have been|are) encrypted[!.:]""")
    private val demand = Regex("""(?i)\b(?:send\s+(?:an?\s+)?e-?mail\b[^\r\n]{0,80}\b(?:rescue|restore|decrypt|recover)|(?:pay|transfer|send)\b[^\r\n]{0,80}\b(?:bitcoin|btc|cryptocurrency))""")

    fun evidence(text: String): String? {
        val statement = claim.find(text) ?: return null
        val instruction = demand.find(text) ?: return null
        if (kotlin.math.abs(statement.range.first - instruction.range.first) > 512) return null
        return statement.value.trim() + " … " + instruction.value.trim()
    }
}
