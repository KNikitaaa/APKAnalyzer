package com.apkanalyzer.analyzer

import com.apkanalyzer.analyzer.strings.RansomNoteDetector
import org.junit.Assert.*
import org.junit.Test

class RansomNoteDetectorTest {
    @Test fun directClaimsRequireARecoveryOrPaymentDemand() {
        for (text in listOf("Your files have been encrypted! Send an Email to rescue them: help@example.invalid",
            "All of your personal files are encrypted. Transfer 2 bitcoin to the address below.")) {
            val evidence = RansomNoteDetector.evidence(text)
            assertNotNull(evidence)
            assertTrue(evidence!!.contains("encrypted", true))
        }
        for (text in listOf("Your files have been encrypted!", "Send an email to recover your account.",
            "Education: Your files have been encrypted! Send an email to recover your files.",
            "Your files have been encrypted successfully. Send an email to recover your account.",
            "Your files have been encrypted!" + " ".repeat(600) + "Send an email to recover your files.")) {
            assertNull(text, RansomNoteDetector.evidence(text))
        }
    }
}
