package com.apkanalyzer.rules

import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.testing.ApkSpec
import com.apkanalyzer.testing.Insn
import com.apkanalyzer.testing.component
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Intent text alone, crypto alone and file access alone must never become ransomware verdicts. */
class RansomwareContextTest {
    private val demand = "Your files have been encrypted! Send an email to recover your files."
    private val crypto = Insn.Invoke("Ljavax/crypto/Cipher;", "getInstance")
    private val enumerate = Insn.Invoke("Ljava/io/File;", "listFiles")
    private val output = Insn.Invoke("Ljava/io/FileOutputStream;", "<init>")

    private fun app(text: String, calls: List<Insn>, boot: Boolean = true, library: Boolean = false) = ApkSpec(
        permissions = listOf("INTERNET", "WRITE_EXTERNAL_STORAGE") + if (boot) listOf("RECEIVE_BOOT_COMPLETED") else emptyList(),
        components = if (boot) listOf(component("receiver", ".Boot", actions = listOf("android.intent.action.BOOT_COMPLETED"))) else emptyList(),
        code = mapOf((if (library) "Landroidx/example/Manual;" else "Lcom/example/sample/Worker;") to
            listOf(Insn.ConstString(text)) + calls),
    ).assess()

    @Test fun recoveryDemandWithAppCryptoTraversalAndBackgroundStartIsStrongEvidence() {
        val result = app(demand, listOf(crypto, enumerate, output))
        assertEquals(RiskLevel.High, result.level)
        assertTrue("RANSOMWARE_CONTEXT" in result.triggeredRuleIds)
    }

    @Test fun legitimateEncryptionMessageAndSecurityEducationAreNotRansomDemands() {
        for (text in listOf("Your files have been encrypted successfully. Keep your recovery key safe.",
            "Your files have been encrypted successfully. Send an email to recover your account if needed.",
            "Security tutorial example: Your files have been encrypted! Send an email to recover your files.")) {
            val result = app(text, listOf(crypto, enumerate, output))
            assertEquals(RiskLevel.Low, result.level)
            assertFalse("RANSOMWARE_CONTEXT" in result.triggeredRuleIds)
        }
    }

    @Test fun unrelatedTextAndLibraryCodeCannotSupplyTheBehaviorContext() {
        for (result in listOf(app(demand, emptyList()), app(demand, listOf(crypto)),
            app(demand, listOf(crypto, enumerate, output), boot = false),
            app(demand, listOf(crypto, enumerate, output), library = true))) {
            assertEquals(RiskLevel.Low, result.level)
            assertFalse("RANSOMWARE_CONTEXT" in result.triggeredRuleIds)
        }
    }
}
