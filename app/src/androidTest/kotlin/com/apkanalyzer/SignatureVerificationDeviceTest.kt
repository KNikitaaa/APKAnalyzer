package com.apkanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.apkanalyzer.analyzer.AnalysisOutcome
import com.apkanalyzer.analyzer.ApkAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assume.assumeNotNull
import org.junit.Assume.assumeTrue
import com.apkanalyzer.rules.*
import com.apkanalyzer.domain.model.RiskLevel
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SignatureVerificationDeviceTest {
    @Test fun installedYoutubeWithPublishedKeyIsNotPublicAospTestKey() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val info = runCatching { context.packageManager.getApplicationInfo("com.google.android.youtube", 0) }.getOrNull()
        assumeNotNull(info)
        val result = ApkAnalyzer().analyze(java.io.File(info!!.sourceDir)) as AnalysisOutcome.Completed
        val signature = result.report.signature!!
        val known = RuleParams.DEFAULT.trustedSigners.getValue("com.google.android.youtube").certSha256
        assumeTrue(signature.verifiedSignerFingerprints.isNotEmpty() && signature.verifiedSignerFingerprints.all { it in known })
        assertFalse(signature.certificates.any { it.isAospTestKey })
        val risk = RiskEngine().assess(result.report)
        assertEquals(SignerVerdict.OFFICIAL, risk.signerVerdict)
        if (result.report.file.sha256 == "34c742e2eb2f8a9d61024aaf2ed1ca400a6f33c8d97b793c2d4211211830b895") {
            assertEquals(RiskLevel.Low, risk.level)
            assertEquals(16, risk.score)
        }
    }

    @Test
    fun verifiesSignedApkOnDevice() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val apk = java.io.File(instrumentation.targetContext.cacheDir, "verified-clean.apk")
        instrumentation.context.assets.open("verified-clean.apk").use { input ->
            apk.outputStream().use(input::copyTo)
        }
        try {
            val result = ApkAnalyzer().analyze(apk) as AnalysisOutcome.Completed
            assertEquals(
                setOf("94801dc5999912e33b15e809dddaec669bc944cbc7b26ae3af40cace480103fe"),
                result.report.signature!!.verifiedSignerFingerprints,
            )
        } finally {
            apk.delete()
        }
    }
}
