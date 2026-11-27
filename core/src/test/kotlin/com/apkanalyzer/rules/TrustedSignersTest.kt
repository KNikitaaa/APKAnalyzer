package com.apkanalyzer.rules

import com.apkanalyzer.testing.ApkSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustedSignersTest {
    @Test fun youtubePublishedKeysAreRecognizedOnlyAfterApkVerification() {
        val raw = ApkSpec().report()
        val known = RuleParams.DEFAULT.trustedSigners.getValue("com.google.android.youtube")
        assertEquals(3, known.certSha256.size)
        for (fp in known.certSha256) {
            val cert = raw.signature!!.certificates.single().copy(sha256Fingerprint = fp,
                isAndroidDebug = false, isAospTestKey = false)
            val unverified = raw.signature!!.copy(certificates = listOf(cert))
            assertEquals(SignerVerdict.UNVERIFIED, TrustedSigners.check(known.packageName, unverified).verdict)
            assertEquals(SignerVerdict.OFFICIAL, TrustedSigners.check(known.packageName,
                unverified.copy(verifiedSignerFingerprints = setOf(fp))).verdict)
            assertEquals(SignerVerdict.UNKNOWN, TrustedSigners.check("fake.youtube",
                unverified.copy(verifiedSignerFingerprints = setOf(fp))).verdict)
        }
    }

    @Test fun catalogHasWellFormedPackageBoundFingerprints() {
        for ((pkg, signer) in RuleParams.DEFAULT.trustedSigners) {
            assertEquals(pkg, signer.packageName)
            assertTrue(signer.certSha256.isNotEmpty())
            assertTrue(signer.certSha256.all(TrustedSigners::isFingerprint))
        }
    }

    @Test fun publicTestKeyNeverConfirmsDeveloperEvenWhenCatalogContainsIt() {
        val raw = ApkSpec().report()
        val signature = raw.signature!!
        val fp = signature.certificates.single().sha256Fingerprint
        val pkg = raw.manifest!!.packageName
        val catalog = mapOf(pkg to TrustedSigner(pkg, "Test", setOf(fp)))
        for (debug in listOf(false, true)) {
            val publicKey = signature.copy(verifiedSignerFingerprints = setOf(fp), certificates = signature.certificates.map {
                it.copy(isAospTestKey = !debug, isAndroidDebug = debug)
            })
            assertEquals(SignerVerdict.UNVERIFIED, TrustedSigners.check(pkg, publicKey, catalog).verdict)
        }
    }

    @Test fun officialSignatureCannotReplaceMissingCodeAnalysis() {
        val raw = ApkSpec().report()
        val fp = raw.signature!!.certificates.single().sha256Fingerprint
        val pkg = raw.manifest!!.packageName
        val known = raw.copy(code = null, signature = raw.signature!!.copy(verifiedSignerFingerprints = setOf(fp)))
        val assessment = RiskEngine(params = RuleParams.DEFAULT.copy(trustedSigners = mapOf(
            pkg to TrustedSigner(pkg, "Test", setOf(fp))))).assess(known)
        assertEquals(SignerVerdict.OFFICIAL, assessment.signerVerdict)
        assertEquals(com.apkanalyzer.domain.model.RiskLevel.Insufficient, assessment.level)
    }

    @Test fun officialOrdinaryApplicationIsLowOfflineAndReportUsesSameCatalog() {
        val raw = ApkSpec(permissions = listOf("INTERNET", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION")).report()
        val fp = raw.signature!!.certificates.single().sha256Fingerprint
        val catalog = mapOf(raw.manifest!!.packageName to TrustedSigner(raw.manifest!!.packageName, "Test", setOf(fp)))
        val verified = raw.copy(signature = raw.signature!!.copy(verifiedSignerFingerprints = setOf(fp),
            certificates = raw.signature!!.certificates.map { it.copy(isAndroidDebug = false, isAospTestKey = false) }))
        val assessment = RiskEngine(params = RuleParams.DEFAULT.copy(trustedSigners = catalog)).assess(verified)
        assertEquals(SignerVerdict.OFFICIAL, assessment.signerVerdict)
        assertEquals(com.apkanalyzer.domain.model.RiskLevel.Low, assessment.level)
        assertTrue(assessment.score <= 24)
        val doc = com.apkanalyzer.report.ReportBuilder.build(verified, assessment, "test")
        assertEquals(SignerVerdict.OFFICIAL, doc.signerVerdict)
    }

    @Test fun unknownCosignerOrUnverifiedCertificateNeverConfirmsIdentity() {
        val raw = ApkSpec().report()
        val fp = raw.signature!!.certificates.single().sha256Fingerprint
        val pkg = raw.manifest!!.packageName
        val catalog = mapOf(pkg to TrustedSigner(pkg, "Test", setOf(fp)))
        assertEquals(SignerVerdict.UNVERIFIED, TrustedSigners.check(pkg, raw.signature, catalog).verdict)
        val signature = raw.signature!!.copy(verifiedSignerFingerprints = setOf(fp, "0".repeat(64)),
            certificates = raw.signature!!.certificates.map { it.copy(isAndroidDebug = false, isAospTestKey = false) })
        assertEquals(SignerVerdict.MISMATCH, TrustedSigners.check(pkg, signature, catalog).verdict)
    }

    @Test
    fun verifiedDeveloperReducesOrdinaryCapabilitiesButNotAttackPatterns() {
        val raw = ApkSpec(
            permissions = listOf("INTERNET", "RECORD_AUDIO", "READ_SMS"),
            launcher = false,
        ).report()
        val signature = raw.signature!!
        val fingerprint = signature.certificates.single().sha256Fingerprint
        val params = RuleParams.DEFAULT.copy(trustedSigners = mapOf(
            raw.manifest!!.packageName to TrustedSigner(raw.manifest!!.packageName, "Test Developer", setOf(fingerprint)),
        ))
        val engine = RiskEngine(params = params)
        val unverified = engine.assess(raw)
        val verified = engine.assess(raw.copy(signature = signature.copy(verifiedSignerFingerprints = setOf(fingerprint))))

        assertFalse(unverified.matches.any { m -> m.mitigations.any { it.id == "MIT_VERIFIED_DEVELOPER" } })
        val ordinary = verified.matches.single { it.ruleId == "MIC_RECORD" }
        assertTrue(ordinary.mitigations.any { it.id == "MIT_VERIFIED_DEVELOPER" })
        assertEquals(unverified.matches.single { it.ruleId == "MIC_RECORD" }.effectiveWeight * 0.25f, ordinary.effectiveWeight, 0.001f)
        assertEquals(
            unverified.matches.single { it.ruleId == "COMBO_SMS_STEALER" }.effectiveWeight,
            verified.matches.single { it.ruleId == "COMBO_SMS_STEALER" }.effectiveWeight,
            0.001f,
        )
    }
}
