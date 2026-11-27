package com.apkanalyzer.rules

import com.apkanalyzer.testing.ApkSpec
import org.junit.Assert.*
import org.junit.Test

class FdroidSignersTest {
    @Test fun everyBundledRepositorySignerSetIsRecognizedOnlyAfterVerification() {
        assertTrue(FdroidSigners.ALL.size >= 5000)
        val template = ApkSpec().report().signature!!
        for ((pkg, groups) in FdroidSigners.ALL) for (group in groups) {
            val signature = template.copy(certificates = group.map { fp ->
                template.certificates.single().copy(sha256Fingerprint = fp, isAospTestKey = false, isAndroidDebug = false)
            }, verifiedSignerFingerprints = group)
            assertEquals(pkg, SignerVerdict.VERIFIED_REPOSITORY,
                TrustedSigners.check(pkg, signature, emptyMap()).verdict)
            assertEquals(SignerVerdict.UNVERIFIED, TrustedSigners.check(pkg,
                signature.copy(verifiedSignerFingerprints = emptySet()), emptyMap()).verdict)
        }
    }

    @Test fun repositoryTrustIsBoundToPackageAndExactSignerCombination() {
        val template = ApkSpec().report().signature!!
        val pkg = "org.example.repo"
        val first = "a".repeat(64)
        val second = "b".repeat(64)
        val repo = mapOf(pkg to setOf(setOf(first), setOf(second)))
        val signature = template.copy(verifiedSignerFingerprints = setOf(first))
        assertEquals(SignerVerdict.VERIFIED_REPOSITORY, TrustedSigners.check(pkg, signature, emptyMap(), repo).verdict)
        assertEquals(SignerVerdict.UNKNOWN, TrustedSigners.check("org.example.fake", signature, emptyMap(), repo).verdict)
        assertEquals(SignerVerdict.MISMATCH, TrustedSigners.check(pkg,
            signature.copy(verifiedSignerFingerprints = setOf(first, second)), emptyMap(), repo).verdict)
    }
}
