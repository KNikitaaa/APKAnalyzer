package com.apkanalyzer.rules

import com.apkanalyzer.analyzer.ApkAnalysisReport
import com.apkanalyzer.analyzer.AnalysisStage
import com.apkanalyzer.analyzer.StageStatus
import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.testing.*
import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class VerifiedCapabilityContextTest {
    private val contextMitigation = "MIT_VERIFIED_VISIBLE_CAPABILITIES"
    private val helperMitigation = "MIT_VERIFIED_VPN_HELPER"
    private val main = "L" + Fixtures.PKG.replace('.', '/') + "/MainActivity;"

    private fun verified(raw: ApkAnalysisReport, verified: Boolean = true, failingRule: Boolean = false): RiskAssessment {
        val signature = raw.signature!!
        val fingerprint = signature.certificates.single().sha256Fingerprint
        val params = RuleParams.DEFAULT.copy(trustedSigners = mapOf(raw.manifest!!.packageName to
            TrustedSigner(raw.manifest!!.packageName, "Test publisher", setOf(fingerprint))))
        val extra = if (failingRule) listOf(Rule("BROKEN_CHECK", "Failed check", "", BehaviorCategory.HYGIENE, 0,
            check = { error("Imitated rule failure") })) else emptyList()
        return RiskEngine(rules = RuleCatalog.all + extra, params = params).assess(raw.copy(signature = signature.copy(
            verifiedSignerFingerprints = if (verified) setOf(fingerprint) else emptySet())))
    }

    @Test fun failedRulePreventsClaimingThatCapabilityContextIsComplete() {
        val result = verified(companion(), failingRule = true)
        assertFalse(result.matches.any { m -> m.mitigations.any { it.id == contextMitigation } })
        assertTrue(result.limitations.any { it.contains("BROKEN_CHECK") })
    }

    private fun companion(launcher: Boolean = true, extra: List<Pair<String, ByteArray>> = emptyList(),
                          instructions: List<Insn> = emptyList(), storage: Boolean = false) = ApkSpec(
        permissions = listOf("INTERNET", "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "RECEIVE_BOOT_COMPLETED", "ACCESS_BACKGROUND_LOCATION") +
            if (storage) listOf("WRITE_EXTERNAL_STORAGE") else emptyList(),
        launcher = launcher,
        components = listOf(component("service", ".RemoteControl", "BIND_ACCESSIBILITY_SERVICE"),
            component("service", ".Notifications", "BIND_NOTIFICATION_LISTENER_SERVICE"),
            component("receiver", ".Boot", actions = listOf("android.intent.action.BOOT_COMPLETED"))),
        code = mapOf(main to listOf(Insn.ConstString("Visible application UI")) + instructions), extraEntries = extra,
    ).report()

    @Test fun verifiedVisibleCapabilitiesAreExplainedButUnverifiedCopiesAreNot() {
        val raw = companion()
        assertEquals(RiskLevel.High, verified(raw, verified = false).level)
        val trusted = verified(raw)
        assertEquals(RiskLevel.Low, trusted.level)
        assertTrue(trusted.score <= 24)
        assertTrue(trusted.matches.any { m -> m.mitigations.any { it.id == contextMitigation } })
    }

    @Test fun originCannotExcuseHidingPayloadsC2OrMissingCoverage() {
        val bad = listOf(companion(launcher = false),
            companion(extra = listOf("assets/update.bin" to DexWriter.write())),
            companion(instructions = listOf(Insn.ConstString("https://collect-data.xyz/upload"))),
            companion(instructions = listOf(Insn.Invoke("Landroid/content/pm/PackageManager;", "setComponentEnabledSetting"), Insn.ConstClass(main))))
        for (raw in bad) {
            val result = verified(raw)
            assertEquals(RiskLevel.High, result.level)
            assertFalse(result.matches.any { m -> m.mitigations.any { it.id == contextMitigation } })
        }
        val raw = companion()
        val partial = raw.copy(stages = raw.stages.map { if (it.stage == AnalysisStage.CODE) it.copy(status = StageStatus.PARTIAL) else it })
        assertFalse(verified(partial).matches.any { m -> m.mitigations.any { it.id == contextMitigation } })
    }

    @Test fun verifiedOriginCannotExcuseRansomwareContext() {
        val raw = companion(storage = true, instructions = listOf(
            Insn.ConstString("Your files have been encrypted! Send an email to recover your files."),
            Insn.Invoke("Ljavax/crypto/Cipher;", "getInstance"), Insn.Invoke("Ljava/io/File;", "listFiles"),
            Insn.Invoke("Ljava/io/FileOutputStream;", "<init>")))
        val result = verified(raw)
        assertEquals(RiskLevel.High, result.level)
        assertTrue("RANSOMWARE_CONTEXT" in result.triggeredRuleIds)
        assertFalse(result.matches.any { m -> m.mitigations.any { it.id == contextMitigation } })
    }

    private fun elf(): ByteArray = ByteBuffer.allocate(256).order(ByteOrder.LITTLE_ENDIAN).apply {
        put(0, 0x7f); put(1, 'E'.code.toByte()); put(2, 'L'.code.toByte()); put(3, 'F'.code.toByte())
        put(4, 2); put(5, 1); put(6, 1); putShort(16, 3); putShort(18, 183); putInt(20, 1)
        putLong(32, 64); putShort(52, 64); putShort(54, 56); putShort(56, 1)
    }.array()

    private fun vpn(payload: ByteArray = elf(), path: String = "assets/native-helper", dex: Boolean = false,
                    root: Boolean = false) = ApkSpec(
        permissions = listOf("INTERNET", "RECEIVE_BOOT_COMPLETED"),
        components = listOf(component("service", ".Vpn", "BIND_VPN_SERVICE"), component("provider", ".Info", exported = true)),
        code = mapOf(main to buildList {
            add(Insn.Invoke("Ljava/lang/ProcessBuilder;", "start")); add(Insn.ConstString(if (root) "su -c helper" else "su"))
            if (dex) add(Insn.ConstClass("Ldalvik/system/DexClassLoader;"))
        }),
        extraEntries = listOf(path to payload),
    ).report()

    @Test fun verifiedVpnNativeHelperNeedsARealHeaderAndNoOtherAbuse() {
        val raw = vpn()
        assertFalse(verified(raw, false).matches.any { m -> m.mitigations.any { it.id == helperMitigation } })
        val result = verified(raw)
        assertEquals(RiskLevel.Low, result.level)
        assertTrue(result.matches.single { it.ruleId == "HIDDEN_PAYLOAD" }.mitigations.any { it.id == helperMitigation })
        for (bad in listOf(vpn(payload = byteArrayOf(0x7f, 0x45, 0x4c, 0x46) + ByteArray(64)),
            vpn(path = "assets/logo.png"), vpn(dex = true), vpn(root = true))) {
            assertFalse(verified(bad).matches.any { m -> m.mitigations.any { it.id == helperMitigation } })
        }
    }
}
