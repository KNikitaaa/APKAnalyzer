package com.apkanalyzer.rules

import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.testing.ApkSpec
import com.apkanalyzer.testing.Insn
import org.junit.Assert.*
import org.junit.Test

class NetworkContextTest {
    @Test fun addressTablesAndBareDomainsDoNotProveDataExfiltration() {
        for (strings in listOf(listOf("100.255.255.255", "100.63.255.255", "101.255.255.255"),
            listOf("4wrd.cc"), listOf("2.5.29.35", "2.5.4.3"))) {
            val result = ApkSpec(permissions = listOf("INTERNET", "READ_CONTACTS"), dexStrings = strings).assess()
            assertEquals("Passive metadata: $strings", RiskLevel.Low, result.level)
            assertFalse("COMBO_DATA_EXFIL" in result.triggeredRuleIds)
        }
    }

    @Test fun explicitSuspiciousUrlRemainsEvidenceIncludingInSpoofedLibraryNamespace() {
        for (spec in listOf(ApkSpec(permissions = listOf("INTERNET", "READ_CONTACTS"), dexStrings = listOf("https://collect-data.xyz/upload")),
            ApkSpec(permissions = listOf("INTERNET", "READ_CONTACTS"), code = mapOf("Lcom/google/android/gms/Update;" to
                listOf(Insn.ConstString("http://91.215.85.3/collect")))))) {
            assertTrue("COMBO_DATA_EXFIL" in spec.assess().triggeredRuleIds)
        }
    }

    @Test fun urlAndContactsWithoutNetworkPermissionDoNotProveExfiltration() {
        val result = ApkSpec(permissions = listOf("READ_CONTACTS"), dexStrings = listOf("https://collect-data.xyz/upload")).assess()
        assertEquals(RiskLevel.Low, result.level)
        assertFalse("COMBO_DATA_EXFIL" in result.triggeredRuleIds)
    }

    @Test fun rootDetectionStringsDoNotTurnAnEmbeddedBinaryIntoARootToolkit() {
        val result = ApkSpec(dexStrings = listOf("su", "/system/bin/su"),
            extraEntries = listOf("assets/helper" to byteArrayOf(0x7f, 0x45, 0x4c, 0x46) + ByteArray(64))).assess()
        assertTrue("HIDDEN_PAYLOAD" in result.triggeredRuleIds)
        assertFalse("COMBO_ROOT_TOOLKIT" in result.triggeredRuleIds)
    }
}
