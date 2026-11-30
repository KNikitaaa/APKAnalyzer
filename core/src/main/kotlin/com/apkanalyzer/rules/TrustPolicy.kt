package com.apkanalyzer.rules

import com.apkanalyzer.analyzer.contents.PayloadKind
import com.apkanalyzer.analyzer.dex.ApiCategory

/** Обычные возможности могут объясняться происхождением; признаки атаки — никогда. */
object TrustPolicy {
    const val VISIBLE_CAPABILITIES = "MIT_VERIFIED_VISIBLE_CAPABILITIES"
    const val VPN_HELPER = "MIT_VERIFIED_VPN_HELPER"

    val privilegedCapabilities = setOf("ACCESSIBILITY_SERVICE", "NOTIFICATION_LISTENER", "LOCATION_BACKGROUND", "SMS_READ", "SMS_SEND", "CALLS_ACCESS")
    val capabilityCombinations = mapOf(
        "COMBO_BANKER_ACCESSIBILITY" to "Специальные возможности и окна поверх приложений",
        "COMBO_SMS_STEALER" to "SMS и работа в фоне",
        "COMBO_SMS_FRAUD" to "Отправка SMS и автозапуск",
        "COMBO_OTP_INTERCEPT" to "SMS и чтение уведомлений",
    )

    private val independentAbuse = setOf(
        "PACKER", "ARCHIVE_TRICKS", "SIGNER_MISMATCH", "INVALID_SIGNATURE", "UNSIGNED", "DEBUG_CERTIFICATE", "AOSP_TEST_KEY",
        "RANSOMWARE_CONTEXT", "C2_MESSENGER_API", "NET_ENDPOINT_HINT", "SYSTEM_SHARED_UID", "DEVICE_ADMIN_DESTRUCTIVE_API",
    )

    private fun baseContext(f: ApkFacts) = f.signerCheck.verdict.confirmed && f.hasLauncher && f.bytecodeAttributed &&
        f.report.coverage >= .999f && f.report.archiveAnomalies.isEmpty() && f.packers.isEmpty()

    private fun independentSignals(hits: Map<String, Hit>) = hits.keys.any { it in independentAbuse } ||
        hits["ROOT_COMMANDS"]?.confidence == 1f || hits["HIDE_ICON_API"]?.confidence == 1f

    fun explainsVisibleCapabilities(f: ApkFacts, hits: Map<String, Hit>): Boolean = baseContext(f) &&
        !independentSignals(hits) && "HIDDEN_PAYLOAD" !in hits && "HIDDEN_PAYLOAD_DISGUISED" !in hits

    fun explainsVpnHelper(f: ApkFacts, hits: Map<String, Hit>): Boolean = baseContext(f) && !independentSignals(hits) &&
        "DYNAMIC_CODE" !in hits && f.componentsBoundBy("BIND_VPN_SERVICE").isNotEmpty() &&
        (f.apis(ApiCategory.SHELL_EXEC).isNotEmpty() || f.apis(ApiCategory.NATIVE_CODE).isNotEmpty()) &&
        f.hiddenPayloads.isNotEmpty() && f.hiddenPayloads.all { it.kind == PayloadKind.ELF && it.hasAndroidElfHeader }

    val ordinaryCapabilities = setOf(
        "MIC_RECORD", "CAMERA_ACCESS", "LOCATION_ANY", "SCREEN_CAPTURE", "CONTACTS_ACCOUNTS",
        "DEVICE_IDS", "CLIPBOARD_READ", "BOOT_AUTOSTART", "HIDE_ICON_API", "DYNAMIC_CODE",
        "INSTALL_PACKAGES", "OVERLAY_WINDOWS", "HEAVY_OBFUSCATION", "SHELL_EXEC",
    )
}
