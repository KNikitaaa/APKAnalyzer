package com.apkanalyzer.rules

/** Обычные возможности могут объясняться происхождением; признаки атаки — никогда. */
object TrustPolicy {
    val ordinaryCapabilities = setOf(
        "MIC_RECORD", "CAMERA_ACCESS", "LOCATION_ANY", "SCREEN_CAPTURE", "CONTACTS_ACCOUNTS",
        "DEVICE_IDS", "CLIPBOARD_READ", "BOOT_AUTOSTART", "HIDE_ICON_API", "DYNAMIC_CODE",
        "INSTALL_PACKAGES", "OVERLAY_WINDOWS", "HEAVY_OBFUSCATION", "SHELL_EXEC",
    )
}
