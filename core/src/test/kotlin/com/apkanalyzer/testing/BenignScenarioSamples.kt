package com.apkanalyzer.testing

import java.io.File

/** Inert capability counterexamples. Names describe test roles, not verified real applications. */
object BenignScenarioSamples {
    val all: Map<String, ApkSpec> = linkedMapOf(
        "camera" to ApkSpec(permissions = listOf("CAMERA", "RECORD_AUDIO")),
        "maps" to ApkSpec(permissions = listOf("INTERNET", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION")),
        "contacts" to ApkSpec(permissions = listOf("READ_CONTACTS", "WRITE_CONTACTS")),
        "voip" to ApkSpec(permissions = listOf("INTERNET", "RECORD_AUDIO", "CAMERA", "BLUETOOTH_CONNECT")),
        "password-manager" to ApkSpec(apis = listOf("Landroid/content/ClipboardManager;" to "getPrimaryClip")),
        "package-installer" to ApkSpec(permissions = listOf("REQUEST_INSTALL_PACKAGES", "INTERNET")),
        "terminal" to ApkSpec(apis = listOf("Ljava/lang/Runtime;" to "exec")),
        "vpn" to ApkSpec(components = listOf(component("service", ".Vpn", "BIND_VPN_SERVICE", listOf("android.net.VpnService")))),
        "keyboard" to ApkSpec(launcher = false, components = listOf(component("service", ".Keyboard", "BIND_INPUT_METHOD", listOf("android.view.InputMethod")))),
        "sms-client" to ApkSpec(permissions = listOf("SEND_SMS", "READ_SMS", "RECEIVE_SMS"),
            components = listOf(component("receiver", ".Sms", "BROADCAST_SMS", listOf("android.provider.Telephony.SMS_DELIVER")))),
    )

    @JvmStatic fun main(args: Array<String>) {
        val root = File(args.firstOrNull() ?: "samples/eval")
        val benign = File(root, "benign-synthetic").apply { mkdirs() }
        for ((name, spec) in all) File(benign, "counterexample-$name.apk").writeBytes(spec.bytes())
        val malformed = File(root, "malformed").apply { mkdirs() }
        File(malformed, "empty.apk").writeBytes(byteArrayOf())
        File(malformed, "not-apk.apk").writeText("This is not an APK file. It must never receive a clean verdict.")
        File(malformed, "resource-zip.apk").writeBytes(ApkBuilder.zip(listOf("readme.txt" to ByteArray(128))))
        File(malformed, "broken-dex.apk").writeBytes(ApkBuilder.zip(listOf(
            "AndroidManifest.xml" to AxmlWriter.write(Fixtures.launcherManifest()),
            "classes.dex" to "dex\n035\u0000broken".toByteArray(),
        )))
        println("Written ${all.size} benign capability fixtures and 4 malformed cases; no executable app behavior")
    }
}
