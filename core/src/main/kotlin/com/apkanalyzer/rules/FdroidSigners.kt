package com.apkanalyzer.rules

import com.apkanalyzer.analyzer.util.Json
import com.apkanalyzer.analyzer.util.JsonValue

/** Bundled snapshot derived from the pinned, authenticated F-Droid repository index. No runtime network. */
object FdroidSigners {
    val ALL: Map<String, Set<Set<String>>> by lazy {
        val text = checkNotNull(javaClass.getResourceAsStream("/trust/fdroid-signers.json"))
            .bufferedReader().use { it.readText() }
        val root = Json.parse(text, maxLength = 2 * 1024 * 1024)
        require(root.int("format") == 1)
        val packages = checkNotNull(root.obj("packages"))
        packages.fields.mapValues { (_, value) ->
            val sets = (value as JsonValue.Arr).items.map { group ->
                (group as JsonValue.Arr).items.map { (it as JsonValue.Str).value }.toSet().also {
                    require(it.isNotEmpty() && it.all(TrustedSigners::isFingerprint))
                }
            }.toSet()
            require(sets.isNotEmpty())
            sets
        }
    }
}
