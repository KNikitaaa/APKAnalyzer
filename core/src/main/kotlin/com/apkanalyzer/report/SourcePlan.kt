package com.apkanalyzer.report

/** Последовательный запуск выбранных пользователем источников. Не хранит API-ключи или данные APK. */
class SourcePlan(private val virusTotal: Boolean, private val ai: Boolean) {
    enum class Next { VIRUS_TOTAL, AI, WAIT, DONE }
    private var vtStarted = false
    private var aiStarted = false

    fun next(vtFinished: Boolean): Next = when {
        virusTotal && !vtStarted -> { vtStarted = true; Next.VIRUS_TOTAL }
        virusTotal && !vtFinished -> Next.WAIT
        ai && !aiStarted -> { aiStarted = true; Next.AI }
        else -> Next.DONE
    }
}
