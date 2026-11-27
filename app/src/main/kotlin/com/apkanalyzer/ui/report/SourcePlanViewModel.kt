package com.apkanalyzer.ui.report

import androidx.lifecycle.ViewModel
import com.apkanalyzer.report.SourcePlan

/** Переживает поворот экрана вместе с сетевыми ViewModel; после смерти процесса план запускается заново. */
class SourcePlanViewModel : ViewModel() {
    private var plan: SourcePlan? = null
    var vtDismissed = false
    fun next(vt: Boolean, ai: Boolean, vtFinished: Boolean): SourcePlan.Next {
        val active = plan ?: SourcePlan(vt, ai).also { plan = it }
        return active.next(vtFinished || vtDismissed)
    }
}
