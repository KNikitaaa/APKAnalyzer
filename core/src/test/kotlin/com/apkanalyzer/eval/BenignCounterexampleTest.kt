package com.apkanalyzer.eval

import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.testing.BenignScenarioSamples
import com.apkanalyzer.testing.tempApk
import org.junit.Assert.assertTrue
import org.junit.Test

class BenignCounterexampleTest {
    @Test fun ordinaryCapabilitiesAloneDoNotBecomeMalwareVerdicts() {
        val unexpected = BenignScenarioSamples.all.mapNotNull { (name, spec) ->
            val result = spec.assess()
            if (result.level != RiskLevel.Low) "$name: ${result.score} ${result.triggeredRuleIds}" else null
        }
        assertTrue("Legitimate capability counterexamples: $unexpected", unexpected.isEmpty())
    }

    @Test fun storageAndSecondaryDexVariantsPreserveBehaviorScores() {
        val results = com.apkanalyzer.testing.MalwareLikeSamples.all.mapValues { (_, make) ->
            val file = tempApk(make())
            try { Evaluator().run(listOf(LabeledSample(file, GroundTruth.MALICIOUS))).results.single() }
            finally { file.delete() }
        }
        for ((name, base) in results.filterKeys { !it.endsWith("-secondary-dex") && !it.endsWith("-stored-zip") }) {
            for (suffix in listOf("-secondary-dex", "-stored-zip")) {
                val variant = results.getValue(name + suffix)
                assertTrue("Packaging changed verdict for $name$suffix", base.level == variant.level && base.score == variant.score)
            }
        }
    }
}
