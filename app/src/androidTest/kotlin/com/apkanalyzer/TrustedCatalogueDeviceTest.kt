package com.apkanalyzer

import com.apkanalyzer.rules.FdroidSigners
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustedCatalogueDeviceTest {
    @Test fun offlineRepositoryCatalogueIsPackagedAndReadableOnAndroid() {
        assertTrue(FdroidSigners.ALL.size >= 5000)
        assertTrue(FdroidSigners.ALL.getValue("org.tasks").isNotEmpty())
        assertTrue(FdroidSigners.ALL.getValue("org.connectbot").isNotEmpty())
    }
}
