package com.apkanalyzer.analyzer

import com.apkanalyzer.analyzer.contents.ElfHeaderInspector
import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64

class ElfHeaderInspectorTest {
    // Header-only vectors from the pinned benign OpenVPN corpus; no executable body is included.
    private val arm64 = Base64.getDecoder().decode("f0VMRgIBAQAAAAAAAAAAAAMAtwABAAAA8AQAAAAAAABAAAAAAAAAAIgOAAAAAAAAAAAAAEAAOAAKAEAAGAAWAA==")
    private val arm32 = Base64.getDecoder().decode("f0VMRgEBAQAAAAAAAAAAAAMAKAABAAAAGQMAADQAAACcCgAAAAIABTQAIAAKACgAGAAWAAYAAAA0AAAANAAAAA==")

    @Test fun real32And64BitHeadersAreRecognizedWithoutLoadingCode() {
        assertTrue(ElfHeaderInspector.hasAndroidHeader(arm64, 5256))
        assertTrue(ElfHeaderInspector.hasAndroidHeader(arm32, 3676))
    }

    @Test fun truncatedUnsupportedAndOutOfBoundsHeadersNeverQualify() {
        for (length in listOf(0, 4, 51, 63)) assertFalse(ElfHeaderInspector.hasAndroidHeader(arm64.copyOf(length), 5256))
        assertFalse(ElfHeaderInspector.hasAndroidHeader(arm64, 100))
        for (mutate in listOf<(ByteBuffer) -> Unit>(
            { it.put(5, 2) }, { it.putShort(18, 0) }, { it.putLong(32, -1) },
            { it.putLong(32, 5250) }, { it.putShort(54, 0) }, { it.putShort(56, 0) },
        )) {
            val changed = arm64.copyOf()
            mutate(ByteBuffer.wrap(changed).order(ByteOrder.LITTLE_ENDIAN))
            assertFalse(ElfHeaderInspector.hasAndroidHeader(changed, 5256))
        }
    }
}
