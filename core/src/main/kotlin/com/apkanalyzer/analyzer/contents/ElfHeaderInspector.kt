package com.apkanalyzer.analyzer.contents

import com.apkanalyzer.analyzer.util.LeBytes

/** Checks the standard Android ELF header and program-table bounds, never loads native code. */
object ElfHeaderInspector {
    fun hasAndroidHeader(prefix: ByteArray, fileSize: Long): Boolean {
        if (prefix.size < 52 || !ContentsInspector.isElf(prefix)) return false
        val r = LeBytes(prefix)
        val bits = r.u8(4)
        if (bits !in 1..2 || r.u8(5) != 1 || r.u8(6) != 1 || r.u16(16) !in 2..3 || r.u32(20) != 1L) return false
        val machine = r.u16(18)
        if ((bits == 1 && machine !in setOf(3, 40)) || (bits == 2 && machine !in setOf(62, 183))) return false
        val headerSize = if (bits == 1) 52 else 64
        if (prefix.size < headerSize || fileSize < headerSize) return false
        val sizeOffset = if (bits == 1) 40 else 52
        if (r.u16(sizeOffset) != headerSize) return false
        val programOffset = if (bits == 1) r.u32(28) else r.u64(32)
        val entrySize = r.u16(sizeOffset + 2)
        val count = r.u16(sizeOffset + 4)
        if (entrySize != (if (bits == 1) 32 else 56) || count !in 1..512) return false
        return programOffset >= headerSize && programOffset <= fileSize &&
            entrySize.toLong() * count <= fileSize - programOffset
    }
}
