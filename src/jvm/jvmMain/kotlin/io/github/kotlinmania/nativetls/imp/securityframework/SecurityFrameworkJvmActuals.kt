@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.nativetls.imp.securityframework

import io.github.kotlinmania.rustlang.core.ptr.ConstPtr
import io.github.kotlinmania.rustlang.core.ptr.MutPtr
import io.github.kotlinmania.rustlang.core.ptr.constptr.len
import io.github.kotlinmania.rustlang.core.ptr.mutptr.len
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len

private object ImpSecurityFrameworkJniBridge {
    init {
        loadNativeLibrary()
    }

    private fun loadNativeLibrary() {
        val osRaw = System.getProperty("os.name", "").lowercase()
        val archRaw = System.getProperty("os.arch", "").lowercase()
        val hostPlatform =
            when {
                osRaw.contains("win") -> "windows"
                osRaw.contains("mac") || osRaw.contains("darwin") -> "macos"
                else -> "linux"
            }
        val hostArch =
            when {
                archRaw == "aarch64" || archRaw == "arm64" -> "aarch64"
                archRaw == "amd64" || archRaw == "x86_64" -> "x86_64"
                else -> archRaw
            }
        val libFileName =
            when (hostPlatform) {
                "windows" -> "nativetls_jni.dll"
                "macos" -> "libnativetls_jni.dylib"
                else -> "libnativetls_jni.so"
            }
        val pathSep = System.getProperty("path.separator", ":")
        val libPathProp = System.getProperty("java.library.path", "")
        for (dirEntry in libPathProp.split(pathSep)) {
            if (dirEntry.isEmpty()) continue
            val candidate = java.io.File(dirEntry, libFileName)
            if (candidate.isFile) {
                System.load(candidate.absolutePath)
                return
            }
        }
        val preferDebug =
            System.getProperty("kotlinmania.ffi.debug", "").equals("true", ignoreCase = true) ||
                System.getenv("KOTLINMANIA_FFI_DEBUG").let { it == "1" || it.equals("true", ignoreCase = true) }
        val resourcePaths =
            if (preferDebug) {
                listOf(
                    "io/github/kotlinmania/nativetls/native/$hostPlatform-$hostArch/debug/$libFileName",
                    "io/github/kotlinmania/nativetls/native/$hostPlatform-$hostArch/$libFileName",
                )
            } else {
                listOf(
                    "io/github/kotlinmania/nativetls/native/$hostPlatform-$hostArch/$libFileName",
                    "io/github/kotlinmania/nativetls/native/$hostPlatform-$hostArch/debug/$libFileName",
                )
            }
        val stream =
            resourcePaths.firstNotNullOfOrNull { path ->
                ImpSecurityFrameworkJniBridge::class.java.classLoader?.getResourceAsStream(path)
            }
        if (stream != null) {
            val suffix = "." + libFileName.substringAfterLast('.')
            val extracted = java.nio.file.Files.createTempFile("nativetls_jni-", suffix).toFile()
            extracted.deleteOnExit()
            stream.use { input ->
                extracted.outputStream().use { output ->
                    input.copyTo(output)
                }
            }
            System.load(extracted.absolutePath)
            return
        }
        System.loadLibrary("nativetls_jni")
    }

    @JvmStatic
    external fun nativetlsImpSecurityFrameworkCcSha224(data: Long, len: Int, md: Long): Long

    @JvmStatic
    external fun nativetlsImpSecurityFrameworkCcSha256(data: Long, len: Int, md: Long): Long

    @JvmStatic
    external fun nativetlsImpSecurityFrameworkCcSha384(data: Long, len: Int, md: Long): Long

    @JvmStatic
    external fun nativetlsImpSecurityFrameworkCcSha512(data: Long, len: Int, md: Long): Long
}

public actual fun ccSha224(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(ImpSecurityFrameworkJniBridge.nativetlsImpSecurityFrameworkCcSha224(data.rawAddress, len.toInt(), md.rawAddress))

public actual fun ccSha256(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(ImpSecurityFrameworkJniBridge.nativetlsImpSecurityFrameworkCcSha256(data.rawAddress, len.toInt(), md.rawAddress))

public actual fun ccSha384(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(ImpSecurityFrameworkJniBridge.nativetlsImpSecurityFrameworkCcSha384(data.rawAddress, len.toInt(), md.rawAddress))

public actual fun ccSha512(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(ImpSecurityFrameworkJniBridge.nativetlsImpSecurityFrameworkCcSha512(data.rawAddress, len.toInt(), md.rawAddress))
