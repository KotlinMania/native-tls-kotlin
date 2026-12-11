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
