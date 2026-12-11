@file:OptIn(ExperimentalForeignApi::class, ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.nativetls.imp.securityframework

import io.github.kotlinmania.nativetls.imp.securityframework.cinterop.nativetlsImpSecurityFrameworkCcSha224
import io.github.kotlinmania.nativetls.imp.securityframework.cinterop.nativetlsImpSecurityFrameworkCcSha256
import io.github.kotlinmania.nativetls.imp.securityframework.cinterop.nativetlsImpSecurityFrameworkCcSha384
import io.github.kotlinmania.nativetls.imp.securityframework.cinterop.nativetlsImpSecurityFrameworkCcSha512
import io.github.kotlinmania.rustlang.core.ptr.ConstPtr
import io.github.kotlinmania.rustlang.core.ptr.MutPtr
import io.github.kotlinmania.rustlang.core.ptr.constptr.len
import io.github.kotlinmania.rustlang.core.ptr.mutptr.len
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.toCPointer
import kotlinx.cinterop.toLong

public actual fun ccSha224(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(nativetlsImpSecurityFrameworkCcSha224(data.rawAddress.toCPointer<ByteVar>(), len, md.rawAddress.toCPointer<ByteVar>())?.toLong() ?: 0L)

public actual fun ccSha256(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(nativetlsImpSecurityFrameworkCcSha256(data.rawAddress.toCPointer<ByteVar>(), len, md.rawAddress.toCPointer<ByteVar>())?.toLong() ?: 0L)

public actual fun ccSha384(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(nativetlsImpSecurityFrameworkCcSha384(data.rawAddress.toCPointer<ByteVar>(), len, md.rawAddress.toCPointer<ByteVar>())?.toLong() ?: 0L)

public actual fun ccSha512(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    MutPtr(nativetlsImpSecurityFrameworkCcSha512(data.rawAddress.toCPointer<ByteVar>(), len, md.rawAddress.toCPointer<ByteVar>())?.toLong() ?: 0L)
