@file:OptIn(ExperimentalUnsignedTypes::class, ExperimentalWasmInterop::class)

package io.github.kotlinmania.nativetls.imp.securityframework

import io.github.kotlinmania.rustlang.core.ptr.ConstPtr
import io.github.kotlinmania.rustlang.core.ptr.MutPtr
import io.github.kotlinmania.rustlang.core.ptr.constptr.len
import io.github.kotlinmania.rustlang.core.ptr.mutptr.len
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len

// The host must provide the C companion wrapper exports in import module nativetls.
public actual fun ccSha224(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    throw UnsupportedOperationException("WasmWasi FFI requires a host memory/callback/aggregate or variadic ABI adapter for nativetlsImpSecurityFrameworkCcSha224")

public actual fun ccSha256(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    throw UnsupportedOperationException("WasmWasi FFI requires a host memory/callback/aggregate or variadic ABI adapter for nativetlsImpSecurityFrameworkCcSha256")

public actual fun ccSha384(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    throw UnsupportedOperationException("WasmWasi FFI requires a host memory/callback/aggregate or variadic ABI adapter for nativetlsImpSecurityFrameworkCcSha384")

public actual fun ccSha512(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    throw UnsupportedOperationException("WasmWasi FFI requires a host memory/callback/aggregate or variadic ABI adapter for nativetlsImpSecurityFrameworkCcSha512")
