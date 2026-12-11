@file:OptIn(ExperimentalUnsignedTypes::class, ExperimentalWasmJsInterop::class)

package io.github.kotlinmania.nativetls.imp.securityframework

import io.github.kotlinmania.rustlang.core.ptr.ConstPtr
import io.github.kotlinmania.rustlang.core.ptr.MutPtr
import io.github.kotlinmania.rustlang.core.ptr.constptr.len
import io.github.kotlinmania.rustlang.core.ptr.mutptr.len
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len

@JsFun("() => { if (typeof globalThis.__km_napi_nativetls !== 'undefined') return globalThis.__km_napi_nativetls !== null; if (typeof process === 'undefined' || !process.versions || !process.versions.node) { globalThis.__km_napi_nativetls = null; return false; } var mod = process.getBuiltinModule ? process.getBuiltinModule('module') : (process.mainModule && process.mainModule.constructor); var req = (mod && mod.createRequire) ? mod.createRequire((process.cwd ? process.cwd() : '.') + '/package.json') : (process.mainModule ? process.mainModule.require : null); if (!req) { globalThis.__km_napi_nativetls = null; return false; } try { globalThis.__km_napi_nativetls = req('@kotlinmania/nativetls-native-bindings'); return true; } catch (_) {} var fs = req('fs'); var path = req('path'); var dir = process.cwd ? process.cwd() : '.'; var rels = ['nativetls_native.node', 'build/node-ffi/nativetls_native.node', 'build/node-ffi/release/nativetls_native.node', 'build/node-ffi/debug/nativetls_native.node', 'src/js/node-nativetls/build/Release/nativetls_native.node', 'src/js/node-nativetls/build/Debug/nativetls_native.node', 'src/js/node-nativetls/dist/build/Release/nativetls_native.node', 'src/js/node-nativetls/dist/build/Debug/nativetls_native.node']; for (var d = 0; d < 8; d++) { for (var i = 0; i < rels.length; i++) { var c = path.resolve(dir, rels[i]); if (fs.existsSync(c)) { globalThis.__km_napi_nativetls = req(c); return true; } } var parent = path.dirname(dir); if (parent === dir) break; dir = parent; } globalThis.__km_napi_nativetls = null; return false; }")
private external fun initImpSecurityFrameworkNapiAddon(): Boolean

private val impSecurityFrameworkNapiAvailable: Boolean = initImpSecurityFrameworkNapiAddon()

@JsFun("(p0, p1, p2) => globalThis.__km_napi_nativetls.nativetlsImpSecurityFrameworkCcSha224(p0, p1, p2)")
private external fun wasmNativetlsImpSecurityFrameworkCcSha224(p0: String, p1: Int, p2: String): String

@JsFun("(p0, p1, p2) => globalThis.__km_napi_nativetls.nativetlsImpSecurityFrameworkCcSha256(p0, p1, p2)")
private external fun wasmNativetlsImpSecurityFrameworkCcSha256(p0: String, p1: Int, p2: String): String

@JsFun("(p0, p1, p2) => globalThis.__km_napi_nativetls.nativetlsImpSecurityFrameworkCcSha384(p0, p1, p2)")
private external fun wasmNativetlsImpSecurityFrameworkCcSha384(p0: String, p1: Int, p2: String): String

@JsFun("(p0, p1, p2) => globalThis.__km_napi_nativetls.nativetlsImpSecurityFrameworkCcSha512(p0, p1, p2)")
private external fun wasmNativetlsImpSecurityFrameworkCcSha512(p0: String, p1: Int, p2: String): String

public actual fun ccSha224(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAvailable) MutPtr(wasmNativetlsImpSecurityFrameworkCcSha224(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")

public actual fun ccSha256(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAvailable) MutPtr(wasmNativetlsImpSecurityFrameworkCcSha256(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")

public actual fun ccSha384(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAvailable) MutPtr(wasmNativetlsImpSecurityFrameworkCcSha384(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")

public actual fun ccSha512(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAvailable) MutPtr(wasmNativetlsImpSecurityFrameworkCcSha512(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")
