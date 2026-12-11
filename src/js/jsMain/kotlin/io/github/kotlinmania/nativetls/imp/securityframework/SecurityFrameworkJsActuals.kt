@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.nativetls.imp.securityframework

import io.github.kotlinmania.rustlang.core.ptr.ConstPtr
import io.github.kotlinmania.rustlang.core.ptr.MutPtr
import io.github.kotlinmania.rustlang.core.ptr.constptr.len
import io.github.kotlinmania.rustlang.core.ptr.mutptr.len
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len

private val impSecurityFrameworkNapiAddon: dynamic =
    js("(function() { if (typeof globalThis !== 'undefined' && typeof globalThis.__km_napi_nativetls !== 'undefined') return globalThis.__km_napi_nativetls; if (typeof process === 'undefined' || !process.versions || !process.versions.node) return null; var mod = process.getBuiltinModule ? process.getBuiltinModule('module') : (process.mainModule && process.mainModule.constructor); var req = (mod && mod.createRequire) ? mod.createRequire((process.cwd ? process.cwd() : '.') + '/package.json') : (process.mainModule ? process.mainModule.require : null); if (!req) return null; try { var pkg = req('@kotlinmania/nativetls-native-bindings'); if (typeof globalThis !== 'undefined') globalThis.__km_napi_nativetls = pkg; return pkg; } catch (_) {} var fs = req('fs'); var path = req('path'); var dir = process.cwd ? process.cwd() : '.'; var rels = ['nativetls_native.node', 'build/node-ffi/nativetls_native.node', 'build/node-ffi/release/nativetls_native.node', 'build/node-ffi/debug/nativetls_native.node', 'src/js/node-nativetls/build/Release/nativetls_native.node', 'src/js/node-nativetls/build/Debug/nativetls_native.node', 'src/js/node-nativetls/dist/build/Release/nativetls_native.node', 'src/js/node-nativetls/dist/build/Debug/nativetls_native.node']; for (var d = 0; d < 8; d++) { for (var i = 0; i < rels.length; i++) { var c = path.resolve(dir, rels[i]); if (fs.existsSync(c)) { var loaded = req(c); if (typeof globalThis !== 'undefined') globalThis.__km_napi_nativetls = loaded; return loaded; } } var parent = path.dirname(dir); if (parent === dir) break; dir = parent; } if (typeof globalThis !== 'undefined') globalThis.__km_napi_nativetls = null; return null; })()")

public actual fun ccSha224(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAddon != null) MutPtr((impSecurityFrameworkNapiAddon.nativetlsImpSecurityFrameworkCcSha224(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()) as String).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")

public actual fun ccSha256(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAddon != null) MutPtr((impSecurityFrameworkNapiAddon.nativetlsImpSecurityFrameworkCcSha256(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()) as String).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")

public actual fun ccSha384(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAddon != null) MutPtr((impSecurityFrameworkNapiAddon.nativetlsImpSecurityFrameworkCcSha384(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()) as String).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")

public actual fun ccSha512(data: ConstPtr, len: UInt, md: MutPtr): MutPtr =
    if (impSecurityFrameworkNapiAddon != null) MutPtr((impSecurityFrameworkNapiAddon.nativetlsImpSecurityFrameworkCcSha512(data.rawAddress.toString(), len.toInt(), md.rawAddress.toString()) as String).toLong()) else throw UnsupportedOperationException("Native FFI addon is not available")
