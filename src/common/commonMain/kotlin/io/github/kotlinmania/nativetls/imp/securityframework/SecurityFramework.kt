// port-lint: source imp/security_framework.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.nativetls.imp.securityframework

import io.github.kotlinmania.nativetls.ClientHandshakeError
import io.github.kotlinmania.nativetls.CreateOptions
import io.github.kotlinmania.nativetls.MidHandshakeClientBuilder
import io.github.kotlinmania.nativetls.MidHandshakeSslStream
import io.github.kotlinmania.nativetls.Protocol
import io.github.kotlinmania.nativetls.SslStream
import io.github.kotlinmania.nativetls.TlsAcceptorBuilder
import io.github.kotlinmania.nativetls.TlsConnectorBuilder
import io.github.kotlinmania.nativetls.securityframework.certificate.SecCertificate
import io.github.kotlinmania.nativetls.securityframework.identity.SecIdentity
import io.github.kotlinmania.nativetls.securityframework.importexport.ImportedIdentity
import io.github.kotlinmania.nativetls.securityframework.importexport.Pkcs12ImportOptions
import io.github.kotlinmania.nativetls.securityframework.os.macos.importexport.ImportOptions
import io.github.kotlinmania.nativetls.securityframework.os.macos.importexport.SecItems
import io.github.kotlinmania.nativetls.securityframework.os.macos.keychain
import io.github.kotlinmania.nativetls.securityframework.os.macos.keychain.KeychainSettings
import io.github.kotlinmania.nativetls.securityframework.os.macos.keychain.SecKeychain
import io.github.kotlinmania.nativetls.securityframework.random.SecRandom
import io.github.kotlinmania.nativetls.securityframework.securetransport.ClientBuilder
import io.github.kotlinmania.nativetls.securityframework.securetransport.SslConnectionType
import io.github.kotlinmania.nativetls.securityframework.securetransport.SslContext
import io.github.kotlinmania.nativetls.securityframework.securetransport.SslProtocol
import io.github.kotlinmania.nativetls.securityframework.securetransport.SslProtocolSide
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.cmp.max
import io.github.kotlinmania.rustlang.core.cmp.min
import io.github.kotlinmania.rustlang.core.mem.AddressableArrayLocal
import io.github.kotlinmania.rustlang.core.ptr.ConstPtr
import io.github.kotlinmania.rustlang.core.ptr.MutPtr
import io.github.kotlinmania.rustlang.core.ptr.constptr.asRef
import io.github.kotlinmania.rustlang.core.ptr.constptr.len
import io.github.kotlinmania.rustlang.core.ptr.constptr.read
import io.github.kotlinmania.rustlang.core.ptr.mutptr.asRef
import io.github.kotlinmania.rustlang.core.ptr.mutptr.len
import io.github.kotlinmania.rustlang.core.ptr.mutptr.read
import io.github.kotlinmania.rustlang.core.ptr.mutptr.write
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.asPtr
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.std.sync.nonpoison.mutex.Mutex
import io.github.kotlinmania.rustlang.std.sync.once.Once

public var SET_AT_EXIT: Once = Once.new()

public var TEMP_KEYCHAIN: Mutex<Pair<SecKeychain, TempDir>?> = Mutex.new(null)

public fun convertProtocol(protocol: Protocol): SslProtocol =
    when (protocol) {
        Protocol.Sslv3 -> SslProtocol.SSL3
        Protocol.Tlsv10 -> SslProtocol.TLS1
        Protocol.Tlsv11 -> SslProtocol.TLS11
        Protocol.Tlsv12 -> SslProtocol.TLS12
        Protocol.Tlsv13 -> SslProtocol.TLS13
    }

public open class Error(
    public var value: io.github.kotlinmania.nativetls.Error,
) {
    public var field0: io.github.kotlinmania.nativetls.Error
        get() = value
        set(v) {
            value = v
        }

    public open fun source(): Error? = Error.Error.source(this.value)

    public open fun fmt(fmt: StringBuilder) {
        fmt.append((this.value).toString())
    }

    public open fun fmtDebug(fmt: StringBuilder) {
        fmt.append((this.value).toString())
    }

    public companion object {
        public fun from(error: io.github.kotlinmania.nativetls.Error): Error = Error(error)
    }
}

public open class Identity(
    public var identity: SecIdentity,
    public var chain: List<SecCertificate>,
) {
    public open fun clone(): Identity = Identity(identity, chain)

    public companion object {
        public fun fromPkcs8(arg0: List<UByte>, arg1: List<UByte>): Result<Identity, Error> {
            error("Not implemented on iOS")
        }

        public fun fromPkcs12(buf: List<UByte>, pass: String): Result<Identity, Error> {
            val imports = when (val tryResult = Identity.importOptions(buf, pass)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            val import = imports.pop()!!
            val identity = import.identity.expect("Pkcs12 files must include an identity")
            // Note: Compare the certificates for equality using CFEqual
            val identityCert = when (val tryResult = identity.certificate()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }.toDer()
            return Result.Ok<Identity, Error>(Identity(identity = identity, chain = import.certChain.unwrapOr(mutableListOf()).intoIter().filter({ c -> c.toDer() != identityCert }).toMutableList()))
        }

        public fun importOptions(buf: List<UByte>, pass: String): Result<List<ImportedIdentity>, Error> {
            SET_AT_EXIT.callOnce({
                fun atexit() {
                    TEMP_KEYCHAIN.lock().unwrap() = null
                }
                run {
                    atexit(atexit)
                }
            })
            // keep it locked during import()
            val keychain = TEMP_KEYCHAIN.lock().unwrap()
            val keychain3 =
                when {
                    keychain != null -> {
                        val keychain1 = keychain.first
                        keychain1.clone()
                    }
                    else -> {
                        val lock = keychain
                        val dir = when (val tryResult = TempDir.new().mapErr({ Error(io.github.kotlinmania.nativetls.Error.from(errSecIO)) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<ImportedIdentity>, Error>(tryResult.errValue()) }
                        var keychain2 = when (val tryResult = CreateOptions.new().password(pass).create(dir.path().join("tmp.keychain"))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<ImportedIdentity>, Error>(tryResult.errValue()) }
                        when (val tryResult = keychain2.setSettings(KeychainSettings.new())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<ImportedIdentity>, Error>(tryResult.errValue()) }
                        lock = Pair(keychain2.clone(), dir)
                        keychain2
                    }
                }
            val importOpts = Pkcs12ImportOptions.new()
            // Method shadowed by deprecated method.
            Pkcs12ImportOptions.keychain(importOpts, keychain3)
            val imports = when (val tryResult = importOpts.passphrase(pass).import(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<ImportedIdentity>, Error>(tryResult.errValue()) }
            return Result.Ok<List<ImportedIdentity>, Error>(imports)
        }
    }
}

public fun randomPassword(): Result<String, Error> {
    val bytes = UByteArray(10) { 0u.toUByte() }
    when (val tryResult = SecRandom.default().copyBytes(bytes).mapErr({ Error(io.github.kotlinmania.nativetls.Error.from(errSecIO)) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<String, Error>(tryResult.errValue()) }
    val s = ""
    for (byte in bytes) {
        when (val tryResult = s.append("$byte").mapErr({ Error(io.github.kotlinmania.nativetls.Error.from(errSecIO)) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<String, Error>(tryResult.errValue()) }
    }
    return Result.Ok<String, Error>(s)
}

public open class Certificate(
    public var value: SecCertificate,
) {
    public var field0: SecCertificate
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): Certificate = Certificate(value)

    public open fun toDer(): Result<List<UByte>, Error> = Result.Ok<List<UByte>, Error>(this.value.toDer())

    public companion object {
        public fun fromDer(buf: List<UByte>): Result<Certificate, Error> {
            val cert = when (val tryResult = SecCertificate.fromDer(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate, Error>(tryResult.errValue()) }
            return Result.Ok<Certificate, Error>(Certificate(cert))
        }

        public fun fromPem(buf: List<UByte>): Result<Certificate, Error> {
            val items = SecItems.default()
            when (val tryResult = ImportOptions.new().items(items).import(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate, Error>(tryResult.errValue()) }
            return if (items.certificates.len() == 1 && items.identities.isEmpty() && items.keys.isEmpty()) {
                Result.Ok<Certificate, Error>(Certificate(items.certificates.pop()!!))
            } else {
                Result.Err<Certificate, Error>(Error(io.github.kotlinmania.nativetls.Error.from(errSecParam)))
            }
        }

        public fun stackFromPem(buf: List<UByte>): Result<List<Certificate>, Error> {
            val items = SecItems.default()
            when (val tryResult = ImportOptions.new().items(items).import(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<Certificate>, Error>(tryResult.errValue()) }
            return if (items.identities.isEmpty() && items.keys.isEmpty()) {
                Result.Ok<List<Certificate>, Error>(items.certificates.intoIter().map({ Certificate(it) }).toMutableList())
            } else {
                Result.Err<List<Certificate>, Error>(Error(io.github.kotlinmania.nativetls.Error.from(errSecParam)))
            }
        }
    }
}

public sealed class HandshakeError<S> {
    public data class WouldBlock<S>(public var value: MidHandshakeTlsStream<S>) : HandshakeError<S>()
    public data class Failure<S>(public var value: Error) : HandshakeError<S>()

    public companion object {
        public fun <S> from(e: ClientHandshakeError<S>): HandshakeError<S> =
            when (e) {
                is ClientHandshakeError.Failure<*> -> {
                    val (e1) = e
                    HandshakeError.Failure(e1.into())
                }
                is ClientHandshakeError.Interrupted -> {
                    val (s) = e
                    HandshakeError.WouldBlock(MidHandshakeTlsStream.Client(s))
                }
            }

        public fun <S> from(e: io.github.kotlinmania.nativetls.Error): HandshakeError<S> = HandshakeError.Failure(e.into())
    }
}

public sealed class MidHandshakeTlsStream<S> {
    public data class Server<S>(public var field0: MidHandshakeSslStream<S>, public var field1: SecCertificate?) : MidHandshakeTlsStream<S>()
    public data class Client<S>(public var value: MidHandshakeClientBuilder<S>) : MidHandshakeTlsStream<S>()

    public open fun fmt(fmt: StringBuilder) {
        when (this) {
            is MidHandshakeTlsStream.Server<*> -> {
                val (s, _) = this as MidHandshakeTlsStream.Server<S>
                s.fmt(fmt)
            }
            is MidHandshakeTlsStream.Client<*> -> {
                val (s1) = this as MidHandshakeTlsStream.Client<S>
                s1.fmt(fmt)
            }
        }
    }

    public open fun getRef(): S =
        when (this) {
            is MidHandshakeTlsStream.Server<*> -> {
                val (s, _) = this as MidHandshakeTlsStream.Server<S>
                s.getRef()
            }
            is MidHandshakeTlsStream.Client<*> -> {
                val (s1) = this as MidHandshakeTlsStream.Client<S>
                s1.getRef()
            }
        }

    public open fun getMut(): S =
        when (this) {
            is MidHandshakeTlsStream.Server<*> -> {
                val (s, _) = this as MidHandshakeTlsStream.Server<S>
                s.getMut()
            }
            is MidHandshakeTlsStream.Client<*> -> {
                val (s1) = this as MidHandshakeTlsStream.Client<S>
                s1.getMut()
            }
        }

    public open fun handshake(): Result<TlsStream<S>, HandshakeError<S>> =
        when (this) {
            is MidHandshakeTlsStream.Server<*> -> {
                val (s, cert) = this as MidHandshakeTlsStream.Server<S>
                run {
                    val matchVal = s.handshake()
                    when {
                        matchVal is Result.Ok<*, *> -> {
                            val stream = matchVal.okValue()
                            Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(stream = stream, cert = cert))
                        }
                        matchVal is Result.Err<*, *> && matchVal.errValue() is io.github.kotlinmania.nativetls.HandshakeError.Failure<*> -> {
                            val errValueVal = matchVal.errValue()
                            val (e) = errValueVal as io.github.kotlinmania.nativetls.HandshakeError.Failure<S>
                            Result.Err<TlsStream<S>, HandshakeError<S>>(HandshakeError.Failure(Error(e)))
                        }
                        else -> {
                            val errValueVal1 = matchVal.errValue()
                            val (s1) = errValueVal1 as io.github.kotlinmania.nativetls.HandshakeError.Interrupted
                            Result.Err<TlsStream<S>, HandshakeError<S>>(HandshakeError.WouldBlock(MidHandshakeTlsStream.Server(s1, cert)))
                        }
                    }
                }
            }
            is MidHandshakeTlsStream.Client<*> -> {
                val (s2) = this as MidHandshakeTlsStream.Client<S>
                run {
                    val matchVal1 = s2.handshake()
                    when (matchVal1) { is Result.Ok<*, *> -> {
                        val stream1 = matchVal1.okValue()
                        Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(stream = stream1, cert = null))
                    }; is Result.Err<*, *> -> {
                        val e1 = matchVal1.errValue()
                        Result.Err<TlsStream<S>, HandshakeError<S>>(e1.into())
                    } }
                }
            }
        }
}

public open class TlsConnector(
    public var identity: Identity?,
    public var minProtocol: Protocol?,
    public var maxProtocol: Protocol?,
    public var roots: List<SecCertificate>,
    public var useSni: Boolean,
    public var dangerAcceptInvalidHostnames: Boolean,
    public var dangerAcceptInvalidCerts: Boolean,
    public var disableBuiltInRoots: Boolean,
    public var alpn: List<String>,
) {
    public open fun clone(): TlsConnector = TlsConnector(identity, minProtocol, maxProtocol, roots, useSni, dangerAcceptInvalidHostnames, dangerAcceptInvalidCerts, disableBuiltInRoots, alpn)

    public open fun <S> connect(domain: String, stream: S): Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> {
        val builder = ClientBuilder.new()
        val min = this.minProtocol?.let(::convertProtocol)
        val max = this.maxProtocol?.let(::convertProtocol)
        if (min != null) {
            val min1 = min
            // If the unsupported TLS 1.3 is the minimum, then let it fail
            builder.protocolMin(min1)
        }
        if (max != null) {
            val max1 = max
            builder.protocolMax(when {
                // If TLS 1.3 is allowed but not required, then use the latest that is actually supported - 1.2
                max1 == SslProtocol.TLS13 && min != SslProtocol.TLS13 -> SslProtocol.TLS12
                else -> {
                    val other = max1
                    other
                }
            })
        }
        when (val matchVal = this.identity) {
            null -> {}
            else -> {
                val identity = matchVal
                builder.identity(identity.identity, identity.chain)
            }
        }
        builder.anchorCertificates(this.roots)
        builder.useSni(this.useSni)
        builder.dangerAcceptInvalidHostnames(this.dangerAcceptInvalidHostnames)
        builder.dangerAcceptInvalidCerts(this.dangerAcceptInvalidCerts)
        builder.trustAnchorCertificatesOnly(this.disableBuiltInRoots)
        if (!this.alpn.isEmpty()) {
            builder.alpnProtocols(this.alpn.map({ s -> s }).collect<Vec>())
        }
        return run {
            val matchVal1 = builder.handshake(domain, stream)
            when (matchVal1) { is Result.Ok<*, *> -> {
                val stream1 = matchVal1.okValue()
                Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(stream = stream1, cert = null))
            }; is Result.Err<*, *> -> {
                val e = matchVal1.errValue()
                Result.Err<TlsStream<S>, HandshakeError<S>>(e.into())
            } }
        }
    }

    public companion object {
        public fun new(builder: TlsConnectorBuilder): Result<TlsConnector, Error> = Result.Ok<TlsConnector, Error>(TlsConnector(identity = builder.identity.asRef().map({ i -> i.first.clone() }), minProtocol = builder.minProtocol, maxProtocol = builder.maxProtocol, roots = builder.rootCertificates.iter().map({ c -> (c.first).first.clone() }).toMutableList(), useSni = builder.useSni, dangerAcceptInvalidHostnames = builder.acceptInvalidHostnames, dangerAcceptInvalidCerts = builder.acceptInvalidCerts, disableBuiltInRoots = builder.disableBuiltInRoots, alpn = builder.alpn.clone()))
    }
}

public open class TlsAcceptor(
    public var identity: Identity,
    public var minProtocol: Protocol?,
    public var maxProtocol: Protocol?,
) {
    public open fun clone(): TlsAcceptor = TlsAcceptor(identity, minProtocol, maxProtocol)

    public open fun <S> accept(stream: S): Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> {
        val ctx = when (val tryResult = SslContext.new(SslProtocolSide.SERVER, SslConnectionType.STREAM)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        when (val matchVal = this.minProtocol) {
            null -> {}
            else -> {
                val min = matchVal
                when (val tryResult = ctx.setProtocolVersionMin(convertProtocol(min))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
            }
        }
        when (val matchVal1 = this.maxProtocol) {
            null -> {}
            else -> {
                val max = matchVal1
                when (val tryResult = ctx.setProtocolVersionMax(convertProtocol(max))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
            }
        }
        when (val tryResult = ctx.setCertificate(this.identity.identity, this.identity.chain)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        val cert = when (val tryResult = this.identity.identity.certificate()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        return run {
            val matchVal2 = ctx.handshake(stream)
            when {
                matchVal2 is Result.Ok<*, *> -> {
                    val stream1 = matchVal2.okValue()
                    Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(stream = stream1, cert = cert))
                }
                matchVal2 is Result.Err<*, *> && matchVal2.errValue() is io.github.kotlinmania.nativetls.HandshakeError.Failure<*> -> {
                    val errValueVal = matchVal2.errValue()
                    val (e) = errValueVal as io.github.kotlinmania.nativetls.HandshakeError.Failure<S>
                    Result.Err<TlsStream<S>, HandshakeError<S>>(HandshakeError.Failure(Error(e)))
                }
                else -> {
                    val errValueVal1 = matchVal2.errValue()
                    val (s) = errValueVal1 as io.github.kotlinmania.nativetls.HandshakeError.Interrupted
                    Result.Err<TlsStream<S>, HandshakeError<S>>(HandshakeError.WouldBlock(MidHandshakeTlsStream.Server(s, cert)))
                }
            }
        }
    }

    public companion object {
        public fun new(builder: TlsAcceptorBuilder): Result<TlsAcceptor, Error> = Result.Ok<TlsAcceptor, Error>(TlsAcceptor(identity = builder.identity.value.clone(), minProtocol = builder.minProtocol, maxProtocol = builder.maxProtocol))
    }
}

public open class TlsStream<S>(
    public var stream: SslStream<S>,
    public var cert: SecCertificate?,
) {
    public open fun fmt(fmt: StringBuilder) {
        fmt.append((this.stream).toString())
    }

    public open fun getRef(): S = this.stream.getRef()

    public open fun getMut(): S = this.stream.getMut()

    public open fun bufferedReadSize(): Result<Int, Error> {
        return Result.Ok<Int, Error>(when (val tryResult = this.stream.context().bufferedReadSize()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, Error>(tryResult.errValue()) })
    }

    public open fun peerCertificate(): Result<Certificate?, Error> {
        val trust = when (val tryResult = this.stream.context().peerTrust2()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate?, Error>(tryResult.errValue()) } ?: return Result.Ok<Certificate?, Error>(null)
        when (val tryResult = trust.evaluate()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate?, Error>(tryResult.errValue()) }
        return Result.Ok<Certificate?, Error>(trust.certificateAtIndex(0).map({ Certificate(it) }))
    }

    public open fun negotiatedAlpn(): Result<List<UByte>?, Error> =
        run {
            val matchVal = this.stream.context().alpnProtocols()
            when {
                matchVal is Result.Ok<*, *> -> {
                    val protocols = matchVal.okValue()
                    // Per RFC7301, "ProtocolNameList" MUST contain exactly one "ProtocolName".
                    check(protocols.len() < 2)
                    if (protocols.isEmpty()) {
                        // Not sure this is actually possible.
                        Result.Ok<List<UByte>?, Error>(null)
                    } else {
                        Result.Ok<List<UByte>?, Error>(protocols.intoIter().next()!!.intoBytes())
                    }
                }
                // The macOS API appears to return `errSecParam` whenever no ALPN was negotiated, both
                // when it isn't attempted and when it isn't successful.
                matchVal is Result.Err<*, *> && matchVal.errValue().code() == errSecParam -> {
                    val e = matchVal.errValue()
                    Result.Ok<List<UByte>?, Error>(null)
                }
                else -> {
                    val other = matchVal.errValue()
                    Result.Err<List<UByte>?, Error>(Error.from(other))
                }
            }
        }

    public open fun tlsServerEndPoint(): Result<List<UByte>?, Error> = Result.Ok<List<UByte>?, Error>(null)

    public open fun shutdown(): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> {
        when (val tryResult = this.stream.close()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
        return Result.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
    }

    public companion object
}

public fun <S> TlsStream<S>.read(buf: MutableList<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.stream.read(buf)

public fun <S> TlsStream<S>.write(buf: List<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.stream.write(buf)

public fun <S> TlsStream<S>.flush(): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.stream.flush()

public sealed class Digest {
    public data object Sha224 : Digest()
    public data object Sha256 : Digest()
    public data object Sha384 : Digest()
    public data object Sha512 : Digest()

    private fun kmDiscriminant(): Int =
        when (this) {
        Sha224 -> 0
        Sha256 -> 1
        Sha384 -> 2
        Sha512 -> 3
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()

    public open fun hash(data: List<UByte>): List<UByte> {
        val CC_SHA224_DIGEST_LENGTH: Int = 28
        val CC_SHA256_DIGEST_LENGTH: Int = 32
        val CC_SHA384_DIGEST_LENGTH: Int = 48
        val CC_SHA512_DIGEST_LENGTH: Int = 64
        return run {
            check(data.size <= UInt.MAX_VALUE.toInt())
            when (this) {
                Digest.Sha224 -> {
                    val localStorageL619C20 = AddressableArrayLocal.fromIntArray(IntArray((CC_SHA224_DIGEST_LENGTH).toInt()) { 0 })
                    val buf by localStorageL619C20
                    ccSha224(data.asPtr(), data.size.toUInt(), localStorageL619C20.elementMutPtr(0))
                    buf.toVec()
                }
                Digest.Sha256 -> {
                    val localStorageL624C20 = AddressableArrayLocal.fromIntArray(IntArray((CC_SHA256_DIGEST_LENGTH).toInt()) { 0 })
                    val buf1 by localStorageL624C20
                    ccSha256(data.asPtr(), data.size.toUInt(), localStorageL624C20.elementMutPtr(0))
                    buf1.toVec()
                }
                Digest.Sha384 -> {
                    val localStorageL629C20 = AddressableArrayLocal.fromIntArray(IntArray((CC_SHA384_DIGEST_LENGTH).toInt()) { 0 })
                    val buf2 by localStorageL629C20
                    ccSha384(data.asPtr(), data.size.toUInt(), localStorageL629C20.elementMutPtr(0))
                    buf2.toVec()
                }
                Digest.Sha512 -> {
                    val localStorageL634C20 = AddressableArrayLocal.fromIntArray(IntArray((CC_SHA512_DIGEST_LENGTH).toInt()) { 0 })
                    val buf3 by localStorageL634C20
                    ccSha512(data.asPtr(), data.size.toUInt(), localStorageL634C20.elementMutPtr(0))
                    buf3.toVec()
                }
            }
        }
    }
}

public expect fun ccSha224(data: ConstPtr, len: UInt, md: MutPtr): MutPtr

public expect fun ccSha256(data: ConstPtr, len: UInt, md: MutPtr): MutPtr

public expect fun ccSha384(data: ConstPtr, len: UInt, md: MutPtr): MutPtr

public expect fun ccSha512(data: ConstPtr, len: UInt, md: MutPtr): MutPtr
