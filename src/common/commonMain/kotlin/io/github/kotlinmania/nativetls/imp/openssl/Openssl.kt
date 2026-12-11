// port-lint: source imp/openssl.rs
package io.github.kotlinmania.nativetls.imp.openssl

import io.github.kotlinmania.nativetls.ErrorCode
import io.github.kotlinmania.nativetls.Protocol
import io.github.kotlinmania.nativetls.SslStream
import io.github.kotlinmania.nativetls.TlsAcceptorBuilder
import io.github.kotlinmania.nativetls.TlsConnectorBuilder
import io.github.kotlinmania.nativetls.openssl.error.ErrorStack
import io.github.kotlinmania.nativetls.openssl.hash.MessageDigest
import io.github.kotlinmania.nativetls.openssl.nid.Nid
import io.github.kotlinmania.nativetls.openssl.pkcs12.Pkcs12
import io.github.kotlinmania.nativetls.openssl.pkey.PKey
import io.github.kotlinmania.nativetls.openssl.pkey.Private
import io.github.kotlinmania.nativetls.openssl.ssl
import io.github.kotlinmania.nativetls.openssl.ssl.MidHandshakeSslStream
import io.github.kotlinmania.nativetls.openssl.ssl.SslAcceptor
import io.github.kotlinmania.nativetls.openssl.ssl.SslConnector
import io.github.kotlinmania.nativetls.openssl.ssl.SslContextBuilder
import io.github.kotlinmania.nativetls.openssl.ssl.SslMethod
import io.github.kotlinmania.nativetls.openssl.ssl.SslVerifyMode
import io.github.kotlinmania.nativetls.openssl.ssl.SslVersion
import io.github.kotlinmania.nativetls.openssl.ssl.selectNextProto
import io.github.kotlinmania.nativetls.openssl.x509.X509
import io.github.kotlinmania.nativetls.openssl.x509.X509VerifyResult
import io.github.kotlinmania.nativetls.openssl.x509.store.X509StoreBuilder
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.cmp.max
import io.github.kotlinmania.rustlang.core.cmp.min
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.std.sync.lazylock.LazyLock

public var PROBE_RESULT: LazyLock<ProbeResult> = LazyLock.new(probe)

public fun supportedProtocols(min: Protocol?, max: Protocol?, ctx: SslContextBuilder): Result<Unit, ErrorStack> {
    fun cvt(p: Protocol): SslVersion =
        when (p) {
            Protocol.Sslv3 -> SslVersion.SSL3
            Protocol.Tlsv10 -> SslVersion.TLS1
            Protocol.Tlsv11 -> SslVersion.TLS1_1
            Protocol.Tlsv12 -> SslVersion.TLS1_2
            Protocol.Tlsv13 -> SslVersion.TLS1_3
        }
    when (val tryResult = ctx.setMinProtoVersion(min?.let(::cvt))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, ErrorStack>(tryResult.errValue()) }
    when (val tryResult = ctx.setMaxProtoVersion(max?.let(::cvt))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, ErrorStack>(tryResult.errValue()) }
    return Result.Ok<Unit, ErrorStack>(Unit)
}

public fun loadAndroidRootCerts(connector: SslContextBuilder): Result<Unit, Error> {
    when (val matchVal = readDir("/system/etc/security/cacerts")) {
        is Result.Ok<*, *> -> {
            val dir = matchVal.okValue()
            val certs = dir.mapNotNull({ r -> r.ok() }).mapNotNull({ e -> read(e.path()).ok() }).mapNotNull({ b -> X509.fromPem(b).ok() })
            for (cert in certs) {
                when (val matchVal1 = connector.certStoreMut().addCert(cert)) {
                    is Result.Err<*, *> -> {
                        val err = matchVal1.errValue()
                        debug("load_android_root_certs error: {:?}", err)
                    }
                    else -> {}
                }
            }
        }
        else -> {}
    }
    return Result.Ok<Unit, Error>(Unit)
}

public sealed class Error {
    public data class Normal(public var value: ErrorStack) : Error()
    public data class Ssl(public var field0: io.github.kotlinmania.nativetls.Error, public var field1: X509VerifyResult) : Error()
    public data object EmptyChain : Error()
    public data object NotPkcs8 : Error()
    public data object AlpnTooLong : Error()

    public open fun source(): Error? =
        when (this) {
            is Error.Normal -> {
                val (e) = this as Error.Normal
                Error.Error.source(e)
            }
            is Error.Ssl -> {
                val (e1, _) = this as Error.Ssl
                Error.Error.source(e1)
            }
            Error.EmptyChain -> null
            Error.NotPkcs8 -> null
            Error.AlpnTooLong -> null
        }

    public open fun fmt(fmt: StringBuilder) {
        when {
            this is Error.Normal -> {
                val (e) = this
                fmt.append((e).toString())
            }
            this is Error.Ssl && (this as Error.Ssl).field1 == X509VerifyResult.OK -> {
                val (e1, _) = this as Error.Ssl
                fmt.append((e1).toString())
            }
            this is Error.Ssl -> {
                val (e2, v) = this
                fmt.append("$e2 ($v)")
            }
            this == Error.EmptyChain -> fmt.append("at least one certificate must be provided to create an identity")
            this == Error.NotPkcs8 -> fmt.append("expected PKCS#8 PEM")
            else -> fmt.append("ALPN too long")
        }
    }

    public companion object {
        public fun from(err: ErrorStack): Error = Error.Normal(err)
    }
}

public open class Identity internal constructor(
    pkeyCtorArg: PKey<Private>,
    public var cert: X509,
    public var chain: Vec,
) {
    public var pkey: PKey<Private> = pkeyCtorArg
        internal set

    public open fun clone(): Identity = Identity(pkey, cert, chain)

    public companion object {
        public operator fun invoke(
            pkey: PKey<Private>,
            cert: X509,
            chain: Vec,
        ): Identity = Identity(
            pkeyCtorArg = pkey,
            cert = cert,
            chain = chain,
        )

        public fun fromPkcs12(buf: List<UByte>, pass: String): Result<Identity, Error> {
            val pkcs12 = when (val tryResult = Pkcs12.fromDer(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            val parsed = when (val tryResult = pkcs12.parse2(pass)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            return Result.Ok<Identity, Error>(Identity(pkey = when (val tryResult = parsed.pkey.okOrElse({ Error.EmptyChain })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }, cert = when (val tryResult = parsed.cert.okOrElse({ Error.EmptyChain })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }, chain = parsed.ca.intoIter().flatten().rev().collect()))
        }

        public fun fromPkcs8(buf: List<UByte>, key: List<UByte>): Result<Identity, Error> {
            if (!key.startsWith("-----BEGIN PRIVATE KEY-----".encodeToByteArray())) {
                return Result.Err<Identity, Error>(Error.NotPkcs8)
            }
            val pkey = when (val tryResult = PKey.privateKeyFromPem(key)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            val certChain = when (val tryResult = X509.stackFromPem(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }.intoIter()
            val cert = when (val tryResult = (certChain.next()?.let { Result.Ok<Identity, Error>(it) } ?: Result.Err<Identity, Error>(Error.EmptyChain))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            val chain = certChain.collect()
            return Result.Ok<Identity, Error>(Identity(pkey = pkey, cert = cert, chain = chain))
        }
    }
}

public open class Certificate(
    public var value: X509,
) {
    public var field0: X509
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): Certificate = Certificate(value)

    public open fun toDer(): Result<List<UByte>, Error> {
        val der = when (val tryResult = this.value.toDer()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        return Result.Ok<List<UByte>, Error>(der)
    }

    public companion object {
        public fun fromDer(buf: List<UByte>): Result<Certificate, Error> {
            val cert = when (val tryResult = X509.fromDer(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate, Error>(tryResult.errValue()) }
            return Result.Ok<Certificate, Error>(Certificate(cert))
        }

        public fun fromPem(buf: List<UByte>): Result<Certificate, Error> {
            val cert = when (val tryResult = X509.fromPem(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate, Error>(tryResult.errValue()) }
            return Result.Ok<Certificate, Error>(Certificate(cert))
        }

        public fun stackFromPem(buf: List<UByte>): Result<List<Certificate>, Error> {
            val certs = when (val tryResult = X509.stackFromPem(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<Certificate>, Error>(tryResult.errValue()) }
            return Result.Ok<List<Certificate>, Error>(certs.intoIter().map({ Certificate(it) }).toMutableList())
        }
    }
}

public open class MidHandshakeTlsStream<S>(
    public var value: MidHandshakeSslStream<S>,
) {
    public var field0: MidHandshakeSslStream<S>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(fmt: StringBuilder) {
        fmt.append((this.value).toString())
    }

    public open fun getRef(): S = this.value.getRef()

    public open fun getMut(): S = this.value.getMut()

    public open fun handshake(): Result<TlsStream<S>, HandshakeError<S>> =
        run {
            val matchVal = this.value.handshake()
            when (matchVal) { is Result.Ok<*, *> -> {
                val s = matchVal.okValue()
                Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
            }; is Result.Err<*, *> -> {
                val e = matchVal.errValue()
                Result.Err<TlsStream<S>, HandshakeError<S>>(e.into())
            } }
        }

    public companion object
}

public sealed class HandshakeError<S> {
    public data class Failure<S>(public var value: Error) : HandshakeError<S>()
    public data class WouldBlock<S>(public var value: MidHandshakeTlsStream<S>) : HandshakeError<S>()

    public companion object {
        public fun <S> from(e: io.github.kotlinmania.nativetls.HandshakeError<S>): HandshakeError<S> =
            when (e) {
                is io.github.kotlinmania.nativetls.HandshakeError.SetupFailure -> {
                    val (e1) = e
                    HandshakeError.Failure(e1.into())
                }
                is io.github.kotlinmania.nativetls.HandshakeError.Failure<*> -> {
                    val (e2) = e
                    val v = e2.ssl().verifyResult()
                    HandshakeError.Failure(Error.Ssl(e2.intoError(), v))
                }
                is io.github.kotlinmania.nativetls.HandshakeError.WouldBlock<*> -> {
                    val (s) = e
                    HandshakeError.WouldBlock(MidHandshakeTlsStream(s))
                }
            }

        public fun <S> from(e: ErrorStack): HandshakeError<S> = HandshakeError.Failure(e.into())
    }
}

public open class TlsConnector(
    public var connector: SslConnector,
    public var useSni: Boolean,
    public var acceptInvalidHostnames: Boolean,
    public var acceptInvalidCerts: Boolean,
) {
    public open fun clone(): TlsConnector = TlsConnector(connector, useSni, acceptInvalidHostnames, acceptInvalidCerts)

    public open fun <S> connect(domain: String, stream: S): Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> {
        val ssl = when (val tryResult = this.connector.configure()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }.useServerNameIndication(this.useSni).verifyHostname(!this.acceptInvalidHostnames)
        if (this.acceptInvalidCerts) {
            ssl.setVerify(SslVerifyMode.NONE)
        }
        val s = when (val tryResult = ssl.connect(domain, stream)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        return Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
    }

    public open fun fmt(fmt: StringBuilder) {
        DebugStruct(fmt, "TlsConnector").field("use_sni", this.useSni).field("accept_invalid_hostnames", this.acceptInvalidHostnames).field("accept_invalid_certs", this.acceptInvalidCerts).finish()
    }

    public companion object {
        public fun new(builder: TlsConnectorBuilder): Result<TlsConnector, Error> {
            var connector = when (val tryResult = SslConnector.builder(SslMethod.tls())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
            // We need to load these separately so an error on one doesn't prevent the other from loading.
            when (val matchVal = PROBE_RESULT.certFile) {
                null -> {}
                else -> {
                    val certFile = matchVal
                    when (val matchVal1 = connector.loadVerifyLocations(certFile, null)) {
                        is Result.Err<*, *> -> {
                            val e = matchVal1.errValue()
                            debug("load_verify_locations cert file error: {:?}", e)
                        }
                        else -> {}
                    }
                }
            }
            for (certDir in PROBE_RESULT.certDir) {
                when (val matchVal2 = connector.loadVerifyLocations(null, certDir)) {
                    is Result.Err<*, *> -> {
                        val e1 = matchVal2.errValue()
                        debug("load_verify_locations cert dir error: {:?}", e1)
                    }
                    else -> {}
                }
            }
            when (val matchVal3 = builder.identity) {
                null -> {}
                else -> {
                    val identity = matchVal3
                    when (val tryResult = connector.setCertificate(identity.first.cert)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
                    when (val tryResult = connector.setPrivateKey(identity.first.pkey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
                    for (cert in identity.first.chain.iter()) {
                        // https://www.openssl.org/docs/manmaster/man3/SslCtxAddExtraChainCert.html
                        // specifies that "When sending a certificate chain, extra chain certificates are
                        // sent in order following the end entity certificate."
                        when (val tryResult = connector.addExtraChainCert(cert.toOwned())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
                    }
                }
            }
            when (val tryResult = supportedProtocols(builder.minProtocol, builder.maxProtocol, connector)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
            if (builder.disableBuiltInRoots) {
                connector.setCertStore(when (val tryResult = X509StoreBuilder.new()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }.build())
            }
            for (cert1 in builder.rootCertificates) {
                when (val matchVal4 = connector.certStoreMut().addCert((cert1.first).first.clone())) {
                    is Result.Err<*, *> -> {
                        val err = matchVal4.errValue()
                        debug("add_cert error: {:?}", err)
                    }
                    else -> {}
                }
            }
            if (!builder.alpn.isEmpty()) {
                when (val tryResult = connector.setAlpnProtos(when (val tryResult = alpnWireFormat(builder.alpn)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
            }
            when (val tryResult = loadAndroidRootCerts(connector)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
            return Result.Ok<TlsConnector, Error>(TlsConnector(connector = connector.build(), useSni = builder.useSni, acceptInvalidHostnames = builder.acceptInvalidHostnames, acceptInvalidCerts = builder.acceptInvalidCerts))
        }
    }
}

public fun alpnWireFormat(alpnList: List<String>): Result<List<UByte>, Error> {
    // Wire format is each alpn preceded by its length as a byte.
    val alpnWireFormat = ArrayList<UByte>(alpnList.map({ s -> s.len() }).sum<Int>() + alpnList.size)
    for (alpn in alpnList.map({ s -> s.encodeToByteArray().map { it.toUByte() } })) {
        val lenByte = when (val tryResult = alpn.len().tryInto().mapErr({ Error.AlpnTooLong })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        if (alpnWireFormat.capacity() - alpnWireFormat.size >= 1) {
            alpnWireFormat.add(lenByte)
        }
        if (alpnWireFormat.capacity() - alpnWireFormat.size >= alpn.len()) {
            alpnWireFormat.extend(alpn)
        }
    }
    return Result.Ok<List<UByte>, Error>(alpnWireFormat)
}

public open class TlsAcceptor(
    public var value: SslAcceptor,
) {
    public var field0: SslAcceptor
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): TlsAcceptor = TlsAcceptor(value)

    public open fun <S> accept(stream: S): Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> {
        val s = when (val tryResult = this.value.accept(stream)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        return Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
    }

    public companion object {
        public fun new(builder: TlsAcceptorBuilder): Result<TlsAcceptor, Error> {
            val acceptor = when (val tryResult = SslAcceptor.mozillaIntermediate(SslMethod.tls())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsAcceptor, Error>(tryResult.errValue()) }
            when (val tryResult = acceptor.setPrivateKey(builder.identity.value.pkey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsAcceptor, Error>(tryResult.errValue()) }
            when (val tryResult = acceptor.setCertificate(builder.identity.value.cert)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsAcceptor, Error>(tryResult.errValue()) }
            if (!builder.acceptAlpn.isEmpty()) {
                val alpnWireFormat = when (val tryResult = alpnWireFormat(builder.acceptAlpn)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsAcceptor, Error>(tryResult.errValue()) }
                when (val tryResult = acceptor.setAlpnProtos(alpnWireFormat)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsAcceptor, Error>(tryResult.errValue()) }
                // set up ALPN selection routine - as selectNextProto
                acceptor.setAlpnSelectCallback({ clientList: List<UByte> ->
                    selectNextProto(alpnWireFormat, clientList).andThen(closure@{ selected ->
                        if (selected.isEmpty() || selected.len() > clientList.len()) {
                            return@closure null
                        }
                        // return string from the client list to separate it from alpnWireFormat's scope
                        // https://github.com/rust-openssl/rust-openssl/pull/2360#issuecomment-2651522324
                        clientList.windows(selected.len()).indexOf({ item -> item == selected }).takeIf { it >= 0 }
                    }).okOr(ssl.AlpnError.NOACK)
                })
            }
            for (cert in ArrayDeque(builder.identity.value.chain)) {
                // https://www.openssl.org/docs/manmaster/man3/SslCtxAddExtraChainCert.html
                // specifies that "When sending a certificate chain, extra chain certificates are
                // sent in order following the end entity certificate."
                when (val tryResult = acceptor.addExtraChainCert(cert.toOwned())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsAcceptor, Error>(tryResult.errValue()) }
            }
            when (val tryResult = supportedProtocols(builder.minProtocol, builder.maxProtocol, acceptor)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsAcceptor, Error>(tryResult.errValue()) }
            return Result.Ok<TlsAcceptor, Error>(TlsAcceptor(acceptor.build()))
        }
    }
}

public open class TlsStream<S>(
    public var value: SslStream<S>,
) {
    public var field0: SslStream<S>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(fmt: StringBuilder) {
        fmt.append((this.value).toString())
    }

    public open fun getRef(): S = this.value.getRef()

    public open fun getMut(): S = this.value.getMut()

    public open fun bufferedReadSize(): Result<Int, Error> = Result.Ok<Int, Error>(this.value.ssl().pending())

    public open fun peerCertificate(): Result<Certificate?, Error> = Result.Ok<Certificate?, Error>(this.value.ssl().peerCertificate().map({ Certificate(it) }))

    public open fun negotiatedAlpn(): Result<List<UByte>?, Error> = Result.Ok<List<UByte>?, Error>(this.value.ssl().selectedAlpnProtocol().map({ alpn -> alpn.toVec() }))

    public open fun tlsServerEndPoint(): Result<List<UByte>?, Error> {
        val cert =
            if (this.value.ssl().isServer()) {
                this.value.ssl().certificate().map({ x -> x.toOwned() })
            } else {
                this.value.ssl().peerCertificate()
            }
        val cert2 =
            when (cert) {
                null -> { return Result.Ok<List<UByte>?, Error>(null) }
                else -> {
                    val cert1 = cert
                    cert1
                }
            }
        val algoNid = cert2.signatureAlgorithm().obj().nid()
        val signatureAlgorithms =
            when (val matchVal = algoNid.signatureAlgorithms()) {
                null -> { return Result.Ok<List<UByte>?, Error>(null) }
                else -> {
                    val algs = matchVal
                    algs
                }
            }
        val md1 =
            when (val matchVal1 = signatureAlgorithms.digest) {
                Nid.md5, Nid.sha1 -> MessageDigest.sha256()
                else -> {
                    val nid = matchVal1
                    when (val matchVal2 = MessageDigest.fromNid(nid)) {
                        null -> { return Result.Ok<List<UByte>?, Error>(null) }
                        else -> {
                            val md = matchVal2
                            md
                        }
                    }
                }
            }
        val digest = when (val tryResult = cert2.digest(md1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>?, Error>(tryResult.errValue()) }
        return Result.Ok<List<UByte>?, Error>(digest.toVec())
    }

    public open fun shutdown(): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> =
        run {
            val matchVal = this.value.shutdown()
            when {
                matchVal is Result.Ok<*, *> -> Result.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
                matchVal is Result.Err<*, *> && matchVal.errValue().code() == ErrorCode.ZERO_RETURN -> {
                    val e = matchVal.errValue()
                    Result.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
                }
                else -> {
                    val e1 = matchVal.errValue()
                    Result.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(e1.intoIoError().unwrapOrElse(io.github.kotlinmania.rustlang.core.error.Error::other))
                }
            }
        }

    public companion object
}

public fun <S> TlsStream<S>.read(buf: MutableList<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.value.read(buf)

public fun <S> TlsStream<S>.write(buf: List<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.value.write(buf)

public fun <S> TlsStream<S>.flush(): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.value.flush()
