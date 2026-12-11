// port-lint: source imp/schannel.rs
package io.github.kotlinmania.nativetls.imp.schannel

import io.github.kotlinmania.nativetls.Protocol
import io.github.kotlinmania.nativetls.TlsAcceptorBuilder
import io.github.kotlinmania.nativetls.TlsConnectorBuilder
import io.github.kotlinmania.nativetls.schannel.certcontext.CertContext
import io.github.kotlinmania.nativetls.schannel.certcontext.HashAlgorithm
import io.github.kotlinmania.nativetls.schannel.certcontext.KeySpec
import io.github.kotlinmania.nativetls.schannel.certstore.CertAdd
import io.github.kotlinmania.nativetls.schannel.certstore.CertStore
import io.github.kotlinmania.nativetls.schannel.certstore.Memory
import io.github.kotlinmania.nativetls.schannel.certstore.PfxImportOptions
import io.github.kotlinmania.nativetls.schannel.cryptprov.AcquireOptions
import io.github.kotlinmania.nativetls.schannel.cryptprov.ProviderType
import io.github.kotlinmania.nativetls.schannel.schannelcred.Direction
import io.github.kotlinmania.nativetls.schannel.schannelcred.SchannelCred
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.cmp.max
import io.github.kotlinmania.rustlang.core.cmp.min
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.sync.atomic.AtomicUsize
import io.github.kotlinmania.rustlang.core.sync.atomic.Ordering
import io.github.kotlinmania.rustlang.core.sync.atomic.fetchAdd
import io.github.kotlinmania.rustlang.core.sync.atomic.getMut

public val SEC_E_NO_CREDENTIALS: UInt = 0x8009030Eu

public var PROTOCOLS: List<Protocol> = listOf(Protocol.Ssl3, Protocol.Tls10, Protocol.Tls11, Protocol.Tls12, Protocol.Tls13)

public fun convertProtocols(min: Protocol?, max: Protocol?): List<Protocol> {
    var protocols = PROTOCOLS
    when (val matchVal = max?.let({ max1 -> protocols.get(0..max1.toInt()) })) {
        null -> {}
        else -> {
            val p = matchVal
            protocols = p
        }
    }
    when (val matchVal1 = min?.let({ min1 -> protocols.get(min1.toInt() until Int.MAX_VALUE) })) {
        null -> {}
        else -> {
            val p1 = matchVal1
            protocols = p1
        }
    }
    return protocols
}

public open class Error(
    public var value: io.github.kotlinmania.rustlang.core.error.Error,
) {
    public var field0: io.github.kotlinmania.rustlang.core.error.Error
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
        public fun from(error: io.github.kotlinmania.rustlang.core.error.Error): Error = Error(error)
    }
}

public open class Identity(
    public var cert: CertContext,
) {
    public open fun clone(): Identity = Identity(cert)

    public companion object {
        public fun fromPkcs12(buf: List<UByte>, pass: String): Result<Identity, Error> {
            val store = when (val tryResult = PfxImportOptions.new().password(pass).import(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            var identity = null
            for (cert in store.certs()) {
                if (cert.privateKey().silent(true).compareKey(true).acquire().isOk()) {
                    identity = cert
                    break
                }
            }
            val identity2 =
                when (identity) {
                    null -> {
                        return Result.Err<Identity, Error>(io.github.kotlinmania.rustlang.core.error.Error.new(ErrorKind.InvalidInput, "No identity found in PKCS #12 archive").into())
                    }
                    else -> {
                        val identity1 = identity
                        identity1
                    }
                }
            return Result.Ok<Identity, Error>(Identity(cert = identity2))
        }

        public fun fromPkcs8(pem: List<UByte>, key: List<UByte>): Result<Identity, Error> {
            if (!key.startsWith("-----BEGIN PRIVATE KEY-----".encodeToByteArray())) {
                return Result.Err<Identity, Error>(io.github.kotlinmania.rustlang.core.error.Error.new(ErrorKind.InvalidInput, "not a PKCS#8 key").into())
            }
            val store = when (val tryResult = Memory.new()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }.intoStore()
            val certIter = PemBlock.new(pem)
            val leaf = when (val tryResult = (certIter.next()?.let { Result.Ok<Item, Error>(it) } ?: Result.Err<Item, Error>(io.github.kotlinmania.rustlang.core.error.Error.new(ErrorKind.InvalidInput, "at least one certificate must be provided to create an identity")))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            val cert =
                when (val tryResult = CertContext.fromPem(when (val tryResult = String.fromUtf8(leaf).mapErr({
                    io.github.kotlinmania.rustlang.core.error.Error.new(ErrorKind.InvalidInput, "leaf cert contains invalid utf8")
                })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            val name = genContainerName()
            val options = AcquireOptions.new()
            options.container(name)
            val type = ProviderType.rsaFull()
            var container1 =
                run {
                    val matchVal = options.acquire(type)
                    when (matchVal) { is Result.Ok<*, *> -> {
                        val container = matchVal.okValue()
                        container
                    }; is Result.Err<*, *> -> {
                        when (val tryResult = options.newKeyset(true).acquire(type)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
                    } }
                }
            when (val tryResult = container1.import().importPkcs8Pem(key)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            when (val tryResult = cert.setKeyProvInfo().container(name).type(type).keepOpen(true).keySpec(KeySpec.keyExchange()).set()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            var context = when (val tryResult = store.addCert(cert, CertAdd.Always)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            for (intCert in certIter) {
                val certificate = when (val tryResult = Certificate.fromPem(intCert)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
                context = when (val tryResult = store.addCert(certificate.value, CertAdd.Always)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Identity, Error>(tryResult.errValue()) }
            }
            return Result.Ok<Identity, Error>(Identity(cert = context))
        }
    }
}

// The name of the container must be unique to have multiple active keys.
public fun genContainerName(): String {
    val COUNTER: AtomicUsize = AtomicUsize.new(0)
    return "native-tls-${COUNTER.fetchAdd(1, Ordering.Relaxed)}"
}

public open class Certificate(
    public var value: CertContext,
) {
    public var field0: CertContext
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): Certificate = Certificate(value)

    public open fun toDer(): Result<List<UByte>, Error> = Result.Ok<List<UByte>, Error>(this.value.toDer().toVec())

    public companion object {
        public fun fromDer(buf: List<UByte>): Result<Certificate, Error> {
            val cert = when (val tryResult = CertContext.new(buf)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate, Error>(tryResult.errValue()) }
            return Result.Ok<Certificate, Error>(Certificate(cert))
        }

        public fun fromPem(buf: List<UByte>): Result<Certificate, Error> {
            return run {
                val matchVal = String.fromUtf8(buf)
                when (matchVal) { is Result.Ok<*, *> -> {
                    val s = matchVal.okValue()
                    val cert = when (val tryResult = CertContext.fromPem(s)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Certificate, Error>(tryResult.errValue()) }
                    Result.Ok<Certificate, Error>(Certificate(cert))
                }; is Result.Err<*, *> -> {
                    Result.Err<Certificate, Error>(io.github.kotlinmania.rustlang.core.error.Error.new(ErrorKind.InvalidInput, "PEM representation contains non-UTF-8 bytes").into())
                } }
            }
        }

        public fun stackFromPem(buf: List<UByte>): Result<List<Certificate>, Error> {
            return PemBlock.new(buf).map(closure@{ pem ->
                CertContext.fromPem(when (val tryResult = String.fromUtf8(pem).mapErr(io.github.kotlinmania.rustlang.core.error.Error::other)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }).map({ Certificate(it) })
            }).map({ res -> res.mapErr({ Error(it) }) }).collect()
        }
    }
}

public open class MidHandshakeTlsStream<S>(
    public var value: MidHandshakeTlsStream<S>,
) {
    public var field0: MidHandshakeTlsStream<S>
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
        public fun <S> from(e: HandshakeError<S>): HandshakeError<S> =
            when (e) {
                is HandshakeError.Failure<*> -> {
                    val (e1) = e
                    HandshakeError.Failure(e1.into())
                }
                is HandshakeError.Interrupted -> {
                    val (s) = e
                    HandshakeError.WouldBlock(MidHandshakeTlsStream(s))
                }
            }

        public fun <S> from(e: io.github.kotlinmania.rustlang.core.error.Error): HandshakeError<S> = HandshakeError.Failure(e.into())
    }
}

public open class TlsConnector(
    public var cert: CertContext?,
    public var roots: CertStore,
    public var minProtocol: Protocol?,
    public var maxProtocol: Protocol?,
    public var useSni: Boolean,
    public var acceptInvalidHostnames: Boolean,
    public var acceptInvalidCerts: Boolean,
    public var disableBuiltInRoots: Boolean,
    public var alpn: List<String>,
) {
    public open fun clone(): TlsConnector = TlsConnector(cert, roots, minProtocol, maxProtocol, useSni, acceptInvalidHostnames, acceptInvalidCerts, disableBuiltInRoots, alpn)

    public open fun <S> connect(domain: String, stream: S): Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> {
        val builder = SchannelCred.builder()
        builder.enabledProtocols(convertProtocols(this.minProtocol, this.maxProtocol))
        when (val matchVal = this.cert) {
            null -> {}
            else -> {
                val cert = matchVal
                builder.cert(cert.clone())
            }
        }
        val cred = when (val tryResult = builder.acquire(Direction.Outbound)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        val builder1 = TlsStream.Builder.new()
        builder1.certStore(this.roots.clone()).domain(domain).useSni(this.useSni).acceptInvalidHostnames(this.acceptInvalidHostnames)
        if (this.acceptInvalidCerts) {
            builder1.verifyCallback({ Result.Ok(Unit) })
        } else if (this.disableBuiltInRoots) {
            val rootsCopy = this.roots.clone()
            builder1.verifyCallback(closure1@{ res ->
                // Propagate previous error encountered during normal cert validation.
                when (val tryResult = res.result()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err(tryResult.errValue()) }
                when (val matchVal1 = res.chain()) {
                    null -> {}
                    else -> {
                        val chain = matchVal1
                        if (chain.certificates().any({ cert1 -> rootsCopy.certs().any({ rootCert -> rootCert == cert1 }) })) {
                            return@closure1 Result.Ok(Unit)
                        }
                    }
                }
                Result.Err(io.github.kotlinmania.rustlang.core.error.Error.other("unable to find any user-specified roots in the final cert chain"))
            })
        }
        if (!this.alpn.isEmpty()) {
            builder1.requestApplicationProtocols(this.alpn.map({ s -> s.encodeToByteArray().map { it.toUByte() } }).collect<Vec>())
        }
        return run {
            val matchVal1 = builder1.connect(cred, stream)
            when (matchVal1) { is Result.Ok<*, *> -> {
                val s = matchVal1.okValue()
                Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
            }; is Result.Err<*, *> -> {
                val e = matchVal1.errValue()
                Result.Err<TlsStream<S>, HandshakeError<S>>(e.into())
            } }
        }
    }

    public companion object {
        public fun new(builder: TlsConnectorBuilder): Result<TlsConnector, Error> {
            val cert = builder.identity.asRef().map({ i -> i.first.cert.clone() })
            var roots = when (val tryResult = Memory.new()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }.intoStore()
            for (cert1 in builder.rootCertificates) {
                when (val tryResult = roots.addCert((cert1.first).first, CertAdd.ReplaceExisting)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsConnector, Error>(tryResult.errValue()) }
            }
            return Result.Ok<TlsConnector, Error>(TlsConnector(cert = cert, roots = roots, minProtocol = builder.minProtocol, maxProtocol = builder.maxProtocol, useSni = builder.useSni, acceptInvalidHostnames = builder.acceptInvalidHostnames, acceptInvalidCerts = builder.acceptInvalidCerts, disableBuiltInRoots = builder.disableBuiltInRoots, alpn = builder.alpn.clone()))
        }
    }
}

public open class TlsAcceptor(
    public var cert: CertContext,
    public var minProtocol: Protocol?,
    public var maxProtocol: Protocol?,
    public var acceptAlpn: List<String>,
) {
    public open fun clone(): TlsAcceptor = TlsAcceptor(cert, minProtocol, maxProtocol, acceptAlpn)

    public open fun <S> accept(stream: S): Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> {
        val builder = SchannelCred.builder()
        builder.enabledProtocols(convertProtocols(this.minProtocol, this.maxProtocol))
        builder.cert(this.cert.clone())
        // Note we're probably missing the certificate chain?
        val cred = when (val tryResult = builder.acquire(Direction.Inbound)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        val builder1 = TlsStream.Builder.new()
        if (!this.acceptAlpn.isEmpty()) {
            val acceptAlpn: List<List<UByte>> = this.acceptAlpn.map({ s -> s.encodeToByteArray().map { it.toUByte() } }).toMutableList()
            builder1.requestApplicationProtocols(acceptAlpn.asSlice())
        }
        return run {
            val matchVal = builder1.accept(cred, stream)
            when (matchVal) { is Result.Ok<*, *> -> {
                val s = matchVal.okValue()
                Result.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
            }; is Result.Err<*, *> -> {
                val e = matchVal.errValue()
                Result.Err<TlsStream<S>, HandshakeError<S>>(e.into())
            } }
        }
    }

    public companion object {
        public fun new(builder: TlsAcceptorBuilder): Result<TlsAcceptor, Error> = Result.Ok<TlsAcceptor, Error>(TlsAcceptor(cert = builder.identity.value.cert.clone(), minProtocol = builder.minProtocol, maxProtocol = builder.maxProtocol, acceptAlpn = builder.acceptAlpn.clone()))
    }
}

public open class TlsStream<S>(
    public var value: TlsStream<S>,
) {
    public var field0: TlsStream<S>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(fmt: StringBuilder) {
        fmt.append((this.value).toString())
    }

    public open fun getRef(): S = this.value.getRef()

    public open fun getMut(): S = this.value.getMut()

    public open fun bufferedReadSize(): Result<Int, Error> = Result.Ok<Int, Error>(this.value.getBuf().len())

    public open fun peerCertificate(): Result<Certificate?, Error> =
        run {
            val matchVal = this.value.peerCertificate()
            when {
                matchVal is Result.Ok<*, *> -> {
                    val cert = matchVal.okValue()
                    Result.Ok<Certificate?, Error>(Certificate(cert))
                }
                matchVal is Result.Err<*, *> && matchVal.errValue().rawOsError() == SEC_E_NO_CREDENTIALS.toInt() -> {
                    val e = matchVal.errValue()
                    Result.Ok<Certificate?, Error>(null)
                }
                else -> {
                    val e1 = matchVal.errValue()
                    Result.Err<Certificate?, Error>(Error(e1))
                }
            }
        }

    public open fun negotiatedAlpn(): Result<List<UByte>?, Error> {
        return Result.Ok<List<UByte>?, Error>(when (val tryResult = this.value.negotiatedApplicationProtocol()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>?, Error>(tryResult.errValue()) })
    }

    public open fun tlsServerEndPoint(): Result<List<UByte>?, Error> {
        val cert =
            if (this.value.isServer()) {
                this.value.certificate()
            } else {
                this.value.peerCertificate()
            }
        val cert2 =
            when {
                cert is Result.Ok<*, *> -> {
                    val cert1 = cert.okValue()
                    cert1
                }
                cert is Result.Err<*, *> && cert.errValue().rawOsError() == SEC_E_NO_CREDENTIALS.toInt() -> {
                    val e = cert.errValue()
                    return Result.Ok<List<UByte>?, Error>(null)
                }
                else -> {
                    val e1 = cert.errValue()
                    return Result.Err<List<UByte>?, Error>(Error(e1))
                }
            }
        val signatureAlgorithms = when (val tryResult = cert2.signHashAlgorithms()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>?, Error>(tryResult.errValue()) }
        val hash =
            when (signatureAlgorithms.rsplit('/').next()!!) {
                "MD5", "SHA1", "SHA256" -> HashAlgorithm.sha256()
                "SHA384" -> HashAlgorithm.sha384()
                "SHA512" -> HashAlgorithm.sha512()
                else -> { return Result.Ok<List<UByte>?, Error>(null) }
            }
        val digest = when (val tryResult = cert2.fingerprint(hash)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>?, Error>(tryResult.errValue()) }
        return Result.Ok<List<UByte>?, Error>(digest)
    }

    public open fun shutdown(): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> {
        when (val tryResult = this.value.shutdown()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) }
        return Result.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
    }

    public companion object
}

public fun <S> TlsStream<S>.read(buf: MutableList<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.value.read(buf)

public fun <S> TlsStream<S>.write(buf: List<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.value.write(buf)

public fun <S> TlsStream<S>.flush(): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> where S : Read<S>, S : Write<S> = this.value.flush()

/**
 * Split data by PEM guard lines
 */
public open class PemBlock(
    public var pemBlock: String,
    public var curEnd: Int,
) : Iterable<List<UByte>> {
    override fun iterator(): Iterator<List<UByte>> = object : AbstractIterator<List<UByte>>() {
        override fun computeNext() {
            when (val v = this@PemBlock.next()) {
                null -> done()
                else -> setNext(v)
            }
        }
    }

    public open fun next(): List<UByte>? {
        val last = this.pemBlock.length
        if (this.curEnd >= last) {
            return null
        }
        val begin = this.curEnd
        val pos = this.pemBlock.substring(begin + 1).indexOf("-----BEGIN").takeIf { it >= 0 }
        this.curEnd = when (pos) {
            null -> last
            else -> {
                val end = pos
                end + begin + 1
            }
        }
        return ((this.pemBlock.encodeToByteArray().map { it.toUByte() }).subList(begin, this.curEnd))
    }

    public companion object {
        public fun new(data: List<UByte>): PemBlock {
            val s = String.fromUtf8(data).unwrap()
            return PemBlock(pemBlock = s, curEnd = run { val optRecv2 = s.indexOf("-----BEGIN").takeIf { it >= 0 }; val optDefault2 = s.len(); optRecv2 ?: optDefault2 })
        }
    }
}
