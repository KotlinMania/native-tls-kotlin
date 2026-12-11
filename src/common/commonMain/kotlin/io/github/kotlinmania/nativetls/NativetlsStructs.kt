package io.github.kotlinmania.nativetls

import io.github.kotlinmania.rustlang.core.result.Result as RustResult

/**
 * An error returned from the TLS implementation.
 */
public open class Error(
    public var value: io.github.kotlinmania.nativetls.imp.openssl.Error,
) {
    public var field0: io.github.kotlinmania.nativetls.imp.openssl.Error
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
        public fun from(err: io.github.kotlinmania.nativetls.imp.openssl.Error): Error = Error(err)
    }
}

/**
 * A cryptographic identity.
 *
 * An identity is an X509 certificate along with its corresponding private key and chain of certificates to a trusted
 * root.
 */
public open class Identity(
    public var value: io.github.kotlinmania.nativetls.imp.openssl.Identity,
) {
    public var field0: io.github.kotlinmania.nativetls.imp.openssl.Identity
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): Identity = Identity(value)

    public companion object {
        /**
         * Parses a DER-formatted PKCS #12 archive, using the specified password to decrypt the key.
         *
         * The archive should contain a leaf certificate and its private key, as well any intermediate
         * certificates that should be sent to clients to allow them to build a chain to a trusted
         * root. The chain certificates should be in order from the leaf certificate towards the root.
         *
         * PKCS #12 archives typically have the file extension `.p12` or `.pfx`, and can be created
         * with the OpenSSL `pkcs12` tool:
         *
         * ```bash
         * openssl pkcs12 -export -out identity.pfx -inkey key.pem -in cert.pem -certfile chainCerts.pem
         * ```
         */
        public fun fromPkcs12(der: List<UByte>, password: String): Result<Identity> {
            val identity = when (val tryResult = io.github.kotlinmania.nativetls.imp.openssl.Identity.fromPkcs12(der, password)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Identity, Error>(tryResult.errValue()) }
            return RustResult.Ok<Identity, Error>(Identity(identity))
        }

        /**
         * Parses a chain of PEM encoded X509 certificates, with the leaf certificate first.
         * `key` is a PEM encoded PKCS #8 formatted private key for the leaf certificate.
         *
         * The certificate chain should contain any intermediate cerficates that should be sent to
         * clients to allow them to build a chain to a trusted root.
         *
         * A certificate chain here means a series of PEM encoded certificates concatenated together.
         */
        public fun fromPkcs8(pem: List<UByte>, key: List<UByte>): Result<Identity> {
            val identity = when (val tryResult = io.github.kotlinmania.nativetls.imp.openssl.Identity.fromPkcs8(pem, key)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Identity, Error>(tryResult.errValue()) }
            return RustResult.Ok<Identity, Error>(Identity(identity))
        }
    }
}

/**
 * An X509 certificate.
 */
public open class Certificate(
    public var value: io.github.kotlinmania.nativetls.imp.openssl.Certificate,
) {
    public var field0: io.github.kotlinmania.nativetls.imp.openssl.Certificate
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): Certificate = Certificate(value)

    /**
     * Returns the DER-encoded representation of this certificate.
     */
    public open fun toDer(): Result<List<UByte>> {
        val der = when (val tryResult = this.value.toDer()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<List<UByte>, Error>(tryResult.errValue()) }
        return RustResult.Ok<List<UByte>, Error>(der)
    }

    public companion object {
        /**
         * Parses a DER-formatted X509 certificate.
         */
        public fun fromDer(der: List<UByte>): Result<Certificate> {
            val cert = when (val tryResult = io.github.kotlinmania.nativetls.imp.openssl.Certificate.fromDer(der)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Certificate, Error>(tryResult.errValue()) }
            return RustResult.Ok<Certificate, Error>(Certificate(cert))
        }

        /**
         * Parses a PEM-formatted X509 certificate.
         */
        public fun fromPem(pem: List<UByte>): Result<Certificate> {
            val cert = when (val tryResult = io.github.kotlinmania.nativetls.imp.openssl.Certificate.fromPem(pem)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Certificate, Error>(tryResult.errValue()) }
            return RustResult.Ok<Certificate, Error>(Certificate(cert))
        }

        /**
         * Parses some PEM-formatted X509 certificates.
         */
        public fun stackFromPem(buf: List<UByte>): Result<List<Certificate>> {
            val certs = when (val tryResult = io.github.kotlinmania.nativetls.imp.openssl.Certificate.stackFromPem(buf)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<List<Certificate>, Error>(tryResult.errValue()) }
            return RustResult.Ok<List<Certificate>, Error>(certs.map({ Certificate(it) }).toMutableList())
        }
    }
}

/**
 * A TLS stream which has been interrupted midway through the handshake process.
 */
public open class MidHandshakeTlsStream<S>(
    public var value: io.github.kotlinmania.nativetls.imp.openssl.MidHandshakeTlsStream<S>,
) {
    public var field0: io.github.kotlinmania.nativetls.imp.openssl.MidHandshakeTlsStream<S>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(fmt: StringBuilder) {
        fmt.append((this.value).toString())
    }

    /**
     * Returns a shared reference to the inner stream.
     */
    public open fun getRef(): S = this.value.getRef()

    /**
     * Returns a mutable reference to the inner stream.
     */
    public open fun getMut(): S = this.value.getMut()

    /**
     * Restarts the handshake process.
     *
     * If the handshake completes successfully then the negotiated stream is
     * returned. If there is a problem, however, then an error is returned.
     * Note that the error may not be fatal. For example if the underlying
     * stream is an asynchronous one then `HandshakeError.WouldBlock` may
     * just mean to wait for more I/O to happen later.
     */
    public open fun handshake(): io.github.kotlinmania.rustlang.core.result.Result<TlsStream<S>, HandshakeError<S>> =
        run {
            val matchVal = this.value.handshake()
            when (matchVal) { is RustResult.Ok<*, *> -> {
                val s = matchVal.okValue()
                RustResult.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
            }; is RustResult.Err<*, *> -> {
                val e = matchVal.errValue()
                RustResult.Err<TlsStream<S>, HandshakeError<S>>(e.into())
            } }
        }

    public companion object
}

/**
 * A builder for `TlsConnector`s.
 *
 * You can get one from [`TlsConnector.builder`](TlsConnector.builder)
 */
public open class TlsConnectorBuilder(
    public var identity: Identity?,
    public var minProtocol: Protocol?,
    public var maxProtocol: Protocol?,
    public var rootCertificates: MutableList<Certificate>,
    public var acceptInvalidCerts: Boolean,
    public var acceptInvalidHostnames: Boolean,
    public var useSni: Boolean,
    public var disableBuiltInRoots: Boolean,
    public var alpn: List<String>,
) {
    /**
     * Sets the identity to be used for client certificate authentication.
     */
    public open fun identity(identity: Identity): TlsConnectorBuilder {
        this.identity = identity
        return this
    }

    /**
     * Sets the minimum supported protocol version.
     *
     * A value of `None` enables support for the oldest protocols supported by the implementation.
     *
     * Defaults to `Some(Protocol.Tlsv12)`.
     */
    public open fun minProtocolVersion(protocol: Protocol?): TlsConnectorBuilder {
        this.minProtocol = protocol
        return this
    }

    /**
     * Sets the maximum supported protocol version.
     *
     * A value of `None` enables support for the newest protocols supported by the implementation.
     *
     * Defaults to `None`.
     */
    public open fun maxProtocolVersion(protocol: Protocol?): TlsConnectorBuilder {
        this.maxProtocol = protocol
        return this
    }

    /**
     * Adds a certificate to the set of roots that the connector will trust.
     *
     * The connector will use the system's trust root by default. This method can be used to add
     * to that set when communicating with servers not trusted by the system.
     *
     * Defaults to an empty set.
     */
    public open fun addRootCertificate(cert: Certificate): TlsConnectorBuilder {
        this.rootCertificates.add(cert)
        return this
    }

    /**
     * Controls the use of built-in system certificates during certificate validation.
     *
     * Defaults to `false` -- built-in system certs will be used.
     */
    public open fun disableBuiltInRoots(disable: Boolean): TlsConnectorBuilder {
        this.disableBuiltInRoots = disable
        return this
    }

    /**
     * Request specific protocols through ALPN (Application-Layer Protocol Negotiation).
     *
     * Defaults to no protocols.
     */
    public open fun requestAlpns(protocols: List<String>): TlsConnectorBuilder {
        this.alpn = protocols.iter().copied().map(Box::from).toMutableList()
        return this
    }

    /**
     * Controls the use of certificate validation.
     *
     * Defaults to `false`.
     *
     * # Warning
     *
     * You should think very carefully before using this method. If invalid certificates are trusted, *any*
     * certificate for *any* site will be trusted for use. This includes expired certificates. This introduces
     * significant vulnerabilities, and should only be used as a last resort.
     */
    public open fun dangerAcceptInvalidCerts(acceptInvalidCerts: Boolean): TlsConnectorBuilder {
        this.acceptInvalidCerts = acceptInvalidCerts
        return this
    }

    /**
     * Controls the use of Server Name Indication (SNI).
     *
     * Defaults to `true`.
     */
    public open fun useSni(useSni: Boolean): TlsConnectorBuilder {
        this.useSni = useSni
        return this
    }

    /**
     * Controls the use of hostname verification.
     *
     * Defaults to `false`.
     *
     * # Warning
     *
     * You should think very carefully before using this method. If invalid hostnames are trusted, *any* valid
     * certificate for *any* site will be trusted for use. This introduces significant vulnerabilities, and should
     * only be used as a last resort.
     */
    public open fun dangerAcceptInvalidHostnames(acceptInvalidHostnames: Boolean): TlsConnectorBuilder {
        this.acceptInvalidHostnames = acceptInvalidHostnames
        return this
    }

    /**
     * Creates a new `TlsConnector`.
     */
    public open fun build(): Result<TlsConnector> {
        val connector = when (val tryResult = io.github.kotlinmania.nativetls.imp.openssl.TlsConnector.new(this)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<TlsConnector, Error>(tryResult.errValue()) }
        return RustResult.Ok<TlsConnector, Error>(TlsConnector(connector))
    }

    public companion object
}

/**
 * A builder for client-side TLS connections.
 *
 * # Examples
 *
 * ```kotlin
 * import std.net.TcpStream
 *
 * val connector = TlsConnector.new().unwrap()
 * val stream = TcpStream.connect("google.com:443").unwrap()
 * var stream1 = connector.connect("google.com", stream).unwrap()
 * stream1.writeAll("GET / HTTP/1.0\r\n\r\n".encodeToByteArray()).unwrap()
 * var res = mutableListOf()
 * stream1.readToEnd(res).unwrap()
 * println("${String.fromUtf8Lossy(res)}")
 * ```
 */
public open class TlsConnector(
    public var value: io.github.kotlinmania.nativetls.imp.openssl.TlsConnector,
) {
    public var field0: io.github.kotlinmania.nativetls.imp.openssl.TlsConnector
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): TlsConnector = TlsConnector(value)

    /**
     * Initiates a TLS handshake.
     *
     * The provided domain will be used for both SNI and certificate hostname
     * validation.
     *
     * If the socket is nonblocking and a `WouldBlock` error is returned during
     * the handshake, a `HandshakeError.WouldBlock` error will be returned
     * which can be used to restart the handshake when the socket is ready
     * again.
     *
     * The domain is ignored if both SNI and hostname verification are
     * disabled.
     */
    public open fun <S> connect(domain: String, stream: S): io.github.kotlinmania.rustlang.core.result.Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> {
        val s = when (val tryResult = this.value.connect(domain, stream)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<TlsStream<S>, HandshakeError<S>>(tryResult.errValue()) }
        return RustResult.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
    }

    public companion object {
        /**
         * Returns a new connector with default settings.
         */
        public fun new(): Result<TlsConnector> = TlsConnector.builder().build()

        /**
         * Returns a new builder for a `TlsConnector`.
         */
        public fun builder(): TlsConnectorBuilder = TlsConnectorBuilder(identity = null, minProtocol = Protocol.Tlsv12, maxProtocol = null, rootCertificates = mutableListOf(), useSni = true, acceptInvalidCerts = false, acceptInvalidHostnames = false, disableBuiltInRoots = false, alpn = mutableListOf())
    }
}

/**
 * A builder for `TlsAcceptor`s.
 *
 * You can get one from [`TlsAcceptor.builder`](TlsAcceptor.builder)
 */
public open class TlsAcceptorBuilder(
    public var identity: Identity,
    public var minProtocol: Protocol?,
    public var maxProtocol: Protocol?,
    public var acceptAlpn: List<String>,
) {
    /**
     * Sets the minimum supported protocol version.
     *
     * A value of `None` enables support for the oldest protocols supported by the implementation.
     *
     * Defaults to `Some(Protocol.Tlsv12)`.
     */
    public open fun minProtocolVersion(protocol: Protocol?): TlsAcceptorBuilder {
        this.minProtocol = protocol
        return this
    }

    /**
     * Sets the maximum supported protocol version.
     *
     * A value of `None` enables support for the newest protocols supported by the implementation.
     *
     * Defaults to `None`.
     */
    public open fun maxProtocolVersion(protocol: Protocol?): TlsAcceptorBuilder {
        this.maxProtocol = protocol
        return this
    }

    /**
     * Accept specific protocols through ALPN (Application-Layer Protocol Negotiation).
     *
     * Defaults to empty.
     */
    public open fun acceptAlpn(protocols: List<AsRef<String>>): TlsAcceptorBuilder {
        this.acceptAlpn = protocols.map({ s -> Box.from(s.asRef()) }).toMutableList()
        return this
    }

    /**
     * Creates a new `TlsAcceptor`.
     */
    public open fun build(): Result<TlsAcceptor> {
        val acceptor = when (val tryResult = io.github.kotlinmania.nativetls.imp.openssl.TlsAcceptor.new(this)) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<TlsAcceptor, Error>(tryResult.errValue()) }
        return RustResult.Ok<TlsAcceptor, Error>(TlsAcceptor(acceptor))
    }

    public companion object
}

/**
 * A builder for server-side TLS connections.
 *
 * # Examples
 *
 * ```kotlin
 * import std.fs.File
 * import std.net.TcpListener
 * import std.net.TcpStream
 * import std.thread
 *
 * fun handleClient(stream: TlsStream<TcpStream>) {
 *     // ...
 * }
 * var file = File.open("identity.pfx").unwrap()
 * var identity = mutableListOf()
 * file.readToEnd(identity).unwrap()
 * val identity1 = Identity.fromPkcs12(identity, "hunter2").unwrap()
 * val listener = TcpListener.bind("0.0.0.0:8443").unwrap()
 * val acceptor = TlsAcceptor.new(identity1).unwrap()
 * val acceptor1 = acceptor
 * for (stream in listener.incoming()) {
 *     if (stream.isSuccess) {
 *         val stream1 = stream.getOrThrow()
 *         val acceptor2 = acceptor1.clone()
 *         thread.spawn({
 *             val stream2 = acceptor2.accept(stream1).unwrap()
 *             handleClient(stream2)
 *         })
 *     } else {
 *         val e = stream.exceptionOrNull()!!
 *     }
 * }
 * ```
 */
public open class TlsAcceptor(
    public var value: io.github.kotlinmania.nativetls.imp.openssl.TlsAcceptor,
) {
    public var field0: io.github.kotlinmania.nativetls.imp.openssl.TlsAcceptor
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): TlsAcceptor = TlsAcceptor(value)

    /**
     * Initiates a TLS handshake.
     *
     * If the socket is nonblocking and a `WouldBlock` error is returned during
     * the handshake, a `HandshakeError.WouldBlock` error will be returned
     * which can be used to restart the handshake when the socket is ready
     * again.
     */
    public open fun <S> accept(stream: S): io.github.kotlinmania.rustlang.core.result.Result<TlsStream<S>, HandshakeError<S>> where S : Read<S>, S : Write<S> =
        run {
            val matchVal = this.value.accept(stream)
            when (matchVal) { is RustResult.Ok<*, *> -> {
                val s = matchVal.okValue()
                RustResult.Ok<TlsStream<S>, HandshakeError<S>>(TlsStream(s))
            }; is RustResult.Err<*, *> -> {
                val e = matchVal.errValue()
                RustResult.Err<TlsStream<S>, HandshakeError<S>>(e.into())
            } }
        }

    public companion object {
        /**
         * Creates a acceptor with default settings.
         *
         * The identity acts as the server's private key/certificate chain.
         */
        public fun new(identity: Identity): Result<TlsAcceptor> = TlsAcceptor.builder(identity).build()

        /**
         * Returns a new builder for a `TlsAcceptor`.
         *
         * The identity acts as the server's private key/certificate chain.
         */
        public fun builder(identity: Identity): TlsAcceptorBuilder = TlsAcceptorBuilder(identity = identity, minProtocol = Protocol.Tlsv12, maxProtocol = null, acceptAlpn = mutableListOf())
    }
}

/**
 * A stream managing a TLS session.
 */
public open class TlsStream<S>(
    public var value: io.github.kotlinmania.nativetls.imp.openssl.TlsStream<S>,
) {
    public var field0: io.github.kotlinmania.nativetls.imp.openssl.TlsStream<S>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(fmt: StringBuilder) {
        fmt.append((this.value).toString())
    }

    /**
     * Returns a shared reference to the inner stream.
     */
    public open fun getRef(): S = this.value.getRef()

    /**
     * Returns a mutable reference to the inner stream.
     */
    public open fun getMut(): S = this.value.getMut()

    /**
     * Returns the number of bytes that can be read without resulting in any
     * network calls.
     */
    public open fun bufferedReadSize(): Result<Int> {
        return RustResult.Ok<Int, Error>(when (val tryResult = this.value.bufferedReadSize()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Int, Error>(tryResult.errValue()) })
    }

    /**
     * Returns the peer's leaf certificate, if available.
     */
    public open fun peerCertificate(): Result<Certificate?> {
        return RustResult.Ok<Certificate?, Error>(when (val tryResult = this.value.peerCertificate()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Certificate?, Error>(tryResult.errValue()) }.map({ Certificate(it) }))
    }

    /**
     * Returns the tls-server-end-point channel binding data as defined in [RFC 5929].
     *
     * [RFC 5929]: https://tools.ietf.org/html/rfc5929
     */
    public open fun tlsServerEndPoint(): Result<List<UByte>?> {
        return RustResult.Ok<List<UByte>?, Error>(when (val tryResult = this.value.tlsServerEndPoint()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<List<UByte>?, Error>(tryResult.errValue()) })
    }

    /**
     * Returns the negotiated ALPN protocol.
     */
    public open fun negotiatedAlpn(): Result<List<UByte>?> {
        return RustResult.Ok<List<UByte>?, Error>(when (val tryResult = this.value.negotiatedAlpn()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<List<UByte>?, Error>(tryResult.errValue()) })
    }

    /**
     * Shuts down the TLS session.
     */
    public open fun shutdown(): io.github.kotlinmania.rustlang.core.result.Result<Unit> {
        when (val tryResult = this.value.shutdown()) { is RustResult.Ok<*, *> -> tryResult.okValue(); is RustResult.Err<*, *> -> return RustResult.Err<Unit, Error>(tryResult.errValue()) }
        return RustResult.Ok<Unit, Error>(Unit)
    }

    public companion object
}

public fun <S> TlsStream<S>.read(buf: MutableList<UByte>): io.github.kotlinmania.rustlang.core.result.Result<Int> where S : Read<S>, S : Write<S> = this.value.read(buf)

public fun <S> TlsStream<S>.write(buf: List<UByte>): io.github.kotlinmania.rustlang.core.result.Result<Int> where S : Read<S>, S : Write<S> = this.value.write(buf)

public fun <S> TlsStream<S>.flush(): io.github.kotlinmania.rustlang.core.result.Result<Unit> where S : Read<S>, S : Write<S> = this.value.flush()
