package io.github.kotlinmania.nativetls

/**
 * A typedef of the result-type returned by many methods.
 */
public typealias Result<T> = io.github.kotlinmania.rustlang.core.result.Result<T, Error>

/**
 * An error returned from `ClientBuilder.handshake`.
 */
public sealed class HandshakeError<S> {
    /**
     * A fatal error.
     */
    public data class Failure<S>(public var value: Error) : HandshakeError<S>()
    /**
     * A stream interrupted midway through the handshake process due to a
     * `WouldBlock` error.
     *
     * Note that this is not a fatal error and it should be safe to call
     * `handshake` at a later time once the stream is ready to perform I/O
     * again.
     */
    public data class WouldBlock<S>(public var value: MidHandshakeTlsStream<S>) : HandshakeError<S>()

    public companion object {
        public fun <S> from(e: io.github.kotlinmania.nativetls.imp.openssl.HandshakeError<S>): HandshakeError<S> =
            when (e) {
                is io.github.kotlinmania.nativetls.imp.openssl.HandshakeError.Failure<*> -> {
                    val (e1) = e
                    HandshakeError.Failure(Error(e1))
                }
                is io.github.kotlinmania.nativetls.imp.openssl.HandshakeError.WouldBlock<*> -> {
                    val (s) = e
                    HandshakeError.WouldBlock(MidHandshakeTlsStream(s))
                }
            }
    }
}

public fun <S> HandshakeError<S>.source(): Error? =
    when (this) {
        is HandshakeError.Failure<*> -> {
            val (e) = this as HandshakeError.Failure<S>
            e
        }
        is HandshakeError.WouldBlock<*> -> null
    }

public fun <S> HandshakeError<S>.fmt(fmt: StringBuilder) {
    when (this) {
        is HandshakeError.Failure<*> -> {
            val (e) = this as HandshakeError.Failure<S>
            fmt.append((e).toString())
        }
        is HandshakeError.WouldBlock<*> -> fmt.append("the handshake process was interrupted")
    }
}

/**
 * SSL/TLS protocol versions.
 */
public sealed class Protocol {
    /**
     * The SSL 3.0 protocol is insecure. Don't use it.
     *
     * # Warning
     *
     * SSL 3.0 has severe security flaws, and should not be used unless absolutely necessary. If
     * you are not sure if you need to enable this protocol, you should not.
     */
    public data object Sslv3 : Protocol()
    /**
     * The TLS 1.0 protocol is insecure. Don't use it.
     *
     * # Warning
     *
     * Deprecated in 2021 (RFC 8996)
     */
    public data object Tlsv10 : Protocol()
    /**
     * The TLS 1.1 protocol.
     *
     * # Warning
     *
     * Deprecated in 2021 (RFC 8996)
     */
    public data object Tlsv11 : Protocol()
    /**
     * The TLS 1.2 protocol.
     */
    public data object Tlsv12 : Protocol()
    /**
     * The TLS 1.3 protocol. Not supported on macOS/iOS.
     *
     * Apple platforms will fall back to TLS 1.2 when it's allowed by the minimum protocol version setting,
     * or fail due to lack of TLS 1.3 support (with error -9830).
     */
    public data object Tlsv13 : Protocol()

    private fun kmDiscriminant(): Int =
        when (this) {
        Sslv3 -> 0
        Tlsv10 -> 1
        Tlsv11 -> 2
        Tlsv12 -> 3
        Tlsv13 -> 4
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}
