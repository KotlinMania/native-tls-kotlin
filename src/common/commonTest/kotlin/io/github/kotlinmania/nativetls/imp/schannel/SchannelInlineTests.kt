// port-lint: tests imp/schannel.rs
package io.github.kotlinmania.nativetls.imp.schannel

public class SchannelPemInlineTests {
    @kotlin.test.Test
    public fun testSplit() {
        // Split three certs, CRLF line terminators.
        check(PemBlock.new("-----BEGIN FIRST-----\r\n-----END FIRST-----\r\n-----BEGIN SECOND-----\r\n-----END SECOND\r\n-----BEGIN THIRD-----\r\n-----END THIRD\r\n".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN FIRST-----\r\n-----END FIRST-----\r\n".encodeToByteArray() as Any?) as List<UByte>), "-----BEGIN SECOND-----\r\n-----END SECOND\r\n".encodeToByteArray(), "-----BEGIN THIRD-----\r\n-----END THIRD\r\n".encodeToByteArray()))
        // Split three certs, CRLF line terminators except at EOF.
        check(PemBlock.new("-----BEGIN FIRST-----\r\n-----END FIRST-----\r\n-----BEGIN SECOND-----\r\n-----END SECOND-----\r\n-----BEGIN THIRD-----\r\n-----END THIRD-----".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN FIRST-----\r\n-----END FIRST-----\r\n".encodeToByteArray() as Any?) as List<UByte>), "-----BEGIN SECOND-----\r\n-----END SECOND-----\r\n".encodeToByteArray(), "-----BEGIN THIRD-----\r\n-----END THIRD-----".encodeToByteArray()))
        // Split two certs, LF line terminators.
        check(PemBlock.new("-----BEGIN FIRST-----\n-----END FIRST-----\n-----BEGIN SECOND-----\n-----END SECOND\n".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN FIRST-----\n-----END FIRST-----\n".encodeToByteArray() as Any?) as List<UByte>), "-----BEGIN SECOND-----\n-----END SECOND\n".encodeToByteArray()))
        // Split two certs, CR line terminators.
        check(PemBlock.new("-----BEGIN FIRST-----\r-----END FIRST-----\r-----BEGIN SECOND-----\r-----END SECOND\r".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN FIRST-----\r-----END FIRST-----\r".encodeToByteArray() as Any?) as List<UByte>), "-----BEGIN SECOND-----\r-----END SECOND\r".encodeToByteArray()))
        // Split two certs, LF line terminators except at EOF.
        check(PemBlock.new("-----BEGIN FIRST-----\n-----END FIRST-----\n-----BEGIN SECOND-----\n-----END SECOND".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN FIRST-----\n-----END FIRST-----\n".encodeToByteArray() as Any?) as List<UByte>), "-----BEGIN SECOND-----\n-----END SECOND".encodeToByteArray()))
        // Split a single cert, LF line terminators.
        check(PemBlock.new("-----BEGIN FIRST-----\n-----END FIRST-----\n".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN FIRST-----\n-----END FIRST-----\n".encodeToByteArray() as Any?) as List<UByte>)))
        // Split a single cert, LF line terminators except at EOF.
        check(PemBlock.new("-----BEGIN FIRST-----\n-----END FIRST-----".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN FIRST-----\n-----END FIRST-----".encodeToByteArray() as Any?) as List<UByte>)))
        // (Don't) split garbage.
        check(PemBlock.new("junk".encodeToByteArray()).toMutableList() == mutableListOf())
        check(PemBlock.new("junk-----BEGIN garbage".encodeToByteArray()).toMutableList() == mutableListOf((("-----BEGIN garbage".encodeToByteArray() as Any?) as List<UByte>)))
    }
}
