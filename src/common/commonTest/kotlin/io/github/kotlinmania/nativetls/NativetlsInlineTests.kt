package io.github.kotlinmania.nativetls

// An abstraction over platform-specific TLS implementations.
//
// Many applications require TLS/SSL communication in one form or another as
// part of their implementation, but finding a library for this isn't always
// trivial! The purpose of this crate is to provide a seamless integration
// experience on all platforms with a cross-platform API that deals with all
// the underlying details for you.
//
// # How is this implemented?
//
// This crate uses SChannel on Windows (via the `schannel` crate), Secure
// Transport on OSX (via the `security - framework` crate), and OpenSSL (via the
// `openssl` crate) on all other platforms. Future features may also enable
// other TLS frameworks as well, but these initial libraries are likely to
// remain as the defaults.
//
// Note that this crate also strives to be secure-by-default. For example when
// using OpenSSL it will configure validation callbacks to ensure that
// hostnames match certificates, use strong ciphers, etc. This implies that
// this crate is *not* just a thin abstraction around the underlying libraries,
// but also an implementation that strives to strike reasonable defaults.
//
// # Supported features
//
// This crate supports the following features out of the box:
//
// * TLS/SSL client communication
// * TLS/SSL server communication
// * PKCS#12 encoded identities
// * X.509/PKCS#8 encoded identities
// * Secure-by-default for client and server
//     * Includes hostname verification for clients
// * Supports asynchronous I/O for both the server and the client
//
// # Cargo Features
//
// * `vendored` - If enabled, the crate will compile and statically link to a vendored copy of OpenSSL. This feature
//   has no effect on Windows and macOS, where OpenSSL is not used.
// * `alpn` - enables `requestAlpns()` for negotiating HTTP/2, etc.
// * `alpn - accept` - enables ALPN for `TlsAcceptor`.
//
// # Examples
//
// To connect as a client to a remote server:
//
// ```kotlin
// import std.net.TcpStream
//
// val connector = TlsConnector.new().unwrap()
// val stream = TcpStream.connect("google.com:443").unwrap()
// var stream1 = connector.connect("google.com", stream).unwrap()
// stream1.writeAll("GET / HTTP/1.0\r\n\r\n".encodeToByteArray()).unwrap()
// var res = mutableListOf()
// stream1.readToEnd(res).unwrap()
// println("${String.fromUtf8Lossy(res)}")
// ```
//
// To accept connections as a server from remote clients:
//
// ```kotlin
// import std.fs.File
// import std.net.TcpListener
// import std.net.TcpStream
// import std.thread
//
// fun handleClient(stream: TlsStream<TcpStream>) {
//     // ...
// }
// var file = File.open("identity.pfx").unwrap()
// var identity = mutableListOf()
// file.readToEnd(identity).unwrap()
// val identity1 = Identity.fromPkcs12(identity, "hunter2").unwrap()
// val listener = TcpListener.bind("0.0.0.0:8443").unwrap()
// val acceptor = TlsAcceptor.new(identity1).unwrap()
// val acceptor1 = acceptor
// for (stream in listener.incoming()) {
//     if (stream.isSuccess) {
//         val stream1 = stream.getOrThrow()
//         val acceptor2 = acceptor1.clone()
//         thread.spawn({
//             val stream2 = acceptor2.accept(stream1).unwrap()
//             handleClient(stream2)
//         })
//     } else {
//         val e = stream.exceptionOrNull()!!
//     }
// }
// ```

