package io.github.kotlinmania.nativetls

public fun checkKinds() {
    fun <T> isSync() {}
    fun <T> isSend() {}
    isSync<Error>()
    isSend<Error>()
    isSync<TlsConnectorBuilder>()
    isSend<TlsConnectorBuilder>()
    isSync<TlsConnector>()
    isSend<TlsConnector>()
    isSync<TlsAcceptorBuilder>()
    isSend<TlsAcceptorBuilder>()
    isSync<TlsAcceptor>()
    isSend<TlsAcceptor>()
    isSync<TlsStream<TcpStream>>()
    isSend<TlsStream<TcpStream>>()
    isSync<MidHandshakeTlsStream<TcpStream>>()
    isSend<MidHandshakeTlsStream<TcpStream>>()
}
