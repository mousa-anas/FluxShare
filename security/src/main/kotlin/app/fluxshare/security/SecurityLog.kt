package app.fluxshare.security

/**
 * One-line diagnostics sink for the security layer.
 *
 * The Transfer Lab writes every line to its run log file, so a tester's
 * `.log.txt` shows the TLS protocol version and cipher suite that were actually
 * negotiated. Lines never contain key material, a private key or a pairing code.
 *
 * Implementations must be cheap, thread safe and must not throw: the security
 * layer calls [line] from handshake coroutines rather than a logging thread.
 */
fun interface SecurityLog {
    fun line(text: String)

    companion object {
        /** Discards every line; the default when no log is attached. */
        val NONE: SecurityLog = SecurityLog { }
    }
}
