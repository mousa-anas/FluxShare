package app.fluxshare.security

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.transport.TransportSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedTrustManager

/**
 * TLS with pinned self-signed identities, and a commit-reveal pairing exchange.
 *
 * ### What this protects against
 *
 * A passive or active attacker on the local network who can read, modify,
 * replay or inject traffic, and who can run a rogue FluxShare device. TLS
 * provides confidentiality and integrity; mutual certificate authentication
 * proves that the peer holds the private key for the certificate it presents;
 * pinning by certificate fingerprint prevents impersonation of a paired device;
 * the pairing code (or a pairing link) authenticates the certificates out of
 * band, which is what stops a man in the middle during the very first session.
 *
 * ### Pairing exchange
 *
 * Every session runs this exchange over the TLS channel, after the handshake
 * and the certificate checks, and before any [SecureSession] is returned:
 *
 * ```
 * M1 client -> server  "FXP1" | state(1) | SHA-256(clientNonce)   (37 bytes)
 * M2 server -> client  "FXP1" | state(1) | serverNonce            (37 bytes)
 * M3 client -> server  clientNonce                                 (32 bytes)
 * M4 both directions   decision(1)  0x01 accept, 0x00 decline
 * ```
 *
 * M3 lets the server check the commitment before it shows a code, so the
 * connecting side must pick its nonce before it sees the server's. Both nonces
 * feed [PairingCode], so an attacker who knows the public fingerprints cannot
 * precompute codes that two victims would agree on. M4 is symmetric: both
 * devices confirm the same code, including one that already trusts the peer, so
 * a one-way trust relationship cannot be exploited from the trusting side.
 *
 * ### What it does not protect against
 *
 * Compromised devices (malware, a rooted phone, a stolen unlocked device),
 * traffic analysis and other side channels, anonymity, and denial of service.
 * A user who confirms a pairing prompt for an attacker's device has authorized
 * that device; the code comparison is the only check that catches it.
 *
 * ### Trust is decided after the handshake
 *
 * The TLS trust manager accepts every certificate, because there is no CA.
 * Instead the peer certificate is authenticated here, after the handshake and
 * before any application data is read or written: a pinned fingerprint is
 * accepted, an unknown device goes through the pairing exchange, and a known
 * device presenting a different certificate is a hard failure before a single
 * byte of the exchange is sent.
 *
 * @param identity this device's identity, created by an [IdentityStore].
 * @param trustStore pinned peers.
 * @param confirmPairing asks the user to compare [PairingCode] with the peer and
 * report [PairingReason]; no UI type crosses this boundary. The prompt is
 * bounded by [pairingTimeoutMillis]. Prompts for [PairingReason.NEW_DEVICE] are
 * rate limited and only one may be pending at a time.
 * @param handshakeTimeoutMillis upper bound for the TLS handshake and for
 * exchange messages M1..M3; on expiry the underlying session is closed.
 * @param pairingTimeoutMillis upper bound for one [confirmPairing] prompt and
 * for waiting on the peer's M4 decision; on expiry the prompt is cancelled and
 * the session fails closed.
 * @param protocols TLS protocol versions to offer, intersected with what the
 * engine supports. Tests use it to pin TLS 1.2 or TLS 1.3.
 * @param nonceSource source of the 32-byte pairing nonces. Injectable so tests
 * can make the SAS deterministic; production uses [SecureRandom].
 * @param log diagnostics sink for the handshake start and finish lines, which
 * carry the negotiated TLS protocol version and cipher suite. Defaults to
 * [SecurityLog.NONE]; a logging failure never affects the handshake.
 */
class DefaultSessionSecurity(
    private val identity: DeviceIdentity,
    private val trustStore: PeerTrustStore,
    private val confirmPairing: suspend (DeviceId, PairingCode, PairingReason) -> Boolean,
    private val handshakeTimeoutMillis: Long = DEFAULT_HANDSHAKE_TIMEOUT_MILLIS,
    private val promptLimiter: PairingPromptLimiter = PairingPromptLimiter(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val sslContext: SSLContext = createSslContext(identity),
    private val pairingTimeoutMillis: Long = DEFAULT_PAIRING_TIMEOUT_MILLIS,
    internal val protocols: List<String> = TlsPolicy.PROTOCOLS,
    internal val nonceSource: () -> ByteArray = { randomNonce() },
    private val log: SecurityLog = SecurityLog.NONE,
) : SessionSecurity {

    init {
        require(handshakeTimeoutMillis > 0) {
            "handshakeTimeoutMillis must be positive, was $handshakeTimeoutMillis"
        }
        require(pairingTimeoutMillis > 0) {
            "pairingTimeoutMillis must be positive, was $pairingTimeoutMillis"
        }
    }

    /**
     * One unknown peer may be prompted at a time. A second one is refused
     * without waiting and without consuming a prompt-rate-limit slot, so a
     * flood of connections cannot queue prompts or starve the real one.
     */
    private val promptPending = AtomicBoolean(false)

    override suspend fun secure(
        session: TransportSession,
        remoteDeviceId: DeviceId,
    ): FluxShareResult<SecureSession> =
        establish(session, clientMode = true, expectedRemoteDeviceId = remoteDeviceId)

    override suspend fun acceptSecure(session: TransportSession): FluxShareResult<SecureSession> =
        establish(session, clientMode = false, expectedRemoteDeviceId = null)

    private suspend fun establish(
        session: TransportSession,
        clientMode: Boolean,
        expectedRemoteDeviceId: DeviceId?,
    ): FluxShareResult<SecureSession> {
        return try {
            val engine = sslContext.createSSLEngine()
            if (!configure(engine, clientMode)) {
                // No protocol or suite survived the intersection: never fall
                // back to the engine defaults, which would be weaker.
                emitLog("TLS handshake skipped: no allowed protocol or cipher suite is supported by this device.")
                closeQuietly(session)
                return FluxShareResult.Failure(FluxShareError.SecurityFailure)
            }
            val parameters = engine.sslParameters
            emitLog(
                "TLS handshake start (${if (clientMode) "client" else "server"}): " +
                    "protocols=${parameters.protocols.joinToString(",")} " +
                    "cipherSuites=${parameters.cipherSuites.size} offered",
            )
            val channel = TlsChannel(session, engine, ioDispatcher)

            val certificate = handshakeWithTimeout(session, channel)
            emitLog(
                "TLS handshake done: protocol=${channel.protocol} " +
                    "cipherSuite=${channel.cipherSuite} peerCertificate=${certificate.sigAlgName}",
            )
            val peer = authenticate(certificate, expectedRemoteDeviceId)
            confirmPeer(session, channel, clientMode, peer)

            FluxShareResult.Success(
                TlsSecureSession(channel, session.endpoint, peer.deviceId),
            )
        } catch (e: CancellationException) {
            // A plain close() would rethrow immediately in an already-cancelled
            // coroutine (its own withContext sees the cancellation), leaving the
            // socket open. Closing must therefore escape cancellation, or the
            // peer never learns that this side is gone.
            withContext(NonCancellable) {
                runCatching { session.close() }
            }
            throw e
        } catch (e: FluxShareError) {
            if (e is FluxShareError.PeerIdentityChanged) {
                emitLog(
                    "Peer identity changed for ${e.deviceId.value}: the pin was kept and the session was refused.",
                )
            }
            emitLog("TLS session failed: ${e.message}")
            closeQuietly(session)
            FluxShareResult.Failure(e)
        } catch (e: Exception) {
            emitLog("TLS session failed: ${e.javaClass.simpleName}")
            closeQuietly(session)
            FluxShareResult.Failure(FluxShareError.SecurityFailure)
        }
    }

    /** Writes one diagnostics line; never lets a logging failure escape. */
    private fun emitLog(text: String) {
        runCatching { log.line(text) }
    }

    /** Closes [session] even when the calling coroutine is already cancelled. */
    private suspend fun closeQuietly(session: TransportSession) {
        withContext(NonCancellable) {
            runCatching { session.close() }
        }
    }

    /**
     * Decides whether the authenticated certificate belongs to the expected peer.
     *
     * Runs before any pairing message is sent, and closes the session on every
     * failure path.
     */
    private suspend fun authenticate(
        certificate: X509Certificate,
        expectedRemoteDeviceId: DeviceId?,
    ): AuthenticatedPeer {
        val remoteDeviceId = deviceIdFromCertificate(certificate)
            ?: throw FluxShareError.SecurityFailure
        if (expectedRemoteDeviceId != null && expectedRemoteDeviceId != remoteDeviceId) {
            throw FluxShareError.SecurityFailure
        }

        val fingerprint = CertificateFingerprint.of(certificate)
        val pinned = trustStore.fingerprintFor(remoteDeviceId)
        when {
            pinned == fingerprint -> return AuthenticatedPeer(remoteDeviceId, fingerprint, known = true)

            // A known device with a new certificate: never a prompt, never a
            // silent re-pin. The typed error names the device and nothing else.
            pinned != null -> throw FluxShareError.PeerIdentityChanged(remoteDeviceId)

            else -> return AuthenticatedPeer(remoteDeviceId, fingerprint, known = false)
        }
    }

    /**
     * Runs the commit-reveal exchange and, when either side is unknown, the
     * symmetric pairing confirmation. Pins the peer only when both sides agreed.
     */
    private suspend fun confirmPeer(
        session: TransportSession,
        channel: TlsChannel,
        clientMode: Boolean,
        peer: AuthenticatedPeer,
    ) {
        val localState = if (peer.known) STATE_KNOWN else STATE_UNKNOWN
        val exchange = if (clientMode) {
            clientExchange(session, channel, localState)
        } else {
            serverExchange(session, channel, localState)
        }

        val pairingNeeded =
            exchange.clientState == STATE_UNKNOWN || exchange.serverState == STATE_UNKNOWN
        if (!pairingNeeded) return

        val clientFingerprint = if (clientMode) identity.fingerprint else peer.fingerprint
        val serverFingerprint = if (clientMode) peer.fingerprint else identity.fingerprint
        val code = PairingCode.derive(
            clientFingerprint,
            serverFingerprint,
            exchange.clientNonce,
            exchange.serverNonce,
        )
        val reason =
            if (localState == STATE_UNKNOWN) PairingReason.NEW_DEVICE else PairingReason.KNOWN_DEVICE_REPAIR

        val accepted = promptPeer(peer.deviceId, code, reason)
        val bothAccepted = exchangeDecisions(session, channel, accepted)
        if (!bothAccepted) throw FluxShareError.SecurityFailure

        // The unknown side pins; a side that already knew the peer keeps its pin
        // (it was compared against the certificate before the exchange started).
        if (!peer.known) trustStore.trust(peer.deviceId, peer.fingerprint)
    }

    /** M1, M2 and M3, as the connecting side. */
    private suspend fun clientExchange(
        session: TransportSession,
        channel: TlsChannel,
        localState: Byte,
    ): Exchange = bounded(session, handshakeTimeoutMillis) {
        val clientNonce = nextNonce()
        writeAll(channel, message(localState, sha256(clientNonce)))
        val reply = readExactly(channel, HEADER_BYTES + PairingCode.NONCE_BYTES)
        requireMagic(reply)
        val serverState = requireState(reply[MAGIC.size])
        val serverNonce = reply.copyOfRange(HEADER_BYTES, HEADER_BYTES + PairingCode.NONCE_BYTES)
        writeAll(channel, clientNonce)
        Exchange(localState, serverState, clientNonce, serverNonce)
    }

    /** M1, M2 and M3, as the accepting side. */
    private suspend fun serverExchange(
        session: TransportSession,
        channel: TlsChannel,
        localState: Byte,
    ): Exchange = bounded(session, handshakeTimeoutMillis) {
        val first = readExactly(channel, HEADER_BYTES + PairingCode.NONCE_BYTES)
        requireMagic(first)
        val clientState = requireState(first[MAGIC.size])
        val commitment = first.copyOfRange(HEADER_BYTES, HEADER_BYTES + PairingCode.NONCE_BYTES)
        val serverNonce = nextNonce()
        writeAll(channel, message(localState, serverNonce))
        val reveal = readExactly(channel, PairingCode.NONCE_BYTES)
        if (!MessageDigest.isEqual(sha256(reveal), commitment)) {
            throw FluxShareError.SecurityFailure
        }
        Exchange(clientState, localState, reveal, serverNonce)
    }

    /** Local prompt followed by M4 in both directions. @return true when both accepted. */
    private suspend fun exchangeDecisions(
        session: TransportSession,
        channel: TlsChannel,
        accepted: Boolean,
    ): Boolean = bounded(session, pairingTimeoutMillis) {
        writeAll(channel, byteArrayOf(if (accepted) DECISION_ACCEPT else DECISION_DECLINE))
        val peerDecision = readExactly(channel, DECISION_BYTES)[0]
        if (peerDecision != DECISION_ACCEPT && peerDecision != DECISION_DECLINE) {
            throw FluxShareError.SecurityFailure
        }
        accepted && peerDecision == DECISION_ACCEPT
    }

    /**
     * Asks the user, bounded by [pairingTimeoutMillis].
     *
     * A prompt for a new device takes the single pending slot and a rate-limit
     * token; a repair prompt for a peer this device already trusts does not,
     * because it is part of a session the user initiated against a known peer.
     */
    private suspend fun promptPeer(
        deviceId: DeviceId,
        code: PairingCode,
        reason: PairingReason,
    ): Boolean {
        if (reason != PairingReason.NEW_DEVICE) return ask(deviceId, code, reason)
        if (!promptPending.compareAndSet(false, true)) throw FluxShareError.SecurityFailure
        try {
            if (!promptLimiter.tryAcquire()) throw FluxShareError.SecurityFailure
            return ask(deviceId, code, reason)
        } finally {
            promptPending.set(false)
        }
    }

    private suspend fun ask(
        deviceId: DeviceId,
        code: PairingCode,
        reason: PairingReason,
    ): Boolean =
        withTimeoutOrNull(pairingTimeoutMillis) { confirmPairing(deviceId, code, reason) }
            ?: throw FluxShareError.SecurityFailure

    /**
     * Runs [block] with a watchdog that closes [session] after [millis] and maps
     * the resulting transport failure to [FluxShareError.SecurityFailure].
     *
     * Closing the session is the only reliable way to end a blocking transport
     * read, which ignores coroutine cancellation.
     */
    private suspend fun <T> bounded(
        session: TransportSession,
        millis: Long,
        block: suspend () -> T,
    ): T = coroutineScope {
        val expired = AtomicBoolean(false)
        val watchdog = launch {
            delay(millis)
            expired.set(true)
            runCatching { session.close() }
        }
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (expired.get()) throw FluxShareError.SecurityFailure
            throw e
        } finally {
            watchdog.cancel()
        }
    }

    private fun nextNonce(): ByteArray {
        val nonce = nonceSource()
        if (nonce.size != PairingCode.NONCE_BYTES) {
            throw FluxShareError.SecurityFailure
        }
        return nonce
    }

    private suspend fun readExactly(channel: TlsChannel, size: Int): ByteArray {
        val buffer = ByteArray(size)
        var read = 0
        while (read < size) {
            val count = channel.read(buffer, read, size - read)
            if (count < 0) throw FluxShareError.PeerUnavailable
            if (count == 0) continue
            read += count
        }
        return buffer
    }

    private suspend fun writeAll(channel: TlsChannel, bytes: ByteArray) {
        channel.write(bytes, 0, bytes.size)
    }

    private fun message(state: Byte, payload: ByteArray): ByteArray {
        val message = ByteArray(HEADER_BYTES + payload.size)
        MAGIC.copyInto(message, 0)
        message[MAGIC.size] = state
        payload.copyInto(message, HEADER_BYTES)
        return message
    }

    private fun requireMagic(message: ByteArray) {
        if (!message.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            throw FluxShareError.SecurityFailure
        }
    }

    private fun requireState(value: Byte): Byte {
        if (value != STATE_KNOWN && value != STATE_UNKNOWN) {
            throw FluxShareError.SecurityFailure
        }
        return value
    }

    private suspend fun handshakeWithTimeout(
        session: TransportSession,
        channel: TlsChannel,
    ): X509Certificate = coroutineScope {
        val watchdog = launch {
            delay(handshakeTimeoutMillis)
            // Blocking transport reads ignore coroutine cancellation, so the
            // only reliable way to end an idle handshake is to close the socket.
            runCatching { session.close() }
        }
        try {
            channel.handshake()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw FluxShareError.SecurityFailure
        } finally {
            watchdog.cancel()
        }
    }

    /** @return false when no allowed protocol or cipher suite remains. */
    private fun configure(engine: SSLEngine, clientMode: Boolean): Boolean {
        engine.useClientMode = clientMode
        val parameters = engine.sslParameters
        val supportedProtocols = engine.supportedProtocols.toSet()
        val supportedSuites = engine.supportedCipherSuites.toSet()
        val allowedProtocols = protocols.filter { it in supportedProtocols }
        val suites = TlsPolicy.CIPHER_SUITES.filter { it in supportedSuites }
        if (allowedProtocols.isEmpty() || suites.isEmpty()) return false
        parameters.protocols = allowedProtocols.toTypedArray()
        parameters.cipherSuites = suites.toTypedArray()
        parameters.needClientAuth = !clientMode
        parameters.useCipherSuitesOrder = true
        // Identity is the pinned certificate, not a hostname.
        parameters.endpointIdentificationAlgorithm = null
        engine.sslParameters = parameters
        return true
    }

    private class AuthenticatedPeer(
        val deviceId: DeviceId,
        val fingerprint: CertificateFingerprint,
        val known: Boolean,
    )

    private class Exchange(
        val clientState: Byte,
        val serverState: Byte,
        val clientNonce: ByteArray,
        val serverNonce: ByteArray,
    )

    companion object {
        const val DEFAULT_HANDSHAKE_TIMEOUT_MILLIS: Long = 15_000

        const val DEFAULT_PAIRING_TIMEOUT_MILLIS: Long = 120_000

        /** Magic prefix of every pairing message. */
        internal val MAGIC: ByteArray = "FXP1".toByteArray(Charsets.US_ASCII)

        /** Bytes before the payload of M1 and M2: magic plus the state byte. */
        private const val HEADER_BYTES: Int = 5

        private const val DECISION_BYTES: Int = 1

        internal const val STATE_UNKNOWN: Byte = 0

        internal const val STATE_KNOWN: Byte = 1

        internal const val DECISION_ACCEPT: Byte = 1

        internal const val DECISION_DECLINE: Byte = 0

        private val NONCE_RANDOM = SecureRandom()

        internal fun randomNonce(): ByteArray =
            ByteArray(PairingCode.NONCE_BYTES).also(NONCE_RANDOM::nextBytes)

        internal fun sha256(bytes: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(bytes)

        /**
         * Builds the SSL context for one identity.
         *
         * Session resumption is **not** guaranteed disabled: in JSSE a
         * `sessionCacheSize` of 0 means an unlimited cache, not an empty one,
         * so a TLS 1.2 session can still be resumed. That is harmless, because
         * identity authentication runs after every handshake: the peer
         * certificate is compared with the pin on each connection, resumed or
         * not, and the pairing exchange runs on it too.
         */
        fun createSslContext(identity: DeviceIdentity): SSLContext {
            val context = SSLContext.getInstance("TLS")
            context.init(
                arrayOf(identity.keyManager()),
                arrayOf<TrustManager>(AcceptAllCertificates),
                SecureRandom(),
            )
            context.clientSessionContext.sessionCacheSize = 0
            context.serverSessionContext.sessionCacheSize = 0
            return context
        }

        /**
         * Accepts every certificate during the handshake.
         *
         * This is not a trust decision: it only lets the TLS layer complete so
         * the certificate can be compared against the pin afterwards. PKIX
         * validation is impossible for self-signed FluxShare certificates.
         */
        internal object AcceptAllCertificates : X509ExtendedTrustManager() {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                Unit

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                Unit

            override fun checkClientTrusted(
                chain: Array<out X509Certificate>?,
                authType: String?,
                socket: java.net.Socket?,
            ) = Unit

            override fun checkServerTrusted(
                chain: Array<out X509Certificate>?,
                authType: String?,
                socket: java.net.Socket?,
            ) = Unit

            override fun checkClientTrusted(
                chain: Array<out X509Certificate>?,
                authType: String?,
                engine: SSLEngine?,
            ) = Unit

            override fun checkServerTrusted(
                chain: Array<out X509Certificate>?,
                authType: String?,
                engine: SSLEngine?,
            ) = Unit

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
    }
}
