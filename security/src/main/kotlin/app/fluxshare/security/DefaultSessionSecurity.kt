package app.fluxshare.security

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.transport.TransportSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedTrustManager

/**
 * TLS with pinned self-signed identities.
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
 * accepted, an unknown device goes through [confirmPairing], and a known device
 * presenting a different certificate is a hard failure.
 *
 * @param identity this device's identity, created by an [IdentityStore].
 * @param trustStore pinned peers.
 * @param confirmPairing asks the user to compare [PairingCode] with the peer;
 * no UI type crosses this boundary. A prompt rate limit is applied before it is
 * called.
 * @param handshakeTimeoutMillis upper bound for the TLS handshake; on expiry
 * the underlying session is closed.
 * @param pairingTimeoutMillis upper bound for one [confirmPairing] prompt; on
 * expiry the prompt is cancelled and the session fails closed.
 * @param protocols TLS protocol versions to offer, intersected with what the
 * engine supports. Tests use it to pin TLS 1.2 or TLS 1.3.
 */
class DefaultSessionSecurity(
    private val identity: DeviceIdentity,
    private val trustStore: PeerTrustStore,
    private val confirmPairing: suspend (DeviceId, PairingCode) -> Boolean,
    private val handshakeTimeoutMillis: Long = DEFAULT_HANDSHAKE_TIMEOUT_MILLIS,
    private val promptLimiter: PairingPromptLimiter = PairingPromptLimiter(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val sslContext: SSLContext = createSslContext(identity),
    private val pairingTimeoutMillis: Long = DEFAULT_PAIRING_TIMEOUT_MILLIS,
    internal val protocols: List<String> = TlsPolicy.PROTOCOLS,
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
    private val promptPending = java.util.concurrent.atomic.AtomicBoolean(false)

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
                closeQuietly(session)
                return FluxShareResult.Failure(FluxShareError.SecurityFailure)
            }
            val channel = TlsChannel(session, engine, ioDispatcher)

            val certificate = handshakeWithTimeout(session, channel)
            val remoteDeviceId = authenticate(certificate, expectedRemoteDeviceId)

            FluxShareResult.Success(
                TlsSecureSession(channel, session.endpoint, remoteDeviceId),
            )
        } catch (e: CancellationException) {
            try {
                session.close()
            } catch (_: Exception) {
                // Cancellation wins; closing is best effort.
            }
            throw e
        } catch (e: FluxShareError) {
            closeQuietly(session)
            FluxShareResult.Failure(e)
        } catch (e: Exception) {
            closeQuietly(session)
            FluxShareResult.Failure(FluxShareError.SecurityFailure)
        }
    }

    /** Closes [session], rethrowing cancellation instead of swallowing it. */
    private suspend fun closeQuietly(session: TransportSession) {
        try {
            session.close()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // Closing is best effort; the original failure is what matters.
        }
    }

    /**
     * Decides whether the authenticated certificate belongs to the expected peer.
     *
     * Runs before any application data is exposed, and closes the session on
     * every failure path.
     */
    private suspend fun authenticate(
        certificate: X509Certificate,
        expectedRemoteDeviceId: DeviceId?,
    ): DeviceId {
        val remoteDeviceId = deviceIdFromCertificate(certificate)
            ?: throw FluxShareError.SecurityFailure
        if (expectedRemoteDeviceId != null && expectedRemoteDeviceId != remoteDeviceId) {
            throw FluxShareError.SecurityFailure
        }

        val fingerprint = CertificateFingerprint.of(certificate)
        val pinned = trustStore.fingerprintFor(remoteDeviceId)
        when {
            pinned == fingerprint -> Unit

            pinned != null -> throw FluxShareError.PeerIdentityChanged(
                "Device ${remoteDeviceId.value} presented a different identity certificate.",
            )

            else -> {
                // Refuse a second concurrent unknown peer before touching the
                // rate limiter, so it cannot consume a prompt slot.
                if (!promptPending.compareAndSet(false, true)) {
                    throw FluxShareError.SecurityFailure
                }
                try {
                    if (!promptLimiter.tryAcquire()) throw FluxShareError.SecurityFailure
                    val code = PairingCode.derive(identity.fingerprint, fingerprint)
                    val accepted = withTimeoutOrNull(pairingTimeoutMillis) {
                        confirmPairing(remoteDeviceId, code)
                    } ?: throw FluxShareError.SecurityFailure
                    if (!accepted) throw FluxShareError.SecurityFailure
                    trustStore.trust(remoteDeviceId, fingerprint)
                } finally {
                    promptPending.set(false)
                }
            }
        }
        return remoteDeviceId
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

    companion object {
        const val DEFAULT_HANDSHAKE_TIMEOUT_MILLIS: Long = 15_000

        const val DEFAULT_PAIRING_TIMEOUT_MILLIS: Long = 120_000

        /**
         * Builds the SSL context for one identity.
         *
         * Session resumption is disabled so every session performs a full
         * handshake and therefore a fresh trust decision; there is no
         * certificate authority here, so a resumable session would be the only
         * path that skips the pin check.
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
