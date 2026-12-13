package app.fluxshare.security

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Two connections through the *same* [DefaultSessionSecurity] instances.
 *
 * JSSE caches sessions per SSL context, and `sessionCacheSize = 0` means an
 * unlimited cache, so the second connection may resume the first. That must not
 * skip the trust decision: the peer certificate is authenticated after every
 * handshake, so a changed pin still fails the second connection.
 *
 * Whether the second handshake was resumed is printed, not asserted: the JSSE
 * public API has no resumption flag, so the test reports what it can see (the
 * session id and the negotiated protocol) and leaves the judgement to the
 * reader.
 */
class SessionResumptionTest {

    /** Counts `fingerprintFor` calls, which is what `authenticate` performs. */
    private class CountingTrustStore(private val inner: PeerTrustStore) : PeerTrustStore {
        val lookups = AtomicInteger(0)

        override suspend fun fingerprintFor(deviceId: DeviceId): CertificateFingerprint? {
            lookups.incrementAndGet()
            return inner.fingerprintFor(deviceId)
        }

        override suspend fun trust(deviceId: DeviceId, fingerprint: CertificateFingerprint) =
            inner.trust(deviceId, fingerprint)

        override suspend fun revoke(deviceId: DeviceId): Boolean = inner.revoke(deviceId)

        override suspend fun trustedPeers(): Map<DeviceId, CertificateFingerprint> =
            inner.trustedPeers()
    }

    private class Outcome(
        val client: FluxShareResult<SecureSession>,
        val server: FluxShareResult<SecureSession>,
    )

    private suspend fun connect(
        client: DefaultSessionSecurity,
        server: DefaultSessionSecurity,
        serverId: DeviceId,
    ): Outcome = coroutineScope {
        val wire = MemoryWire()
        val serverResult = async(Dispatchers.IO) { server.acceptSecure(wire.server) }
        val clientResult = client.secure(wire.client, serverId)
        Outcome(clientResult, serverResult.await())
    }

    @Test
    fun `both connections authenticate and a changed pin fails the second`() = runBlocking {
        withTimeout(180_000) {
            for (protocol in listOf("TLSv1.3", "TLSv1.2")) {
                bothConnectionsAuthenticate(protocol)
                changedPinFailsTheSecondConnection(protocol)
            }
        }
    }

    private suspend fun bothConnectionsAuthenticate(protocol: String) {
        val clientIdentity = testIdentity("resume-client")
        val serverIdentity = testIdentity("resume-server")
        val clientTrust = InMemoryPeerTrustStore(
            mapOf(serverIdentity.deviceId to serverIdentity.fingerprint),
        )
        val serverTrust = CountingTrustStore(
            InMemoryPeerTrustStore(mapOf(clientIdentity.deviceId to clientIdentity.fingerprint)),
        )
        val clientSecurity = DefaultSessionSecurity(
            clientIdentity,
            clientTrust,
            { _, _, _ -> true },
            protocols = listOf(protocol),
        )
        val serverSecurity = DefaultSessionSecurity(
            serverIdentity,
            serverTrust,
            { _, _, _ -> true },
            protocols = listOf(protocol),
        )

        val first = connect(clientSecurity, serverSecurity, serverIdentity.deviceId)
        val firstClient = first.client.getOrFail()
        val firstServer = first.server.getOrFail()
        val firstProtocol = (firstClient as TlsSecureSession).negotiatedProtocol
        val firstSessionId = firstClient.sessionId.copyOf()

        val second = connect(clientSecurity, serverSecurity, serverIdentity.deviceId)
        val secondClient = second.client.getOrFail()
        val secondServer = second.server.getOrFail()
        val secondProtocol = (secondClient as TlsSecureSession).negotiatedProtocol
        val secondSessionId = secondClient.sessionId.copyOf()

        // authenticate() runs on both connections: one pin lookup on each.
        assertEquals(2, serverTrust.lookups.get(), "authenticate must run for both connections")

        val resumed = firstSessionId.isNotEmpty() && firstSessionId.contentEquals(secondSessionId)
        println(
            "TLS ${protocol}: first=$firstProtocol second=$secondProtocol " +
                "firstSessionId=${hex(firstSessionId)} secondSessionId=${hex(secondSessionId)} " +
                "secondHandshakeResumed=$resumed",
        )
        assertEquals(protocol, firstProtocol)
        assertEquals(protocol, secondProtocol)

        firstClient.close()
        firstServer.close()
        secondClient.close()
        secondServer.close()
    }

    private suspend fun changedPinFailsTheSecondConnection(protocol: String) {
        val clientIdentity = testIdentity("rotate-client")
        val serverIdentity = testIdentity("rotate-server")
        // A different certificate for the same DeviceId, as after a reinstall.
        val rotatedIdentity = testIdentity("rotate-client")
        val clientTrust = InMemoryPeerTrustStore(
            mapOf(serverIdentity.deviceId to serverIdentity.fingerprint),
        )
        val serverTrust = CountingTrustStore(
            InMemoryPeerTrustStore(mapOf(clientIdentity.deviceId to clientIdentity.fingerprint)),
        )
        val clientSecurity = DefaultSessionSecurity(
            clientIdentity,
            clientTrust,
            { _, _, _ -> true },
            protocols = listOf(protocol),
        )
        val serverSecurity = DefaultSessionSecurity(
            serverIdentity,
            serverTrust,
            { _, _, _ -> true },
            protocols = listOf(protocol),
        )

        val first = connect(clientSecurity, serverSecurity, serverIdentity.deviceId)
        val firstClient = first.client.getOrFail()
        val firstServer = first.server.getOrFail()
        firstClient.close()
        firstServer.close()

        // The user paired again with a reinstalled device: the pin changed.
        serverTrust.trust(rotatedIdentity.deviceId, rotatedIdentity.fingerprint)

        val second = connect(clientSecurity, serverSecurity, serverIdentity.deviceId)
        val failure = second.server
        assertTrue(failure is FluxShareResult.Failure, "Expected a failure, was $failure")
        assertTrue(
            failure.error is FluxShareError.PeerIdentityChanged,
            "Expected PeerIdentityChanged, was ${failure.error}",
        )
        assertTrue(
            second.client is FluxShareResult.Failure,
            "The client must fail too, was ${second.client}",
        )
        // A resumed handshake must still reach authenticate(): one lookup each.
        assertEquals(2, serverTrust.lookups.get(), "authenticate must run for both connections")
    }

    private fun hex(bytes: ByteArray): String =
        if (bytes.isEmpty()) "<empty>" else bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
}
