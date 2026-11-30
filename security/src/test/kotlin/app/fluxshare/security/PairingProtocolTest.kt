package app.fluxshare.security

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.transport.TransportEndpoint
import app.fluxshare.transport.TransportSession
import app.fluxshare.transport.tcp.TcpTransport
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * The commit-reveal pairing exchange that [DefaultSessionSecurity] runs after
 * the TLS handshake and before any [SecureSession] is returned.
 */
class PairingProtocolTest {

    private val fixedClientNonce = ByteArray(PairingCode.NONCE_BYTES) { (it + 1).toByte() }
    private val fixedServerNonce = ByteArray(PairingCode.NONCE_BYTES) { (it + 2).toByte() }

    @Test
    fun `both unknown devices confirm the same code and pin each other`() = runBlocking {
        withTimeout(60_000) {
            val clientIdentity = testIdentity("sas-client")
            val serverIdentity = testIdentity("sas-server")
            val clientTrust = InMemoryPeerTrustStore()
            val serverTrust = InMemoryPeerTrustStore()
            val clientSeen = mutableListOf<Pair<PairingCode, PairingReason>>()
            val serverSeen = mutableListOf<Pair<PairingCode, PairingReason>>()

            val sessions = establish(
                clientIdentity,
                serverIdentity,
                clientTrust = clientTrust,
                serverTrust = serverTrust,
                confirmClient = { _, code, reason -> clientSeen += code to reason; true },
                confirmServer = { _, code, reason -> serverSeen += code to reason; true },
            )

            val fromClient = clientSeen.single()
            val fromServer = serverSeen.single()
            assertEquals(fromClient.first, fromServer.first, "Both screens must show one code")
            assertEquals(PairingReason.NEW_DEVICE, fromClient.second)
            assertEquals(PairingReason.NEW_DEVICE, fromServer.second)
            assertEquals(serverIdentity.fingerprint, clientTrust.fingerprintFor(serverIdentity.deviceId))
            assertEquals(clientIdentity.fingerprint, serverTrust.fingerprintFor(clientIdentity.deviceId))

            val probe = "post-pairing payload".toByteArray()
            sessions.client.write(probe)
            assertContentEquals(probe, sessions.server.readExactly(probe.size))
            sessions.client.close()
            sessions.server.close()

            // A second session between the same two devices must not prompt.
            var prompts = 0
            val second = establish(
                clientIdentity,
                serverIdentity,
                clientTrust = clientTrust,
                serverTrust = serverTrust,
                confirmClient = { _, _, _ -> prompts++; false },
                confirmServer = { _, _, _ -> prompts++; false },
            )
            assertEquals(0, prompts)
            assertTrue(second.client.isOpen)
            second.client.close()
            second.server.close()
        }
    }

    @Test
    fun `both known devices are never prompted`() = runBlocking {
        withTimeout(60_000) {
            val clientIdentity = testIdentity("known-sas-client")
            val serverIdentity = testIdentity("known-sas-server")
            var prompts = 0

            val sessions = establish(
                clientIdentity,
                serverIdentity,
                clientTrust = InMemoryPeerTrustStore(
                    mapOf(serverIdentity.deviceId to serverIdentity.fingerprint),
                ),
                serverTrust = InMemoryPeerTrustStore(
                    mapOf(clientIdentity.deviceId to clientIdentity.fingerprint),
                ),
                confirmClient = { _, _, _ -> prompts++; false },
                confirmServer = { _, _, _ -> prompts++; false },
            )

            assertEquals(0, prompts)
            assertTrue(sessions.client.isOpen)
            sessions.client.close()
            sessions.server.close()
        }
    }

    @Test
    fun `asymmetric trust prompts both sides with different reasons`() = runBlocking {
        withTimeout(60_000) {
            val knownIdentity = testIdentity("repair-known")
            val unknownIdentity = testIdentity("repair-unknown")
            // The client already trusts the server; the server has never seen it.
            val knownTrust = InMemoryPeerTrustStore(
                mapOf(unknownIdentity.deviceId to unknownIdentity.fingerprint),
            )
            val unknownTrust = InMemoryPeerTrustStore()
            val knownSeen = mutableListOf<Pair<PairingCode, PairingReason>>()
            val unknownSeen = mutableListOf<Pair<PairingCode, PairingReason>>()

            val sessions = establish(
                knownIdentity,
                unknownIdentity,
                clientTrust = knownTrust,
                serverTrust = unknownTrust,
                confirmClient = { _, code, reason -> knownSeen += code to reason; true },
                confirmServer = { _, code, reason -> unknownSeen += code to reason; true },
            )

            val fromKnown = knownSeen.single()
            val fromUnknown = unknownSeen.single()
            assertEquals(PairingReason.KNOWN_DEVICE_REPAIR, fromKnown.second)
            assertEquals(PairingReason.NEW_DEVICE, fromUnknown.second)
            assertEquals(fromKnown.first, fromUnknown.first, "Both screens must show one code")

            // The side that did not know the peer pins it; the other keeps its pin.
            assertEquals(
                knownIdentity.fingerprint,
                unknownTrust.fingerprintFor(knownIdentity.deviceId),
            )
            assertEquals(
                unknownIdentity.fingerprint,
                knownTrust.fingerprintFor(unknownIdentity.deviceId),
            )
            sessions.client.close()
            sessions.server.close()
        }
    }

    @Test
    fun `declining a repair changes no trust store and fails both sides`() = runBlocking {
        withTimeout(60_000) {
            val knownIdentity = testIdentity("repair-decline-known")
            val unknownIdentity = testIdentity("repair-decline-unknown")
            val knownTrust = InMemoryPeerTrustStore(
                mapOf(unknownIdentity.deviceId to unknownIdentity.fingerprint),
            )
            val unknownTrust = InMemoryPeerTrustStore()
            val wire = MemoryWire()

            coroutineScope {
                val knownSecurity = DefaultSessionSecurity(
                    knownIdentity,
                    knownTrust,
                    { _, _, _ -> false }, // the trusting side declines
                )
                val unknownSecurity = DefaultSessionSecurity(
                    unknownIdentity,
                    unknownTrust,
                    { _, _, _ -> true },
                )

                val unknownResult = async { unknownSecurity.acceptSecure(wire.server) }
                val knownResult = knownSecurity.secure(wire.client, unknownIdentity.deviceId)
                val serverResult = unknownResult.await()

                assertTrue(knownResult is FluxShareResult.Failure, "Expected decline, was $knownResult")
                assertEquals(FluxShareError.SecurityFailure, knownResult.error)
                assertTrue(serverResult is FluxShareResult.Failure, "Expected decline, was $serverResult")
                assertEquals(FluxShareError.SecurityFailure, serverResult.error)
                assertEquals(
                    unknownIdentity.fingerprint,
                    knownTrust.fingerprintFor(unknownIdentity.deviceId),
                )
                assertTrue(unknownTrust.trustedPeers().isEmpty())
            }
        }
    }

    @Test
    fun `a mismatched reveal is refused and nothing is pinned`() = runBlocking {
        withTimeout(60_000) {
            val serverIdentity = testIdentity("reveal-server")
            val clientIdentity = testIdentity("reveal-client")
            val serverTrust = InMemoryPeerTrustStore()
            val wire = MemoryWire()
            val serverSecurity = DefaultSessionSecurity(
                serverIdentity,
                serverTrust,
                { _, _, _ -> true },
            )

            val serverResult = async(Dispatchers.IO) { serverSecurity.acceptSecure(wire.server) }
            val channel = rawChannel(clientIdentity, wire.client, clientMode = true)

            val committed = ByteArray(PairingCode.NONCE_BYTES) { 0x11 }
            val revealed = ByteArray(PairingCode.NONCE_BYTES) { 0x22 }
            val m1 = message(DefaultSessionSecurity.STATE_UNKNOWN, DefaultSessionSecurity.sha256(committed))
            channel.write(m1, 0, m1.size)
            channel.readFully(37) // M2
            channel.write(revealed, 0, revealed.size) // M3 does not match the commitment

            val result = serverResult.await()
            assertTrue(result is FluxShareResult.Failure, "Expected failure, was $result")
            assertEquals(FluxShareError.SecurityFailure, result.error)
            assertTrue(serverTrust.trustedPeers().isEmpty())
            channel.close()
        }
    }

    @Test
    fun `a relayed exchange shows different codes to the two victims`() = runBlocking {
        withTimeout(60_000) {
            val victimClient = testIdentity("relay-victim-client")
            val victimServer = testIdentity("relay-victim-server")
            val attackerTowardClient = testIdentity("relay-attacker-toward-client")
            val attackerTowardServer = testIdentity("relay-attacker-toward-server")
            val clientTrust = InMemoryPeerTrustStore()
            val serverTrust = InMemoryPeerTrustStore()
            val clientCodes = CopyOnWriteArrayList<PairingCode>()
            val serverCodes = CopyOnWriteArrayList<PairingCode>()
            val wireClient = MemoryWire()
            val wireServer = MemoryWire()

            coroutineScope {
                val clientSecurity = DefaultSessionSecurity(
                    victimClient,
                    clientTrust,
                    { _, code, _ -> clientCodes += code; false },
                    nonceSource = { fixedClientNonce.copyOf() },
                )
                val serverSecurity = DefaultSessionSecurity(
                    victimServer,
                    serverTrust,
                    { _, code, _ -> serverCodes += code; false },
                    nonceSource = { fixedServerNonce.copyOf() },
                )

                val clientResult = async {
                    clientSecurity.secure(wireClient.client, attackerTowardClient.deviceId)
                }
                val serverResult = async { serverSecurity.acceptSecure(wireServer.server) }

                val towardClient = rawChannel(attackerTowardClient, wireClient.server, clientMode = false)
                val towardServer = rawChannel(attackerTowardServer, wireServer.client, clientMode = true)

                // Relay M1, M2 and M3 verbatim. The attacker never sees a nonce
                // before it must forward a commitment.
                towardServer.write(towardClient.readFully(37), 0, 37)
                towardClient.write(towardServer.readFully(37), 0, 37)
                towardServer.write(towardClient.readFully(PairingCode.NONCE_BYTES), 0, PairingCode.NONCE_BYTES)
                // Both victims decline; relay the two decisions.
                towardServer.write(towardClient.readFully(1), 0, 1)
                towardClient.write(towardServer.readFully(1), 0, 1)

                val fromClient = clientResult.await()
                val fromServer = serverResult.await()
                assertTrue(fromClient is FluxShareResult.Failure, "Expected decline, was $fromClient")
                assertEquals(FluxShareError.SecurityFailure, fromClient.error)
                assertTrue(fromServer is FluxShareResult.Failure, "Expected decline, was $fromServer")
                assertEquals(FluxShareError.SecurityFailure, fromServer.error)

                towardClient.close()
                towardServer.close()
            }

            assertEquals(1, clientCodes.size)
            assertEquals(1, serverCodes.size)
            assertNotEquals(
                clientCodes.single(),
                serverCodes.single(),
                "A relay must not produce the same code on both screens",
            )
            assertTrue(clientTrust.trustedPeers().isEmpty())
            assertTrue(serverTrust.trustedPeers().isEmpty())
        }
    }

    @Test
    fun `a cut wire in the middle of m2 fails with peer unavailable`() = runBlocking {
        withTimeout(60_000) {
            val serverIdentity = testIdentity("cut-m2-server")
            val clientIdentity = testIdentity("cut-m2-client")
            val serverTrust = InMemoryPeerTrustStore()
            val wire = MemoryWire()
            val serverSecurity = DefaultSessionSecurity(
                serverIdentity,
                serverTrust,
                { _, _, _ -> true },
            )

            val serverResult = async(Dispatchers.IO) { serverSecurity.acceptSecure(wire.server) }
            val channel = rawChannel(clientIdentity, wire.client, clientMode = true)
            val m1 = message(DefaultSessionSecurity.STATE_UNKNOWN, DefaultSessionSecurity.sha256(fixedClientNonce))
            channel.write(m1, 0, m1.size)

            // Read only the start of M2, then drop the link.
            assertEquals(10, channel.read(ByteArray(10), 0, 10))
            wire.sever()

            val result = serverResult.await()
            assertTrue(result is FluxShareResult.Failure, "Expected failure, was $result")
            assertEquals(FluxShareError.PeerUnavailable, result.error)
            assertTrue(serverTrust.trustedPeers().isEmpty())
            channel.close()
        }
    }

    @Test
    fun `a cut wire in the middle of m4 fails with peer unavailable`() = runBlocking {
        withTimeout(60_000) {
            val clientIdentity = testIdentity("cut-m4-client")
            val serverIdentity = testIdentity("cut-m4-server")
            val clientTrust = InMemoryPeerTrustStore()
            val serverTrust = InMemoryPeerTrustStore()
            val wire = MemoryWire()
            val serverPromptShown = CompletableDeferred<Unit>()
            val releaseServerPrompt = CompletableDeferred<Unit>()

            coroutineScope {
                val clientSecurity = DefaultSessionSecurity(
                    clientIdentity,
                    clientTrust,
                    { _, _, _ -> true },
                )
                val serverSecurity = DefaultSessionSecurity(
                    serverIdentity,
                    serverTrust,
                    { _, _, _ ->
                        serverPromptShown.complete(Unit)
                        releaseServerPrompt.await()
                        true
                    },
                )

                val clientResult = async(Dispatchers.IO) {
                    clientSecurity.secure(wire.client, serverIdentity.deviceId)
                }
                val serverResult = async(Dispatchers.IO) { serverSecurity.acceptSecure(wire.server) }

                // The client has written its decision and is waiting for the
                // server's; the server has not sent it yet.
                serverPromptShown.await()
                wire.sever()
                releaseServerPrompt.complete(Unit)

                val fromClient = clientResult.await()
                val fromServer = serverResult.await()
                assertTrue(fromClient is FluxShareResult.Failure, "Expected failure, was $fromClient")
                assertEquals(FluxShareError.PeerUnavailable, fromClient.error)
                assertTrue(fromServer is FluxShareResult.Failure, "Expected failure, was $fromServer")
                assertEquals(FluxShareError.PeerUnavailable, fromServer.error)
                assertTrue(clientTrust.trustedPeers().isEmpty())
                assertTrue(serverTrust.trustedPeers().isEmpty())
            }
        }
    }

    @Test
    fun `a peer that goes silent after the handshake fails within the handshake timeout`() =
        runBlocking {
            withTimeout(60_000) {
                val clientIdentity = testIdentity("silent-exchange-client")
                val serverIdentity = testIdentity("silent-exchange-server")
                val wire = MemoryWire()
                val security = DefaultSessionSecurity(
                    clientIdentity,
                    InMemoryPeerTrustStore(),
                    { _, _, _ -> true },
                    handshakeTimeoutMillis = 300,
                )

                val silentPeer = async(Dispatchers.IO) {
                    val channel = rawChannel(serverIdentity, wire.server, clientMode = false)
                    try {
                        delay(10_000)
                    } finally {
                        channel.close()
                    }
                }

                val started = System.currentTimeMillis()
                val result = security.secure(wire.client, serverIdentity.deviceId)
                val elapsed = System.currentTimeMillis() - started

                assertTrue(result is FluxShareResult.Failure, "Expected failure, was $result")
                assertEquals(FluxShareError.SecurityFailure, result.error)
                assertTrue(elapsed < 5_000, "The exchange timed out after $elapsed ms")
                silentPeer.cancel()
            }
        }

    @Test
    fun `a peer that never sends its decision fails within the pairing timeout`() = runBlocking {
        withTimeout(60_000) {
            val clientIdentity = testIdentity("no-decision-client")
            val serverIdentity = testIdentity("no-decision-server")
            val wire = MemoryWire()
            val security = DefaultSessionSecurity(
                clientIdentity,
                InMemoryPeerTrustStore(),
                { _, _, _ -> true },
                pairingTimeoutMillis = 300,
            )

            val silentAfterM3 = async(Dispatchers.IO) {
                val channel = rawChannel(serverIdentity, wire.server, clientMode = false)
                try {
                    channel.readFully(37) // M1
                    val m2 = message(DefaultSessionSecurity.STATE_UNKNOWN, fixedServerNonce.copyOf())
                    channel.write(m2, 0, m2.size)
                    channel.readFully(PairingCode.NONCE_BYTES) // M3
                    delay(10_000) // never sends its decision
                } finally {
                    channel.close()
                }
            }

            val started = System.currentTimeMillis()
            val result = security.secure(wire.client, serverIdentity.deviceId)
            val elapsed = System.currentTimeMillis() - started

            assertTrue(result is FluxShareResult.Failure, "Expected failure, was $result")
            assertEquals(FluxShareError.SecurityFailure, result.error)
            assertTrue(elapsed < 5_000, "The decision wait timed out after $elapsed ms")
            silentAfterM3.cancel()
        }
    }

    @Test
    fun `pairs two unknown devices over loopback tcp`() = runBlocking {
        withTimeout(60_000) {
            val clientIdentity = testIdentity("tcp-sas-client")
            val serverIdentity = testIdentity("tcp-sas-server")
            val clientCodes = CopyOnWriteArrayList<PairingCode>()
            val serverCodes = CopyOnWriteArrayList<PairingCode>()
            val clientTrust = InMemoryPeerTrustStore()
            val serverTrust = InMemoryPeerTrustStore()
            val clientSecurity = DefaultSessionSecurity(
                clientIdentity,
                clientTrust,
                { _, code, _ -> clientCodes += code; true },
            )
            val serverSecurity = DefaultSessionSecurity(
                serverIdentity,
                serverTrust,
                { _, code, _ -> serverCodes += code; true },
            )

            val transport = TcpTransport()
            val listener = transport.listen(0).getOrFail()
            try {
                val accepted = async(Dispatchers.IO) { listener.accept().getOrFail() }
                val raw = transport
                    .connect(TransportEndpoint("127.0.0.1", listener.endpoint.port))
                    .getOrFail()
                val rawServer = accepted.await()

                val serverResult = async(Dispatchers.IO) { serverSecurity.acceptSecure(rawServer) }
                val client = clientSecurity.secure(raw, serverIdentity.deviceId).getOrFail()
                val server = serverResult.await().getOrFail()

                assertEquals(clientCodes.single(), serverCodes.single())
                assertEquals(
                    serverIdentity.fingerprint,
                    clientTrust.fingerprintFor(serverIdentity.deviceId),
                )
                assertEquals(
                    clientIdentity.fingerprint,
                    serverTrust.fingerprintFor(clientIdentity.deviceId),
                )

                val probe = "tcp pairing probe".toByteArray()
                client.write(probe)
                assertContentEquals(probe, server.readExactly(probe.size))
                client.close()
                server.close()
            } finally {
                listener.close()
            }
        }
    }

    // --- raw TLS peers -----------------------------------------------------

    /** Completes a TLS handshake with [session] using [identity]. */
    private suspend fun rawChannel(
        identity: DeviceIdentity,
        session: TransportSession,
        clientMode: Boolean,
    ): TlsChannel {
        val engine = DefaultSessionSecurity.createSslContext(identity).createSSLEngine()
        engine.useClientMode = clientMode
        val parameters = engine.sslParameters
        parameters.needClientAuth = !clientMode
        if (!clientMode) {
            val protocols = engine.supportedProtocols.toSet()
            parameters.protocols = TlsPolicy.PROTOCOLS.filter { it in protocols }.toTypedArray()
            val suites = engine.supportedCipherSuites.toSet()
            parameters.cipherSuites = TlsPolicy.CIPHER_SUITES.filter { it in suites }.toTypedArray()
        }
        engine.sslParameters = parameters
        val channel = TlsChannel(session, engine, Dispatchers.IO)
        channel.handshake()
        return channel
    }

    private suspend fun TlsChannel.readFully(size: Int): ByteArray {
        val buffer = ByteArray(size)
        var read = 0
        while (read < size) {
            val count = read(buffer, read, size - read)
            if (count < 0) throw AssertionError("Peer closed after $read of $size bytes")
            if (count == 0) continue
            read += count
        }
        return buffer
    }

    private fun message(state: Byte, payload: ByteArray): ByteArray {
        val message = ByteArray(DefaultSessionSecurity.MAGIC.size + 1 + payload.size)
        DefaultSessionSecurity.MAGIC.copyInto(message, 0)
        message[DefaultSessionSecurity.MAGIC.size] = state
        payload.copyInto(message, DefaultSessionSecurity.MAGIC.size + 1)
        return message
    }
}
