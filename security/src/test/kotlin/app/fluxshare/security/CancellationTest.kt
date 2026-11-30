package app.fluxshare.security

import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.transport.TransportEndpoint
import app.fluxshare.transport.tcp.TcpTransport
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Cancelling [DefaultSessionSecurity.establish] must close the real socket, not
 * just abandon the coroutine: its close path suspends on I/O, which an already
 * cancelled coroutine would abort before releasing the transport.
 */
class CancellationTest {

    @Test
    fun `cancelling during the handshake closes the socket`() = runBlocking {
        withTimeout(30_000) {
            val transport = TcpTransport()
            val listener = transport.listen(0).getOrFail()
            val clientIdentity = testIdentity("cancel-handshake-client")
            val serverIdentity = testIdentity("cancel-handshake-server")
            try {
                val accepted = async(Dispatchers.IO) { listener.accept().getOrFail() }
                val rawClient = transport
                    .connect(TransportEndpoint("127.0.0.1", listener.endpoint.port))
                    .getOrFail()
                val rawServer = accepted.await()

                val security = DefaultSessionSecurity(
                    clientIdentity,
                    InMemoryPeerTrustStore(),
                    { _, _, _ -> true },
                )
                val handshaking = async(Dispatchers.IO) {
                    security.secure(rawClient, serverIdentity.deviceId)
                }
                // A blocking socket read cannot be interrupted, so let it return
                // regularly; the next withContext then observes the cancellation
                // exactly as it would on a live, active handshake.
                val trickle = launch(Dispatchers.IO) {
                    val byte = byteArrayOf(0x16)
                    while (true) {
                        try {
                            rawServer.write(byte, 0, 1)
                        } catch (e: Exception) {
                            return@launch
                        }
                        delay(50)
                    }
                }
                delay(300)
                handshaking.cancel()
                withTimeout(5_000) { runCatching { handshaking.await() } }
                trickle.cancelAndJoin()

                assertFalse(rawClient.isOpen, "the cancelled session must release its socket")
                // Drain the leftover ClientHello; end of stream proves the peer
                // observed the close instead of a half-open socket.
                withTimeout(10_000) {
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val read = rawServer.read(buffer, 0, buffer.size)
                        if (read < 0) break
                    }
                }
                rawServer.close()
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `cancelling during the pairing prompt closes the socket`() = runBlocking {
        withTimeout(30_000) {
            val transport = TcpTransport()
            val listener = transport.listen(0).getOrFail()
            val clientIdentity = testIdentity("cancel-prompt-client")
            val serverIdentity = testIdentity("cancel-prompt-server")
            val promptStarted = CompletableDeferred<Unit>()
            val neverDecided = CompletableDeferred<Boolean>()
            try {
                val accepted = async(Dispatchers.IO) { listener.accept().getOrFail() }
                val rawClient = transport
                    .connect(TransportEndpoint("127.0.0.1", listener.endpoint.port))
                    .getOrFail()
                val rawServer = accepted.await()

                val clientSecurity = DefaultSessionSecurity(
                    clientIdentity,
                    InMemoryPeerTrustStore(),
                    { _, _, _ ->
                        promptStarted.complete(Unit)
                        neverDecided.await()
                    },
                )
                val serverSecurity = DefaultSessionSecurity(
                    serverIdentity,
                    InMemoryPeerTrustStore(),
                    { _, _, _ -> true },
                )

                val serverResult = async(Dispatchers.IO) { serverSecurity.acceptSecure(rawServer) }
                val clientJob = launch(Dispatchers.IO) {
                    clientSecurity.secure(rawClient, serverIdentity.deviceId)
                }
                withTimeout(10_000) { promptStarted.await() }
                // The server has sent its decision and is waiting for ours.
                delay(200)
                clientJob.cancelAndJoin()

                val result = serverResult.await()
                assertTrue(result is FluxShareResult.Failure, "the peer must fail, was $result")
                assertEquals(FluxShareError.PeerUnavailable, result.error)
                assertFalse(rawClient.isOpen, "the cancelled session must release its socket")
                assertFalse(rawServer.isOpen, "the peer's session must be closed too")
            } finally {
                listener.close()
            }
        }
    }
}
