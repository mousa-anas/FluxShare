package app.fluxshare.security

import app.fluxshare.core.FluxShareError
import app.fluxshare.transport.TransportEndpoint
import app.fluxshare.transport.tcp.TcpTransport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A TLS writer can block inside the socket while it holds the channel's write
 * lock. Cancelling that coroutine cannot interrupt a blocking socket write, so
 * [SecureSession.close] must still release the transport; this test pins that
 * the channel and the socket close cleanly and the peer's read ends.
 */
class TlsWriteCancellationTest {

    @Test
    fun `cancelling a blocked write closes the channel and the peer sees the end`() = runBlocking {
        withTimeout(60_000) {
            val transport = TcpTransport()
            val listener = transport.listen(0).getOrFail()
            val clientIdentity = testIdentity("write-cancel-client")
            val serverIdentity = testIdentity("write-cancel-server")
            try {
                val accepted = async(Dispatchers.IO) { listener.accept().getOrFail() }
                val rawClient = transport
                    .connect(TransportEndpoint("127.0.0.1", listener.endpoint.port))
                    .getOrFail()
                val rawServer = accepted.await()

                // Both sides are already paired, so no prompt is involved.
                val clientSecurity = DefaultSessionSecurity(
                    clientIdentity,
                    InMemoryPeerTrustStore(
                        mapOf(serverIdentity.deviceId to serverIdentity.fingerprint),
                    ),
                    { _, _, _ -> true },
                )
                val serverSecurity = DefaultSessionSecurity(
                    serverIdentity,
                    InMemoryPeerTrustStore(
                        mapOf(clientIdentity.deviceId to clientIdentity.fingerprint),
                    ),
                    { _, _, _ -> true },
                )
                val accepting = async(Dispatchers.IO) { serverSecurity.acceptSecure(rawServer) }
                val client = clientSecurity.secure(rawClient, serverIdentity.deviceId).getOrFail()
                val server = accepting.await().getOrFail()

                // The server reads only slowly, so the client's socket write
                // blocks after the OS buffers fill, in the middle of the transfer.
                // It keeps draining afterwards, so the close below can flush.
                val drainer = async(Dispatchers.IO) {
                    val buffer = ByteArray(16 * 1024)
                    var total = 0L
                    try {
                        while (true) {
                            val read = server.read(buffer, 0, buffer.size)
                            if (read < 0) break
                            total += read
                            delay(1)
                        }
                    } catch (e: FluxShareError) {
                        // A truncated stream is a valid end for this test.
                    }
                    total
                }

                val chunk = payload(256 * 1024, seed = 11)
                var writes = 0
                val writer = launch(Dispatchers.IO) {
                    try {
                        while (true) {
                            client.write(chunk)
                            writes++
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // The close below makes the blocked write fail.
                    }
                }
                delay(1_000)
                writer.cancel()

                // Closing from a cancelled write path must still release the socket.
                client.close()
                withTimeout(10_000) { writer.join() }

                // The peer must see the stream end instead of hanging forever.
                withTimeout(10_000) { drainer.await() }

                assertFalse(client.isOpen, "the cancelled channel must report itself closed")
                assertFalse(rawClient.isOpen, "the cancelled channel must close its transport")
                assertFalse(server.isOpen, "the peer must see the stream end")
                assertTrue(writes > 0, "the writer must have started before the cancel")
                server.close()
            } finally {
                listener.close()
            }
        }
    }
}
