package app.fluxshare.transfer

import app.fluxshare.core.DevicePlatform
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
import app.fluxshare.protocol.IncrementalSha256
import app.fluxshare.security.DefaultSessionSecurity
import app.fluxshare.security.DeviceIdentity
import app.fluxshare.security.InMemoryPeerTrustStore
import app.fluxshare.storage.FileSink
import app.fluxshare.storage.FileSource
import app.fluxshare.storage.StorageProvider
import app.fluxshare.storage.TransferFile
import app.fluxshare.transport.TransportEndpoint
import app.fluxshare.transport.tcp.TcpTransport
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.lang.management.ManagementFactory
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Sends a full 64 MiB file over the real TLS loopback pair and checks the
 * received SHA-256 against the sent bytes, while reporting how many bytes each
 * side allocates per chunk.
 *
 * The numbers are printed (not only bounded) so the per-chunk cost of the data
 * path can be compared before and after an allocation change.
 */
class DataPathLoopbackTest {

    @Test
    fun `64 MiB over TLS loopback matches by SHA-256 and reports allocation per chunk`() =
        runBlocking {
            withTimeout(240_000) {
                val bean = ManagementFactory.getThreadMXBean() as? com.sun.management.ThreadMXBean
                assumeTrue(bean != null, "com.sun.management.ThreadMXBean is not available")
                assumeTrue(
                    bean!!.isThreadAllocatedMemorySupported,
                    "this JVM cannot report per-thread allocated bytes",
                )
                if (!bean.isThreadAllocatedMemoryEnabled) bean.isThreadAllocatedMemoryEnabled = true

                val sender = node("shasum-sender")
                val receiver = node("shasum-receiver")
                val chunkSize = 256 * 1024
                val chunks = 256
                val totalBytes = chunkSize.toLong() * chunks // 64 MiB
                val chunk = patterned(chunkSize, seed = 73)
                val files = listOf(TransferFile("payload", "payload.bin", totalBytes))

                val expected = expectedDigest(chunk, chunks, totalBytes)
                val receivedSink = DigestingSink(files.single())

                val senderExecutor = Executors.newSingleThreadExecutor { runnable ->
                    Thread(runnable, "shasum-sender")
                }
                val receiverExecutor = Executors.newSingleThreadExecutor { runnable ->
                    Thread(runnable, "shasum-receiver")
                }
                val senderDispatcher = senderExecutor.asCoroutineDispatcher()
                val receiverDispatcher = receiverExecutor.asCoroutineDispatcher()
                try {
                    val senderThreadId = withContext(senderDispatcher) { Thread.currentThread().id }
                    val receiverThreadId = withContext(receiverDispatcher) { Thread.currentThread().id }

                    val listener = TcpTransport(ioDispatcher = receiverDispatcher)
                        .listen(0)
                        .requireSuccess("listen")
                    try {
                        val receiving = async(receiverDispatcher) {
                            TransferReceiver(
                                storage = LoopbackStorage(chunk, receivedSink),
                                security = receiver.security(receiverDispatcher),
                            )
                                .receive(listener) { TransferDecision.Accept }
                                .toList()
                        }
                        val engine = DefaultTransferEngine(
                            transport = TcpTransport(ioDispatcher = senderDispatcher),
                            storage = LoopbackStorage(chunk, receivedSink),
                            localDevice = PeerDevice(
                                id = sender.identity.deviceId,
                                displayName = "Sender",
                                platform = DevicePlatform.ANDROID,
                            ),
                            localIdentity = sender.identity,
                            security = sender.security(senderDispatcher),
                            endpoints = PeerEndpointResolver {
                                FluxShareResult.Success(
                                    TransportEndpoint("127.0.0.1", listener.endpoint.port),
                                )
                            },
                            chunkSizeBytes = chunkSize,
                        )

                        val senderBefore = bean.getThreadAllocatedBytes(senderThreadId)
                        val receiverBefore = bean.getThreadAllocatedBytes(receiverThreadId)

                        val sending = async(senderDispatcher) {
                            engine.execute(
                                TransferRequest(
                                    peer = receiver.peerDevice,
                                    direction = TransferDirection.SEND,
                                    files = files,
                                ),
                            ).toList()
                        }
                        val sent = sending.await()
                        val received = receiving.await()

                        val senderBytes = bean.getThreadAllocatedBytes(senderThreadId) - senderBefore
                        val receiverBytes =
                            bean.getThreadAllocatedBytes(receiverThreadId) - receiverBefore

                        assertEquals(TransferState.COMPLETED, sent.last().state)
                        assertEquals(TransferState.COMPLETED, received.last().state)
                        assertEquals(totalBytes, receivedSink.bytesWritten)
                        assertTrue(
                            expected.contentEquals(receivedSink.digest()),
                            "the received 64 MiB do not match the sent bytes by SHA-256",
                        )

                        println(
                            "data path loopback (64 MiB, $chunks chunks of $chunkSize bytes): " +
                                "sender=$senderBytes bytes (${senderBytes / chunks} per chunk), " +
                                "receiver=$receiverBytes bytes (${receiverBytes / chunks} per chunk)",
                        )
                        assertTrue(senderBytes > 0, "the sender thread reported no allocation")
                        assertTrue(receiverBytes > 0, "the receiver thread reported no allocation")
                    } finally {
                        listener.close()
                    }
                } finally {
                    senderDispatcher.close()
                    receiverDispatcher.close()
                    senderExecutor.shutdownNow()
                    receiverExecutor.shutdownNow()
                }
            }
        }

    private class Node(val identity: DeviceIdentity) {
        val peerDevice: PeerDevice = PeerDevice(
            id = identity.deviceId,
            displayName = "Device ${identity.deviceId.value}",
            platform = DevicePlatform.UNKNOWN,
        )

        fun security(ioDispatcher: CoroutineDispatcher): DefaultSessionSecurity =
            DefaultSessionSecurity(
                identity = identity,
                trustStore = InMemoryPeerTrustStore(),
                confirmPairing = { _, _, _ -> true },
                ioDispatcher = ioDispatcher,
            )
    }

    private suspend fun node(id: String): Node = Node(testIdentity(id))

    private companion object {
        /** SHA-256 of the exact byte stream [RepeatingChunkSource] produces. */
        fun expectedDigest(chunk: ByteArray, chunks: Int, totalBytes: Long): ByteArray {
            val digest = IncrementalSha256()
            var remaining = totalBytes
            repeat(chunks) {
                val count = minOf(chunk.size.toLong(), remaining).toInt()
                digest.update(chunk, 0, count)
                remaining -= count
            }
            return digest.digest()
        }
    }
}

/** Repeats one chunk, so the test never holds 64 MiB in memory. */
private class RepeatingChunkSource(
    override val file: TransferFile,
    private val chunk: ByteArray,
) : FileSource {
    private var remaining = file.sizeBytes

    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (remaining <= 0L) return -1
        val count = minOf(length.toLong(), remaining).toInt()
        chunk.copyInto(buffer, offset, 0, count)
        remaining -= count
        return count
    }

    override suspend fun close() = Unit
}

/** Counts bytes and hashes everything the receiver stores. */
private class DigestingSink(override val file: TransferFile) : FileSink {
    private val hasher = IncrementalSha256()

    var bytesWritten: Long = 0L
        private set

    override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
        hasher.update(buffer, offset, length)
        bytesWritten += length
    }

    override suspend fun commit(): FluxShareResult<TransferFile> =
        FluxShareResult.Success(file.copy(sizeBytes = bytesWritten))

    override suspend fun abort() = Unit

    fun digest(): ByteArray = hasher.digest()
}

/** Storage that neither buffers nor copies file content. */
private class LoopbackStorage(
    private val chunk: ByteArray,
    private val sink: DigestingSink,
) : StorageProvider {
    override suspend fun openSource(file: TransferFile): FluxShareResult<FileSource> =
        FluxShareResult.Success(RepeatingChunkSource(file, chunk))

    override suspend fun createSink(file: TransferFile): FluxShareResult<FileSink> =
        FluxShareResult.Success(sink)
}
