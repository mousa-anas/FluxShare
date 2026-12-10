package app.fluxshare.transfer

import app.fluxshare.core.DeviceId
import app.fluxshare.core.DevicePlatform
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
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
 * Measures how much memory the secure data path allocates per chunk.
 *
 * The transfer runs over the same real TLS loopback pair as [SecureTransferTest],
 * but each side gets its own single-thread dispatcher, so every allocation of
 * that side is charged to one thread and can be read with
 * `com.sun.management.ThreadMXBean.getThreadAllocatedBytes`.
 *
 * The bound is deliberately generous: it is roughly three times the measured
 * value, so a slower JVM or a different TLS provider does not make the test
 * flaky, while still failing loudly if a chunk-sized array comes back into the
 * per-chunk path (one 256 KiB chunk per chunk would be 262_144 bytes).
 */
class DataPathAllocationTest {

    @Test
    fun `a secure transfer allocates far less than one chunk per chunk`() = runBlocking {
        val bean = ManagementFactory.getThreadMXBean() as? com.sun.management.ThreadMXBean
        assumeTrue(bean != null, "com.sun.management.ThreadMXBean is not available")
        assumeTrue(
            bean!!.isThreadAllocatedMemorySupported,
            "this JVM cannot report per-thread allocated bytes",
        )
        if (!bean.isThreadAllocatedMemoryEnabled) bean.isThreadAllocatedMemoryEnabled = true

        withTimeout(240_000) {
            val sender = node("allocation-sender")
            val receiver = node("allocation-receiver")
            val chunkSize = 256 * 1024
            val chunks = 256
            val totalBytes = chunkSize.toLong() * chunks
            val chunk = patterned(chunkSize, seed = 41)
            val files = listOf(TransferFile("payload", "payload.bin", totalBytes))

            val senderExecutor = Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "allocation-sender")
            }
            val receiverExecutor = Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "allocation-receiver")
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
                            storage = AllocationStorage(chunk),
                            security = receiver.security(receiverDispatcher),
                        )
                            .receive(listener) { TransferDecision.Accept }
                            .toList()
                    }
                    val engine = DefaultTransferEngine(
                        transport = TcpTransport(ioDispatcher = senderDispatcher),
                        storage = AllocationStorage(chunk),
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
                    val receiverBytes = bean.getThreadAllocatedBytes(receiverThreadId) - receiverBefore
                    val senderPerChunk = senderBytes / chunks
                    val receiverPerChunk = receiverBytes / chunks

                    println(
                        "data path allocation: sender=$senderBytes bytes " +
                            "($senderPerChunk per chunk), receiver=$receiverBytes bytes " +
                            "($receiverPerChunk per chunk), chunk=$chunkSize bytes",
                    )

                    assertEquals(TransferState.COMPLETED, sent.last().state)
                    assertEquals(TransferState.COMPLETED, received.last().state)
                    assertTrue(senderBytes > 0, "the sender thread reported no allocation")
                    assertTrue(receiverBytes > 0, "the receiver thread reported no allocation")
                    assertTrue(
                        senderPerChunk < MAX_SENDER_BYTES_PER_CHUNK,
                        "sender allocated $senderPerChunk bytes per $chunkSize-byte chunk, " +
                            "above the bound of $MAX_SENDER_BYTES_PER_CHUNK",
                    )
                    assertTrue(
                        receiverPerChunk < MAX_RECEIVER_BYTES_PER_CHUNK,
                        "receiver allocated $receiverPerChunk bytes per $chunkSize-byte chunk, " +
                            "above the bound of $MAX_RECEIVER_BYTES_PER_CHUNK",
                    )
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
        /**
         * Per-chunk allocation bounds, in bytes.
         *
         * Measured on this JVM after the low-allocation change: 54_188 bytes per
         * 256 KiB chunk on the sender and 70_344 on the receiver. The bounds are
         * about 3.6 times those values, so a slower JVM or another TLS provider
         * does not make the test flaky, and both stay below one 256 KiB chunk.
         *
         * The protocol layer itself allocates 80 bytes per frame when writing and
         * 472 when reading; the rest is the JDK TLS engine and the socket, which
         * work in 16 KiB records. Before the change the same transfer allocated
         * 1_099_445 bytes per chunk on the sender and 596_208 on the receiver, so
         * both bounds fail loudly if a chunk-sized copy comes back.
         */
        const val MAX_SENDER_BYTES_PER_CHUNK = 192 * 1024

        const val MAX_RECEIVER_BYTES_PER_CHUNK = 256 * 1024
    }
}

/** A source that repeats one chunk, so the test never holds 64 MiB in memory. */
private class RepeatingSource(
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

/** A sink that only counts bytes, so storage adds no allocation of its own. */
private class CountingSink(override val file: TransferFile) : FileSink {
    private var written = 0L

    override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
        written += length
    }

    override suspend fun commit(): FluxShareResult<TransferFile> =
        FluxShareResult.Success(file.copy(sizeBytes = written))

    override suspend fun abort() = Unit
}

/** Storage that neither buffers nor copies file content. */
private class AllocationStorage(private val chunk: ByteArray) : StorageProvider {
    override suspend fun openSource(file: TransferFile): FluxShareResult<FileSource> =
        FluxShareResult.Success(RepeatingSource(file, chunk))

    override suspend fun createSink(file: TransferFile): FluxShareResult<FileSink> =
        FluxShareResult.Success(CountingSink(file))
}
