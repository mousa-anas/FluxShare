package app.fluxshare.transfer

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
import app.fluxshare.protocol.FluxFrame
import app.fluxshare.protocol.FluxFrameStream
import app.fluxshare.storage.TransferFile
import app.fluxshare.transport.Transport
import app.fluxshare.transport.TransportEndpoint
import app.fluxshare.transport.TransportListener
import app.fluxshare.transport.TransportSession
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Blocked frame writes must not stall a transfer forever: a peer that stops
 * reading is bounded by [app.fluxshare.transfer.TransferReceiver]'s and
 * `DefaultTransferEngine`'s `dataIdleTimeoutMillis`.
 */
class TransferWriteTimeoutTest {

    @Test
    fun `a sender fails within the write timeout when the receiver stops reading`() = runBlocking {
        withTimeout(20_000) {
            val wire = BackpressureWire(toServerCapacity = 16 * 1024, toClientCapacity = 16 * 1024)
            val size = 512 * 1024
            val storage = FakeStorage().apply { addFile("file", patterned(size, seed = 3)) }
            val identity = testIdentity("local-device")
            val peer = async(Dispatchers.IO) {
                val stream = FluxFrameStream(wire.server)
                stream.read() // HELLO
                val manifest = stream.read() as FluxFrame.Manifest
                stream.write(
                    FluxFrame.ManifestResponse(manifest.manifest.transferId, accepted = true),
                )
                delay(10_000) // never reads the file data
            }
            val engine = DefaultTransferEngine(
                transport = FakeTransport(wire.client),
                storage = storage,
                localDevice = PeerDevice(DeviceId("local-device"), "Sender"),
                localIdentity = identity,
                security = passThroughSecurity(),
                endpoints = PeerEndpointResolver {
                    FluxShareResult.Success(TransportEndpoint("memory", 1))
                },
                chunkSizeBytes = 8 * 1024,
                dataIdleTimeoutMillis = 400,
            )

            val progress = mutableListOf<TransferProgress>()
            val started = System.currentTimeMillis()
            val error = assertFailsWith<FluxShareError.PeerUnavailable> {
                engine.execute(
                    TransferRequest(
                        peer = PeerDevice(DeviceId("peer-device"), "Receiver"),
                        direction = TransferDirection.SEND,
                        files = listOf(TransferFile("file", "file.bin", size.toLong())),
                    ),
                ).collect { progress += it }
            }
            val elapsed = System.currentTimeMillis() - started

            assertEquals(FluxShareError.PeerUnavailable, error)
            assertEquals(TransferState.FAILED, progress.last().state)
            assertTrue(elapsed < 5_000, "the stalled write must time out, took $elapsed ms")
            assertTrue(storage.allSourcesClosed, "the source must be released")
            peer.cancel()
        }
    }

    @Test
    fun `a receiver fails within the write timeout when the sender stops reading`() = runBlocking {
        withTimeout(20_000) {
            // Zero capacity: the receiver's first frame write blocks immediately.
            val wire = BackpressureWire(toServerCapacity = 16 * 1024, toClientCapacity = 0)
            val storage = FakeStorage()
            val manifest = manifestOf(entryOf("file.bin", 4))
            val offerSent = CompletableDeferred<Unit>()
            val peer = async(Dispatchers.IO) {
                val stream = FluxFrameStream(wire.client)
                stream.write(
                    FluxFrame.Hello(PeerDevice(DeviceId("peer-device"), "Peer")),
                )
                stream.write(FluxFrame.Manifest(manifest))
                offerSent.complete(Unit)
                delay(10_000) // never reads the response
            }

            offerSent.await()
            val progress = mutableListOf<TransferProgress>()
            val started = System.currentTimeMillis()
            val error = assertFailsWith<FluxShareError.PeerUnavailable> {
                TransferReceiver(storage, passThroughSecurity(), dataIdleTimeoutMillis = 400)
                    .receive(SingleConnectionListener(wire.server)) { TransferDecision.Accept }
                    .collect { progress += it }
            }
            val elapsed = System.currentTimeMillis() - started

            assertEquals(FluxShareError.PeerUnavailable, error)
            assertEquals(TransferState.FAILED, progress.last().state)
            assertTrue(elapsed < 5_000, "the stalled write must time out, took $elapsed ms")
            assertTrue(storage.createdSinks.isEmpty())
            peer.cancel()
        }
    }
}

/** An in-memory session pair whose pipes apply real backpressure. */
private class BackpressureWire(toServerCapacity: Int, toClientCapacity: Int) {
    private val toServer = BoundedPipe(toServerCapacity)
    private val toClient = BoundedPipe(toClientCapacity)

    val client: TransportSession = PipeSession("client", toServer, toClient)
    val server: TransportSession = PipeSession("server", toClient, toServer)
}

/** A byte pipe that accepts at most [capacity] unread bytes. */
private class BoundedPipe(private val capacity: Int) {
    private val mutex = Mutex()
    private val chunks = ArrayDeque<ByteArray>()
    private var used = 0
    private var closed = false
    private val readable = Channel<Unit>(Channel.CONFLATED)
    private val writable = Channel<Unit>(Channel.CONFLATED)

    suspend fun write(bytes: ByteArray) {
        var offset = 0
        while (offset < bytes.size) {
            var taken = 0
            var done = false
            mutex.withLock {
                if (closed) {
                    done = true
                } else {
                    val space = capacity - used
                    if (space > 0) {
                        taken = minOf(space, bytes.size - offset)
                        chunks.addLast(bytes.copyOfRange(offset, offset + taken))
                        used += taken
                    }
                }
            }
            when {
                done -> throw FluxShareError.PeerUnavailable
                taken > 0 -> {
                    offset += taken
                    readable.trySend(Unit)
                }

                else -> writable.receive()
            }
        }
    }

    suspend fun read(destination: ByteArray, offset: Int, length: Int): Int {
        while (true) {
            var copied = 0
            var finished = false
            mutex.withLock {
                if (used == 0) {
                    if (closed) finished = true
                } else {
                    while (copied < length && chunks.isNotEmpty()) {
                        val head = chunks.first()
                        val take = minOf(length - copied, head.size)
                        System.arraycopy(head, 0, destination, offset + copied, take)
                        copied += take
                        if (take == head.size) {
                            chunks.removeFirst()
                        } else {
                            chunks[0] = head.copyOfRange(take, head.size)
                        }
                    }
                    used -= copied
                }
            }
            when {
                finished -> return -1
                copied > 0 -> {
                    writable.trySend(Unit)
                    return copied
                }

                else -> readable.receive()
            }
        }
    }

    suspend fun close() {
        mutex.withLock { closed = true }
        readable.trySend(Unit)
        writable.trySend(Unit)
    }
}

private class PipeSession(
    host: String,
    private val outbound: BoundedPipe,
    private val inbound: BoundedPipe,
) : TransportSession {
    override val endpoint: TransportEndpoint = TransportEndpoint(host, 1)

    @Volatile
    private var closed = false

    override val isOpen: Boolean get() = !closed

    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int =
        if (closed) -1 else inbound.read(buffer, offset, length)

    override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
        if (closed) throw FluxShareError.PeerUnavailable
        outbound.write(buffer.copyOfRange(offset, offset + length))
    }

    override suspend fun close() {
        closed = true
        outbound.close()
        inbound.close()
    }
}

private class FakeTransport(private val session: TransportSession) : Transport {
    override val name: String = "memory"

    override suspend fun connect(endpoint: TransportEndpoint): FluxShareResult<TransportSession> =
        FluxShareResult.Success(session)

    override suspend fun listen(port: Int): FluxShareResult<TransportListener> =
        FluxShareResult.Failure(FluxShareError.NetworkUnavailable)
}

private class SingleConnectionListener(
    private val session: TransportSession,
) : TransportListener {
    override val endpoint: TransportEndpoint = TransportEndpoint("memory", 1)

    private val handingOut = AtomicBoolean(false)

    override suspend fun accept(): FluxShareResult<TransportSession> =
        if (handingOut.compareAndSet(false, true)) {
            FluxShareResult.Success(session)
        } else {
            FluxShareResult.Failure(FluxShareError.Unexpected("No more connections."))
        }

    override suspend fun close() = Unit
}
