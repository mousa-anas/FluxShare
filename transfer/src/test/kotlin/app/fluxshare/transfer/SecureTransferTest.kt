package app.fluxshare.transfer

import app.fluxshare.core.DeviceId
import app.fluxshare.core.DevicePlatform
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
import app.fluxshare.protocol.FluxFrame
import app.fluxshare.security.DefaultSessionSecurity
import app.fluxshare.security.DeviceIdentity
import app.fluxshare.security.InMemoryPeerTrustStore
import app.fluxshare.security.SecureSession
import app.fluxshare.security.SessionSecurity
import app.fluxshare.storage.LocalDirectoryStorageProvider
import app.fluxshare.storage.StorageProvider
import app.fluxshare.storage.TransferFile
import app.fluxshare.transport.Transport
import app.fluxshare.transport.TransportEndpoint
import app.fluxshare.transport.TransportListener
import app.fluxshare.transport.TransportSession
import app.fluxshare.transport.tcp.TcpTransport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * End-to-end tests with the real [DefaultSessionSecurity] over loopback TCP.
 *
 * The Phase 2 tests use a pass-through security fixture so their scripted
 * plaintext peers still work; these tests cover the secure path itself.
 */
class SecureTransferTest {

    @TempDir
    lateinit var directory: Path

    @Test
    fun `first transfer pairs both devices and the second prompts nobody`() = runBlocking {
        withTimeout(60_000) {
            val sender = node("pairing-sender")
            val receiver = node("pairing-receiver")
            val alpha = "pairing alpha".toByteArray()
            val beta = patterned(2048, seed = 21)
            val senderStorage = FakeStorage().apply {
                addFile("alpha", alpha)
                addFile("beta", beta)
            }
            val receiverStorage = FakeStorage()
            val files = listOf(
                TransferFile("alpha", "alpha.txt", alpha.size.toLong(), "text/plain"),
                TransferFile("beta", "beta.bin", beta.size.toLong()),
            )
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            try {
                repeat(2) { attempt ->
                    val receiving = async(Dispatchers.IO) {
                        TransferReceiver(receiverStorage, receiver.security())
                            .receive(listener) { incoming ->
                                assertEquals(sender.identity.deviceId, incoming.peer.id)
                                TransferDecision.Accept
                            }
                            .toList()
                    }
                    val sending = engine(sender, senderStorage, listener.endpoint.port)
                        .execute(request(receiver, files))
                        .toList()
                    val received = receiving.await()

                    assertEquals(TransferState.COMPLETED, sending.last().state, "transfer $attempt")
                    assertEquals(TransferState.COMPLETED, received.last().state, "transfer $attempt")
                    assertContentEquals(alpha, receiverStorage.received("alpha.txt"))
                    assertContentEquals(beta, receiverStorage.received("beta.bin"))
                }
                // One prompt each on the first transfer, then pins remember.
                assertEquals(1, sender.prompts.get())
                assertEquals(1, receiver.prompts.get())
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `file content and names never appear on the wire`() = runBlocking {
        withTimeout(60_000) {
            val sender = node("wire-sender")
            val receiver = node("wire-receiver")
            val marker = "FLUXSHARE-SECRET-CONTENT-MARKER-0123456789"
            val secretName = "top-secret-name.txt"
            val payload = "$marker ${patterned(512, seed = 3).size}".toByteArray()
            val storage = FakeStorage().apply { addFile("secret", payload) }
            val files = listOf(TransferFile("secret", secretName, payload.size.toLong(), "text/plain"))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            val recording = RecordingTransport(TcpTransport())
            try {
                val receiving = async(Dispatchers.IO) {
                    TransferReceiver(FakeStorage(), receiver.security())
                        .receive(listener) { TransferDecision.Accept }
                        .toList()
                }
                val sending = engine(sender, storage, listener.endpoint.port, transport = recording)
                    .execute(request(receiver, files))
                    .toList()
                receiving.await()

                assertEquals(TransferState.COMPLETED, sending.last().state)
                val wire = recording.recorded()
                assertTrue(wire.isNotEmpty(), "the client wrote nothing")
                assertTrue(!wire.containsBytes(marker.toByteArray()), "content marker leaked in clear")
                assertTrue(!wire.containsBytes(secretName.toByteArray()), "file name leaked in clear")
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `sender expecting another device fails and never sends a manifest`() = runBlocking {
        withTimeout(60_000) {
            val sender = node("expecting-sender")
            val receiver = node("unexpected-receiver")
            val storage = FakeStorage().apply { addFile("file", "hello".toByteArray()) }
            val receiverStorage = FakeStorage()
            val approvals = AtomicInteger()
            val files = listOf(TransferFile("file", "file.txt", 5, "text/plain"))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            val dropped = CopyOnWriteArrayList<FluxShareError>()
            try {
                val receiving = async(Dispatchers.IO) {
                    TransferReceiver(
                        receiverStorage,
                        receiver.security(),
                        onConnectionDropped = { dropped += it },
                    )
                        .receive(listener) { approvals.incrementAndGet(); TransferDecision.Accept }
                        .toList()
                }
                val progress = mutableListOf<TransferProgress>()
                val error = assertFailsWith<FluxShareError.SecurityFailure> {
                    engine(sender, storage, listener.endpoint.port)
                        .execute(
                            TransferRequest(
                                peer = PeerDevice(DeviceId("some-other-device"), "Other"),
                                direction = TransferDirection.SEND,
                                files = files,
                            ),
                        )
                        .collect { progress += it }
                }
                // The receiver drops the failed connection and keeps listening.
                withTimeout(10_000) { while (dropped.isEmpty()) delay(50) }
                receiving.cancelAndJoin()

                assertEquals(FluxShareError.SecurityFailure, error)
                assertEquals(TransferState.FAILED, progress.last().state)
                assertEquals(1, dropped.size, "the failed connection must be dropped")
                assertEquals(0, approvals.get(), "no manifest may reach the approval callback")
                assertTrue(receiverStorage.createdSinks.isEmpty())
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `a changed certificate fails with PeerIdentityChanged without a prompt`() = runBlocking {
        withTimeout(60_000) {
            // Same DeviceId, different key: the pin must catch the rotation.
            val pinned = testIdentity("rotated-device")
            val rotated = testIdentity("rotated-device")
            val receiver = Node(
                identity = testIdentity("rotating-receiver"),
                trust = InMemoryPeerTrustStore(
                    mapOf(DeviceId("rotated-device") to pinned.fingerprint),
                ),
            )
            fun senderFor(identity: DeviceIdentity) = Node(
                identity,
                InMemoryPeerTrustStore(
                    mapOf(receiver.identity.deviceId to receiver.identity.fingerprint),
                ),
            )
            val rotatedSender = senderFor(rotated)
            val legitSender = senderFor(pinned)

            val storage = FakeStorage().apply { addFile("file", patterned(256, seed = 8)) }
            val receiverStorage = FakeStorage()
            val files = listOf(TransferFile("file", "file.bin", 256))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            val dropped = CopyOnWriteArrayList<FluxShareError>()
            try {
                val receiving = async(Dispatchers.IO) {
                    TransferReceiver(
                        receiverStorage,
                        receiver.security(),
                        onConnectionDropped = { dropped += it },
                    )
                        .receive(listener) { TransferDecision.Accept }
                        .toList()
                }
                val rotatedOutcome = runCatching {
                    engine(rotatedSender, storage, listener.endpoint.port)
                        .execute(request(receiver, files))
                        .toList()
                }
                assertTrue(
                    rotatedOutcome.isFailure && rotatedOutcome.exceptionOrNull() is FluxShareError,
                    "the rotated certificate must fail, was $rotatedOutcome",
                )
                withTimeout(10_000) { while (dropped.isEmpty()) delay(50) }
                assertTrue(
                    dropped.single() is FluxShareError.PeerIdentityChanged,
                    "expected PeerIdentityChanged, was ${dropped.single()}",
                )

                // The same listener still accepts the real owner of that DeviceId.
                val sent = engine(legitSender, storage, listener.endpoint.port)
                    .execute(request(receiver, files))
                    .toList()
                val received = receiving.await()

                assertEquals(TransferState.COMPLETED, sent.last().state)
                assertEquals(TransferState.COMPLETED, received.last().state)
                assertEquals(1, dropped.size)
                assertEquals(0, receiver.prompts.get(), "a rotation must never prompt")
                assertEquals(0, legitSender.prompts.get())
                assertEquals(1, receiverStorage.createdSinks.size)
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `declined pairing fails the sender and never reaches approval`() = runBlocking {
        withTimeout(60_000) {
            val sender = node("decline-sender")
            val receiver = node("decline-receiver")
            val storage = FakeStorage().apply { addFile("file", patterned(128, seed = 4)) }
            val receiverStorage = FakeStorage()
            val approvals = AtomicInteger()
            val files = listOf(TransferFile("file", "file.bin", 128))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            val dropped = CopyOnWriteArrayList<FluxShareError>()
            try {
                val receiving = async(Dispatchers.IO) {
                    TransferReceiver(
                        receiverStorage,
                        receiver.security(accept = false),
                        onConnectionDropped = { dropped += it },
                    )
                        .receive(listener) { approvals.incrementAndGet(); TransferDecision.Accept }
                        .toList()
                }
                val progress = mutableListOf<TransferProgress>()
                assertFailsWith<FluxShareError> {
                    engine(sender, storage, listener.endpoint.port)
                        .execute(request(receiver, files))
                        .collect { progress += it }
                }
                // A declined pairing is a security failure before HELLO: dropped.
                withTimeout(10_000) { while (dropped.isEmpty()) delay(50) }
                receiving.cancelAndJoin()

                assertEquals(TransferState.FAILED, progress.last().state)
                assertTrue(progress.none { it.state == TransferState.COMPLETED })
                assertTrue(
                    dropped.single() is FluxShareError.SecurityFailure,
                    "expected SecurityFailure, was ${dropped.single()}",
                )
                assertEquals(0, approvals.get())
                assertTrue(receiverStorage.createdSinks.isEmpty())
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `receiver rejects a HELLO id that differs from the certificate`() = runBlocking {
        withTimeout(60_000) {
            val sender = node("hello-sender")
            val receiver = node("hello-receiver")
            val storage = FakeStorage().apply { addFile("file", patterned(64, seed = 6)) }
            val receiverStorage = FakeStorage()
            val approvals = AtomicInteger()
            val files = listOf(TransferFile("file", "file.bin", 64))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            sender.trust.trust(receiver.identity.deviceId, receiver.identity.fingerprint)
            receiver.trust.trust(sender.identity.deviceId, sender.identity.fingerprint)
            val forged = RelabeledSecurity(receiver.security(), DeviceId("impostor"))
            val dropped = CopyOnWriteArrayList<FluxShareError>()
            try {
                val receiving = async(Dispatchers.IO) {
                    TransferReceiver(
                        receiverStorage,
                        forged,
                        onConnectionDropped = { dropped += it },
                    )
                        .receive(listener) { approvals.incrementAndGet(); TransferDecision.Accept }
                        .toList()
                }
                val progress = mutableListOf<TransferProgress>()
                assertFailsWith<FluxShareError> {
                    engine(sender, storage, listener.endpoint.port)
                        .execute(request(receiver, files))
                        .collect { progress += it }
                }
                // There is no valid authenticated HELLO, so the connection is
                // dropped and the receiver keeps listening.
                withTimeout(10_000) { while (dropped.isEmpty()) delay(50) }
                receiving.cancelAndJoin()
                assertTrue(
                    dropped.single() is FluxShareError.ProtocolViolation,
                    "expected a protocol violation, was ${dropped.single()}",
                )

                assertEquals(0, approvals.get(), "a mismatched identity must never reach approval")
                assertTrue(receiverStorage.createdSinks.isEmpty())
                assertTrue(progress.none { it.state == TransferState.COMPLETED })
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `cutting the wire mid file fails both sides without completing`() = runBlocking {
        withTimeout(90_000) {
            val sender = node("truncate-sender")
            val receiver = node("truncate-receiver")
            val payload = patterned(1024 * 1024, seed = 13)
            val senderStorage = FakeStorage().apply { addFile("payload", payload) }
            val receiverStorage = FakeStorage()
            val files = listOf(TransferFile("payload", "payload.bin", payload.size.toLong()))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            val cutting = CuttingListener(listener, cutAfterBytes = 120_000)
            try {
                val receiving = async(Dispatchers.IO) {
                    runCatching {
                        TransferReceiver(receiverStorage, receiver.security())
                            .receive(cutting) { TransferDecision.Accept }
                            .toList()
                    }
                }
                val sending = async(Dispatchers.IO) {
                    runCatching {
                        engine(
                            sender,
                            senderStorage,
                            listener.endpoint.port,
                            chunkSizeBytes = 16 * 1024,
                        ).execute(request(receiver, files)).toList()
                    }
                }

                val receiverOutcome = receiving.await()
                val senderOutcome = sending.await()
                assertTrue(receiverOutcome.isFailure, "the receiver must notice the truncation")
                assertTrue(senderOutcome.isFailure, "the sender must fail, was $senderOutcome")
                assertTrue(
                    senderOutcome.getOrNull().orEmpty().none { it.state == TransferState.COMPLETED },
                )
                assertTrue(receiverStorage.allSinksFinalized)
                assertNull(
                    receiverStorage.received("payload.bin"),
                    "a truncated transfer must not deliver a file",
                )
                assertTrue(senderStorage.allSourcesClosed)
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `closing after the last digest without confirmation fails the sender`() = runBlocking {
        withTimeout(60_000) {
            val sender = node("confirm-sender")
            val remote = node("confirm-receiver")
            val payload = patterned(4096, seed = 17)
            val storage = FakeStorage().apply { addFile("payload", payload) }
            val files = listOf(TransferFile("payload", "payload.bin", payload.size.toLong()))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            try {
                val peerJob = async(Dispatchers.IO) {
                    val raw = listener.accept().requireSuccess("accept")
                    val secure = when (val secured = remote.security().acceptSecure(raw)) {
                        is FluxShareResult.Success -> secured.value
                        is FluxShareResult.Failure -> fail("peer security failed: ${secured.error}")
                    }
                    try {
                        val peer = Peer(secure)
                        peer.expectFrame<FluxFrame.Hello>()
                        val manifest = peer.expectFrame<FluxFrame.Manifest>().manifest
                        peer.stream.write(
                            FluxFrame.ManifestResponse(manifest.transferId, accepted = true),
                        )
                        peer.receiveAll(1)
                        // Return without TRANSFER_COMPLETE: the session closes.
                    } finally {
                        secure.close()
                    }
                }

                val progress = mutableListOf<TransferProgress>()
                assertFailsWith<FluxShareError> {
                    engine(sender, storage, listener.endpoint.port)
                        .execute(request(remote, files))
                        .collect { progress += it }
                }
                peerJob.await()

                assertEquals(TransferState.FAILED, progress.last().state)
                assertTrue(progress.none { it.state == TransferState.COMPLETED })
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `cancelling mid transfer over TLS ends CANCELLED and closes resources`() = runBlocking {
        withTimeout(90_000) {
            val sender = node("cancel-sender")
            val receiver = node("cancel-receiver")
            val payload = patterned(1024 * 1024, seed = 23)
            val senderStorage = FakeStorage().apply { addFile("payload", payload) }
            val receiverStorage = FakeStorage()
            val files = listOf(TransferFile("payload", "payload.bin", payload.size.toLong()))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            try {
                // The receiver is expected to fail once the sender closes.
                val receiving = async(Dispatchers.IO) {
                    runCatching {
                        TransferReceiver(receiverStorage, receiver.security())
                            .receive(listener) { TransferDecision.Accept }
                            .toList()
                    }
                }
                val transfer = engine(
                    sender,
                    senderStorage,
                    listener.endpoint.port,
                    chunkSizeBytes = 16 * 1024,
                )
                val progress = mutableListOf<TransferProgress>()
                val collector = launch(Dispatchers.IO) {
                    transfer.execute(request(receiver, files)).collect { sample ->
                        progress += sample
                        if (sample.state == TransferState.TRANSFERRING &&
                            sample.bytesTransferred > 0
                        ) {
                            transfer.cancel(sample.transferId)
                        }
                    }
                }
                collector.join()
                withTimeout(30_000) { receiving.await() }

                assertEquals(TransferState.CANCELLED, progress.last().state)
                assertTrue(progress.none { it.state == TransferState.COMPLETED })
                assertTrue(senderStorage.allSourcesClosed)
                withTimeout(10_000) {
                    while (!receiverStorage.allSinksFinalized) delay(10)
                }
                assertNull(
                    receiverStorage.received("payload.bin"),
                    "a cancelled transfer must not deliver a file",
                )
            } finally {
                listener.close()
            }
        }
    }

    @Test
    fun `a silent peer fails within the TLS handshake timeout`() = runBlocking {
        withTimeout(30_000) {
            val sender = node("handshake-sender")
            val storage = FakeStorage().apply { addFile("file", "data".toByteArray()) }
            val files = listOf(TransferFile("file", "file.txt", 4))
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            try {
                val silent = startPeer(listener) { remote -> remote.drain() }
                val progress = mutableListOf<TransferProgress>()
                val error = assertFailsWith<FluxShareError.SecurityFailure> {
                    engine(
                        sender,
                        storage,
                        listener.endpoint.port,
                        security = sender.security(handshakeTimeoutMillis = 300),
                    ).execute(
                        TransferRequest(
                            peer = PeerDevice(DeviceId("silent-peer"), "Silent"),
                            direction = TransferDirection.SEND,
                            files = files,
                        ),
                    ).collect { progress += it }
                }
                silent.await()

                assertEquals(FluxShareError.SecurityFailure, error)
                assertEquals(TransferState.FAILED, progress.last().state)
                assertTrue(progress.none { it.state == TransferState.COMPLETED })
            } finally {
                listener.close()
            }
        }
    }

    // --- helpers -----------------------------------------------------------

    @Test
    fun `an end-to-end transfer writes verified bytes into a real directory`() = runBlocking {
        withTimeout(60_000) {
            val sender = node("directory-sender")
            val receiver = node("directory-receiver")
            val alpha = patterned(50_000, seed = 31)
            val senderStorage = FakeStorage().apply {
                addFile("alpha", alpha)
                addFile("empty", ByteArray(0))
            }
            val receiverStorage = LocalDirectoryStorageProvider(directory)
            val files = listOf(
                TransferFile("alpha", "alpha.bin", alpha.size.toLong()),
                TransferFile("empty", "empty.txt", 0, "text/plain"),
            )
            val listener = TcpTransport().listen(0).requireSuccess("listen")
            try {
                val receiving = async(Dispatchers.IO) {
                    TransferReceiver(receiverStorage, receiver.security())
                        .receive(listener) { incoming ->
                            assertEquals(sender.identity.deviceId, incoming.peer.id)
                            TransferDecision.Accept
                        }
                        .toList()
                }
                val sending = engine(sender, senderStorage, listener.endpoint.port)
                    .execute(request(receiver, files))
                    .toList()
                val received = receiving.await()

                assertEquals(TransferState.COMPLETED, sending.last().state)
                assertEquals(TransferState.COMPLETED, received.last().state)
                assertContentEquals(alpha, Files.readAllBytes(directory.resolve("alpha.bin")))
                assertEquals(0L, Files.size(directory.resolve("empty.txt")))
                val stored = Files.list(directory).use { stream ->
                    stream.map { it.fileName.toString() }.sorted().toList()
                }
                assertEquals(listOf("alpha.bin", "empty.txt"), stored)
            } finally {
                listener.close()
            }
        }
    }

    private class Node(
        val identity: DeviceIdentity,
        var trust: InMemoryPeerTrustStore = InMemoryPeerTrustStore(),
    ) {
        val prompts = AtomicInteger()

        val peerDevice: PeerDevice = PeerDevice(
            id = identity.deviceId,
            displayName = "Device ${identity.deviceId.value}",
            platform = DevicePlatform.UNKNOWN,
        )

        fun security(
            accept: Boolean = true,
            handshakeTimeoutMillis: Long = 15_000,
        ): DefaultSessionSecurity = DefaultSessionSecurity(
            identity = identity,
            trustStore = trust,
            confirmPairing = { _, _, _ ->
                prompts.incrementAndGet()
                accept
            },
            handshakeTimeoutMillis = handshakeTimeoutMillis,
        )
    }

    private suspend fun node(id: String): Node = Node(testIdentity(id))

    private fun request(peer: Node, files: List<TransferFile>) = TransferRequest(
        peer = peer.peerDevice,
        direction = TransferDirection.SEND,
        files = files,
    )

    private suspend fun engine(
        sender: Node,
        storage: StorageProvider,
        port: Int,
        chunkSizeBytes: Int = 64 * 1024,
        security: SessionSecurity = sender.security(),
        transport: Transport = TcpTransport(),
    ) = DefaultTransferEngine(
        transport = transport,
        storage = storage,
        localDevice = PeerDevice(
            id = sender.identity.deviceId,
            displayName = "Sender",
            platform = DevicePlatform.ANDROID,
        ),
        localIdentity = sender.identity,
        security = security,
        endpoints = PeerEndpointResolver {
            FluxShareResult.Success(TransportEndpoint("127.0.0.1", port))
        },
        chunkSizeBytes = chunkSizeBytes,
    )

    /** Delegates the real handshake but relabels the authenticated identity. */
    private class RelabeledSecurity(
        private val delegate: SessionSecurity,
        private val forged: DeviceId,
    ) : SessionSecurity {
        override suspend fun secure(
            session: TransportSession,
            remoteDeviceId: DeviceId,
        ): FluxShareResult<SecureSession> = delegate.secure(session, remoteDeviceId)

        override suspend fun acceptSecure(
            session: TransportSession,
        ): FluxShareResult<SecureSession> =
            when (val result = delegate.acceptSecure(session)) {
                is FluxShareResult.Success ->
                    FluxShareResult.Success(RelabeledSession(result.value, forged))
                is FluxShareResult.Failure -> result
            }
    }

    private class RelabeledSession(
        private val delegate: SecureSession,
        override val remoteDeviceId: DeviceId,
    ) : SecureSession {
        override val endpoint get() = delegate.endpoint

        override val isOpen get() = delegate.isOpen

        override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int =
            delegate.read(buffer, offset, length)

        override suspend fun write(buffer: ByteArray, offset: Int, length: Int) =
            delegate.write(buffer, offset, length)

        override suspend fun close() = delegate.close()
    }

    /** Records every raw byte the client writes, after TLS encryption. */
    private class RecordingTransport(private val delegate: Transport) : Transport {
        private val buffer = ByteArrayOutputStream()

        fun recorded(): ByteArray = synchronized(buffer) { buffer.toByteArray() }

        override val name get() = delegate.name

        override suspend fun connect(endpoint: TransportEndpoint): FluxShareResult<TransportSession> =
            when (val connected = delegate.connect(endpoint)) {
                is FluxShareResult.Success ->
                    FluxShareResult.Success(RecordingSession(connected.value, buffer))
                is FluxShareResult.Failure -> connected
            }

        override suspend fun listen(port: Int): FluxShareResult<TransportListener> =
            delegate.listen(port)
    }

    private class RecordingSession(
        private val delegate: TransportSession,
        private val out: ByteArrayOutputStream,
    ) : TransportSession {
        override val endpoint get() = delegate.endpoint

        override val isOpen get() = delegate.isOpen

        override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int =
            delegate.read(buffer, offset, length)

        override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
            synchronized(out) { out.write(buffer, offset, length) }
            delegate.write(buffer, offset, length)
        }

        override suspend fun close() = delegate.close()
    }

    /** Cuts the accepted session once this many inbound bytes were read. */
    private class CuttingListener(
        private val delegate: TransportListener,
        private val cutAfterBytes: Long,
    ) : TransportListener {
        override val endpoint get() = delegate.endpoint

        override suspend fun accept(): FluxShareResult<TransportSession> =
            when (val accepted = delegate.accept()) {
                is FluxShareResult.Success ->
                    FluxShareResult.Success(CuttingSession(accepted.value, cutAfterBytes))
                is FluxShareResult.Failure -> accepted
            }

        override suspend fun close() = delegate.close()
    }

    private class CuttingSession(
        private val delegate: TransportSession,
        private val cutAfterBytes: Long,
    ) : TransportSession {
        private var received = 0L

        override val endpoint get() = delegate.endpoint

        override val isOpen get() = delegate.isOpen

        override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (received >= cutAfterBytes) {
                delegate.close()
                return -1
            }
            val count = delegate.read(buffer, offset, length)
            if (count > 0) received += count
            return count
        }

        override suspend fun write(buffer: ByteArray, offset: Int, length: Int) =
            delegate.write(buffer, offset, length)

        override suspend fun close() = delegate.close()
    }
}

private fun ByteArray.containsBytes(needle: ByteArray): Boolean {
    if (needle.isEmpty() || needle.size > size) return false
    outer@ for (start in 0..(size - needle.size)) {
        for (index in needle.indices) {
            if (this[start + index] != needle[index]) continue@outer
        }
        return true
    }
    return false
}
