package app.fluxshare.transfer

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
import app.fluxshare.protocol.FluxFrame
import app.fluxshare.protocol.FluxFrameStream
import app.fluxshare.protocol.FluxManifest
import app.fluxshare.protocol.IncrementalSha256
import app.fluxshare.protocol.ManifestEntry
import app.fluxshare.protocol.ProtocolErrorCode
import app.fluxshare.security.SecureSession
import app.fluxshare.security.SessionSecurity
import app.fluxshare.storage.FileSink
import app.fluxshare.storage.StorageProvider
import app.fluxshare.storage.TransferFile
import app.fluxshare.transport.TransportListener
import app.fluxshare.transport.TransportSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicReference

/**
 * Receives files from one sending FluxShare device over an accepted session.
 *
 * [receive] keeps listening: any device on the network can reach the listening
 * port, so a connection that fails before a valid, authenticated `HELLO`
 * (security failure, handshake or handshake-read timeout, malformed frame
 * before `HELLO`, peer disconnect, or a `HELLO` naming a device other than the
 * certificate's) is dropped and closed and the receiver accepts the next one.
 * [maxDroppedConnections] tunes that budget. Above it the receiver still keeps
 * listening, but waits [DROPPED_CONNECTION_BACKOFF_MILLIS] before it accepts the
 * next connection, so a flood of bad connections costs time but never ends a
 * receiving session. A failure after a valid authenticated `HELLO` — manifest,
 * approval, data, confirmation — ends the transfer exactly as before.
 *
 * Connections are handled sequentially, which means a slow unauthenticated
 * peer can occupy the receiver for up to [handshakeTimeoutMillis] before it is
 * dropped (a slowloris). Run the receiver behind a network that only a LAN can
 * reach, or shorten the handshake timeout, when that matters.
 *
 * The frame sequence is validated before anything is written: the sender's
 * `HELLO` and `MANIFEST` are read, the manifest is validated by the protocol
 * codec, and only then is [onApproval] asked. File content is read only after
 * the transfer is accepted, so a rejected offer never touches storage.
 *
 * Every file is streamed into a [FileSink] from the [StorageProvider] while its
 * SHA-256 digest is computed, and the digest is compared with the sender's
 * `FILE_DIGEST` (and the manifest digest when the sender supplied one). A
 * mismatch sends `ERROR(CHECKSUM_MISMATCH)` and fails the transfer. Once a file
 * is verified it is committed through [FileSink.commit]; after all files are
 * committed the receiver sends `TRANSFER_COMPLETE`, then closes the session.
 *
 * Committing is per file and happens before `TRANSFER_COMPLETE`, so a file the
 * user has already received is never lost because a later file fails: files
 * committed earlier in the same transfer stay, and only the file being written
 * when the transfer fails is discarded. Every failure, timeout, disconnect,
 * end of stream or protocol violation aborts the in-progress sink, so an
 * unfinished file is never visible under its final name.
 *
 * Waiting is bounded: [handshakeTimeoutMillis] covers `HELLO`/`MANIFEST` and
 * [dataIdleTimeoutMillis] covers each wait for the next frame *and* every frame
 * this side writes (`MANIFEST_RESPONSE`, `TRANSFER_COMPLETE`, `ERROR`), so a
 * peer that stops reading cannot stall the receiver. The time spent in
 * [onApproval] is not counted. On expiry the session is closed and the transfer
 * fails with [FluxShareError.PeerUnavailable].
 *
 * Cancelling the collecting coroutine closes the listener, which unblocks a
 * pending accept, and closes any open session; the in-progress sink is aborted
 * under [NonCancellable], so no partial file is left as a final file.
 *
 * **Security:** the accepted session is authenticated and encrypted by
 * [security] before any frame is read, and the `HELLO` device id must equal the
 * certificate's `DeviceId`; a mismatch is dropped like any other pre-`HELLO`
 * failure and the transfer never reaches [onApproval] or storage. Error frames
 * are only ever written through a [SecureSession], never through the raw
 * pre-authentication session. The peer exposed to [onApproval] is built from
 * the authenticated id, while its display name is self-asserted, untrusted text
 * that is stripped of control characters and length-limited.
 */
class TransferReceiver(
    private val storage: StorageProvider,
    private val security: SessionSecurity,
    private val handshakeTimeoutMillis: Long = DEFAULT_HANDSHAKE_TIMEOUT_MILLIS,
    private val dataIdleTimeoutMillis: Long = DEFAULT_DATA_IDLE_TIMEOUT_MILLIS,
    private val maxDroppedConnections: Int = DEFAULT_MAX_DROPPED_CONNECTIONS,
    private val onConnectionDropped: (FluxShareError) -> Unit = {},
) {

    init {
        require(handshakeTimeoutMillis > 0) {
            "handshakeTimeoutMillis must be positive, was $handshakeTimeoutMillis"
        }
        require(dataIdleTimeoutMillis > 0) {
            "dataIdleTimeoutMillis must be positive, was $dataIdleTimeoutMillis"
        }
        require(maxDroppedConnections > 0) {
            "maxDroppedConnections must be positive, was $maxDroppedConnections"
        }
    }

    /**
     * Accepts connections until one transfer completes or fails. A connection
     * that fails before a valid `HELLO` is dropped and counted; after more than
     * [maxDroppedConnections] drops the receiver still listens and pauses
     * [DROPPED_CONNECTION_BACKOFF_MILLIS] before accepting again.
     *
     * The accepted session is owned and closed by this flow. The listener is
     * owned by the caller, except that cancelling the collecting coroutine
     * closes it so a pending accept can return.
     */
    fun receive(
        listener: TransportListener,
        onApproval: suspend (IncomingTransfer) -> TransferDecision,
    ): Flow<TransferProgress> = channelFlow {
        val out = channel
        val sessionRef = AtomicReference<TransportSession?>(null)
        val sinkRef = AtomicReference<FileSink?>(null)
        var failure: FluxShareError? = null

        val job = launch(start = CoroutineStart.LAZY) {
            var dropped = 0
            var backOff = false
            try {
                while (true) {
                    // Pause after a drop, with the previous session already
                    // closed, when the budget is spent. Cancelling the receiver
                    // cancels this delay too.
                    if (backOff) {
                        backOff = false
                        delay(DROPPED_CONNECTION_BACKOFF_MILLIS)
                    }
                    val raw = listener.accept().orThrow()
                    sessionRef.set(raw)

                    var reporter: TransferProgressReporter? = null
                    var offerAccepted = false
                    try {
                        // Nothing is read from the peer before it is authenticated.
                        val session = when (val secured = security.acceptSecure(raw)) {
                            is FluxShareResult.Success -> secured.value
                            is FluxShareResult.Failure -> throw secured.error
                        }
                        sessionRef.set(session)
                        val stream = FluxFrameStream(session)

                        val hello = withTransferTimeout(handshakeTimeoutMillis, session) {
                            stream.readExpecting<FluxFrame.Hello>("a hello frame")
                        }
                        val manifest = withTransferTimeout(handshakeTimeoutMillis, session) {
                            stream.readExpecting<FluxFrame.Manifest>("a manifest frame").manifest
                        }

                        // The announced identity must be the one TLS proved;
                        // otherwise a device could pose as another (paired or
                        // trusted) peer.
                        if (hello.peer.id != session.remoteDeviceId) {
                            throw ReceiverFailure(
                                FluxShareError.ProtocolViolation(
                                    "HELLO announced ${hello.peer.id.value} but the certificate proves " +
                                        "${session.remoteDeviceId.value}.",
                                ),
                                ProtocolErrorCode.PROTOCOL_VIOLATION,
                            )
                        }
                        // From here the offer is authenticated; failures below
                        // end this transfer instead of being dropped.
                        offerAccepted = true

                        val progress = TransferProgressReporter(
                            out = out,
                            transferId = manifest.transferId,
                            totalBytes = manifest.totalBytes,
                        )
                        reporter = progress
                        // The local transfer id is only known once the manifest arrived.
                        progress.emit(TransferState.CONNECTING)
                        progress.emit(TransferState.AWAITING_APPROVAL)

                        // Deliberately outside every timeout: a human is deciding.
                        val decision = onApproval(
                            IncomingTransfer(
                                peer = authenticatedPeer(hello, session.remoteDeviceId),
                                transferId = manifest.transferId,
                                files = manifest.files,
                            ),
                        )
                        when (decision) {
                            is TransferDecision.Accept -> {
                                writeFrame(session, stream) {
                                    FluxFrame.ManifestResponse(manifest.transferId, accepted = true)
                                }
                                progress.emit(TransferState.TRANSFERRING)
                                receiveFiles(stream, session, manifest, progress, sinkRef)
                                // The sender only reports success after this frame.
                                writeFrame(session, stream) {
                                    FluxFrame.TransferComplete(manifest.transferId)
                                }
                                progress.emit(TransferState.COMPLETED)
                            }

                            is TransferDecision.Reject -> {
                                writeFrame(session, stream) {
                                    FluxFrame.ManifestResponse(
                                        transferId = manifest.transferId,
                                        accepted = false,
                                        reason = decision.reason.toWireText(),
                                    )
                                }
                                throw ReceiverFailure(FluxShareError.TransferRejected, reply = null)
                            }
                        }
                        return@launch
                    } catch (e: CancellationException) {
                        reporter?.emitTerminal(TransferState.CANCELLED)
                        return@launch
                    } catch (e: Exception) {
                        val (error, reply) = e.toReceiverFailure()
                        replyWithError(sessionRef.get(), reply, error.message)
                        if (!offerAccepted) {
                            dropped++
                            onConnectionDropped(error)
                            // Never stop listening because of unauthenticated
                            // peers; past the budget, slow down instead.
                            backOff = dropped > maxDroppedConnections
                            continue
                        }
                        // A failure after a valid HELLO ends the transfer as before.
                        failure = error
                        reporter?.emit(TransferState.FAILED)
                        return@launch
                    } finally {
                        withContext(NonCancellable) {
                            // Abort must never mask the original failure.
                            sinkRef.get()?.let { sink -> runCatching { sink.abort() } }
                            sinkRef.set(null)
                            sessionRef.get()?.let { session -> runCatching { session.close() } }
                            sessionRef.set(null)
                        }
                    }
                }
            } catch (e: CancellationException) {
                // The collector is gone; the outer finally closes the listener.
            } catch (e: Exception) {
                failure = e.toReceiverFailure().first
            }
        }

        job.start()
        var cancelled = false
        try {
            job.join()
        } catch (e: CancellationException) {
            cancelled = true
            throw e
        } finally {
            // Closing here unblocks a pending accept and read before the worker
            // is awaited; blocking socket I/O ignores cancellation alone.
            withContext(NonCancellable) {
                sessionRef.get()?.let { session -> runCatching { session.close() } }
                if (cancelled) runCatching { listener.close() }
                job.cancelAndJoin()
            }
        }

        failure?.let { throw it }
    }

    /** Writes one frame, bounded by the data idle timeout. */
    private suspend fun writeFrame(
        session: TransportSession,
        stream: FluxFrameStream,
        frame: () -> FluxFrame,
    ) {
        withTransferTimeout(dataIdleTimeoutMillis, session) { stream.write(frame()) }
    }

    private suspend fun receiveFiles(
        stream: FluxFrameStream,
        session: TransportSession,
        manifest: FluxManifest,
        reporter: TransferProgressReporter,
        sinkRef: AtomicReference<FileSink?>,
    ) {
        var index = 0
        var offset = 0L
        var hasher = IncrementalSha256()
        var sink: FileSink? = null

        suspend fun openSink(entry: ManifestEntry): FileSink {
            // `handle` is only a hint for the provider: on receive there is no
            // platform reference yet, so the validated name is used.
            val file = TransferFile(
                handle = entry.name,
                name = entry.name,
                sizeBytes = entry.sizeBytes,
                mimeType = entry.mimeType,
            )
            val created = storageCall {
                when (val opened = storage.createSink(file)) {
                    is FluxShareResult.Success -> opened.value
                    is FluxShareResult.Failure ->
                        throw ReceiverFailure(opened.error, ProtocolErrorCode.TRANSFER_FAILED)
                }
            }
            sink = created
            sinkRef.set(created)
            return created
        }

        while (index < manifest.files.size) {
            val entry = manifest.files[index]
            val next = withTransferTimeout(dataIdleTimeoutMillis, session) { stream.readNext() }
                ?: throw ReceiverFailure(
                    FluxShareError.Unexpected(
                        "The sender disconnected after $index of ${manifest.files.size} files.",
                    ),
                    reply = null,
                )

            when (next) {
                // The chunk view is only valid until the next read, so it is
                // written and hashed here, before the loop reads again.
                is FluxFrameStream.ReadResult.DataChunk -> {
                    if (next.fileIndex != index) {
                        throw ReceiverFailure(
                            FluxShareError.ProtocolViolation(
                                "Data for file ${next.fileIndex} arrived while file $index was expected.",
                            ),
                            ProtocolErrorCode.PROTOCOL_VIOLATION,
                        )
                    }
                    if (next.length == 0) {
                        throw ReceiverFailure(
                            FluxShareError.ProtocolViolation(
                                "File \"${entry.name}\" received an empty data frame.",
                            ),
                            ProtocolErrorCode.PROTOCOL_VIOLATION,
                        )
                    }
                    if (next.offset != offset) {
                        throw ReceiverFailure(
                            FluxShareError.ProtocolViolation(
                                "File \"${entry.name}\" chunk starts at ${next.offset} instead of $offset.",
                            ),
                            ProtocolErrorCode.PROTOCOL_VIOLATION,
                        )
                    }
                    if (next.length.toLong() > entry.sizeBytes - offset) {
                        throw ReceiverFailure(
                            FluxShareError.ProtocolViolation(
                                "File \"${entry.name}\" exceeds its declared size of ${entry.sizeBytes} bytes.",
                            ),
                            ProtocolErrorCode.TRANSFER_FAILED,
                        )
                    }

                    val target = sink ?: openSink(entry)
                    storageCall { target.write(next.buffer, 0, next.length) }
                    hasher.update(next.buffer, offset = 0, length = next.length)
                    offset += next.length
                    reporter.advance(next.length.toLong())
                }

                is FluxFrameStream.ReadResult.Frame -> when (val frame = next.frame) {
                is FluxFrame.FileDigest -> {
                    if (frame.fileIndex != index) {
                        throw ReceiverFailure(
                            FluxShareError.ProtocolViolation(
                                "Digest for file ${frame.fileIndex} arrived while file $index was expected.",
                            ),
                            ProtocolErrorCode.PROTOCOL_VIOLATION,
                        )
                    }
                    // A zero-byte file has no data frame, but it still becomes a file.
                    val target = sink ?: openSink(entry)

                    if (offset != entry.sizeBytes) {
                        throw ReceiverFailure(
                            FluxShareError.ProtocolViolation(
                                "File \"${entry.name}\" ended after $offset of ${entry.sizeBytes} bytes.",
                            ),
                            ProtocolErrorCode.TRANSFER_FAILED,
                        )
                    }

                    val digest = hasher.digest()
                    if (!digest.contentEquals(frame.sha256)) {
                        throw ReceiverFailure(
                            FluxShareError.Unexpected("Checksum mismatch for file \"${entry.name}\"."),
                            ProtocolErrorCode.CHECKSUM_MISMATCH,
                        )
                    }
                    entry.sha256?.let { expected ->
                        if (!expected.contentEquals(digest)) {
                            throw ReceiverFailure(
                                FluxShareError.Unexpected(
                                    "File \"${entry.name}\" does not match the manifest digest.",
                                ),
                                ProtocolErrorCode.CHECKSUM_MISMATCH,
                            )
                        }
                    }

                    // The file is delivered only now. A failed commit fails
                    // the transfer with the mapped storage error, before the
                    // sender is told the transfer completed.
                    when (val committed = storageCall { target.commit() }) {
                        is FluxShareResult.Success -> Unit
                        is FluxShareResult.Failure -> throw ReceiverFailure(
                            committed.error,
                            ProtocolErrorCode.TRANSFER_FAILED,
                        )
                    }
                    sink = null
                    sinkRef.set(null)
                    index++
                    offset = 0L
                    hasher = IncrementalSha256()
                }

                is FluxFrame.Error -> throw ReceiverFailure(frame.toTransferError(), reply = null)

                else -> throw ReceiverFailure(
                    FluxShareError.ProtocolViolation(
                        "The sender sent ${frameName(frame)} while file content was expected.",
                    ),
                    ProtocolErrorCode.PROTOCOL_VIOLATION,
                )
                }
            }
        }
    }

    /**
     * Builds the peer shown to the user from the authenticated identity.
     *
     * Only the display name and platform come from `HELLO`; the id can never be
     * chosen by the peer. The name is self-asserted text, so control characters
     * are removed and its length is bounded before it reaches any UI.
     */
    private fun authenticatedPeer(hello: FluxFrame.Hello, remoteDeviceId: DeviceId): PeerDevice =
        PeerDevice(
            id = remoteDeviceId,
            displayName = hello.peer.displayName.toWireText(MAX_DISPLAY_NAME_BYTES)
                ?: DEFAULT_DISPLAY_NAME,
            platform = hello.peer.platform,
        )

    /**
     * Writes an error frame, but only through an authenticated, encrypted
     * session: the raw pre-authentication session must never receive protocol
     * bytes, and the write is bounded so a peer that stops reading cannot stall
     * the receiver.
     */
    private suspend fun replyWithError(
        session: TransportSession?,
        code: ProtocolErrorCode?,
        message: String?,
    ) {
        val secure = session as? SecureSession ?: return
        if (code == null || !secure.isOpen) return
        runCatching {
            withTransferTimeout(dataIdleTimeoutMillis, secure) {
                FluxFrameStream(secure).writeErrorQuietly(code, message)
            }
        }
    }

    companion object {
        /** Time allowed for `HELLO` and `MANIFEST` after a session is accepted. */
        const val DEFAULT_HANDSHAKE_TIMEOUT_MILLIS: Long = 15 * 1_000L

        /** Longest silence tolerated while waiting for the next file frame or write. */
        const val DEFAULT_DATA_IDLE_TIMEOUT_MILLIS: Long = 30 * 1_000L

        /**
         * Connections that may fail before a valid authenticated `HELLO` before
         * the receiver starts pausing between attempts. Reaching it never ends
         * the flow.
         */
        const val DEFAULT_MAX_DROPPED_CONNECTIONS: Int = 20

        /**
         * Pause the receiver waits between accepted connections once more than
         * [maxDroppedConnections] peers failed before a valid `HELLO`.
         */
        internal const val DROPPED_CONNECTION_BACKOFF_MILLIS: Long = 250L

        /** Byte budget for the self-asserted display name shown to the user. */
        internal const val MAX_DISPLAY_NAME_BYTES: Int = 128

        internal const val DEFAULT_DISPLAY_NAME: String = "Unknown device"
    }
}
