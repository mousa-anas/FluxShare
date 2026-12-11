package app.fluxshare.transfer

import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
import app.fluxshare.core.TransferId
import app.fluxshare.protocol.FluxFrame
import app.fluxshare.protocol.FluxFrameStream
import app.fluxshare.protocol.IncrementalSha256
import app.fluxshare.protocol.ManifestEntry
import app.fluxshare.protocol.ManifestValidator
import app.fluxshare.security.DeviceIdentity
import app.fluxshare.security.SecureSession
import app.fluxshare.security.SessionSecurity
import app.fluxshare.storage.FileSource
import app.fluxshare.storage.StorageProvider
import app.fluxshare.storage.TransferFile
import app.fluxshare.transport.Transport
import app.fluxshare.transport.TransportSession
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/**
 * Sends files with the FluxShare frame protocol over any [Transport].
 *
 * The engine streams each file from a [FileSource] into a reusable buffer, so a
 * file is never held in memory, and hashes it while sending. One
 * `FILE_DIGEST` frame closes every file; the receiver verifies it and answers
 * with `TRANSFER_COMPLETE` once all files are verified.
 *
 * Lifecycle: [execute] emits `CONNECTING`, `AWAITING_APPROVAL`,
 * `TRANSFERRING` and finally `COMPLETED`, `FAILED` or `CANCELLED`. A failed
 * transfer emits its final `FAILED` sample and then throws the
 * [FluxShareError]; a cancelled one only emits `CANCELLED`, so callers can
 * distinguish the two without treating cancellation as an error.
 *
 * Waiting is bounded: [approvalTimeoutMillis] covers the receiver's decision
 * and [dataIdleTimeoutMillis] covers the final acknowledgement. On expiry the
 * session is closed (a blocking socket read ignores cancellation) and the
 * transfer fails with [FluxShareError.PeerUnavailable].
 *
 * **Security:** every transfer is encrypted and mutually authenticated. The raw
 * transport session is handed to [security] before a single protocol frame is
 * written, and the connection fails (with the security error unchanged) when
 * the peer cannot be authenticated. The `HELLO` device id is always
 * [localIdentity]'s certificate id, which [localDevice]'s id must match, so the
 * identity a peer authenticates and the identity the protocol announces cannot
 * diverge.
 */
class DefaultTransferEngine(
    private val transport: Transport,
    private val storage: StorageProvider,
    private val localDevice: PeerDevice,
    private val localIdentity: DeviceIdentity,
    private val security: SessionSecurity,
    private val endpoints: PeerEndpointResolver,
    chunkSizeBytes: Int = TransferChunking.DEFAULT_CHUNK_SIZE_BYTES,
    private val approvalTimeoutMillis: Long = DEFAULT_APPROVAL_TIMEOUT_MILLIS,
    private val dataIdleTimeoutMillis: Long = DEFAULT_DATA_IDLE_TIMEOUT_MILLIS,
) : TransferEngine {

    private val chunkSizeBytes: Int = TransferChunking.requireValid(chunkSizeBytes)
    private val active = ConcurrentHashMap<TransferId, ActiveTransfer>()

    init {
        require(localDevice.id == localIdentity.deviceId) {
            "localDevice.id must be the certificate DeviceId; HELLO may not assert a different identity."
        }
        require(approvalTimeoutMillis > 0) {
            "approvalTimeoutMillis must be positive, was $approvalTimeoutMillis"
        }
        require(dataIdleTimeoutMillis > 0) {
            "dataIdleTimeoutMillis must be positive, was $dataIdleTimeoutMillis"
        }
    }

    override fun execute(request: TransferRequest): Flow<TransferProgress> {
        require(request.direction == TransferDirection.SEND) {
            "DefaultTransferEngine only sends; a ${request.direction} request belongs to TransferReceiver."
        }

        return channelFlow {
            val transferId = TransferId.new()
            // Build and validate the manifest before anything is opened: an
            // invalid request must fail without a connection and without a
            // single frame on the wire. The validator sums the sizes with
            // Math.addExact and maps an overflow to ProtocolViolation, so the
            // total used for progress is always a safe, checked value.
            val manifest = ManifestValidator.validate(
                transferId = transferId,
                files = request.files.map { file ->
                    ManifestEntry(
                        name = file.name,
                        sizeBytes = file.sizeBytes,
                        mimeType = file.mimeType,
                    )
                },
            )
            val out = channel
            val reporter = TransferProgressReporter(
                out = out,
                transferId = transferId,
                totalBytes = manifest.totalBytes,
            )
            val entry = ActiveTransfer()
            active[transferId] = entry
            var failure: FluxShareError? = null

            val job = launch(start = CoroutineStart.LAZY) {
                var session: TransportSession? = null
                try {
                    reporter.emit(TransferState.CONNECTING)
                    val connected = connect(request, entry)
                    session = connected
                    // Only protocol frames travel on the authenticated session.
                    val stream = FluxFrameStream(connected)

                    withTransferTimeout(dataIdleTimeoutMillis, connected) {
                        stream.write(FluxFrame.Hello(localDevice))
                    }

                    withTransferTimeout(dataIdleTimeoutMillis, connected) {
                        stream.write(FluxFrame.Manifest(manifest))
                    }

                    reporter.emit(TransferState.AWAITING_APPROVAL)
                    awaitApproval(stream, connected, transferId)

                    reporter.emit(TransferState.TRANSFERRING)
                    sendFiles(stream, connected, request.files, reporter)

                    awaitOutcome(stream, connected, transferId)
                    // An explicit cancel() may have closed the session between the
                    // last read and here; that is a cancellation, not a success.
                    if (entry.cancelled) throw CancellationException("Transfer was cancelled")
                    reporter.emit(TransferState.COMPLETED)
                } catch (e: CancellationException) {
                    reporter.emitTerminal(TransferState.CANCELLED)
                } catch (e: Exception) {
                    if (entry.cancelled) {
                        reporter.emitTerminal(TransferState.CANCELLED)
                    } else {
                        failure = e.toTransferFailure()
                        reporter.emit(TransferState.FAILED)
                    }
                } finally {
                    withContext(NonCancellable) {
                        session?.let { session -> runCatching { session.close() } }
                    }
                }
            }

            entry.job = job
            try {
                job.start()
                try {
                    job.join()
                } finally {
                    // Closing here unblocks a read that external cancellation
                    // interrupted, then wait for the worker to release its files.
                    withContext(NonCancellable) {
                        entry.session?.let { session -> runCatching { session.close() } }
                        job.cancelAndJoin()
                    }
                }
            } finally {
                active.remove(transferId)
            }

            failure?.let { throw it }
        }
    }

    override suspend fun cancel(transferId: TransferId) {
        val entry = active[transferId] ?: return
        entry.cancelled = true
        // A cancelled caller must still release the socket: closing a secure
        // session suspends on its own I/O, which an already-cancelled coroutine
        // would abort before reaching the transport.
        withContext(NonCancellable) {
            entry.session?.let { session -> runCatching { session.close() } }
        }
        entry.job?.cancel()
    }

    /**
     * Connects and authenticates the peer before anything is sent.
     *
     * The raw session is registered as soon as it exists so [cancel] can close
     * it during the handshake; afterwards the secure session replaces it, and
     * closing either one closes the underlying transport.
     */
    private suspend fun connect(
        request: TransferRequest,
        entry: ActiveTransfer,
    ): SecureSession {
        val endpoint = when (val resolved = endpoints.resolve(request.peer)) {
            is FluxShareResult.Success -> resolved.value
            is FluxShareResult.Failure -> throw resolved.error
        }
        val raw = when (val connected = transport.connect(endpoint)) {
            is FluxShareResult.Success -> connected.value
            is FluxShareResult.Failure -> throw connected.error
        }
        entry.session = raw

        // A security failure is surfaced unchanged (SecurityFailure,
        // PeerIdentityChanged, PeerUnavailable) and nothing is written.
        val secure = when (val secured = security.secure(raw, request.peer.id)) {
            is FluxShareResult.Success -> secured.value
            is FluxShareResult.Failure -> throw secured.error
        }
        entry.session = secure
        return secure
    }

    private suspend fun awaitApproval(
        stream: FluxFrameStream,
        session: TransportSession,
        transferId: TransferId,
    ) {
        val response = withTransferTimeout(approvalTimeoutMillis, session) { stream.read() }
            ?: throw FluxShareError.Unexpected(
                "The receiver closed the session before answering the manifest.",
            )
        if (response !is FluxFrame.ManifestResponse) {
            throw FluxShareError.ProtocolViolation(
                "Expected a manifest response but received ${frameName(response)}.",
            )
        }
        if (response.transferId != transferId) {
            throw FluxShareError.ProtocolViolation(
                "Manifest response is for transfer ${response.transferId.value}, not ${transferId.value}.",
            )
        }
        if (!response.accepted) throw FluxShareError.TransferRejected
    }

    private suspend fun sendFiles(
        stream: FluxFrameStream,
        session: TransportSession,
        files: List<TransferFile>,
        reporter: TransferProgressReporter,
    ) {
        // One reusable buffer for the whole transfer: no file is ever buffered whole.
        val buffer = ByteArray(chunkSizeBytes)
        files.forEachIndexed { index, file ->
            val source = openSource(file)
            withStorageClose(close = { source.close() }) {
                val digest = IncrementalSha256()
                var offset = 0L
                while (offset < file.sizeBytes) {
                    val wanted = minOf(chunkSizeBytes.toLong(), file.sizeBytes - offset).toInt()
                    val read = storageCall { source.read(buffer, offset = 0, length = wanted) }
                    if (read < 0) {
                        throw FluxShareError.Unexpected(
                            "File \"${file.name}\" ended after $offset of ${file.sizeBytes} bytes.",
                        )
                    }
                    if (read == 0) {
                        throw FluxShareError.Unexpected(
                            "The storage provider made no progress while reading \"${file.name}\".",
                        )
                    }
                    if (read > wanted) {
                        throw FluxShareError.Unexpected(
                            "The storage provider returned $read bytes for a $wanted-byte read.",
                        )
                    }

                    // A receiver that stops reading must not stall the sender
                    // forever: the watchdog closes the session after the idle
                    // timeout and the write then fails with PeerUnavailable.
                    // The frame is built into the stream's reusable buffer, so
                    // the chunk is never copied into a fresh array.
                    withTransferTimeout(dataIdleTimeoutMillis, session) {
                        stream.writeData(
                            fileIndex = index,
                            offset = offset,
                            buffer = buffer,
                            bufferOffset = 0,
                            length = read,
                        )
                    }
                    digest.update(buffer, offset = 0, length = read)
                    offset += read
                    reporter.advance(read.toLong())
                }
                withTransferTimeout(dataIdleTimeoutMillis, session) {
                    stream.write(FluxFrame.FileDigest(fileIndex = index, sha256 = digest.digest()))
                }
            }
        }
    }

    /** Waits for the receiver's verification: only a matching confirmation is success. */
    private suspend fun awaitOutcome(
        stream: FluxFrameStream,
        session: TransportSession,
        transferId: TransferId,
    ) {
        val last = withTransferTimeout(dataIdleTimeoutMillis, session) { stream.read() }
            ?: throw FluxShareError.Unexpected(
                "The receiver closed the session without confirmation.",
            )
        when (last) {
            is FluxFrame.TransferComplete -> {
                if (last.transferId != transferId) {
                    throw FluxShareError.ProtocolViolation(
                        "The receiver confirmed transfer ${last.transferId.value}, not ${transferId.value}.",
                    )
                }
            }

            is FluxFrame.Error -> throw last.toTransferError()

            else -> throw FluxShareError.ProtocolViolation(
                "The receiver sent ${frameName(last)} instead of confirming the transfer.",
            )
        }
    }

    private suspend fun openSource(file: TransferFile): FileSource =
        storageCall {
            when (val opened = storage.openSource(file)) {
                is FluxShareResult.Success -> opened.value
                is FluxShareResult.Failure -> throw opened.error
            }
        }

    companion object {
        /** A human is deciding whether to accept, so this is generous. */
        const val DEFAULT_APPROVAL_TIMEOUT_MILLIS: Long = 5 * 60 * 1_000L

        /** Longest silence tolerated while waiting for the final confirmation. */
        const val DEFAULT_DATA_IDLE_TIMEOUT_MILLIS: Long = 30 * 1_000L
    }
}
