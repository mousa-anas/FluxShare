package app.fluxshare.storage

import app.fluxshare.core.FluxShareResult

/**
 * Writable side of a file taking part in a transfer.
 *
 * A sink owns a staging area, never the final file. The staged content only
 * becomes visible at the destination when [commit] succeeds.
 *
 * **Contract**
 * - A sink that was neither committed nor aborted must never leave a visible
 *   final file behind. Abandoning a sink without finalizing it is a resource
 *   leak, not a delivery.
 * - [commit] and [abort] are idempotent and release every resource the sink
 *   holds. Calling [commit] twice returns the same stored file; calling
 *   [abort] twice does nothing the second time.
 * - [abort] after [commit] is a no-op: a committed file is already delivered.
 * - [commit] never overwrites an existing file; a colliding name is resolved
 *   by the provider, so the returned [TransferFile] is the file as finally
 *   stored and its name may differ from [file]'s name.
 * - Neither method throws for platform failures; they are mapped onto
 *   [app.fluxshare.core.FluxShareError.StorageUnavailable].
 */
interface FileSink {
    val file: TransferFile

    /** Writes exactly [length] bytes from [buffer], starting at [offset]. */
    suspend fun write(buffer: ByteArray, offset: Int = 0, length: Int = buffer.size)

    /**
     * Publishes everything written so far as the final file.
     *
     * @return the file as finally stored, including the resolved name.
     */
    suspend fun commit(): FluxShareResult<TransferFile>

    /** Discards everything written. Never throws, and is safe after [commit]. */
    suspend fun abort()
}
