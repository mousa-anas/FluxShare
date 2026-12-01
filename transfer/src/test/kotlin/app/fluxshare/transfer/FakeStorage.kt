package app.fluxshare.transfer

import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.storage.FileSink
import app.fluxshare.storage.FileSource
import app.fluxshare.storage.StorageProvider
import app.fluxshare.storage.TransferFile
import java.io.ByteArrayOutputStream

/**
 * In-memory [StorageProvider] that remembers every source and sink it handed
 * out and can throw platform-style exceptions on request.
 *
 * It follows the [FileSink] contract: content written to a sink only becomes a
 * received file when that sink is committed, so [received] returns `null` for a
 * file whose sink was abandoned or aborted. Colliding names are handed out as
 * `name (1).ext`, like a real provider.
 */
internal class FakeStorage : StorageProvider {
    private val contents = LinkedHashMap<String, ByteArray>()
    private val delivered = LinkedHashMap<String, ByteArray>()

    val openedSources = mutableListOf<FakeSource>()
    val createdSinks = mutableListOf<FakeSink>()

    /** Simulates a provider that throws instead of returning a failure. */
    var failOpenSource: Exception? = null
    var failRead: Exception? = null
    var failCreateSink: Exception? = null
    var failWrite: Exception? = null
    var failCommit: Exception? = null

    fun addFile(handle: String, bytes: ByteArray) {
        contents[handle] = bytes
    }

    /** The bytes of a committed file, or `null` when nothing was delivered. */
    fun received(handle: String): ByteArray? = synchronized(delivered) { delivered[handle]?.copyOf() }

    /** Publishes [bytes] under a free name derived from [name], returning it. */
    fun publish(name: String, bytes: ByteArray): String = synchronized(delivered) {
        var candidate = name
        var attempt = 0
        while (delivered.containsKey(candidate)) {
            attempt++
            candidate = collisionName(name, attempt)
        }
        delivered[candidate] = bytes.copyOf()
        candidate
    }

    val allSourcesClosed: Boolean
        get() = openedSources.all { it.closed }

    val allSinksFinalized: Boolean
        get() = createdSinks.all { it.committed || it.aborted }

    val allSinksCommitted: Boolean
        get() = createdSinks.isNotEmpty() && createdSinks.all { it.committed }

    override suspend fun openSource(file: TransferFile): FluxShareResult<FileSource> {
        failOpenSource?.let { throw it }
        val bytes = contents[file.handle]
            ?: return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
        return FluxShareResult.Success(FakeSource(file, bytes, failRead).also { openedSources += it })
    }

    override suspend fun createSink(file: TransferFile): FluxShareResult<FileSink> {
        failCreateSink?.let { throw it }
        val sink = FakeSink(
            file = file,
            failWrite = failWrite,
            failCommit = { failCommit },
            publish = ::publish,
        )
        createdSinks += sink
        return FluxShareResult.Success(sink)
    }

    private fun collisionName(name: String, index: Int): String {
        val dot = name.lastIndexOf('.')
        return if (dot > 0) {
            "${name.substring(0, dot)} ($index)${name.substring(dot)}"
        } else {
            "$name ($index)"
        }
    }
}

internal class FakeSource(
    override val file: TransferFile,
    private val bytes: ByteArray,
    private val failWith: Exception? = null,
) : FileSource {
    private var position = 0

    @Volatile
    var closed: Boolean = false
        private set

    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        failWith?.let { throw it }
        if (position >= bytes.size) return -1
        val count = minOf(length, bytes.size - position)
        bytes.copyInto(buffer, offset, position, position + count)
        position += count
        return count
    }

    override suspend fun close() {
        closed = true
    }
}

internal class FakeSink(
    override val file: TransferFile,
    private val failWrite: Exception?,
    private val failCommit: () -> Exception?,
    private val publish: (String, ByteArray) -> String,
) : FileSink {
    private val out = ByteArrayOutputStream()

    @Volatile
    var committed: Boolean = false
        private set

    @Volatile
    var aborted: Boolean = false
        private set

    /** The file as finally stored; `null` until [commit] succeeds. */
    @Volatile
    var finalFile: TransferFile? = null
        private set

    /** Everything written so far, committed or not. */
    val bytes: ByteArray
        get() = synchronized(out) { out.toByteArray() }

    override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
        check(!committed && !aborted) { "Sink for ${file.name} is already finalized" }
        failWrite?.let { throw it }
        synchronized(out) { out.write(buffer, offset, length) }
    }

    override suspend fun commit(): FluxShareResult<TransferFile> {
        if (committed) return FluxShareResult.Success(requireNotNull(finalFile))
        if (aborted) return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
        failCommit()?.let { throw it }

        val content = bytes
        val name = publish(file.name, content)
        val stored = file.copy(handle = name, name = name, sizeBytes = content.size.toLong())
        finalFile = stored
        committed = true
        return FluxShareResult.Success(stored)
    }

    override suspend fun abort() {
        // A committed file is already delivered; aborting it is a no-op.
        if (committed) return
        aborted = true
    }
}
