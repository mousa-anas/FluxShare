package app.fluxshare.storage.android

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.storage.FileNameSanitizer
import app.fluxshare.storage.FileSink
import app.fluxshare.storage.FileSource
import app.fluxshare.storage.StorageProvider
import app.fluxshare.storage.TransferFile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.concurrent.ThreadLocalRandom

/**
 * How a [SafFileSink] publishes its staged document.
 */
enum class SafCommitStrategy {
    /**
     * Preferred: the content is written to a staging document that the provider
     * lets us rename, so the final name only ever exists complete.
     */
    RENAME_ON_COMMIT,

    /**
     * Fallback for providers that cannot rename documents (some cloud and USB
     * providers): the content is written straight to the final name, so a
     * partial file is visible until [FileSink.commit] or [FileSink.abort].
     */
    DIRECT_WRITE,
}

/** Which staging name the provider accepted when the sink was created. */
enum class SafStagingName {
    /** The hidden `.fluxshare-<hex>.part` name worked. */
    HIDDEN_DOT,

    /** The hidden name was rejected, the plain `fluxshare-<hex>.part` worked. */
    PLAIN,

    /** No staging document could be created; the sink writes directly. */
    NOT_USED,
}

/** One child of the destination folder, for the dev Storage Lab screen. */
data class SafEntry(
    val uri: String,
    val name: String,
    val sizeBytes: Long,
)

/**
 * [StorageProvider] for a Storage Access Framework tree the user picked.
 *
 * The provider is bound to one tree [Uri] and only ever creates documents in
 * its root document. Every `ContentResolver`/`DocumentsContract` call is a
 * blocking binder call, so all of them run on [ioDispatcher].
 *
 * **Receiving.** `createSink` sanitizes the name with [FileNameSanitizer] and
 * creates a staging document named `.fluxshare-<16 hex>.part` (falling back to
 * `fluxshare-<16 hex>.part` when a provider rejects hidden names). If the
 * provider reports `FLAG_SUPPORTS_RENAME`, the sink uses
 * [SafCommitStrategy.RENAME_ON_COMMIT]: on commit the staging document is
 * renamed onto the first free `name (n).ext` and the name the provider actually
 * stored is read back. Otherwise the staging document is removed and the sink
 * uses [SafCommitStrategy.DIRECT_WRITE], which writes the final file in place
 * and therefore shows a partial file until commit or abort.
 *
 * **Sending.** `file.handle` must be a `content://` URI; any other scheme is
 * refused. The document is opened read-only and read on [ioDispatcher].
 *
 * **Failures.** Every platform exception (`SecurityException`,
 * `FileNotFoundException`, `IllegalArgumentException`, `IllegalStateException`,
 * `UnsupportedOperationException`, `IOException`, binder death, ...) becomes
 * [FluxShareError.StorageUnavailable]; no platform exception escapes. A missing
 * persisted read+write grant on the tree fails every operation the same way.
 */
class SafStorageProvider(
    private val contentResolver: ContentResolver,
    treeUri: Uri,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val maxCollisionAttempts: Int = DEFAULT_MAX_COLLISION_ATTEMPTS,
) : StorageProvider {

    /** The tree this provider writes into. */
    val treeUri: Uri = treeUri

    /** Root document of the tree, or `null` when [treeUri] is not a tree URI. */
    val rootDocumentUri: Uri? = try {
        DocumentsContract.buildDocumentUriUsingTree(
            this.treeUri,
            DocumentsContract.getTreeDocumentId(this.treeUri),
        )
    } catch (e: Exception) {
        null
    }

    // ---------------------------------------------------------------- sending

    override suspend fun openSource(file: TransferFile): FluxShareResult<FileSource> =
        withContext(ioDispatcher) {
            try {
                val uri = Uri.parse(file.handle)
                if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
                    // file://, http://, ... are not documents this provider owns.
                    return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                }
                val descriptor = contentResolver.openFileDescriptor(uri, "r")
                    ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                FluxShareResult.Success(SafSource(file, descriptor, ioDispatcher))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            }
        }

    // -------------------------------------------------------------- receiving

    override suspend fun createSink(file: TransferFile): FluxShareResult<FileSink> {
        val finalName = when (val sanitized = FileNameSanitizer.sanitize(file.name)) {
            is FluxShareResult.Success -> sanitized.value
            is FluxShareResult.Failure -> return FluxShareResult.Failure(
                FluxShareError.StorageUnavailable,
            )
        }
        return withContext(ioDispatcher) {
            var created: Uri? = null
            try {
                val root = usableRoot()
                    ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                val setup = prepareDocument(root, finalName)
                    ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                created = setup.documentUri
                val descriptor = contentResolver.openFileDescriptor(setup.documentUri, "wt")
                    ?: throw IOException("The provider did not open ${setup.documentUri}.")
                created = null
                FluxShareResult.Success(
                    SafFileSink(
                        file = file.copy(name = setup.initialName),
                        contentResolver = contentResolver,
                        treeUri = treeUri,
                        directoryUri = root,
                        documentUri = setup.documentUri,
                        strategy = setup.strategy,
                        stagingName = setup.stagingName,
                        initialName = setup.initialName,
                        descriptor = descriptor,
                        ioDispatcher = ioDispatcher,
                        maxCollisionAttempts = maxCollisionAttempts,
                    ),
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A document created but not opened must not be left behind.
                created?.let { runCatching { DocumentsContract.deleteDocument(contentResolver, it) } }
                FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            }
        }
    }

    /**
     * Lists the destination folder's children, including leftover staging
     * documents. Used by the dev Storage Lab to inspect the folder.
     */
    suspend fun listChildren(): FluxShareResult<List<SafEntry>> = withContext(ioDispatcher) {
        try {
            val root = usableRoot()
                ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            val children = SafDocuments.children(contentResolver, treeUri, root)
                ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            FluxShareResult.Success(children)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            FluxShareResult.Failure(FluxShareError.StorageUnavailable)
        }
    }

    private class SinkSetup(
        val documentUri: Uri,
        val strategy: SafCommitStrategy,
        val stagingName: SafStagingName,
        val initialName: String,
    )

    /**
     * Creates either a renamable staging document or, when the provider cannot
     * rename, a document already at its final collision-free name.
     */
    private fun prepareDocument(root: Uri, finalName: String): SinkSetup? {
        var acceptedStaging: SafStagingName = SafStagingName.NOT_USED
        for ((variant, prefix) in STAGING_NAMES) {
            val document = createDocument(root, prefix + randomHex() + STAGING_SUFFIX) ?: continue
            acceptedStaging = variant
            val flags = SafDocuments.flags(contentResolver, document)
            if (
                flags != null &&
                (flags and DocumentsContract.Document.FLAG_SUPPORTS_RENAME.toLong()) != 0L
            ) {
                return SinkSetup(
                    documentUri = document,
                    strategy = SafCommitStrategy.RENAME_ON_COMMIT,
                    stagingName = variant,
                    initialName = finalName,
                )
            }
            // No rename support: this provider gets a file written in place.
            runCatching { DocumentsContract.deleteDocument(contentResolver, document) }
            break
        }

        val directName = freeName(root, finalName) ?: return null
        val document = createDocument(root, directName) ?: return null
        return SinkSetup(
            documentUri = document,
            strategy = SafCommitStrategy.DIRECT_WRITE,
            stagingName = acceptedStaging,
            initialName = directName,
        )
    }

    private fun freeName(root: Uri, baseName: String): String? {
        val entries = SafDocuments.children(contentResolver, treeUri, root) ?: return null
        val taken = entries.mapTo(mutableSetOf()) { it.name }
        var index = 0
        while (index < maxCollisionAttempts) {
            val candidate = if (index == 0) {
                baseName
            } else {
                FileNameSanitizer.withCollisionIndex(baseName, index)
            }
            if (candidate !in taken) return candidate
            index++
        }
        return null
    }

    private fun createDocument(root: Uri, name: String): Uri? = try {
        DocumentsContract.createDocument(contentResolver, root, MIME_TYPE, name)
    } catch (e: Exception) {
        null
    }

    private fun randomHex(): String {
        val random = ThreadLocalRandom.current()
        val builder = StringBuilder(HEX_DIGITS)
        repeat(HEX_DIGITS) { builder.append(HEX[random.nextInt(HEX.length)]) }
        return builder.toString()
    }

    private fun usableRoot(): Uri? {
        val root = rootDocumentUri ?: return null
        if (!hasPersistedPermission()) return null
        return root
    }

    private fun hasPersistedPermission(): Boolean = try {
        contentResolver.persistedUriPermissions.any { permission ->
            permission.uri == treeUri && permission.isReadPermission && permission.isWritePermission
        }
    } catch (e: Exception) {
        false
    }

    companion object {
        /** How many `name (n).ext` alternatives are tried before giving up. */
        const val DEFAULT_MAX_COLLISION_ATTEMPTS: Int = 1_000

        private const val MIME_TYPE = "application/octet-stream"
        private const val STAGING_SUFFIX = ".part"
        private const val HEX_DIGITS = 16
        private const val HEX = "0123456789abcdef"

        private val STAGING_NAMES = listOf(
            SafStagingName.HIDDEN_DOT to ".fluxshare-",
            SafStagingName.PLAIN to "fluxshare-",
        )
    }
}

/**
 * Document creation that stages content under a short, random name and
 * publishes it on [commit], or writes in place when the provider cannot rename.
 *
 * State transitions are short, non-suspending and guarded by a plain lock, so a
 * second `commit()` and an `abort()` racing with it see a consistent state.
 */
class SafFileSink internal constructor(
    override val file: TransferFile,
    private val contentResolver: ContentResolver,
    private val treeUri: Uri,
    private val directoryUri: Uri,
    private val documentUri: Uri,
    /** Strategy the provider could offer when this sink was created. */
    val strategy: SafCommitStrategy,
    /** Staging name the provider accepted when this sink was created. */
    val stagingName: SafStagingName,
    private val initialName: String,
    descriptor: ParcelFileDescriptor,
    private val ioDispatcher: CoroutineDispatcher,
    private val maxCollisionAttempts: Int,
) : FileSink {

    private val lock = Any()
    private var descriptor: ParcelFileDescriptor? = descriptor
    private var channel: FileChannel? = FileOutputStream(descriptor.fileDescriptor).channel
    private var state: State = State.Open
    private var storedFile: TransferFile? = null
    private var bytesWritten: Long = 0L

    /**
     * Uri the staging document was renamed to, once [DocumentsContract.renameDocument]
     * succeeded. After that [documentUri] is stale, so cleanup must delete this
     * one instead: a failed read-back already leaves a complete file behind.
     */
    private var renamedUri: Uri? = null

    /** Set by the first [discardQuietly] so cleanup runs at most once. */
    private var discarded: Boolean = false

    private enum class State { Open, Committing, Committed, Aborted }

    override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
        val target = synchronized(lock) {
            if (state != State.Open) throw IOException("The sink for \"${file.name}\" is closed.")
            channel ?: throw IOException("The sink for \"${file.name}\" has no channel.")
        }
        withContext(ioDispatcher) {
            val wrapped = ByteBuffer.wrap(buffer, offset, length)
            while (wrapped.hasRemaining()) {
                target.write(wrapped)
            }
        }
        synchronized(lock) { bytesWritten += length }
    }

    override suspend fun commit(): FluxShareResult<TransferFile> {
        synchronized(lock) {
            when (state) {
                State.Committed -> return FluxShareResult.Success(storedFile ?: file)
                State.Aborted, State.Committing ->
                    return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                State.Open -> state = State.Committing
            }
        }

        return withContext(ioDispatcher) {
            // Publishing must not be cancelled half-way: a cancelled commit could
            // leave a document the caller believes was never written.
            withContext(NonCancellable) {
                try {
                    // (a) Durability is best effort; virtual providers reject fsync.
                    try {
                        descriptor?.fileDescriptor?.sync()
                    } catch (e: Exception) {
                        // SyncFailedException, UnsupportedOperationException, ...
                    }
                    // (b) Cloud providers report write failures when closing.
                    closeDescriptor()
                    synchronized(lock) { channel = null }
                    publish()
                } catch (e: CancellationException) {
                    discardQuietly()
                    synchronized(lock) { state = State.Aborted }
                    throw e
                } catch (e: Exception) {
                    discardQuietly()
                    synchronized(lock) { state = State.Aborted }
                    FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                }
            }
        }
    }

    override suspend fun abort() {
        // Cleanup must run even from an already cancelled coroutine.
        withContext(ioDispatcher + NonCancellable) {
            synchronized(lock) {
                if (state == State.Committed || state == State.Aborted) return@withContext
                state = State.Aborted
            }
            discardQuietly()
            Unit
        }
    }

    /**
     * Renames the staging document to the first free name (or reads the direct
     * document back), then reports the name the provider actually stored.
     */
    private fun publish(): FluxShareResult<TransferFile> {
        if (strategy == SafCommitStrategy.DIRECT_WRITE) {
            // The document is already at its final name; never rename it.
            val stored = SafDocuments.document(contentResolver, documentUri) ?: return failed()
            return succeeded(stored)
        }

        val taken = SafDocuments.children(contentResolver, treeUri, directoryUri)
            ?.mapTo(mutableSetOf()) { it.name }
            ?: return failed()
        var index = 0
        while (index < maxCollisionAttempts) {
            val candidate = if (index == 0) {
                initialName
            } else {
                FileNameSanitizer.withCollisionIndex(initialName, index)
            }
            index++
            if (candidate in taken) continue
            val renamed = try {
                DocumentsContract.renameDocument(contentResolver, documentUri, candidate)
            } catch (e: Exception) {
                // Most likely a name collision we did not see; try the next one.
                null
            }
            if (renamed != null) {
                // Remember it before reading back: if the read fails, the cleanup
                // in failed() must delete the renamed document, not the stale one.
                synchronized(lock) { renamedUri = renamed }
                val stored = SafDocuments.document(contentResolver, renamed)
                return if (stored == null) failed() else succeeded(stored)
            }
            // renameDocument() returns null for ANY failure, not only a name
            // collision, so retrying blindly would fire up to
            // maxCollisionAttempts useless binder calls. Re-list the folder and
            // only try the next candidate when this name now exists there (a
            // collision created after our listing); otherwise fail immediately.
            val children = SafDocuments.children(contentResolver, treeUri, directoryUri)
                ?: return failed()
            if (children.none { it.name == candidate }) return failed()
            taken += candidate
        }
        return failed()
    }

    private fun succeeded(stored: SafEntry): FluxShareResult<TransferFile> {
        val result = TransferFile(
            handle = stored.uri,
            name = stored.name,
            sizeBytes = if (stored.sizeBytes >= 0) stored.sizeBytes else bytesWritten,
            mimeType = file.mimeType,
        )
        synchronized(lock) {
            state = State.Committed
            storedFile = result
        }
        return FluxShareResult.Success(result)
    }

    private fun failed(): FluxShareResult<TransferFile> {
        discardQuietly()
        synchronized(lock) { state = State.Aborted }
        return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
    }

    /** Closes the descriptor; a failing close is a failed commit. */
    private fun closeDescriptor() {
        val open = descriptor ?: return
        descriptor = null
        open.close()
    }

    /** Closes the descriptor and deletes the document this sink owns, once. */
    private fun discardQuietly() {
        val pending = synchronized(lock) {
            val open = descriptor
            descriptor = null
            channel = null
            if (discarded) {
                null
            } else {
                discarded = true
                open to (renamedUri ?: documentUri)
            }
        } ?: return
        runCatching { pending.first?.close() }
        runCatching { DocumentsContract.deleteDocument(contentResolver, pending.second) }
    }
}

/** Reads one SAF document on [ioDispatcher]. */
internal class SafSource(
    override val file: TransferFile,
    private val descriptor: ParcelFileDescriptor,
    private val ioDispatcher: CoroutineDispatcher,
) : FileSource {

    private val lock = Any()
    private val channel: FileChannel = FileInputStream(descriptor.fileDescriptor).channel
    private var closed = false

    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        val target = synchronized(lock) {
            if (closed) throw IOException("The source for \"${file.name}\" is closed.")
            channel
        }
        // Reading a document is a binder call: never block the caller.
        return withContext(ioDispatcher) {
            target.read(ByteBuffer.wrap(buffer, offset, length))
        }
    }

    override suspend fun close() {
        val wasClosed = synchronized(lock) {
            val previous = closed
            closed = true
            previous
        }
        if (wasClosed) return
        runCatching { descriptor.close() }
    }
}

/** `DocumentsContract` queries shared by the provider and its sinks. */
internal object SafDocuments {

    fun children(contentResolver: ContentResolver, treeUri: Uri, directoryUri: Uri): List<SafEntry>? {
        val childrenUri = try {
            DocumentsContract.buildChildDocumentsUriUsingTree(
                treeUri,
                DocumentsContract.getDocumentId(directoryUri),
            )
        } catch (e: Exception) {
            return null
        }
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_SIZE,
        )
        val entries = mutableListOf<SafEntry>()
        try {
            val cursor = contentResolver.query(childrenUri, projection, null, null, null)
                ?: return null
            cursor.use {
                while (it.moveToNext()) {
                    val id = it.getString(0) ?: continue
                    val name = it.getString(1) ?: continue
                    val size = if (it.isNull(2)) -1L else it.getLong(2)
                    entries += SafEntry(
                        uri = DocumentsContract.buildDocumentUriUsingTree(treeUri, id).toString(),
                        name = name,
                        sizeBytes = size,
                    )
                }
            }
        } catch (e: Exception) {
            return null
        }
        return entries
    }

    fun document(contentResolver: ContentResolver, uri: Uri): SafEntry? {
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_SIZE,
        )
        return try {
            val cursor = contentResolver.query(uri, projection, null, null, null) ?: return null
            cursor.use {
                if (!it.moveToFirst()) return null
                val name = it.getString(0) ?: return null
                val size = if (it.isNull(1)) -1L else it.getLong(1)
                SafEntry(uri = uri.toString(), name = name, sizeBytes = size)
            }
        } catch (e: Exception) {
            null
        }
    }

    fun flags(contentResolver: ContentResolver, uri: Uri): Long? {
        val projection = arrayOf(DocumentsContract.Document.COLUMN_FLAGS)
        return try {
            val cursor = contentResolver.query(uri, projection, null, null, null) ?: return null
            cursor.use {
                if (!it.moveToFirst()) return null
                it.getLong(0)
            }
        } catch (e: Exception) {
            null
        }
    }
}
