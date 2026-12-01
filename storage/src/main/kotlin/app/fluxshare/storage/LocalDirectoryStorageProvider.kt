package app.fluxshare.storage

import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.ThreadLocalRandom

/**
 * JVM-only [StorageProvider] that stores files as plain files in one directory.
 *
 * **Receiving.** A sink writes into a short, randomly named
 * `.fluxshare-<16 hex>.part` file created in the same directory with
 * `CREATE_NEW`, so an unfinished file is never visible under its final name and
 * the temporary name never depends on the (possibly 255-byte) final name.
 * `commit()` forces the content to disk ([FileChannel.force]), closes it, then
 * publishes it:
 *
 * 1. The candidate final name is reserved atomically with `CREATE_NEW`, so
 *    exactly one committer can hold a name. A name that already exists — a
 *    file, a directory or a symbolic link — makes `CREATE_NEW` fail and the
 *    next candidate is tried; a symlink is therefore never followed, and a
 *    second committer can never take a name that is already reserved.
 * 2. The `.part` file is moved over that reservation with `REPLACE_EXISTING`
 *    (`ATOMIC_MOVE` where the file system supports it). Replacing is safe
 *    precisely because the reservation is empty and ours.
 *
 * A taken name becomes `name (1).ext`, `name (2).ext`, ... up to
 * [maxCollisionAttempts], with the base shortened so the result still fits
 * [FileNameSanitizer.MAX_NAME_BYTES]; beyond that the commit fails with
 * [FluxShareError.StorageUnavailable]. A move that fails after the reservation
 * deletes the placeholder and the temporary file. `abort()` deletes the
 * temporary file.
 *
 * A crash after the reservation and before the move can leave an empty
 * placeholder under the final name; committing again then picks the next
 * `name (n).ext` instead of overwriting it.
 *
 * **Sending.** `file.handle` is either an absolute path or a path relative to
 * the root. This provider is root-bound: a handle that resolves outside [root]
 * (after normalizing) is refused, and a handle that is a symbolic link is
 * refused rather than followed. Use another provider for arbitrary locations.
 *
 * **Failures.** Every blocking call runs on [ioDispatcher] and every
 * `IOException` (no space, permission, deleted root, ...) becomes
 * [FluxShareError.StorageUnavailable]; no platform exception escapes.
 * Cleanup runs under [NonCancellable], so aborting from an already cancelled
 * coroutine still removes the temporary file.
 */
class LocalDirectoryStorageProvider internal constructor(
    root: Path,
    private val ioDispatcher: CoroutineDispatcher,
    private val maxCollisionAttempts: Int,
    private val moveFile: (source: Path, target: Path) -> Unit,
) : StorageProvider {

    /**
     * @param ioDispatcher dispatcher for every blocking file operation.
     * @param maxCollisionAttempts how many `name (n).ext` alternatives are tried.
     */
    constructor(
        root: Path,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        maxCollisionAttempts: Int = DEFAULT_MAX_COLLISION_ATTEMPTS,
    ) : this(root, ioDispatcher, maxCollisionAttempts, ::moveReplacing)

    /** Absolute, normalized root directory; every file lives directly in it. */
    val root: Path = root.toAbsolutePath().normalize()

    init {
        require(Files.isDirectory(this.root)) {
            "The storage root must be an existing directory: ${this.root}"
        }
        require(maxCollisionAttempts > 0) {
            "maxCollisionAttempts must be positive, was $maxCollisionAttempts"
        }
    }

    override suspend fun openSource(file: TransferFile): FluxShareResult<FileSource> =
        withContext(ioDispatcher) {
            // A handle outside the root, or a symbolic link, is simply not a
            // file this root-bound provider may read.
            val path = resolveForReading(file.handle)
                ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            try {
                val channel = FileChannel.open(path, StandardOpenOption.READ)
                FluxShareResult.Success(LocalDirectorySource(file.copy(handle = path.toString()), channel))
            } catch (e: Exception) {
                // SecurityException, NoSuchFileException, AccessDeniedException, ...
                FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            }
        }

    override suspend fun createSink(file: TransferFile): FluxShareResult<FileSink> {
        val name = when (val sanitized = FileNameSanitizer.sanitize(file.name)) {
            is FluxShareResult.Success -> sanitized.value
            is FluxShareResult.Failure -> return FluxShareResult.Failure(
                FluxShareError.StorageUnavailable,
            )
        }
        return withContext(ioDispatcher) {
            try {
                val created = createTemporary()
                    ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                FluxShareResult.Success(
                    LocalDirectorySink(
                        file = file.copy(name = name),
                        finalName = name,
                        temporaryPath = created.path,
                        channel = created.channel,
                        ioDispatcher = ioDispatcher,
                        maxCollisionAttempts = maxCollisionAttempts,
                        moveFile = moveFile,
                    ),
                )
            } catch (e: Exception) {
                FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            }
        }
    }

    private class TemporaryFile(val path: Path, val channel: FileChannel)

    /**
     * Creates a fresh, short, randomly named staging file with `CREATE_NEW`.
     *
     * The name is independent of the final name so a 255-byte file name cannot
     * push the temporary file past the file-system limit.
     */
    private fun createTemporary(): TemporaryFile? {
        var attempt = 0
        while (attempt < maxCollisionAttempts) {
            val path = insideRoot(temporaryName())
            try {
                val channel = FileChannel.open(
                    path,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.CREATE_NEW,
                )
                return TemporaryFile(path, channel)
            } catch (e: FileAlreadyExistsException) {
                attempt++
            }
        }
        return null
    }

    /** `.fluxshare-<16 random hex digits>.part` */
    private fun temporaryName(): String {
        val random = ThreadLocalRandom.current()
        val builder = StringBuilder(2 + 8 + 16 + 5)
        builder.append(".fluxshare-")
        repeat(16) { builder.append(HEX[random.nextInt(HEX.length)]) }
        builder.append(".part")
        return builder.toString()
    }

    /** Resolves [name] inside the root, refusing anything that would escape it. */
    private fun insideRoot(name: String): Path {
        val resolved = root.resolve(name).normalize()
        if (resolved.parent != root) {
            throw IOException("The path \"$name\" escapes the storage root.")
        }
        return resolved
    }

    /**
     * Resolves a sending handle. Relative handles are resolved against the
     * root; absolute handles are accepted only when they are inside the root.
     * Symbolic links are refused instead of followed.
     */
    private fun resolveForReading(handle: String): Path? {
        val raw = try {
            Path.of(handle)
        } catch (e: Exception) {
            return null
        }
        val resolved = (if (raw.isAbsolute) raw else root.resolve(raw)).normalize()
        if (!resolved.startsWith(root) || resolved == root) return null
        if (!Files.isRegularFile(resolved, LinkOption.NOFOLLOW_LINKS)) return null
        return resolved
    }

    companion object {
        /** How many `name (n).ext` alternatives are tried before giving up. */
        const val DEFAULT_MAX_COLLISION_ATTEMPTS: Int = 1_000

        private const val HEX = "0123456789abcdef"

        /** Replaces [target], which only ever holds this commit's reservation. */
        private fun moveReplacing(source: Path, target: Path) {
            try {
                Files.move(
                    source,
                    target,
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (e: AtomicMoveNotSupportedException) {
                Files.move(source, target, StandardCopyOption.REPLACE_EXISTING)
            }
        }
    }
}

/** Reads a file that lives directly in the provider root. */
private class LocalDirectorySource(
    override val file: TransferFile,
    private val channel: FileChannel,
) : FileSource {

    @Volatile
    private var closed = false

    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (closed) throw IOException("The source for \"${file.name}\" is closed.")
        val target = ByteBuffer.wrap(buffer, offset, length)
        val read = channel.read(target)
        return read
    }

    override suspend fun close() {
        if (closed) return
        closed = true
        runCatching { channel.close() }
    }
}

/**
 * Stages content in a temporary file and publishes it under a final name on
 * [commit].
 *
 * State is guarded by a plain lock because the transitions are brief and never
 * suspend: a second `commit()` and an `abort()` racing with it see a consistent
 * state instead of deleting a file that was just published.
 */
private class LocalDirectorySink(
    override val file: TransferFile,
    private val finalName: String,
    private val temporaryPath: Path,
    channel: FileChannel,
    private val ioDispatcher: CoroutineDispatcher,
    private val maxCollisionAttempts: Int,
    private val moveFile: (source: Path, target: Path) -> Unit,
) : FileSink {

    private val channel: FileChannel? = channel
    private val directory: Path = temporaryPath.parent
    private val lock = Any()

    private var state: State = State.Open
    private var storedFile: TransferFile? = null
    private var bytesWritten: Long = 0L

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
        val target = synchronized(lock) {
            when (state) {
                State.Committed -> return FluxShareResult.Success(
                    storedFile ?: file,
                )
                // Aborted is final: nothing was published and nothing will be.
                State.Aborted -> return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                State.Committing -> return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                State.Open -> {
                    state = State.Committing
                    channel
                }
            }
        }

        return withContext(ioDispatcher) {
            try {
                target?.force(true)
                target?.close()
                // Publishing is never cancelled half-way: a cancelled commit
                // could otherwise leave a reserved placeholder or a .part file
                // behind with no way to know.
                withContext(NonCancellable) {
                    publish()
                }
            } catch (e: Exception) {
                discardTemporaryQuietly()
                synchronized(lock) { state = State.Aborted }
                FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            }
        }
    }

    override suspend fun abort() {
        // Cleanup must run even when the calling coroutine is already cancelled,
        // otherwise the suspension point would abort before deleting anything.
        withContext(ioDispatcher + NonCancellable) {
            synchronized(lock) {
                if (state == State.Committed || state == State.Aborted) return@withContext
                state = State.Aborted
            }
            runCatching { channel?.close() }
            runCatching { Files.deleteIfExists(temporaryPath) }
            Unit
        }
    }

    /**
     * Reserves the first free candidate name and moves the staged file onto it.
     *
     * The reservation is what makes the final file exclusive: `CREATE_NEW`
     * fails for any existing entry (including a symbolic link, which it never
     * follows), so two concurrent commits can never both hold the same name.
     */
    private fun publish(): FluxShareResult<TransferFile> {
        var attempt = 0
        while (attempt < maxCollisionAttempts) {
            val candidate = if (attempt == 0) finalName else collisionName(finalName, attempt)
            val target = directory.resolve(candidate).normalize()
            if (target.parent != directory) {
                return failed()
            }

            try {
                Files.newByteChannel(
                    target,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.CREATE_NEW,
                ).close()
            } catch (e: FileAlreadyExistsException) {
                // Taken by an earlier commit or by an unrelated file.
                attempt++
                continue
            } catch (e: Exception) {
                // A reservation that fails for another reason (permissions, no
                // space) leaves nothing behind.
                return failed()
            }

            try {
                moveFile(temporaryPath, target)
            } catch (e: Exception) {
                // The reservation is only a placeholder: remove it along with
                // the staged file so a failed commit leaves no trace.
                runCatching { Files.deleteIfExists(target) }
                return failed()
            }

            val stored = file.copy(handle = target.toString(), name = candidate)
            synchronized(lock) {
                state = State.Committed
                storedFile = stored
            }
            return FluxShareResult.Success(stored)
        }
        return failed()
    }

    private fun failed(): FluxShareResult<TransferFile> {
        discardTemporaryQuietly()
        synchronized(lock) { state = State.Aborted }
        return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
    }

    private fun discardTemporaryQuietly() {
        runCatching { channel?.close() }
        runCatching { Files.deleteIfExists(temporaryPath) }
    }

    /**
     * "name.ext" + 1 -> "name (1).ext", shortening the base so the whole name
     * still fits [FileNameSanitizer.MAX_NAME_BYTES]. " (1)" is kept even when
     * that means cutting more of the base.
     */
    private fun collisionName(name: String, index: Int): String {
        val suffix = " ($index)"
        val suffixBytes = suffix.toByteArray(Charsets.UTF_8).size
        val dot = name.lastIndexOf('.')
        val hasExtension = dot > 0
        val stem = if (hasExtension) name.substring(0, dot) else name
        val extension = if (hasExtension) name.substring(dot) else ""
        val extensionBytes = extension.toByteArray(Charsets.UTF_8).size

        val budget = FileNameSanitizer.MAX_NAME_BYTES - suffixBytes - extensionBytes
        if (budget <= 0) {
            // A pathological extension: keep the suffix and drop the extension.
            return prefixByBytes(name, FileNameSanitizer.MAX_NAME_BYTES - suffixBytes) + suffix
        }
        return prefixByBytes(stem, budget) + suffix + extension
    }

    /** The longest prefix of [value] that fits in [maxBytes] UTF-8 bytes. */
    private fun prefixByBytes(value: String, maxBytes: Int): String {
        var bytes = 0
        var index = 0
        val builder = StringBuilder()
        while (index < value.length) {
            val codePoint = value.codePointAt(index)
            val piece = String(Character.toChars(codePoint))
            val size = piece.toByteArray(Charsets.UTF_8).size
            if (bytes + size > maxBytes) break
            builder.append(piece)
            bytes += size
            index += Character.charCount(codePoint)
        }
        return builder.toString().trimEnd { it == ' ' || it == '.' }
    }
}
