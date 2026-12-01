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
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * JVM-only [StorageProvider] that stores files as plain files in one directory.
 *
 * **Receiving.** A sink writes into a temporary `<final>.part` file created in
 * the same directory with `CREATE_NEW`, so an unfinished file is never visible
 * under its final name. `commit()` forces the content to disk
 * ([FileChannel.force]), closes it, then moves the `.part` file to its final
 * name without replacing anything (`Files.move` without `REPLACE_EXISTING`,
 * with `ATOMIC_MOVE` where the file system supports it). A name that is
 * already taken becomes `name (1).ext`, `name (2).ext`, ... up to
 * [maxCollisionAttempts]; beyond that the commit fails with
 * [FluxShareError.StorageUnavailable]. `abort()` deletes the `.part` file.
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
 * coroutine still removes the `.part` file.
 */
class LocalDirectoryStorageProvider(
    root: Path,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val maxCollisionAttempts: Int = DEFAULT_MAX_COLLISION_ATTEMPTS,
) : StorageProvider {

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
                val created = createTemporary(name)
                    ?: return@withContext FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                FluxShareResult.Success(
                    LocalDirectorySink(
                        file = file.copy(name = name),
                        finalName = name,
                        temporaryPath = created.path,
                        channel = created.channel,
                        ioDispatcher = ioDispatcher,
                        maxCollisionAttempts = maxCollisionAttempts,
                    ),
                )
            } catch (e: Exception) {
                FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            }
        }
    }

    private class TemporaryFile(val path: Path, val channel: FileChannel)

    /**
     * Creates a fresh `<name>.part` with `CREATE_NEW`, so a concurrent sink for
     * the same final name always gets its own temporary file.
     */
    private fun createTemporary(name: String): TemporaryFile? {
        var attempt = 0
        while (attempt < maxCollisionAttempts) {
            val candidate = "$name${if (attempt == 0) "" else ".$attempt"}.part"
            val path = insideRoot(candidate)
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
 * Stages content in a `.part` file and publishes it as a final file on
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
                // The move is not cancellable half-way: a cancelled commit would
                // otherwise leave the .part file behind with no way to know.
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

    /** Moves the `.part` file to the first unused `name (n).ext`. */
    private fun publish(): FluxShareResult<TransferFile> {
        var attempt = 0
        while (attempt < maxCollisionAttempts) {
            val candidate = if (attempt == 0) finalName else collisionName(finalName, attempt)
            val target = directory.resolve(candidate).normalize()
            if (target.parent != directory) {
                return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
            }
            // Never overwrite, and never follow a symlink at the destination.
            if (!Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    move(temporaryPath, target)
                    val stored = file.copy(handle = target.toString(), name = candidate)
                    synchronized(lock) {
                        state = State.Committed
                        storedFile = stored
                    }
                    return FluxShareResult.Success(stored)
                } catch (e: FileAlreadyExistsException) {
                    // Another sink took the name between the check and the move.
                } catch (e: Exception) {
                    discardTemporaryQuietly()
                    synchronized(lock) { state = State.Aborted }
                    return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
                }
            }
            attempt++
        }
        discardTemporaryQuietly()
        synchronized(lock) { state = State.Aborted }
        return FluxShareResult.Failure(FluxShareError.StorageUnavailable)
    }

    private fun move(source: Path, target: Path) {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE)
        } catch (e: java.nio.file.AtomicMoveNotSupportedException) {
            Files.move(source, target)
        }
    }

    private fun discardTemporaryQuietly() {
        runCatching { channel?.close() }
        runCatching { Files.deleteIfExists(temporaryPath) }
    }

    /** "name.ext" + 1 -> "name (1).ext"; an extension-less name stays clean. */
    private fun collisionName(name: String, index: Int): String {
        val dot = name.lastIndexOf('.')
        return if (dot > 0) {
            "${name.substring(0, dot)} ($index)${name.substring(dot)}"
        } else {
            "$name ($index)"
        }
    }
}
