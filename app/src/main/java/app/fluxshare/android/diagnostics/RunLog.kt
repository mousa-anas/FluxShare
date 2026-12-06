package app.fluxshare.android.diagnostics

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.provider.DocumentsContract
import app.fluxshare.core.FluxShareResult
import app.fluxshare.storage.FileNameSanitizer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

/**
 * The log of one run (a transfer or one diagnostic test), written to a file.
 *
 * A tester cannot read the screen while a transfer is crawling, and the app can
 * be killed by an ANR, so every line is kept in this object and rewritten to a
 * file every [FLUSH_INTERVAL_MILLIS] at the latest. Each line is prefixed with
 * its time since the run started, e.g. `[00:12.345] ...`.
 *
 * **Where it is written.** The persisted destination folder when the lab has
 * one, through the Storage Access Framework; otherwise
 * `getExternalFilesDir(null)/logs/`. The chosen name and location are printed on
 * screen when the file is created.
 *
 * **Name.** `<base name><suffix>`, where the base name is the shared file's name
 * (plus `+N` when the transfer carries more than one file) and the suffix is
 * `.send.log.txt`, `.recv.log.txt` or `.log.txt`. The base is sanitized with
 * [FileNameSanitizer] and the whole name is capped at [MAX_NAME_BYTES] UTF-8
 * bytes with the suffix kept intact. An existing name gets a counter before the
 * suffix - `report.pdf (1).recv.log.txt` - so an older log is never overwritten.
 *
 * **Durability.** The file is truncated and rewritten in full on every flush
 * (`"wt"` mode). Append mode would be cheaper, but for a virtual document an
 * append is not guaranteed to be an append: some providers re-upload the whole
 * document, and a killed process can leave a half-written tail that no longer
 * parses. Rewriting at most once every two seconds keeps the cost negligible
 * against a transfer, and the file on disk is always complete.
 *
 * **Size.** Capped at [MAX_FILE_BYTES]: the first [HEAD_LINES] lines (the
 * environment block and the start of the run) are always kept, the oldest lines
 * after them are dropped, and one `[log truncated: N lines dropped]` marker
 * records how many went.
 *
 * **Never fails a run.** All file work happens on [Dispatchers.IO] inside
 * `try`/`catch`; a failure is reported to the screen log once and the run
 * continues. No pairing code, key material or certificate is ever appended here
 * by the callers.
 */
internal class RunLog(
    private val context: Context,
    private val resolver: ContentResolver,
    private val treeUri: Uri?,
    private val folderLabel: String?,
    environmentLines: List<String>,
    /** `SystemClock.elapsedRealtime()` at the start of the run. */
    private val startedAtMillis: Long,
    /** Screen-only sink; must not route back into this object. */
    private val screenAppend: (String) -> Unit,
) {
    private val lock = Any()
    private val writeLock = Any()

    private val head = ArrayList<String>(HEAD_LINES)
    private val tail = ArrayDeque<String>()
    private var headBytes = 0L
    private var tailBytes = 0L
    private var droppedLines = 0L

    private var dirty = false
    private var failureReported = false
    private var nameReported = false
    private var opened: LogTarget? = null

    init {
        environmentLines.forEach { append(it) }
    }

    /** Appends one line to the in-memory log and marks the file dirty. */
    fun append(line: String) {
        val stamped = labStamp(SystemClock.elapsedRealtime() - startedAtMillis) + " " + line
        val bytes = stamped.toByteArray(Charsets.UTF_8).size + 1L
        synchronized(lock) {
            if (head.size < HEAD_LINES) {
                head.add(stamped)
                headBytes += bytes
            } else {
                tail.addLast(stamped)
                tailBytes += bytes
            }
            while (headBytes + tailBytes > MAX_FILE_BYTES && tail.isNotEmpty()) {
                val removed = tail.removeFirst()
                tailBytes -= removed.toByteArray(Charsets.UTF_8).size + 1L
                droppedLines++
            }
            dirty = true
        }
    }

    /**
     * Names and creates the log file, then writes the lines buffered so far.
     *
     * The receiver does not know the shared file's name until the offer
     * arrives, so it buffers lines first and calls this when it does. A second
     * call is ignored: the name is fixed once the file exists.
     */
    suspend fun open(baseName: String?, fileCount: Int, suffix: String) {
        if (opened != null) return
        withContext(Dispatchers.IO) {
            ensureOpen(baseName ?: DEFAULT_BASE_NAME, fileCount, suffix)
            flushNow()
        }
    }

    /** Rewrites the whole capped buffer; a no-op when nothing changed. */
    suspend fun flush() {
        withContext(Dispatchers.IO) { flushNow() }
    }

    /** Flushes every [FLUSH_INTERVAL_MILLIS] until cancelled. */
    suspend fun pump() {
        while (true) {
            delay(FLUSH_INTERVAL_MILLIS)
            flush()
        }
    }

    /**
     * Writes the last lines and reports the file on screen.
     *
     * Runs even from a cancelled coroutine (the run's cleanup path), which is
     * why the whole body is [NonCancellable].
     */
    suspend fun close(suffix: String) {
        withContext(NonCancellable) {
            withContext(Dispatchers.IO) {
                if (opened == null) ensureOpen(DEFAULT_BASE_NAME, 1, suffix)
                flushNow()
            }
        }
    }

    // --------------------------------------------------------------- the file

    private fun ensureOpen(baseName: String, fileCount: Int, suffix: String) {
        synchronized(writeLock) {
            if (opened != null) return
            val safeBase = sanitizedBase(baseName)
            val baseText = if (fileCount > 1) "$safeBase+${fileCount - 1}" else safeBase
            var target: LogTarget? = null
            if (treeUri != null) {
                target = try {
                    createInTree(baseText, suffix)
                } catch (e: Exception) {
                    screenAppend(
                        "Log folder is not usable (${e.javaClass.simpleName}: ${e.message}); " +
                            "trying the app's own files folder.",
                    )
                    null
                }
            }
            if (target == null) {
                target = try {
                    createInFallback(baseText, suffix)
                } catch (e: Exception) {
                    reportFailure(e)
                    null
                }
            }
            opened = target
            if (target != null) {
                dirty = true
                if (!nameReported) {
                    nameReported = true
                    screenAppend("Log file: ${target.name} (saved in ${target.location})")
                }
            } else if (!failureReported) {
                failureReported = true
                screenAppend("Log file: could not be written on this phone.")
            }
        }
    }

    private fun flushNow() {
        synchronized(writeLock) {
            val target = opened ?: return
            val body = synchronized(lock) {
                if (!dirty) return
                dirty = false
                renderLocked()
            }
            try {
                writeTarget(target, body)
            } catch (e: Exception) {
                synchronized(lock) { dirty = true }
                reportFailure(e)
            }
        }
    }

    /** The whole kept buffer: head, one truncation marker, then the tail. */
    private fun renderLocked(): String {
        val builder = StringBuilder()
        for (line in head) builder.append(line).append('\n')
        if (droppedLines > 0L) {
            builder.append("[log truncated: $droppedLines lines dropped]").append('\n')
        }
        for (line in tail) builder.append(line).append('\n')
        return builder.toString()
    }

    private fun writeTarget(target: LogTarget, body: String) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val uri = target.uri
        if (uri != null) {
            val descriptor = resolver.openFileDescriptor(uri, "wt")
                ?: throw IllegalStateException("no descriptor for ${target.name}")
            descriptor.use { open ->
                FileOutputStream(open.fileDescriptor).use { out ->
                    out.write(bytes)
                    out.flush()
                }
            }
        } else {
            val file = target.file ?: return
            FileOutputStream(file, false).use { out ->
                out.write(bytes)
                out.flush()
            }
        }
    }

    private fun reportFailure(error: Throwable) {
        val first = synchronized(lock) {
            if (failureReported) {
                false
            } else {
                failureReported = true
                true
            }
        }
        if (first) {
            screenAppend("log file write failed: ${error.javaClass.simpleName}: ${error.message}")
        }
    }

    // ------------------------------------------------------------- file names

    private fun sanitizedBase(name: String): String {
        val trimmed = name.trim()
        if (trimmed.isEmpty()) return DEFAULT_BASE_NAME
        return when (val result = FileNameSanitizer.sanitize(trimmed)) {
            is FluxShareResult.Success -> result.value
            is FluxShareResult.Failure -> DEFAULT_BASE_NAME
        }
    }

    private fun createInTree(baseText: String, suffix: String): LogTarget? {
        val tree = treeUri ?: return null
        val root = DocumentsContract.buildDocumentUriUsingTree(
            tree,
            DocumentsContract.getTreeDocumentId(tree),
        )
        val taken = childNames(tree)
        var index = 0
        while (index <= MAX_COLLISION_ATTEMPTS) {
            val candidate = candidateName(baseText, suffix, index)
            index++
            if (candidate in taken) continue
            val created = DocumentsContract.createDocument(
                resolver,
                root,
                LOG_MIME_TYPE,
                candidate,
            ) ?: return null
            val actual = displayName(created) ?: candidate
            return LogTarget(actual, folderLabel ?: tree.toString(), created, null)
        }
        return null
    }

    private fun createInFallback(baseText: String, suffix: String): LogTarget? {
        val external = context.getExternalFilesDir(null)
        val root = external ?: context.filesDir ?: return null
        val directory = File(root, LOG_DIRECTORY)
        if (!directory.isDirectory && !directory.mkdirs()) return null
        var index = 0
        while (index <= MAX_COLLISION_ATTEMPTS) {
            val candidate = candidateName(baseText, suffix, index)
            index++
            val file = File(directory, candidate)
            if (file.exists()) continue
            if (file.createNewFile()) {
                val location = file.parentFile?.absolutePath ?: directory.absolutePath
                return LogTarget(file.name, location, null, file)
            }
        }
        return null
    }

    /** `name` for index 0, `name (1)` before the suffix for index 1, ... */
    private fun candidateName(baseText: String, suffix: String, index: Int): String {
        val stem = if (index == 0) baseText else "$baseText ($index)"
        return capName(stem + suffix, suffix, MAX_NAME_BYTES)
    }

    private fun childNames(tree: Uri): Set<String> {
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(
            tree,
            DocumentsContract.getTreeDocumentId(tree),
        )
        val projection = arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
        val names = mutableSetOf<String>()
        resolver.query(children, projection, null, null, null)?.use { cursor ->
            while (cursor.moveToNext()) {
                cursor.getString(0)?.let { names += it }
            }
        }
        return names
    }

    private fun displayName(uri: Uri): String? = try {
        val projection = arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
        resolver.query(uri, projection, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    } catch (e: Exception) {
        null
    }

    private class LogTarget(
        val name: String,
        val location: String,
        val uri: Uri?,
        val file: File?,
    )

    private companion object {
        /** Kept whatever else is dropped: the environment block and the start. */
        const val HEAD_LINES = 200

        /** Hard cap on the file's text, so a long stalled transfer cannot fill the disk. */
        const val MAX_FILE_BYTES = 2L * 1024L * 1024L

        const val MAX_NAME_BYTES = 100

        /** The receiver's name when the run ends before any offer arrived. */
        const val DEFAULT_BASE_NAME = "receiver-session"

        const val FLUSH_INTERVAL_MILLIS = 2_000L

        const val MAX_COLLISION_ATTEMPTS = 99

        const val LOG_DIRECTORY = "logs"

        const val LOG_MIME_TYPE = "text/plain"
    }
}

/**
 * Caps [name] at [maxBytes] UTF-8 bytes while keeping [suffix] at the end, the
 * rule the log file names follow.
 */
private fun capName(name: String, suffix: String, maxBytes: Int): String {
    if (name.toByteArray(Charsets.UTF_8).size <= maxBytes) return name
    val suffixBytes = suffix.toByteArray(Charsets.UTF_8).size
    val budget = maxBytes - suffixBytes
    val stem = if (name.endsWith(suffix)) name.dropLast(suffix.length) else name
    if (budget <= 0) return suffix
    val builder = StringBuilder()
    var bytes = 0
    var index = 0
    while (index < stem.length) {
        val codePoint = stem.codePointAt(index)
        val piece = String(Character.toChars(codePoint))
        val size = piece.toByteArray(Charsets.UTF_8).size
        if (bytes + size > budget) break
        builder.append(piece)
        bytes += size
        index += Character.charCount(codePoint)
    }
    return builder.toString() + suffix
}
