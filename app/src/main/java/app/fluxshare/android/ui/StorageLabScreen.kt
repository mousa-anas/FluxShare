package app.fluxshare.android.ui

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import app.fluxshare.android.storage.DestinationPreferences
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.storage.FileSink
import app.fluxshare.storage.TransferFile
import app.fluxshare.storage.android.SafCommitStrategy
import app.fluxshare.storage.android.SafEntry
import app.fluxshare.storage.android.SafFileSink
import app.fluxshare.storage.android.SafStagingName
import app.fluxshare.storage.android.SafStorageProvider
import app.fluxshare.transfer.TransferChunking
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.security.MessageDigest
import java.util.Locale

/** Matches the transfer engine's chunk size, so the lab copies like the app will. */
private val CHUNK_SIZE_BYTES: Int = TransferChunking.DEFAULT_CHUNK_SIZE_BYTES

private const val MAX_LOG_LINES = 200

/**
 * DEV TOOL. A throwaway screen that exercises [SafStorageProvider] on a real
 * phone: pick a folder, pick a file, copy it, then verify the result.
 *
 * It is deliberately not part of the product UI and is expected to be removed
 * or hidden in M7. Long work runs in the screen's coroutine scope, so rotating
 * the device cancels the copy (the sink is aborted); the screen does not
 * survive rotation.
 */
@Composable
fun StorageLabScreen(onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val resolver = context.contentResolver
    val preferences = remember { DestinationPreferences(context) }

    var treeUri by remember { mutableStateOf(preferences.loadValidated()) }
    var folderLabel by remember {
        mutableStateOf(treeUri?.let { preferences.describe(it) } ?: "none")
    }
    var sourceUri by remember { mutableStateOf<Uri?>(null) }
    var sourceName by remember { mutableStateOf<String?>(null) }
    var sourceSize by remember { mutableStateOf<Long?>(null) }
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf("") }
    var report by remember { mutableStateOf<CopyReport?>(null) }
    var verification by remember { mutableStateOf<Verification?>(null) }
    var entries by remember { mutableStateOf<List<SafEntry>>(emptyList()) }
    var showEntries by remember { mutableStateOf(false) }
    var copyJob by remember { mutableStateOf<Job?>(null) }
    val log = remember { mutableStateListOf<String>() }

    fun append(line: String) {
        log.add(line)
        while (log.size > MAX_LOG_LINES) log.removeAt(0)
    }

    val chooseFolder = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree(),
    ) { picked ->
        if (picked == null) {
            append("Folder choice cancelled.")
        } else {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            try {
                resolver.takePersistableUriPermission(picked, flags)
                preferences.save(picked)
                treeUri = picked
                folderLabel = preferences.describe(picked) ?: picked.toString()
                append("Destination folder: $folderLabel")
            } catch (e: Exception) {
                append("Could not keep access to the folder: ${describe(e)}")
            }
        }
    }

    val chooseFile = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { picked ->
        if (picked == null) {
            append("File choice cancelled.")
        } else {
            val info = readSourceInfo(resolver, picked)
            sourceUri = picked
            sourceName = info?.name
            sourceSize = info?.size
            if (info == null) {
                append("Could not read the picked file's details.")
            } else {
                append(
                    "Source: ${info.name} " +
                        "(${info.size?.let { formatBytes(it) } ?: "unknown size"})",
                )
            }
        }
    }

    fun startCopy() {
        if (busy) return
        val folder = treeUri
        if (folder == null) {
            append("Choose a destination folder first.")
            return
        }
        val picked = sourceUri
        if (picked == null) {
            append("Choose a file to copy first.")
            return
        }
        val name = sourceName
        if (name == null) {
            append("Choose a file to copy first.")
            return
        }
        val size = sourceSize
        if (size == null) {
            append(
                "Cannot copy: the source does not report a size. " +
                    "Unknown-size sources are not supported.",
            )
            return
        }

        busy = true
        report = null
        verification = null
        progress = "0 / ${formatBytes(size)}"
        append("Copy start: \"$name\" (${formatBytes(size)})")
        copyJob = scope.launch {
            val provider = SafStorageProvider(resolver, folder)
            try {
                val copied = copyFile(
                    provider = provider,
                    sourceUri = picked,
                    sourceName = name,
                    sourceSize = size,
                    log = ::append,
                ) { copiedBytes ->
                    progress = "${formatBytes(copiedBytes)} / ${formatBytes(size)}"
                }
                report = copied
                val megabytesPerSecond = if (copied.elapsedMillis > 0) {
                    copied.bytes / 1_000_000.0 / (copied.elapsedMillis / 1000.0)
                } else {
                    0.0
                }
                progress = "${formatBytes(copied.bytes)} in ${copied.elapsedMillis} ms " +
                    "(${String.format(Locale.US, "%.1f", megabytesPerSecond)} MB/s)"
                append("Stored as \"${copied.storedName}\" after ${copied.elapsedMillis} ms.")
                val check = verify(provider, copied, ::append)
                verification = check
                append("SHA-256 source:      ${check.sourceDigest}")
                append("SHA-256 destination: ${check.destinationDigest}")
                append("RESULT: ${if (check.matches) "MATCH" else "MISMATCH"}")
            } catch (e: CancellationException) {
                append("Copy cancelled by the user.")
                progress = "Cancelled"
                throw e
            } catch (e: Exception) {
                progress = "Failed"
                append("Copy failed: ${describe(e)}")
            } finally {
                busy = false
            }
        }
    }

    fun listFolder() {
        val folder = treeUri
        if (folder == null) {
            append("Choose a destination folder first.")
            return
        }
        scope.launch {
            when (val listed = SafStorageProvider(resolver, folder).listChildren()) {
                is FluxShareResult.Success -> {
                    entries = listed.value
                    showEntries = true
                    append("Folder has ${listed.value.size} entries.")
                    listed.value.forEach { entry ->
                        append("  ${entry.name} - ${entry.sizeBytes} bytes")
                    }
                }
                is FluxShareResult.Failure -> {
                    append("Listing failed: ${describe(listed.error)}")
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(text = "Storage Lab", style = MaterialTheme.typography.titleLarge)
            TextButton(onClick = onClose) { Text("Close") }
        }
        Text(
            text = "DEV TOOL - temporary SAF storage test screen, removed or hidden in M7.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
        )

        Text("Destination: $folderLabel")
        Button(onClick = { chooseFolder.launch(null) }, enabled = !busy) {
            Text("Choose destination folder")
        }

        Button(onClick = { chooseFile.launch(arrayOf("*/*")) }, enabled = !busy) {
            Text("Choose file to copy")
        }
        Text(
            "Source: " + (sourceName ?: "none") +
                (sourceSize?.let { " (${formatBytes(it)})" } ?: ""),
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { startCopy() }, enabled = !busy) { Text("Copy") }
            OutlinedButton(onClick = { copyJob?.cancel() }, enabled = busy) { Text("Cancel") }
            OutlinedButton(onClick = { listFolder() }, enabled = !busy) {
                Text("List folder")
            }
        }
        if (progress.isNotEmpty()) {
            Text(text = progress, style = MaterialTheme.typography.bodyMedium)
        }

        report?.let { copied ->
            Text("Stored name: ${copied.storedName}")
            Text("Strategy: ${copied.strategy.name}")
            Text("Staging name: ${copied.stagingName.name}")
            verification?.let { check ->
                Text("Source digest:      ${check.sourceDigest}")
                Text("Destination digest: ${check.destinationDigest}")
                Text(
                    "Sizes: source ${check.sourceBytes} bytes, " +
                        "destination ${check.destinationBytes} bytes",
                )
                Text(
                    text = if (check.matches) "MATCH" else "MISMATCH",
                    style = MaterialTheme.typography.titleMedium,
                    color = if (check.matches) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.error
                    },
                )
            }
        }

        if (showEntries) {
            Text(
                text = "Destination folder contents (${entries.size})",
                style = MaterialTheme.typography.titleSmall,
            )
            if (entries.isEmpty()) {
                Text("(empty)")
            }
            entries.forEach { entry ->
                Text(
                    text = "${entry.name} - " +
                        if (entry.sizeBytes >= 0) {
                            formatBytes(entry.sizeBytes)
                        } else {
                            "size unknown"
                        },
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        Text(text = "Log", style = MaterialTheme.typography.titleSmall)
        if (log.isEmpty()) Text("(empty)", style = MaterialTheme.typography.bodySmall)
        Text(
            text = log.joinToString("\n"),
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )
    }
}

private class SourceInfo(val name: String, val size: Long?)

private class CopyReport(
    val storedName: String,
    val storedHandle: String,
    val strategy: SafCommitStrategy,
    val stagingName: SafStagingName,
    val bytes: Long,
    val sourceDigest: String,
    val elapsedMillis: Long,
)

private class Verification(
    val sourceDigest: String,
    val destinationDigest: String,
    val sourceBytes: Long,
    val destinationBytes: Long,
) {
    val matches: Boolean get() = sourceDigest == destinationDigest
}

private class LabFailure(message: String) : Exception(message)

/** Reads display name and size of a picked document; `null` if unreadable. */
private fun readSourceInfo(resolver: ContentResolver, uri: Uri): SourceInfo? {
    val projection = arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
    return try {
        resolver.query(uri, projection, null, null, null)?.use { cursor ->
            if (!cursor.moveToFirst()) return null
            val name = cursor.getString(0) ?: return null
            val size = if (cursor.isNull(1)) null else cursor.getLong(1)
            SourceInfo(name, size)
        }
    } catch (e: Exception) {
        null
    }
}

/** Copies one document through the provider, aborting the sink on any failure. */
private suspend fun copyFile(
    provider: SafStorageProvider,
    sourceUri: Uri,
    sourceName: String,
    sourceSize: Long,
    log: (String) -> Unit,
    onProgress: (Long) -> Unit,
): CopyReport {
    val transferFile = TransferFile(
        handle = sourceUri.toString(),
        name = sourceName,
        sizeBytes = sourceSize,
    )
    val source = when (val opened = provider.openSource(transferFile)) {
        is FluxShareResult.Success -> opened.value
        is FluxShareResult.Failure -> throw LabFailure("openSource: ${describe(opened.error)}")
    }
    var sink: FileSink? = null
    try {
        val created = provider.createSink(transferFile)
        val openedSink = when (created) {
            is FluxShareResult.Success -> created.value
            is FluxShareResult.Failure -> throw LabFailure("createSink: ${describe(created.error)}")
        }
        sink = openedSink
        val safSink = openedSink as? SafFileSink
        log(
            "Sink created: strategy=${safSink?.strategy?.name ?: "unknown"}, " +
                "staging=${safSink?.stagingName?.name ?: "unknown"}",
        )

        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(CHUNK_SIZE_BYTES)
        var total = 0L
        val startedAt = System.nanoTime()
        while (true) {
            val read = source.read(buffer, 0, buffer.size)
            if (read < 0) break
            if (read == 0) continue
            digest.update(buffer, 0, read)
            openedSink.write(buffer, 0, read)
            total += read
            onProgress(total)
        }
        val committed = when (val result = openedSink.commit()) {
            is FluxShareResult.Success -> result.value
            is FluxShareResult.Failure -> throw LabFailure("commit: ${describe(result.error)}")
        }
        val elapsed = (System.nanoTime() - startedAt) / 1_000_000
        log("Commit returned handle=${committed.handle}")
        return CopyReport(
            storedName = committed.name,
            storedHandle = committed.handle,
            strategy = safSink?.strategy ?: SafCommitStrategy.RENAME_ON_COMMIT,
            stagingName = safSink?.stagingName ?: SafStagingName.NOT_USED,
            bytes = total,
            sourceDigest = hex(digest.digest()),
            elapsedMillis = elapsed,
        )
    } catch (e: CancellationException) {
        sink?.abort()
        log("Cancelled: staging document removed.")
        throw e
    } catch (e: Exception) {
        sink?.abort()
        log("Failed: staging document removed.")
        throw e
    } finally {
        source.close()
    }
}

/** Re-reads the stored document through the provider and hashes it again. */
private suspend fun verify(
    provider: SafStorageProvider,
    report: CopyReport,
    log: (String) -> Unit,
): Verification {
    val stored = TransferFile(
        handle = report.storedHandle,
        name = report.storedName,
        sizeBytes = report.bytes,
    )
    val source = when (val opened = provider.openSource(stored)) {
        is FluxShareResult.Success -> opened.value
        is FluxShareResult.Failure -> throw LabFailure("re-open: ${describe(opened.error)}")
    }
    val digest = MessageDigest.getInstance("SHA-256")
    var size = 0L
    try {
        val buffer = ByteArray(CHUNK_SIZE_BYTES)
        while (true) {
            val read = source.read(buffer, 0, buffer.size)
            if (read < 0) break
            if (read == 0) continue
            digest.update(buffer, 0, read)
            size += read
        }
    } finally {
        source.close()
    }
    log("Destination re-read: $size bytes.")
    return Verification(
        sourceDigest = report.sourceDigest,
        destinationDigest = hex(digest.digest()),
        sourceBytes = report.bytes,
        destinationBytes = size,
    )
}

private fun describe(error: FluxShareError): String =
    "${error.javaClass.simpleName}: ${error.message}"

private fun describe(t: Throwable): String = "${t.javaClass.simpleName}: ${t.message}"

private fun hex(bytes: ByteArray): String {
    val builder = StringBuilder(bytes.size * 2)
    for (byte in bytes) {
        val value = byte.toInt() and 0xFF
        builder.append("0123456789abcdef"[value ushr 4])
        builder.append("0123456789abcdef"[value and 0x0F])
    }
    return builder.toString()
}

private fun formatBytes(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KiB", bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MiB", bytes / (1024.0 * 1024.0))
    else -> String.format(Locale.US, "%.2f GiB", bytes / (1024.0 * 1024.0 * 1024.0))
}
