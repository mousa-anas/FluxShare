package app.fluxshare.storage.android

import android.content.ContentResolver
import android.net.Uri
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.storage.FileSink
import app.fluxshare.storage.FileSource
import app.fluxshare.storage.StorageProvider
import app.fluxshare.storage.TransferFile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Read-only [StorageProvider] for documents the user picked with
 * `ActivityResultContracts.OpenMultipleDocuments` / `OpenDocument`.
 *
 * Sending needs no destination folder: the documents arrive with their own
 * per-URI read grant, so this provider needs no tree grant and no persisted
 * permission. It is the sender-side counterpart of [SafStorageProvider] and
 * shares its [SafSource] reader, including the rule that only `content://`
 * handles are opened and that every platform exception becomes
 * [FluxShareError.StorageUnavailable].
 *
 * Creating a sink is refused with [FluxShareError.StorageUnavailable]: this
 * provider never writes.
 */
class SafSourceProvider(
    private val contentResolver: ContentResolver,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : StorageProvider {

    override suspend fun openSource(file: TransferFile): FluxShareResult<FileSource> =
        withContext(ioDispatcher) {
            try {
                val uri = Uri.parse(file.handle)
                if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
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

    override suspend fun createSink(file: TransferFile): FluxShareResult<FileSink> =
        FluxShareResult.Failure(FluxShareError.StorageUnavailable)
}
