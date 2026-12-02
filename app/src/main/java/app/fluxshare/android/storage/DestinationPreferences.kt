package app.fluxshare.android.storage

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract

/**
 * Remembers the Storage Access Framework tree the user picked as a destination.
 *
 * Only the tree URI is stored here; the access grant itself lives in the system.
 * Every load re-checks the persisted URI permissions, so a revoked grant or a
 * deleted folder is forgotten instead of failing later inside the provider.
 */
class DestinationPreferences(context: Context) {

    private val appContext = context.applicationContext
    private val preferences =
        appContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    /** The stored tree, or `null` when nothing is stored or the grant is gone. */
    fun loadValidated(): Uri? {
        val stored = preferences.getString(KEY_TREE_URI, null) ?: return null
        val uri = try {
            Uri.parse(stored)
        } catch (e: Exception) {
            null
        }
        if (uri == null || !hasPersistedAccess(uri)) {
            clear()
            return null
        }
        return uri
    }

    fun save(uri: Uri) {
        preferences.edit().putString(KEY_TREE_URI, uri.toString()).apply()
    }

    fun clear() {
        preferences.edit().remove(KEY_TREE_URI).apply()
    }

    /** True when both read and write access to [uri] is still granted. */
    fun hasPersistedAccess(uri: Uri): Boolean = try {
        appContext.contentResolver.persistedUriPermissions.any { permission ->
            permission.uri == uri && permission.isReadPermission && permission.isWritePermission
        }
    } catch (e: Exception) {
        false
    }

    /** Display name of the folder, for the screen; `null` when it cannot be read. */
    fun describe(uri: Uri): String? = try {
        val documentUri = DocumentsContract.buildDocumentUriUsingTree(
            uri,
            DocumentsContract.getTreeDocumentId(uri),
        )
        val projection = arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
        appContext.contentResolver.query(documentUri, projection, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    } catch (e: Exception) {
        null
    }

    private companion object {
        const val PREFERENCES_NAME = "fluxshare_destination"
        const val KEY_TREE_URI = "tree_uri"
    }
}
