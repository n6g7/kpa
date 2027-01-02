package fr.gnab.kpa

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.activity.result.contract.ActivityResultContract
import java.io.FileNotFoundException
import uniffi.kpa_android.DocumentException
import uniffi.kpa_android.DocumentMetadata
import uniffi.kpa_android.Documents as DocumentsCallback

/**
 * The Kotlin side of the document source (docs/android.md § 4.2): the two
 * questions the content resolver answers for the core. The documents are the
 * ones the user picked, through grants that are persistable and read-only.
 */
class Documents(context: Context) : DocumentsCallback {
    private val resolver: ContentResolver = context.applicationContext.contentResolver

    /**
     * Opens the document read-only and gives the descriptor to Rust, which
     * reads it and closes it.
     */
    override fun open(document: String): Int = provider {
        val descriptor = resolver.openFileDescriptor(Uri.parse(document), "r")
            ?: throw DocumentException.NotFound()
        descriptor.detachFd()
    }

    override fun metadata(document: String): DocumentMetadata = provider {
        val columns = arrayOf(OpenableColumns.SIZE, DocumentsContract.Document.COLUMN_LAST_MODIFIED)
        resolver.query(Uri.parse(document), columns, null, null, null)?.use { cursor ->
            if (!cursor.moveToFirst()) throw DocumentException.NotFound()
            DocumentMetadata(
                size = cursor.longOrNull(cursor.getColumnIndex(OpenableColumns.SIZE))?.toULong(),
                modifiedMillis = cursor.longOrNull(
                    cursor.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
                ),
            )
        } ?: throw DocumentException.NotFound()
    }

    /**
     * Keeps the read grant of a document the picker returned, across
     * restarts, and says whether the provider allowed it. The grant is
     * read-only: kpa never asks for write access.
     */
    fun keep(uri: Uri): Boolean = try {
        resolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        true
    } catch (_: SecurityException) {
        // The provider offers no grant that outlasts this screen.
        false
    }

    /** Gives up the grant of a document the app no longer reads. */
    fun release(uri: String) {
        try {
            resolver.releasePersistableUriPermission(Uri.parse(uri), Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } catch (_: SecurityException) {
            // Not held any more.
        }
    }

    private fun android.database.Cursor.longOrNull(column: Int): Long? =
        if (column < 0 || isNull(column)) null else getLong(column)

    /** What the provider's failures come to: the user can fix the first two by picking the file again. */
    private inline fun <T> provider(block: () -> T): T = try {
        block()
    } catch (e: DocumentException) {
        throw e
    } catch (e: SecurityException) {
        throw DocumentException.GrantLost()
    } catch (e: FileNotFoundException) {
        throw DocumentException.NotFound()
    } catch (e: Exception) {
        throw DocumentException.Failed()
    }
}

/** The system's document picker, for a file kpa keeps a read-only grant to. */
class PickDocument : ActivityResultContract<Unit, Uri?>() {
    override fun createIntent(context: Context, input: Unit): Intent =
        Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)

    override fun parseResult(resultCode: Int, intent: Intent?): Uri? =
        if (resultCode == android.app.Activity.RESULT_OK) intent?.data else null
}
