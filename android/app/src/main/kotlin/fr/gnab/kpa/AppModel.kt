package fr.gnab.kpa

import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import uniffi.kpa_android.App
import uniffi.kpa_android.AppException
import uniffi.kpa_android.AppListener
import uniffi.kpa_android.DatabaseState
import uniffi.kpa_android.DocumentKind
import uniffi.kpa_android.MasterPassword
import uniffi.kpa_android.PasswordScreen
import uniffi.kpa_android.UnlockResult

/** A file the app can't read, which the user is asked to pick again. */
data class MissingFile(val database: String, val file: DocumentKind)

/** The password question that is up: the database it is for, and where the answer goes. */
class Question(val database: String, val answer: CompletableFuture<MasterPassword?>)

/**
 * What the app's screen shows, and what its buttons do. The decisions are
 * Rust's (`App`); this holds the state Compose draws and moves the calls off
 * the main thread.
 */
class AppModel(private val app: App, private val documents: Documents) : AppListener, PasswordScreen {
    var databases by mutableStateOf<List<DatabaseState>>(emptyList())
        private set

    /** The password question that is up, if any. */
    var question by mutableStateOf<Question?>(null)
        private set

    /** What the last action came to, in words, or null. */
    var message by mutableStateOf<String?>(null)
        private set

    /** A file the last unlock couldn't read. */
    var missing by mutableStateOf<MissingFile?>(null)
        private set

    var idleTimeoutSeconds by mutableStateOf(app.idleTimeoutSeconds().toLong())
        private set

    // One thread for every call into the core that waits: a screen's action
    // never blocks the main thread, and two of them don't overlap.
    private val calls = Executors.newSingleThreadExecutor()
    // An unlock waits for the user and must not hold the calls behind it.
    private val unlocks = Executors.newCachedThreadPool()

    // The question that is up, and whether a lock ended the next one before it was up.
    private val pending = AtomicReference<CompletableFuture<MasterPassword?>?>(null)
    private val dismissed = AtomicBoolean(false)

    // One unlock at a time: the screen shows one question.
    private val unlocking = AtomicBoolean(false)

    // What the screen handed back last; Rust moved the bytes out, and this is wiped and released when the unlock returns.
    private var typed: MasterPassword? = null

    init {
        app.watch(this)
        refresh()
    }

    /** Lists the databases again; a file that changed underneath locks its database. */
    fun refresh() {
        calls.execute {
            databases = app.databases()
            idleTimeoutSeconds = app.idleTimeoutSeconds().toLong()
        }
    }

    // The core says a database was unlocked or locked.
    override fun changed() = refresh()

    /** Says something on the screen: a refusal, or what the last action came to. */
    fun report(text: String) {
        message = text
    }

    // The screen refused a password that doesn't fit; the unlock that asked ends declined.
    private val refusedAsTooLong = AtomicBoolean(false)

    fun passwordTooLong() {
        refusedAsTooLong.set(true)
    }

    fun unlock(name: String) {
        if (!unlocking.compareAndSet(false, true)) return
        message = null
        missing = null
        unlocks.execute {
            dismissed.set(false)
            val result = try {
                app.unlock(name, this)
            } finally {
                dismissed.set(false)
                // The password's bytes are ours to wipe once Rust has them.
                typed?.let {
                    it.wipe()
                    it.close()
                }
                typed = null
                unlocking.set(false)
            }
            message = when (result) {
                UnlockResult.Unlocked -> null
                UnlockResult.Declined ->
                    if (refusedAsTooLong.getAndSet(false)) "A master password is at most 4096 bytes long." else null
                UnlockResult.UnknownDatabase -> "No such database."
                UnlockResult.InProgress -> "$name is being unlocked already."
                UnlockResult.Locked -> "$name was locked meanwhile."
                is UnlockResult.MissingFile -> {
                    missing = MissingFile(name, result.file)
                    val what = if (result.file == DocumentKind.KEYFILE) "keyfile" else "database file"
                    "kpa can't read the $what of $name. Pick it again."
                }
                UnlockResult.WrongCredentials -> "Wrong password or keyfile, or the file changed."
                UnlockResult.Unreadable -> "That file is not a database kpa reads."
                UnlockResult.Io -> "The file's provider failed."
                UnlockResult.Changed -> "The file changed while it was read."
            }
            refresh()
        }
    }

    // Locking doesn't wait behind a refresh, which may wait on a provider.
    fun lock(name: String) {
        unlocks.execute {
            try {
                app.lock(name)
            } catch (_: AppException) {
                // Removed meanwhile: nothing to lock.
            }
            refresh()
        }
    }

    fun lockAll() {
        unlocks.execute {
            app.lockAll()
            refresh()
        }
    }

    fun add(
        name: String,
        document: Uri,
        keyfile: Uri?,
        servesLogins: Boolean,
        servesPasskeys: Boolean,
        then: (Boolean) -> Unit,
    ) {
        calls.execute {
            // A refusal leaves the form up with its files, and their grants.
            val added = change {
                app.addDatabase(name, document.toString(), keyfile?.toString(), servesLogins, servesPasskeys)
            }
            then(added)
            refresh()
        }
    }

    fun remove(state: DatabaseState) {
        calls.execute {
            if (change { app.removeDatabase(state.name) }) {
                releaseUnused(listOfNotNull(state.document, state.keyfile))
            }
            refresh()
        }
    }

    /** The user picked `uri` again for a file of `database` that the app couldn't read. */
    fun repick(missing: MissingFile, uri: Uri) {
        calls.execute {
            val before = databases.firstOrNull { it.name == missing.database }
            val changed = change {
                when (missing.file) {
                    DocumentKind.DATABASE -> app.replaceDocument(missing.database, uri.toString())
                    DocumentKind.KEYFILE -> app.replaceKeyfile(missing.database, uri.toString())
                }
            }
            if (changed) {
                this.missing = null
                val old = when (missing.file) {
                    DocumentKind.DATABASE -> before?.document
                    DocumentKind.KEYFILE -> before?.keyfile
                }
                releaseUnused(listOfNotNull(old))
            } else {
                releaseUnused(listOf(uri.toString()))
            }
            refresh()
        }
    }

    fun setServes(name: String, logins: Boolean, passkeys: Boolean) {
        calls.execute {
            change { app.setServes(name, logins, passkeys) }
            refresh()
        }
    }

    /** Turns quick unlock on for a database for `seconds` (the default time if null), or off. */
    fun setQuickUnlock(name: String, on: Boolean, seconds: Long? = null) {
        calls.execute {
            change {
                app.setQuickUnlock(name, if (on) (seconds ?: app.defaultQuickUnlockSeconds().toLong()).toULong() else null)
            }
            refresh()
        }
    }

    fun setIdleTimeoutMinutes(minutes: Long) {
        calls.execute {
            change { app.setIdleTimeoutSeconds((minutes * 60).toULong()) }
            refresh()
        }
    }

    /** Runs a change of the settings; says why in the message if it is refused. */
    private fun change(block: () -> Unit): Boolean = try {
        block()
        true
    } catch (e: AppException) {
        message = when (e) {
            is AppException.InvalidName -> "A name is 1 to 64 characters, with no control character."
            is AppException.NameTaken -> "Another database has that name."
            is AppException.UnknownDatabase -> "No such database."
            is AppException.InvalidDocument -> "That is not a file the system's picker gave."
            is AppException.TooManyDatabases -> "Too many databases."
            is AppException.InvalidIdleTimeout -> "The idle timeout can't be zero."
            is AppException.Storage -> "kpa could not store its settings."
            is AppException.InvalidQuickUnlockTime -> "A quick unlock lasts from 1 second to 30 days."
            is AppException.NoBiometric ->
                "Quick unlock needs a screen lock and a fingerprint or face enrolled in the phone's settings."
            is AppException.Keystore -> "Android's Keystore could not make the key for a quick unlock."
        }
        false
    }

    /** Gives up the grants of `uris` that no database reads any more. */
    private fun releaseUnused(uris: List<String>) {
        val inUse = app.databases().flatMap { listOfNotNull(it.document, it.keyfile) }.toSet()
        uris.filter { it !in inUse }.forEach(documents::release)
    }

    // The secure password screen, which Rust asks in the thread of an unlock.

    override fun ask(database: String): MasterPassword? {
        val answer = CompletableFuture<MasterPassword?>()
        val shown = Question(database, answer)
        pending.set(answer)
        question = shown
        // A lock that came before the question was up ends it at once.
        if (dismissed.getAndSet(false)) answer.complete(null)
        try {
            return answer.get().also { typed = it }
        } finally {
            pending.compareAndSet(answer, null)
            if (question === shown) question = null
        }
    }

    /** A lock ended the question. */
    override fun dismiss() {
        val up = pending.get()
        if (up != null) up.complete(null) else dismissed.set(true)
    }
}
