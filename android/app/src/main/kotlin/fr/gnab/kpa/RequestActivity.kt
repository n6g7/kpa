package fr.gnab.kpa

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import java.util.concurrent.Executors
import uniffi.kpa_android.FillException
import uniffi.kpa_android.Suggestion
import uniffi.kpa_android.UnlockResult

/**
 * The request screen (docs/android.md § 6.4): the activity a suggestion's
 * authentication intent starts. It isn't exported, so only the intents kpa
 * hands the system start it, and its window is secure. A pick that needs no
 * question is answered without drawing anything. It asks for a password to
 * unlock a database, or lists entries to pick from; it ends when the
 * databases it lists lock, when the user backs out or leaves it, and the
 * request then fails.
 */
class RequestActivity : ComponentActivity() {
    private val work = Executors.newSingleThreadExecutor()
    private lateinit var ids: List<AutofillId>
    private var request = 0L
    private var fromSearch = false

    /** The database whose password question this screen is waiting on, if any. */
    @Volatile private var asking: String? = null

    /** Runs `block` off the main thread, unless the screen is gone: a late answer goes nowhere. */
    private fun background(block: () -> Unit) {
        try {
            work.execute(block)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
        }
    }

    /** The entries to pick from, when the screen lists any. */
    private var entries by mutableStateOf<List<Suggestion>?>(null)

    /** Whether the list has a query field: the search list. */
    private var searching by mutableStateOf(false)

    /** The databases whose locking ends the screen. */
    private var watched by mutableStateOf(emptySet<String>())

    private val model get() = (application as KpaApplication).model
    private val fill get() = (application as KpaApplication).fill

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        @Suppress("UNCHECKED_CAST")
        val given = intent.getParcelableArrayListExtra(IDS, AutofillId::class.java)
        request = intent.getLongExtra(REQUEST, 0)
        val database = intent.getStringExtra(DATABASE)
        val entry = intent.getStringExtra(ENTRY)
        if (given == null || request == 0L) return fail()
        ids = given
        setContent { Content() }
        when (intent.action) {
            ACTION_FILL -> if (database != null && entry != null) answer(database, entry, false) else fail()
            ACTION_UNLOCK -> if (database != null) unlock(database) else fail()
            ACTION_SEARCH -> startSearch()
            else -> fail()
        }
    }

    // What is asked of the user goes away with the screen: a user who leaves it
    // doesn't leave a question up behind the form.
    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !isFinishing) fail()
    }

    override fun onDestroy() {
        work.shutdown()
        // A password question this screen asked goes with it: the user who backed out unlocked nothing.
        val question = model.question
        if (question != null && question.database == asking) question.answer.complete(null)
        super.onDestroy()
    }

    @androidx.compose.runtime.Composable
    private fun Content() {
        MaterialTheme {
            Box(Modifier.fillMaxSize().safeDrawingPadding()) {
                val list = entries
                if (list != null) {
                    Surface(Modifier.fillMaxSize()) { Entries(list) }
                }
                val question = model.question
                if (question != null) {
                    Surface(Modifier.fillMaxSize()) { PasswordQuestion(question, tooLong = model::passwordTooLong) }
                }
            }
        }
        // A lock of what the screen lists ends it.
        val unlocked = model.databases.filter { it.unlocked }.map { it.name }.toSet()
        LaunchedEffect(unlocked, watched) {
            if (watched.any { it !in unlocked }) fail()
        }
    }

    @androidx.compose.runtime.Composable
    private fun Entries(list: List<Suggestion>) {
        var query by remember { mutableStateOf("") }
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            if (searching) {
                OutlinedTextField(
                    value = query,
                    onValueChange = {
                        query = it
                        background { entries = fill.search(request.toULong(), it) }
                    },
                    label = { Text("Search kpa") },
                    modifier = Modifier.fillMaxWidth().testTag("query"),
                )
            }
            LazyColumn(Modifier.testTag("entries")) {
                items(list) { entry ->
                    Column(
                        Modifier.fillMaxWidth().clickable { answer(entry.database, entry.entry, searching) }
                            .padding(vertical = 8.dp).testTag("entry-${entry.title}"),
                    ) {
                        Text(entry.title, style = MaterialTheme.typography.titleMedium)
                        Text("${entry.username} · ${entry.database}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }

    private fun startSearch() {
        searching = true
        background {
            val found = fill.search(request.toULong(), "")
            watched = found.map { it.database }.toSet()
            entries = found
        }
    }

    private fun unlock(database: String) {
        asking = database
        model.unlock(database) { result ->
            // The question is over, and if another unlock's was up, it was never this screen's.
            asking = null
            if (result != UnlockResult.Unlocked) return@unlock fail()
            val offer = fill.offer(request.toULong()) ?: return@unlock fail()
            val mine = offer.matches.filter { it.database == database }
            watched = setOf(database)
            when (mine.size) {
                0 -> runOnUiThread { toast("No login of $database matches"); startSearch() }
                1 -> answer(database, mine[0].entry, false)
                else -> entries = mine
            }
        }
    }

    /** Gives the values of `entry` to the system and ends the screen, or fails the request. */
    private fun answer(database: String, entry: String, fromSearch: Boolean) {
        this.fromSearch = fromSearch
        background {
            val values = try {
                fill.answer(request.toULong(), database, entry, fromSearch)
            } catch (_: FillException) {
                return@background runOnUiThread { toast("kpa can't fill that login now"); fail() }
            }
            val dataset = Dataset.Builder()
            for (value in values) dataset.setValue(ids[value.autofillId.toInt()], AutofillValue.forText(value.value))
            val result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build())
            runOnUiThread {
                setResult(Activity.RESULT_OK, result)
                finish()
            }
        }
    }

    private fun fail() {
        runOnUiThread {
            setResult(Activity.RESULT_CANCELED)
            finish()
        }
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_SHORT).show()

    companion object {
        const val ACTION_FILL = "fr.gnab.kpa.FILL"
        const val ACTION_UNLOCK = "fr.gnab.kpa.UNLOCK"
        const val ACTION_SEARCH = "fr.gnab.kpa.SEARCH"
        const val REQUEST = "request"
        const val IDS = "ids"
        const val DATABASE = "database"
        const val ENTRY = "entry"
    }
}
