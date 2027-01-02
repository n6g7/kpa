package fr.gnab.kpa

import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import uniffi.kpa_android.DatabaseState

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A secure window can't be captured, and shows blank among the recent
        // apps: the databases' names and the password field stay private.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val application = application as KpaApplication
        val version = application.core.kpaVersion()
        setContent {
            MaterialTheme {
                Box(Modifier.fillMaxSize().safeDrawingPadding()) {
                    // The list stays composed under the question, and with it the form being filled.
                    Databases(application, version)
                    val question = application.model.question
                    if (question != null) {
                        Surface(Modifier.fillMaxSize()) {
                            PasswordQuestion(question, tooLong = application.model::passwordTooLong)
                        }
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        // A lock while the app was away, or a file that changed.
        (application as KpaApplication).model.refresh()
    }

    /** The display name of a picked document, for the add form. */
    private fun displayName(uri: Uri): String =
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst() && !it.isNull(0)) it.getString(0) else null
        } ?: uri.lastPathSegment ?: "file"

    @Composable
    private fun Databases(application: KpaApplication, version: String) {
        val model = application.model
        var adding by rememberSaveable { mutableStateOf(false) }
        val pick = rememberLauncherForActivityResult(PickDocument()) { uri ->
            val target = model.missing
            if (uri != null && target != null) {
                if (application.documents.keep(uri)) model.repick(target, uri) else model.report(CANNOT_KEEP)
            }
        }
        // Read here, in the composition, so that a change recomposes the list.
        val message = model.message
        val missing = model.missing
        val databases = model.databases
        LazyColumn(
            Modifier.fillMaxSize().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Text("kpa $version", style = MaterialTheme.typography.headlineSmall)
            }
            message?.let { message ->
                item { Text(message, Modifier.testTag("message"), color = MaterialTheme.colorScheme.error) }
            }
            if (missing != null) {
                item {
                    Button(
                        onClick = {
                            pick.launch(Unit)
                        },
                        modifier = Modifier.testTag("pick-again"),
                    ) { Text("Pick the file again") }
                }
            }
            items(databases, key = { it.name }) { state ->
                DatabaseCard(state, model)
            }
            item {
                if (adding) {
                    AddDatabase(
                        model = model,
                        documents = application.documents,
                        displayName = ::displayName,
                        done = { adding = false },
                    )
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { adding = true }, modifier = Modifier.testTag("add")) {
                            Text("Add a database")
                        }
                        if (databases.any { it.unlocked }) {
                            TextButton(onClick = model::lockAll, modifier = Modifier.testTag("lock-all")) {
                                Text("Lock all")
                            }
                        }
                    }
                }
            }
            item { IdleTimeout(model) }
        }
    }
}

@Composable
private fun DatabaseCard(state: DatabaseState, model: AppModel) {
    Card(Modifier.fillMaxWidth().testTag("database-${state.name}")) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(state.name, style = MaterialTheme.typography.titleMedium)
            Text(
                if (state.unlocked) "Unlocked, ${state.entries} entries" else "Locked",
                Modifier.testTag("state-${state.name}"),
            )
            Row {
                Checkbox(state.servesLogins, { model.setServes(state.name, it, state.servesPasskeys) })
                Text("Logins", Modifier.padding(top = 12.dp, end = 12.dp))
                Checkbox(state.servesPasskeys, { model.setServes(state.name, state.servesLogins, it) })
                Text("Passkeys", Modifier.padding(top = 12.dp))
            }
            QuickUnlockRow(state, model)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (state.unlocked) {
                    Button(onClick = { model.lock(state.name) }, modifier = Modifier.testTag("lock-${state.name}")) {
                        Text("Lock")
                    }
                } else {
                    Button(onClick = { model.unlock(state.name) }, modifier = Modifier.testTag("unlock-${state.name}")) {
                        Text("Unlock")
                    }
                }
                TextButton(onClick = { model.remove(state) }, modifier = Modifier.testTag("remove-${state.name}")) {
                    Text("Remove")
                }
            }
        }
    }
}

/** Quick unlock of one database: on or off, and for how many days (at most 30). */
@Composable
private fun QuickUnlockRow(state: DatabaseState, model: AppModel) {
    val on = state.quickUnlockSecs != null
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Checkbox(on, { model.setQuickUnlock(state.name, it) }, Modifier.testTag("quick-${state.name}"))
        Text("Quick unlock", Modifier.padding(top = 12.dp))
        if (on) {
            var days by remember(state.quickUnlockSecs) {
                mutableStateOf(((state.quickUnlockSecs ?: 0uL) / SECONDS_PER_DAY.toULong()).toString())
            }
            OutlinedTextField(
                days,
                { days = it.filter(Char::isDigit).take(2) },
                label = { Text("days") },
                singleLine = true,
                modifier = Modifier.width(88.dp).testTag("quick-days-${state.name}"),
            )
            TextButton(
                onClick = { days.toLongOrNull()?.let { model.setQuickUnlock(state.name, true, it * SECONDS_PER_DAY) } },
                modifier = Modifier.testTag("quick-set-${state.name}"),
            ) { Text("Set") }
        }
    }
}

private const val SECONDS_PER_DAY = 24L * 60 * 60

@Composable
private fun AddDatabase(
    model: AppModel,
    documents: Documents,
    displayName: (Uri) -> String,
    done: () -> Unit,
) {
    // Saved, since the activity can be recreated while the picker is up.
    var name by rememberSaveable { mutableStateOf("") }
    var document by rememberSaveable { mutableStateOf<Uri?>(null) }
    var keyfile by rememberSaveable { mutableStateOf<Uri?>(null) }
    var logins by rememberSaveable { mutableStateOf(true) }
    var passkeys by rememberSaveable { mutableStateOf(false) }
    var choosingKeyfile by rememberSaveable { mutableStateOf(false) }
    val pick = rememberLauncherForActivityResult(PickDocument()) { uri ->
        if (uri != null) {
            if (!documents.keep(uri)) {
                model.report(CANNOT_KEEP)
            } else {
                // Picking again replaces the file, and gives up the grant of the one before.
                val before = if (choosingKeyfile) keyfile else document
                if (before != null && before != uri && before != (if (choosingKeyfile) document else keyfile)) {
                    documents.release(before.toString())
                }
                if (choosingKeyfile) keyfile = uri else document = uri
            }
        }
    }
    // Grants taken for a form that is abandoned are given up.
    fun abandon() {
        listOfNotNull(document, keyfile).forEach { documents.release(it.toString()) }
        done()
    }
    Card(Modifier.fillMaxWidth().testTag("add-form")) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                name,
                { name = it },
                label = { Text("Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("name"),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        choosingKeyfile = false
                        pick.launch(Unit)
                    },
                    modifier = Modifier.testTag("pick-database"),
                ) { Text("Choose the database file") }
                document?.let { Text(displayName(it), Modifier.padding(top = 12.dp).testTag("picked-database")) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        choosingKeyfile = true
                        pick.launch(Unit)
                    },
                    modifier = Modifier.testTag("pick-keyfile"),
                ) { Text("Choose a keyfile") }
                keyfile?.let { Text(displayName(it), Modifier.padding(top = 12.dp).testTag("picked-keyfile")) }
            }
            Row {
                Checkbox(logins, { logins = it })
                Text("Serves logins", Modifier.padding(top = 12.dp, end = 12.dp))
                Checkbox(passkeys, { passkeys = it })
                Text("Serves passkeys", Modifier.padding(top = 12.dp))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = name.isNotBlank() && document != null,
                    onClick = {
                        model.add(name, document!!, keyfile, logins, passkeys) { added ->
                            if (added) done()
                        }
                    },
                    modifier = Modifier.testTag("add-confirm"),
                ) { Text("Add") }
                TextButton(onClick = ::abandon, modifier = Modifier.testTag("add-cancel")) { Text("Cancel") }
            }
        }
    }
}

@Composable
private fun IdleTimeout(model: AppModel) {
    var minutes by remember(model.idleTimeoutSeconds) { mutableStateOf((model.idleTimeoutSeconds / 60).toString()) }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            minutes,
            { minutes = it.filter(Char::isDigit).take(5) },
            label = { Text("Lock after idle, minutes") },
            singleLine = true,
            modifier = Modifier.weight(1f).testTag("idle-minutes"),
        )
        Button(
            onClick = { minutes.toLongOrNull()?.let(model::setIdleTimeoutMinutes) },
            modifier = Modifier.padding(top = 8.dp).testTag("idle-set"),
        ) { Text("Set") }
    }
}

private const val CANNOT_KEEP = "That file's provider can't keep access to it. Pick the file from another place."
