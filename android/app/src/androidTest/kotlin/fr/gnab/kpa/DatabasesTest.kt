package fr.gnab.kpa

import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * The app on an emulator (docs/android.md § 4.1, § 5.1): databases are added
 * through the system's document picker, with test databases in Downloads, and
 * unlocked and locked on the secure password screen.
 */
class DatabasesTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private lateinit var scenario: ActivityScenario<MainActivity>
    private val activity: MainActivity
        get() {
            lateinit var found: MainActivity
            scenario.onActivity { found = it }
            return found
        }

    private val files = TestFiles()
    private val run = System.nanoTime().toString(36)
    private val application get() = activity.application as KpaApplication

    @Before
    fun startEmpty() {
        scenario = ActivityScenario.launch(MainActivity::class.java)
        removeEveryDatabase()
    }

    @After
    fun cleanUp() {
        removeEveryDatabase()
        scenario.close()
        files.deleteAll()
    }

    private fun removeEveryDatabase() {
        for (state in application.model.databases.toList()) {
            rule.onNodeWithTag("remove-${state.name}").performClick()
        }
        rule.waitUntil(10_000) { application.model.databases.isEmpty() }
    }

    private fun add(name: String, database: String, keyfile: String? = null) {
        rule.onNodeWithTag("add").performClick()
        rule.onNodeWithTag("name").performTextInput(name)
        rule.onNodeWithTag("pick-database").performClick()
        pickInSystemPicker(database)
        rule.waitUntil(10_000) { nodeExists("picked-database") }
        if (keyfile != null) {
            rule.onNodeWithTag("pick-keyfile").performClick()
            pickInSystemPicker(keyfile)
            rule.waitUntil(10_000) { nodeExists("picked-keyfile") }
        }
        rule.onNodeWithTag("add-confirm").performClick()
        rule.waitUntil(10_000) { application.model.databases.any { it.name == name } }
    }

    // The activity may be recreated while the picker is up: no hierarchy, no node.
    private fun nodeExists(tag: String) = runCatching {
        rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty()
    }.getOrDefault(false)

    /** Taps Unlock and types the password into the secure screen's field. */
    private fun unlock(name: String, password: String = TEST_PASSWORD) {
        rule.onNodeWithTag("unlock-$name").performClick()
        rule.waitUntil(10_000) { nodeExists("password") }
        typeIntoPasswordField(password)
        rule.onNodeWithTag("unlock").performClick()
    }

    private fun typeIntoPasswordField(password: String) {
        scenario.onActivity { activity ->
            val field = findAll(activity.window.decorView).filterIsInstance<EditText>()
                .single { it.hint == PASSWORD_HINT }
            field.setText(password)
        }
    }

    private fun findAll(view: View): List<View> =
        listOf(view) + ((view as? ViewGroup)?.let { group -> (0 until group.childCount).flatMap { findAll(group.getChildAt(it)) } } ?: emptyList())

    private fun assertState(name: String, text: String) {
        rule.waitUntil(15_000) {
            runCatching { rule.onNodeWithTag("state-$name").assertTextContains(text) }.isSuccess
        }
    }

    @Test
    fun addsADatabaseThroughThePickerThenUnlocksAndLocksIt() {
        val file = files.put("personal.kdbx", "personal-$run.kdbx")
        add("personal", file)
        assertState("personal", "Locked")

        unlock("personal")
        assertState("personal", "Unlocked, 1 entries")
        // The lock button is the user's request.
        rule.onNodeWithTag("lock-personal").performClick()
        assertState("personal", "Locked")
    }

    @Test
    fun aWrongPasswordLeavesItLocked() {
        val file = files.put("personal.kdbx", "personal-$run.kdbx")
        add("personal", file)
        unlock("personal", "not the password")
        rule.waitUntil(15_000) { nodeExists("message") }
        assertState("personal", "Locked")
    }

    @Test
    fun aPasswordThatDoesNotFitIsRefusedNotCut() {
        val file = files.put("personal.kdbx", "personal-$run.kdbx")
        add("personal", file)
        unlock("personal", "a".repeat(5000))
        rule.waitUntil(15_000) { nodeExists("message") }
        rule.onNodeWithTag("message").assertTextContains("4096", substring = true)
        assertState("personal", "Locked")
    }

    @Test
    fun aDatabaseWithAKeyfileUnlocksThroughItsGrant() {
        val database = files.put("vault.kdbx", "vault-$run.kdbx")
        val keyfile = files.put("vault.key", "vault-$run.key")
        add("vault", database, keyfile)

        unlock("vault")
        assertState("vault", "Unlocked, 1 entries")
        rule.onNodeWithTag("lock-vault").performClick()
        assertState("vault", "Locked")
    }

    @Test
    fun aFileReplacedUnderneathLocksTheDatabase() {
        val file = files.put("personal.kdbx", "personal-$run.kdbx")
        add("personal", file)
        unlock("personal")
        assertState("personal", "Unlocked, 1 entries")

        // Another database of the same size, and a later time.
        files.overwrite(file, "vault.kdbx")
        application.model.refresh()
        assertState("personal", "Locked")
    }

    @Test
    fun aRevokedGrantAsksForTheFileAgain() {
        val file = files.put("personal.kdbx", "personal-$run.kdbx")
        add("personal", file)
        val uri = application.model.databases.single().document
        // What a revoked grant comes to for the app: the persisted grant is
        // gone, and so is the one the picker's result gave the activity that
        // asked, which that activity's end takes with it.
        application.documents.release(uri)
        scenario.close()
        scenario = ActivityScenario.launch(MainActivity::class.java)

        unlock("personal")
        rule.waitUntil(15_000) { nodeExists("pick-again") }
        rule.onNodeWithTag("message").assertTextContains("can't read the database file of personal", substring = true)

        rule.onNodeWithTag("pick-again").performClick()
        pickInSystemPicker(file)
        rule.waitUntil(10_000) { !nodeExists("pick-again") }

        unlock("personal")
        assertState("personal", "Unlocked, 1 entries")
    }

    @Test
    fun aRefusedAddKeepsTheGrantOfTheFormAndTheDatabaseOutlastsTheActivity() {
        val file = files.put("personal.kdbx", "personal-$run.kdbx")
        rule.onNodeWithTag("add").performClick()
        // A name with a trailing space is refused.
        rule.onNodeWithTag("name").performTextInput("personal ")
        rule.onNodeWithTag("pick-database").performClick()
        pickInSystemPicker(file)
        rule.waitUntil(10_000) { nodeExists("picked-database") }
        rule.onNodeWithTag("add-confirm").performClick()
        rule.waitUntil(10_000) { nodeExists("message") }
        rule.onNodeWithTag("name").performTextReplacement("personal")
        rule.onNodeWithTag("add-confirm").performClick()
        rule.waitUntil(10_000) { application.model.databases.any { it.name == "personal" } }

        // The picker's own grant ends with the activity; the kept one stays.
        scenario.close()
        scenario = ActivityScenario.launch(MainActivity::class.java)
        unlock("personal")
        assertState("personal", "Unlocked, 1 entries")
    }

    @Test
    fun theWindowIsSecure() {
        val flags = activity.window.attributes.flags
        assert((flags and android.view.WindowManager.LayoutParams.FLAG_SECURE) != 0)
    }
}
