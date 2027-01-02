package fr.gnab.kpa

import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ActivityScenario
import org.junit.After
import org.junit.Before
import org.junit.Rule

/**
 * What the tests that drive the app's screen share: the app launched with no
 * database, databases added through the system's picker with test files in
 * Downloads, and unlocked on the secure password screen.
 */
abstract class AppTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    protected lateinit var scenario: ActivityScenario<MainActivity>
    protected val activity: MainActivity
        get() {
            lateinit var found: MainActivity
            scenario.onActivity { found = it }
            return found
        }

    protected val files = TestFiles()
    protected val run = System.nanoTime().toString(36)
    protected val application get() = activity.application as KpaApplication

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

    protected fun add(name: String, database: String, keyfile: String? = null) {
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
    protected fun nodeExists(tag: String) = runCatching {
        rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty()
    }.getOrDefault(false)

    /** Taps Unlock and types the password into the secure screen's field. */
    protected fun unlock(name: String, password: String = TEST_PASSWORD) {
        rule.onNodeWithTag("unlock-$name").performClick()
        rule.waitUntil(10_000) { nodeExists("password") }
        typeIntoPasswordField(password)
        rule.onNodeWithTag("unlock").performClick()
    }

    protected fun typeIntoPasswordField(password: String) {
        scenario.onActivity { activity ->
            val field = findAll(activity.window.decorView).filterIsInstance<EditText>()
                .single { it.hint == PASSWORD_HINT }
            field.setText(password)
        }
    }

    private fun findAll(view: View): List<View> =
        listOf(view) + ((view as? ViewGroup)?.let { group -> (0 until group.childCount).flatMap { findAll(group.getChildAt(it)) } } ?: emptyList())

    protected fun assertState(name: String, text: String) {
        rule.waitUntil(15_000) {
            runCatching { rule.onNodeWithTag("state-$name").assertTextContains(text) }.isSuccess
        }
    }
}
