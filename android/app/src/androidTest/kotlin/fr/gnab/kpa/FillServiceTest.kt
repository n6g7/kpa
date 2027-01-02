package fr.gnab.kpa

import android.content.Intent
import android.os.ParcelFileDescriptor
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.lifecycle.Lifecycle
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.hasTestTag
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * The fill service on an emulator (docs/android.md § 6.2, § 6.4), with the test
 * app's login form (`testapp.LoginActivity`, whose package the test database's
 * entry `Test app` names) and a database of logins picked through the system's
 * picker. kpa is made the autofill service through `settings`, as
 * `android/dev install` does for a developer.
 */
class FillServiceTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)
    private val files = TestFiles()
    private val run = System.nanoTime().toString(36)
    private lateinit var main: ActivityScenario<MainActivity>
    private val application get() = instrumentation.targetContext.applicationContext as KpaApplication

    @Before
    fun setUp() {
        // No form or page of an earlier test is left to take the focus.
        shell("am force-stop com.android.chrome")
        shell("settings put secure autofill_service ${instrumentation.targetContext.packageName}/fr.gnab.kpa.FillService")
        main = ActivityScenario.launch(MainActivity::class.java)
        removeEveryDatabase()
        val file = files.put("logins.kdbx", "logins-$run.kdbx")
        rule.onNodeWithTag("add").performClick()
        rule.onNodeWithTag("name").performTextInput("logins")
        rule.onNodeWithTag("pick-database").performClick()
        pickInSystemPicker(file)
        rule.waitUntil(10_000) { nodeExists("picked-database") }
        rule.onNodeWithTag("add-confirm").performClick()
        rule.waitUntil(10_000) { application.model.databases.any { it.name == "logins" } }
    }

    @After
    fun tearDown() {
        // A test that failed leaves the app in any state: the failure to clean up is not its news.
        runCatching { removeEveryDatabase() }.onFailure { android.util.Log.w("FillServiceTest", it) }
        runCatching { main.close() }
        files.deleteAll()
        shell("settings delete secure autofill_service")
    }

    private fun removeEveryDatabase() {
        // The app's screen may be stopped under the form the test showed.
        main.moveToState(Lifecycle.State.RESUMED)
        for (state in application.model.databases.toList()) {
            rule.onNodeWithTag("remove-${state.name}").performClick()
        }
        val deadline = System.currentTimeMillis() + 10_000
        while (application.model.databases.isNotEmpty()) {
            check(System.currentTimeMillis() < deadline) {
                "still there: ${application.model.databases.map { it.name to it.unlocked }} " +
                    "message=${application.model.message} question=${application.model.question}"
            }
            Thread.sleep(200)
        }
    }

    private fun nodeExists(tag: String) = runCatching {
        rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty()
    }.getOrDefault(false)

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { String(it.readBytes()) }

    /** Unlocks `logins` on the app's own screen. */
    private fun unlockInTheApp() {
        rule.onNodeWithTag("unlock-logins").performClick()
        typePasswordAndUnlock()
        rule.waitUntil(15_000) { application.model.databases.single().unlocked }
    }

    /** Types the password into the secure screen that is up, whichever activity shows it. */
    private fun typePasswordAndUnlock() {
        rule.waitUntil(15_000) { nodeExists("password") }
        instrumentation.runOnMainSync {
            val shown = ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).single()
            findAll(shown.window.decorView).filterIsInstance<EditText>()
                .single { it.hint == PASSWORD_HINT }.setText(TEST_PASSWORD)
        }
        // By tag: the app's own list, under the question, has an Unlock button too.
        rule.onNodeWithTag("unlock").performClick()
    }

    private fun findAll(view: View): List<View> =
        listOf(view) + ((view as? ViewGroup)?.let { group -> (0 until group.childCount).flatMap { findAll(group.getChildAt(it)) } } ?: emptyList())

    private fun lockInTheApp() {
        application.model.lock("logins")
        rule.waitUntil(10_000) { !application.model.databases.single().unlocked }
    }

    /** The screen as UiAutomator sees it, for a failure to say what was there. */
    private fun screen(): String {
        val out = java.io.ByteArrayOutputStream()
        device.dumpWindowHierarchy(out)
        return Regex("""(text|content-desc|package)="([^"]+)"""").findAll(out.toString())
            .joinToString(" ") { it.value }
    }

    /**
     * Focuses the username field until the dropdown shows `text`: the system shows it
     * only for a focus that comes once the fill response is in, so a focus that came
     * too early is repeated from another field.
     */
    private fun focusUsername(text: String) {
        repeat(3) {
            device.wait(Until.findObject(By.desc("username")), 15_000)?.click() ?: error("no username field")
            if (device.wait(Until.hasObject(By.text(text)), 8_000)) return
            // Leaves the field, so that the next click is a new focus.
            device.findObject(By.desc("code"))?.click()
            device.pressBack()
        }
        error("the dropdown shows no \"$text\": ${screen()}")
    }

    /** Taps the suggestion, which the system shows as a dropdown under the focused field. */
    private fun pick(text: String) {
        val suggestion = device.wait(Until.findObject(By.text(text)), 20_000)
            ?: error("the dropdown shows no \"$text\": ${screen()}")
        suggestion.click()
    }

    /** Shows the test app's form. It runs in the test APK's process, as another app would. */
    private fun showForm(hostile: String? = null) {
        val context = instrumentation.context
        context.startActivity(
            Intent().setClassName(
                context.packageName,
                if (hostile == null) "fr.gnab.kpa.testapp.LoginActivity" else "fr.gnab.kpa.testapp.HostileActivity",
            ).putExtra("mode", hostile).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        if (!device.wait(Until.hasObject(By.desc("username")), 15_000)) {
            // The first start after an install can lose the launch.
            context.startActivity(
                Intent().setClassName(context.packageName, "fr.gnab.kpa.testapp.LoginActivity")
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
            device.wait(Until.hasObject(By.desc("username")), 15_000)
        }
    }

    private fun closeForm() {
        device.pressBack()
        device.wait(Until.gone(By.desc("username")), 10_000)
    }

    /** What the form's field `tag` holds; the test app's fields say their text as it is, passwords too. */
    private fun value(tag: String): String = device.findObject(By.desc(tag))?.text ?: ""

    private fun filled() = Triple(value("username"), value("password"), value("code"))

    private fun waitFor(what: (Triple<String, String, String>) -> Boolean) {
        val deadline = System.currentTimeMillis() + 15_000
        while (!what(filled())) {
            check(System.currentTimeMillis() < deadline) { "the form holds ${filled()}" }
            Thread.sleep(200)
        }
    }

    @Test
    fun anUnlockedDatabaseFillsTheFormOfTheAppItsEntryNames() {
        unlockInTheApp()
        showForm()
        try {
            focusUsername("Test app")
            // The entry that names the package is a suggestion, and the others aren't.
            assertTrue(screen(), device.wait(Until.hasObject(By.text("Test app")), 20_000))
            assertTrue(!device.hasObject(By.text("Local page")))
            assertTrue(device.hasObject(By.text("Search kpa")))
            device.findObject(By.text("Test app")).click()

            waitFor { (user, password, _) -> user == "alice" && password == "app-secret" }
            // The one-time code of the moment, for the form's code field.
            waitFor { (_, _, code) -> code.length == 6 && code.all { it.isDigit() } }
        } finally {
            closeForm()
        }
    }

    @Test
    fun aLockedDatabaseIsUnlockedOnDemandThenFillsTheForm() {
        lockInTheApp()
        showForm()
        try {
            focusUsername("Unlock logins")
            // Nothing is offered from a locked database.
            assertTrue(!device.hasObject(By.text("Test app")))
            device.findObject(By.text("Unlock logins")).click()
            typePasswordAndUnlock()

            waitFor { (user, password, _) -> user == "alice" && password == "app-secret" }
        } finally {
            closeForm()
        }
        assertEquals(true, application.model.databases.single().unlocked)
    }

    @Test
    fun searchKpaFillsFromAnEntryThatNamesNeitherTheAppNorThePage() {
        unlockInTheApp()
        showForm()
        try {
            focusUsername("Search kpa")
            pick("Search kpa")
            // The request screen is Compose: its list is found by tag.
            rule.waitUntil(15_000) { nodeExists("entry-Unrelated") }
            rule.onNodeWithTag("entry-Unrelated").performClick()

            waitFor { (user, password, _) -> user == "carol" && password == "other-secret" }
        } finally {
            closeForm()
        }
    }

    /** What is up after a hostile form has tried to end the request screen: who has the window, and what is typed. */
    private fun hostileTry(mode: String): String {
        lockInTheApp()
        showForm(mode)
        try {
            focusUsername("Unlock logins")
            device.findObject(By.text("Unlock logins")).click()
            rule.waitUntil(15_000) { nodeExists("password") }
            // The attack runs 1.5 s after the screen took the focus.
            Thread.sleep(6_000)
            var resumed = emptyList<String>()
            instrumentation.runOnMainSync {
                resumed = ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED)
                    .map { it.javaClass.simpleName }
            }
            val question = application.model.question != null
            shell("input text typed-after-the-attack")
            Thread.sleep(1_500)
            return "resumed=$resumed question=$question form=${filled()} screen=${screen()}"
        } finally {
            closeForm()
        }
    }

    @Test
    fun aFormThatFinishesActivitiesByRequestCodeCannotEndTheRequestScreen() {
        val seen = hostileTry("codes")
        android.util.Log.w("G510", "codes: $seen")
        assertTrue(seen, seen.contains("RequestActivity"))
    }

    @Test
    fun aFormThatFinishesItselfWhileTheRequestScreenIsUp() {
        val seen = hostileTry("finish")
        android.util.Log.w("G510", "finish: $seen")
        assertTrue(seen, seen.contains("RequestActivity"))
    }

    /**
     * A page in Chrome, served by the host at `localhost:8731` (`android/test-site`):
     * `python3 -m http.server 8731 --bind 127.0.0.1 --directory android/test-site` and
     * `adb -s <emulator> reverse tcp:8731 tcp:8731`. The test runs only when the runner is
     * given `site=true`. Chrome must be set to "Autofill using another service" once.
     */
    @Test
    fun aPageInChromeFillsFromAnEntryThatNamesItsOrigin() {
        assumeTrue("no test site: pass site=true", siteIsUp())
        unlockInTheApp()
        shell("am start -a android.intent.action.VIEW -d http://localhost:8731/ com.android.chrome")
        val field = device.wait(Until.findObject(By.clazz("android.widget.EditText").enabled(true)), 20_000)
        assertTrue(screen(), field != null)
        field.click()
        assertTrue(screen(), device.wait(Until.hasObject(By.textContains("Local page")), 20_000))
        device.findObject(By.textContains("Local page")).click()
        assertTrue(screen(), device.wait(Until.hasObject(By.text("bob")), 20_000))
    }

    /** Whether the runner was told the test site is served: `-Pandroid.testInstrumentationRunnerArguments.site=true`. */
    private fun siteIsUp() = InstrumentationRegistry.getArguments().getString("site") == "true"
}
