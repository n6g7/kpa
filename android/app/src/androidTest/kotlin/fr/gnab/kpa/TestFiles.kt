package fr.gnab.kpa

import android.content.Context
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until

/** The password of the test databases (`crates/kpa-android/src/fixtures.rs`). */
const val TEST_PASSWORD = "hunter2"

/**
 * Test databases in the phone's Downloads, where the system's picker finds
 * them: the files the test app's assets hold, copied under names of a run's
 * own. The shell writes them, so the app owns none of them and can read one
 * only through the grant the picker gave it, as it reads another app's file.
 */
class TestFiles(private val context: Context = InstrumentationRegistry.getInstrumentation().context) {
    private val names = mutableListOf<String>()

    /** Copies asset `asset` into Downloads as `name` and returns `name`. */
    fun put(asset: String, name: String): String {
        write(asset, name)
        names += name
        return name
    }

    /** Replaces the content of `name` with asset `asset`: the file changes under the app. */
    fun overwrite(name: String, asset: String) = write(asset, name)

    fun deleteAll() {
        names.forEach { shell("rm -f $DIRECTORY/$it") }
        names.clear()
    }

    // `executeShellCommand` splits the command at spaces and runs no shell
    // of its own: what has a redirection goes through `sh -c` without spaces.
    private fun write(asset: String, name: String) {
        val (output, input) = automation.executeShellCommandRw("sh -c cat>$DIRECTORY/$name")
        ParcelFileDescriptor.AutoCloseOutputStream(input).use { stdin ->
            context.assets.open(asset).use { it.copyTo(stdin) }
        }
        ParcelFileDescriptor.AutoCloseInputStream(output).use { it.readBytes() }
        // The picker lists what the media index holds, and a file the shell wrote isn't in it yet.
        shell("am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://$DIRECTORY/$name")
        val deadline = System.currentTimeMillis() + 15_000
        while (!shell("content query --uri content://media/external/downloads --where _display_name='$name'").contains("Row")) {
            check(System.currentTimeMillis() < deadline) { "the media index never listed $name" }
            Thread.sleep(200)
        }
    }

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command)).use { String(it.readBytes()) }

    private val automation get() = InstrumentationRegistry.getInstrumentation().uiAutomation

    private companion object {
        const val DIRECTORY = "/sdcard/Download"
    }
}

/** Picks a file by name in the system's document picker, which is up. */
fun pickInSystemPicker(name: String) {
    val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
    val picker = device.wait(Until.findObject(By.pkg("com.google.android.documentsui").depth(0)), 15_000)
        ?: device.wait(Until.findObject(By.pkg("com.android.documentsui").depth(0)), 5_000)
        ?: error("the document picker did not come up")
    val file = device.wait(Until.findObject(By.text(name)), 15_000)
        ?: error("the picker does not list $name (${picker.applicationPackage})")
    file.click()
    device.wait(Until.gone(By.text(name)), 10_000)
}
