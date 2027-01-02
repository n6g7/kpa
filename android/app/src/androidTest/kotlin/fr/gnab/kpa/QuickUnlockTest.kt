package fr.gnab.kpa

import android.util.Log
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Quick unlock on an emulator (docs/android.md § 5.2): the biometric dialog
 * before the password field, with the simulated finger `android/dev` enrols.
 * A test can't reach the emulator's console, so it asks for a touch in the
 * log, and `android/dev test` touches the finger.
 */
class QuickUnlockTest : AppTest() {
    private val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())

    @Before
    fun deviceIsSecured() {
        // `android/dev test` sets the PIN and enrols the finger.
        val manager = activity.getSystemService(android.hardware.biometrics.BiometricManager::class.java)
        assertTrue(
            "no strong biometric is enrolled: run the tests with android/dev test",
            manager.canAuthenticate(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS,
        )
    }

    /** A database with quick unlock on, unlocked with its password once so that it is sealed. */
    private fun sealedDatabase(seconds: Long? = null) {
        val file = files.put("personal.kdbx", "personal-$run.kdbx")
        add("personal", file)
        application.model.setQuickUnlock("personal", true, seconds)
        rule.waitUntil(10_000) { application.model.databases.single().quickUnlockSecs != null }
        unlock("personal")
        assertState("personal", "Unlocked, 1 entries")
    }

    private fun lock() {
        rule.onNodeWithTag("lock-personal").performClick()
        assertState("personal", "Locked")
    }

    private fun dialogIsUp(timeoutMillis: Long = 15_000) =
        device.wait(Until.hasObject(By.pkg("com.android.systemui").text("Cancel")), timeoutMillis)

    private fun touchTheFinger() {
        assertTrue("no biometric dialog", dialogIsUp())
        Log.i("kpa-test", "finger-touch")
    }

    private fun assertNoDialog() {
        // Long enough for a dialog that was going to come.
        assertFalse(device.wait(Until.hasObject(By.pkg("com.android.systemui").text("Cancel")), 3_000))
    }

    @Test
    fun aFingerUnlocksAfterALockWithNoPasswordTyped() {
        sealedDatabase()
        lockKeepingIt()

        rule.onNodeWithTag("unlock-personal").performClick()
        touchTheFinger()

        assertState("personal", "Unlocked, 1 entries")
        assertFalse("the password was asked", nodeExists("password"))
    }

    @Test
    fun cancelFallsToThePasswordAndStartsACooldownThatATypedPasswordEnds() {
        sealedDatabase()
        lockKeepingIt()

        rule.onNodeWithTag("unlock-personal").performClick()
        assertTrue(dialogIsUp())
        device.findObject(By.pkg("com.android.systemui").text("Cancel")).click()
        rule.waitUntil(10_000) { nodeExists("password") }
        rule.onNodeWithTag("cancel").performClick()
        rule.waitUntil(10_000) { !nodeExists("password") }

        // Within the cooldown: no dialog, the password field at once.
        rule.onNodeWithTag("unlock-personal").performClick()
        rule.waitUntil(10_000) { nodeExists("password") }
        assertNoDialog()
        typeIntoPasswordField(TEST_PASSWORD)
        rule.onNodeWithTag("unlock").performClick()
        assertState("personal", "Unlocked, 1 entries")

        // The typed password ended the cooldown.
        lockKeepingIt()
        rule.onNodeWithTag("unlock-personal").performClick()
        touchTheFinger()
        assertState("personal", "Unlocked, 1 entries")
    }

    @Test
    fun theAppsLockDiscardsTheSealedPassword() {
        sealedDatabase()
        lock()

        rule.onNodeWithTag("unlock-personal").performClick()
        rule.waitUntil(10_000) { nodeExists("password") }
        assertNoDialog()
        // The question covers the screen, and the cleanup needs it.
        rule.onNodeWithTag("cancel").performClick()
        rule.waitUntil(10_000) { !nodeExists("password") }
    }

    @Test
    fun aShortTimeExpiresIt() {
        sealedDatabase(seconds = 4)
        lockKeepingIt()
        Thread.sleep(5_000)

        rule.onNodeWithTag("unlock-personal").performClick()
        rule.waitUntil(10_000) { nodeExists("password") }
        assertNoDialog()
        // The question covers the screen, and the cleanup needs it.
        rule.onNodeWithTag("cancel").performClick()
        rule.waitUntil(10_000) { !nodeExists("password") }
    }

    /**
     * A lock that discards nothing: the file changing (`FileChanged`), as the
     * app's Lock button is a discard and the screen's locks come with the
     * auto lock. The file is written again, a second later.
     */
    private fun lockKeepingIt() {
        Thread.sleep(1_100)
        files.overwrite("personal-$run.kdbx", "personal.kdbx")
        application.model.refresh()
        assertState("personal", "Locked")
    }
}
