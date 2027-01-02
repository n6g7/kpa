package fr.gnab.kpa

import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Rule
import org.junit.Test

/** The smoke test: the app starts, loads the Rust library, and shows its version. */
class VersionScreenTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    @Test
    fun showsTheVersionFromRust() {
        // BuildConfig.VERSION_NAME is the workspace's version, read from
        // Cargo.toml; the screen's comes from the Rust library.
        rule.onNodeWithText("kpa ${BuildConfig.VERSION_NAME}").assertExists()
    }
}
