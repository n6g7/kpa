package fr.gnab.kpa

import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import java.nio.CharBuffer
import uniffi.kpa_android.MasterPassword
import java.nio.charset.StandardCharsets

/** The hint, and the accessibility label, of the password field. */
const val PASSWORD_HINT = "Master password"

/**
 * The secure password screen's content (docs/android.md § 5.1). The window is
 * secure (`MainActivity` sets `FLAG_SECURE`). The field is the password
 * keyboard's with personalized learning off, and is left out of autofill, so
 * no other autofill service sees it. It is a view, not a Compose text field,
 * so that what is typed stays in the view's buffer, which is cleared after the
 * password is taken, and never becomes a `String` of ours.
 */
@Composable
fun PasswordQuestion(question: Question) {
    val field = remember { arrayOfNulls<EditText>(1) }
    // Whatever ends the question, a lock included, the typed text goes with the screen.
    DisposableEffect(Unit) { onDispose { field[0]?.text?.clear() } }
    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Unlock ${question.database}", style = MaterialTheme.typography.titleMedium)
        AndroidView(
            modifier = Modifier.fillMaxWidth().testTag("password"),
            factory = { context ->
                EditText(context).apply {
                    hint = PASSWORD_HINT
                    contentDescription = PASSWORD_HINT
                    inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
                        EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_EXTRACT_UI
                    importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                    setOnEditorActionListener { _, _, _ ->
                        question.answer.complete(takePassword(this))
                        true
                    }
                    field[0] = this
                    requestFocus()
                }
            },
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { field[0]?.let { question.answer.complete(takePassword(it)) } },
                modifier = Modifier.testTag("unlock"),
            ) { Text("Unlock") }
            TextButton(
                onClick = {
                    field[0]?.text?.clear()
                    question.answer.complete(null)
                },
                modifier = Modifier.testTag("cancel"),
            ) { Text("Cancel") }
        }
    }
}

/**
 * The typed password as a Rust `MasterPassword`, its UTF-8 pushed in a byte at
 * a time, so that no buffer of UniFFI's ever holds it. The view's text and
 * every array of ours are wiped before this returns.
 */
private fun takePassword(field: EditText): MasterPassword {
    val typed = field.text
    val chars = CharArray(typed.length)
    android.text.TextUtils.getChars(typed, 0, typed.length, chars, 0)
    typed.clear()
    val encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars))
    val password = MasterPassword()
    val bytes = ByteArray(encoded.remaining())
    encoded.get(bytes)
    for (byte in bytes) {
        if (!password.push(byte.toUByte())) break
    }
    bytes.fill(0)
    chars.fill('\u0000')
    if (encoded.hasArray()) encoded.array().fill(0)
    return password
}
