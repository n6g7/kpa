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
import java.nio.ByteBuffer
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
fun PasswordQuestion(question: Question, tooLong: () -> Unit) {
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
                        submit(question, this, tooLong)
                        true
                    }
                    field[0] = this
                    requestFocus()
                }
            },
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { field[0]?.let { submit(question, it, tooLong) } },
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
 * Answers the question with what is typed. An answer that lost to an earlier
 * one (a lock dismissed the question, or a second tap) is wiped here, since
 * nothing else holds it.
 */
private fun submit(question: Question, field: EditText, tooLong: () -> Unit) {
    if (question.answer.isDone) {
        field.text.clear()
        return
    }
    val password = takePassword(field)
    if (password == null) {
        // Refused as a whole, as the desktop's prompt refuses one: never a prefix.
        tooLong()
        question.answer.complete(null)
    } else if (!question.answer.complete(password)) {
        password.wipe()
        password.close()
    }
}

/**
 * The typed password as a Rust `MasterPassword`, its UTF-8 pushed in a byte at
 * a time, so that no buffer of UniFFI's ever holds it, or null if it doesn't
 * fit (`MasterPassword.push` says so). The view's text and every array of
 * ours, the encoder's output included, are wiped before this returns: the
 * output buffer is allocated whole, since an encoder that has to grow leaves
 * the first buffer behind.
 */
private fun takePassword(field: EditText): MasterPassword? {
    val typed = field.text
    val chars = CharArray(typed.length)
    // UTF-8 takes at most 3 bytes for a UTF-16 unit.
    val out = ByteBuffer.allocate(chars.size * 3)
    val password = MasterPassword()
    var fits = false
    try {
        android.text.TextUtils.getChars(typed, 0, typed.length, chars, 0)
        typed.clear()
        val encoder = StandardCharsets.UTF_8.newEncoder()
        encoder.encode(CharBuffer.wrap(chars), out, true)
        encoder.flush(out)
        out.flip()
        var pushedAll = true
        while (out.hasRemaining() && pushedAll) {
            pushedAll = password.push(out.get().toUByte())
        }
        fits = pushedAll
        return if (fits) password else null
    } finally {
        out.array().fill(0)
        chars.fill('\u0000')
        if (!fits) {
            password.wipe()
            password.close()
        }
    }
}
