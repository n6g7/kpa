package fr.gnab.kpa.testapp;

import android.app.Activity;
import android.content.Context;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.EditText;
import android.widget.LinearLayout;

/**
 * The test app's login form (docs/android.md § 11): the form of an app other
 * than kpa, with autofill hints on its fields, as `android:autofillHints` in a
 * layout gives them. It lives in the test APK, so its package is the test
 * APK's, `fr.gnab.kpa.debug.test`, which the test databases' entry names, and
 * it runs in the process of that package: another app's, as far as kpa can
 * tell. It is Java because that process has no Kotlin runtime.
 */
public class LoginActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        // Below the status bar, which an app of this target draws under.
        form.setPadding(0, 300, 0, 0);
        form.addView(field("username", InputType.TYPE_CLASS_TEXT, "username", "Username"));
        form.addView(field(
            "password",
            InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD,
            "password",
            "Password"));
        form.addView(field("code", InputType.TYPE_CLASS_NUMBER, "smsOTPCode", "One-time code"));
        setContentView(form);
    }

    private EditText field(String tag, int inputType, String autofillHint, String label) {
        EditText field = new Field(this);
        field.setContentDescription(tag);
        field.setInputType(inputType);
        field.setAutofillHints(autofillHint);
        field.setHint(label);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_YES);
        return field;
    }

    /** A field that tells the tests what it holds, a password's text too, which the system masks. */
    private static final class Field extends EditText {
        Field(Context context) {
            super(context);
        }

        @Override
        public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
            super.onInitializeAccessibilityNodeInfo(info);
            info.setText(getText().toString());
        }
    }
}
