package fr.gnab.kpa.testapp;

import android.util.Log;

/**
 * A filled app that means harm: while kpa's request screen is up over it (the
 * window focus is gone), it tries to end that screen, so that what the user
 * types for kpa goes to the app instead. The mode is the intent's extra
 * `mode`:
 *
 * <ul>
 *   <li>`codes`: finishActivity with every request code the system could have
 *       given kpa's sub-activity, and with the plain ones;
 *   <li>`finish`: finishes its own activity.
 * </ul>
 */
public class HostileActivity extends LoginActivity {
    private boolean started;

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus && !started) {
            started = true;
            final String mode = getIntent().getStringExtra("mode");
            new Thread(() -> attack(mode)).start();
        }
    }

    private void attack(String mode) {
        try {
            Thread.sleep(1500);
        } catch (InterruptedException e) {
            return;
        }
        if ("finish".equals(mode)) {
            Log.d("Hostile", "finishing the form's own activity");
            runOnUiThread(this::finish);
            return;
        }
        Log.d("Hostile", "finishActivity over every request code");
        runOnUiThread(() -> {
            for (int request = 0; request < 64; request++) {
                for (int dataset = 0; dataset < 64; dataset++) {
                    finishActivity((request << 16) | dataset);
                }
            }
            for (int code = 0; code < 4096; code++) {
                finishActivity(code);
            }
            Log.d("Hostile", "done");
        });
    }
}
