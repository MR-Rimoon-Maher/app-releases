package com.visionassistant.app;

import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.TextUtils;
import android.widget.TextView;

/**
 * The main screen: only what runs the function, plus the menu at the top.
 * Rimoon's rule, Dec 31: the settings live in the menu, not on this screen.
 */
public class MainActivity extends BaseActivity {
    private static final String HUB_PAGE = "https://apps-hub-2ca.pages.dev";
    private static final String FEEDBACK_FORM = "https://tally.so/r/vXyd0l";
    private static final String FEEDBACK_WHATSAPP = "https://wa.me/201228114668";

    private int lastServiceState = -1;
    private TextView serviceStatus;
    private TextView serviceMode;
    private TtsSpeaker tts;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        tts = new TtsSpeaker(this);
        serviceStatus = findViewById(R.id.serviceStatus);
        serviceMode = findViewById(R.id.serviceMode);

        findViewById(R.id.btnMore).setOnClickListener(v -> showMenu());
        findViewById(R.id.btnEnableService).setOnClickListener(v ->
                startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)));
        findViewById(R.id.btnHub).setOnClickListener(v -> openUrl(HUB_PAGE));
        findViewById(R.id.btnDevWa).setOnClickListener(v -> openUrl(FEEDBACK_WHATSAPP));
        findViewById(R.id.btnAbout).setOnClickListener(v -> showAbout());

        // Rimoon's rule, Dec 14: the developer line is on screen from the first moment and
        // spoken once on launch.
        tts.speak(getString(R.string.dev_line));

        if (!Prefs.modeChosen(this) || !Prefs.triggerChosen(this)) {
            // First run: the setup screens (service, way to run, key guide) live in settings.
            startActivity(new Intent(this, SettingsActivity.class));
        } else if (Prefs.lastSeenVersion(this) < BuildConfig.VERSION_CODE) {
            Prefs.setLastSeenVersion(this, BuildConfig.VERSION_CODE);
            showWhatsNew();
        } else {
            UpdateUi.check(this, false, tts);
        }
    }

    private void showMenu() {
        final String[] items = {
                getString(R.string.settings_title),
                getString(R.string.help_title),
                getString(R.string.btn_check_update)
        };
        new AlertDialog.Builder(this)
                .setTitle(R.string.btn_more)
                .setItems(items, (d, w) -> {
                    if (w == 0) {
                        startActivity(new Intent(this, SettingsActivity.class));
                    } else if (w == 1) {
                        startActivity(new Intent(this, HelpActivity.class));
                    } else {
                        UpdateUi.check(this, true, tts);
                    }
                })
                .setNegativeButton(R.string.btn_close, null)
                .show();
        tts.speak(getString(R.string.menu_spoken, items[0], items[1], items[2]));
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception e) {
            new AlertDialog.Builder(this)
                    .setMessage(R.string.feedback_link)
                    .setPositiveButton(R.string.btn_close, null)
                    .show();
        }
    }

    private void showAbout() {
        String body = getString(R.string.about_body, BuildConfig.VERSION_NAME) + "\n\n" + getString(R.string.dev_line);
        new AlertDialog.Builder(this)
                .setTitle(R.string.about_title)
                .setMessage(body)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(R.string.btn_dev_wa, (d, w) -> openUrl(FEEDBACK_WHATSAPP))
                .show();
        tts.speak(getString(R.string.dev_line));
    }

    private void showWhatsNew() {
        String msg = getString(R.string.whats_new_body) + "\n\n"
                + getString(R.string.feedback_ask) + "\n" + getString(R.string.feedback_link);
        new AlertDialog.Builder(this)
                .setTitle(R.string.whats_new_title)
                .setMessage(msg)
                .setPositiveButton(R.string.btn_feedback, (d, w) -> openUrl(FEEDBACK_FORM))
                .setNeutralButton(R.string.btn_feedback_whatsapp, (d, w) -> openUrl(FEEDBACK_WHATSAPP))
                .setNegativeButton(R.string.btn_close, null)
                .show();
        tts.speak(getString(R.string.feedback_ask));
    }

    private void updateServiceUi() {
        boolean free = !"google".equals(Prefs.mode(this));
        if (serviceMode != null) {
            serviceMode.setText(free ? R.string.service_mode_free : R.string.service_mode_google);
        }
        TextView note = findViewById(R.id.privacyNote);
        if (note != null) note.setText(free ? R.string.privacy_note_free : R.string.privacy_note);
    }

    @Override
    public void onConfigurationChanged(Configuration cfg) {
        super.onConfigurationChanged(cfg);
    }

    @Override
    protected void onResume() {
        super.onResume();
        boolean on = serviceEnabled();
        int statusText = on ? R.string.service_status_on : R.string.service_status_off;
        serviceStatus.setText(statusText);
        if (lastServiceState != (on ? 1 : 0)) {
            lastServiceState = on ? 1 : 0;
            serviceStatus.announceForAccessibility(getString(statusText));
        }
        updateServiceUi();
    }

    @Override
    protected void onDestroy() {
        if (tts != null) tts.shutdown();
        super.onDestroy();
    }

    private boolean serviceEnabled() {
        String enabled = Settings.Secure.getString(getContentResolver(),
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        if (enabled == null) return false;
        String wanted = getPackageName() + "/" + CaptureService.class.getName();
        for (String s : TextUtils.split(enabled, ":")) {
            if (s != null && s.equalsIgnoreCase(wanted)) return true;
        }
        return false;
    }
}
