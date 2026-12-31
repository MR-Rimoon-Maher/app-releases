package com.visionassistant.app;

import android.Manifest;
import android.accounts.Account;
import android.accounts.AccountManager;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.TextUtils;

import java.util.ArrayList;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.SeekBar;
import android.widget.TextView;
import android.widget.Toast;

public class MainActivity extends BaseActivity {
    private static final int REQ_ACCOUNTS = 1;
    private static final int REQ_NOTIF = 2;
    private boolean guideShown;
    private boolean guidePending;
    private boolean wentToGoogle;
    private int lastServiceState = -1;
    private TextView serviceStatus;
    private EditText email;
    private EditText apiKey;
    private EditText model;
    private CheckBox toggleFloating;
    private CheckBox toggleVolume;
    private CheckBox toggleNotif;
    private CheckBox toggleDark;
    private SeekBar rate;
    private TtsSpeaker tts;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        tts = new TtsSpeaker(this);
        serviceStatus = findViewById(R.id.serviceStatus);
        email = findViewById(R.id.email);
        apiKey = findViewById(R.id.apiKey);
        model = findViewById(R.id.model);
        toggleFloating = findViewById(R.id.toggleFloating);
        toggleVolume = findViewById(R.id.toggleVolume);
        toggleNotif = findViewById(R.id.toggleNotif);
        toggleNotif.setChecked(Prefs.notif(this));
        toggleDark = findViewById(R.id.toggleDark);
        rate = findViewById(R.id.rate);

        // Rimoon's rule, Dec 14: the developer line is on screen from the first moment and spoken
        // once on launch, with the hub page and the developer's WhatsApp right under it.
        addDevContactBlock();

        email.setText(Prefs.email(this));
        apiKey.setText(Prefs.key(this));
        model.setText(Prefs.model(this));
        toggleFloating.setChecked(Prefs.floating(this));
        toggleVolume.setChecked(Prefs.volume(this));
        toggleDark.setChecked(Prefs.dark(this));
        rate.setProgress(Math.round(Prefs.rate(this) * 10) - 5);

        findViewById(R.id.btnEnableService).setOnClickListener(v ->
                startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)));

        findViewById(R.id.btnSaveKey).setOnClickListener(v -> {
            String k = apiKey.getText().toString().trim();
            if (k.isEmpty()) {
                Toast.makeText(this, R.string.key_missing, Toast.LENGTH_LONG).show();
                return;
            }
            Prefs.setEmail(this, email.getText().toString());
            Prefs.setKey(this, k);
            Prefs.setModel(this, model.getText().toString());
            Toast.makeText(this, R.string.key_checking, Toast.LENGTH_SHORT).show();
            tts.speak(getString(R.string.key_checking));
            final String kk = k;
            final String mm = model.getText().toString();
            new Thread(() -> {
                final int code = GeminiClient.checkKey(kk, mm);
                runOnUiThread(() -> {
                    if (code == 200) {
                        Toast.makeText(this, R.string.key_ok, Toast.LENGTH_LONG).show();
                        tts.speak(getString(R.string.key_ok) + " " + getString(R.string.trip_next));
                    } else if (code == 400 || code == 401 || code == 403) {
                        Toast.makeText(this, R.string.api_error_key, Toast.LENGTH_LONG).show();
                        tts.speak(getString(R.string.api_error_key));
                    } else {
                        Toast.makeText(this, R.string.key_check_failed, Toast.LENGTH_LONG).show();
                        tts.speak(getString(R.string.key_check_failed));
                    }
                });
            }).start();
        });

        findViewById(R.id.btnCopyKey).setOnClickListener(v -> {
            String k = apiKey.getText().toString().trim();
            if (k.isEmpty()) {
                Toast.makeText(this, R.string.key_missing, Toast.LENGTH_LONG).show();
                return;
            }
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("Gemini key", k));
            Toast.makeText(this, R.string.key_copied, Toast.LENGTH_LONG).show();
            tts.speak(getString(R.string.key_copied));
        });

        findViewById(R.id.btnPickEmail).setOnClickListener(v -> pickEmail());

        findViewById(R.id.btnHowKey).setOnClickListener(v -> showGuide());
        findViewById(R.id.btnChangeTrigger).setOnClickListener(v -> showTriggerChooser(false));
        findViewById(R.id.btnChangeService).setOnClickListener(v -> showServiceChooser(false));

        toggleFloating.setOnCheckedChangeListener((b1, checked) -> { if (checked) applyTrigger("floating"); });
        toggleVolume.setOnCheckedChangeListener((b1, checked) -> { if (checked) applyTrigger("volume"); });
        toggleNotif.setOnCheckedChangeListener((b1, checked) -> {
            if (checked) applyTrigger("notification");
            else applyTrigger(Prefs.floating(this) ? "floating" : "volume");
        });
        toggleDark.setOnCheckedChangeListener((b1, checked) -> {
            Prefs.setDark(this, checked);
            recreate();
        });

        rate.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar s, int p, boolean fromUser) {
                if (fromUser) Prefs.setRate(MainActivity.this, (p + 5) / 10.0f);
            }
            @Override public void onStartTrackingTouch(SeekBar s) {}
            @Override public void onStopTrackingTouch(SeekBar s) {}
        });

        findViewById(R.id.btnTestVoice).setOnClickListener(v ->
                tts.speak(getString(R.string.test_utterance)));

        findViewById(R.id.btnSwitchLang).setOnClickListener(v ->
                startActivity(new Intent(this, LanguageChooserActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK)));

        findViewById(R.id.btnCheckUpdate).setOnClickListener(v -> checkUpdates(true));

        Button feedback = findViewById(R.id.btnFeedback);
        feedback.setContentDescription(getString(R.string.desc_feedback));
        feedback.setOnClickListener(v -> openFeedbackForm());

        describe(R.id.btnEnableService, R.string.desc_enable_service);
        describe(R.id.btnChangeService, R.string.desc_change_service);
        describe(R.id.btnChangeTrigger, R.string.desc_change_trigger);
        describe(R.id.btnCheckUpdate, R.string.desc_check_update);
        describe(R.id.btnSwitchLang, R.string.desc_switch_lang);
        describe(R.id.btnTestVoice, R.string.desc_test_voice);

        if (!Prefs.modeChosen(this)) {
            showServiceChooser(true);
        } else if (!Prefs.triggerChosen(this)) {
            guidePending = true;
            showTriggerChooser(true);
        } else if (Prefs.lastSeenVersion(this) < BuildConfig.VERSION_CODE) {
            Prefs.setLastSeenVersion(this, BuildConfig.VERSION_CODE);
            showWhatsNew();
        } else {
            checkUpdates(false);
        }
    }


    private static final String FEEDBACK_FORM = "https://tally.so/r/vXyd0l";
    private static final String FEEDBACK_WHATSAPP = "https://wa.me/201228114668";

    private void describe(int id, int textRes) {
        android.view.View v = findViewById(id);
        if (v != null) v.setContentDescription(getString(textRes));
    }

    private void openFeedbackForm() {
        Toast.makeText(this, R.string.feedback_opened, Toast.LENGTH_LONG).show();
        tts.speak(getString(R.string.feedback_opened));
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(FEEDBACK_FORM)));
        } catch (Exception e) {
            Toast.makeText(this, R.string.feedback_link, Toast.LENGTH_LONG).show();
        }
    }

    /** Puts the contact line at the top of the screen, with the hub page and the WhatsApp number. */
    private void addDevContactBlock() {
        try {
            ViewGroup content = findViewById(android.R.id.content);
            ViewGroup scroll = (ViewGroup) content.getChildAt(0);
            final LinearLayout column = (LinearLayout) scroll.getChildAt(0);

            TextView devLine = new TextView(this);
            devLine.setText(R.string.dev_line);
            devLine.setTextSize(18f);
            devLine.setFocusable(true);
            column.addView(devLine, 0);

            Button hub = new Button(this);
            hub.setText(R.string.btn_hub);
            hub.setMinHeight(Math.round(64 * getResources().getDisplayMetrics().density));
            hub.setOnClickListener(v -> {
                try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://apps-hub-2ca.pages.dev"))); }
                catch (Exception e) { tts.speak(getString(R.string.feedback_opened)); }
            });
            column.addView(hub, 1);

            Button wa = new Button(this);
            wa.setText(R.string.btn_dev_wa);
            wa.setMinHeight(Math.round(64 * getResources().getDisplayMetrics().density));
            wa.setOnClickListener(v -> openFeedbackWhatsApp());
            column.addView(wa, 2);

            Button about = new Button(this);
            about.setText(R.string.btn_about);
            about.setMinHeight(Math.round(64 * getResources().getDisplayMetrics().density));
            about.setOnClickListener(v -> showAbout());
            column.addView(about, 3);

            tts.speak(getString(R.string.dev_line));
        } catch (Exception e) {
            // never let this stop the app from opening
        }
    }


    private void showAbout() {
        String body = getString(R.string.about_body, BuildConfig.VERSION_NAME) + "\n\n" + getString(R.string.dev_line);
        new AlertDialog.Builder(this)
                .setTitle(R.string.about_title)
                .setMessage(body)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(R.string.btn_dev_wa, (d, w) -> openFeedbackWhatsApp())
                .show();
        tts.speak(getString(R.string.dev_line));
    }

    private void openFeedbackWhatsApp() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(FEEDBACK_WHATSAPP)));
        } catch (Exception e) {
            Toast.makeText(this, R.string.feedback_link, Toast.LENGTH_LONG).show();
        }
    }

    private void showWhatsNew() {
        String msg = getString(R.string.whats_new_body) + "\n\n"
                + getString(R.string.feedback_ask) + "\n" + getString(R.string.feedback_link);
        new AlertDialog.Builder(this)
                .setTitle(R.string.whats_new_title)
                .setMessage(msg)
                .setPositiveButton(R.string.btn_feedback, (d, w) -> openFeedbackForm())
                .setNeutralButton(R.string.btn_feedback_whatsapp, (d, w) -> openFeedbackWhatsApp())
                .setNegativeButton(R.string.btn_close, null)
                .show();
        tts.speak(getString(R.string.feedback_ask));
    }

    private void applyTrigger(String mode) {
        Prefs.setFloating(this, "floating".equals(mode));
        Prefs.setVolume(this, "volume".equals(mode));
        Prefs.setNotif(this, "notification".equals(mode));
        Prefs.setTriggerChosen(this, true);
        toggleFloating.setChecked("floating".equals(mode));
        toggleVolume.setChecked("volume".equals(mode));
        toggleNotif.setChecked("notification".equals(mode));
        if ("notification".equals(mode) && Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF);
        }
        if (CaptureService.instance != null) {
            CaptureService.instance.updateOverlay();
            CaptureService.instance.updateNotification();
        }
    }

    private String triggerName(String mode) {
        if ("volume".equals(mode)) return getString(R.string.trig_volume);
        if ("notification".equals(mode)) return getString(R.string.trig_notif);
        return getString(R.string.trig_floating);
    }

    private void showTriggerChooser(boolean firstRun) {
        final String[] modes = {"floating", "volume", "notification"};
        String current = Prefs.notif(this) ? "notification" : (Prefs.volume(this) ? "volume" : "floating");
        int checked = 0;
        for (int i = 0; i < modes.length; i++) if (modes[i].equals(current)) checked = i;

        android.widget.RadioGroup group = new android.widget.RadioGroup(this);
        group.setOrientation(android.widget.RadioGroup.VERTICAL);
        for (int i = 0; i < modes.length; i++) {
            android.widget.RadioButton rb = new android.widget.RadioButton(this);
            rb.setId(100 + i);
            rb.setText(triggerName(modes[i]));
            rb.setTextSize(20);
            rb.setMinHeight((int) (56 * getResources().getDisplayMetrics().density));
            group.addView(rb);
            if (i == checked) rb.setChecked(true);
        }
        android.widget.LinearLayout box = new android.widget.LinearLayout(this);
        box.setOrientation(android.widget.LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, pad);
        TextView intro = new TextView(this);
        intro.setText(R.string.chooser_intro);
        intro.setTextSize(18);
        box.addView(intro);
        box.addView(group);

        final int[] pick = {checked};
        group.setOnCheckedChangeListener((g, id) -> pick[0] = id - 100);

        AlertDialog d = new AlertDialog.Builder(this)
                .setTitle(R.string.chooser_title)
                .setView(box)
                .setPositiveButton(R.string.btn_ok, (dlg, w) -> {
                    applyTrigger(modes[pick[0]]);
                    guidePending = false;
                    maybeShowGuide();
                })
                .setOnCancelListener(dlg -> { guidePending = false; maybeShowGuide(); })
                .create();
        d.show();
    }

    private void showServiceChooser(boolean firstRun) {
        final String[] modes = {"free", "google"};
        String current = Prefs.mode(this);
        int checked = "google".equals(current) ? 1 : 0;

        android.widget.RadioGroup group = new android.widget.RadioGroup(this);
        group.setOrientation(android.widget.RadioGroup.VERTICAL);
        for (int i = 0; i < modes.length; i++) {
            android.widget.RadioButton rb = new android.widget.RadioButton(this);
            rb.setId(200 + i);
            rb.setText("free".equals(modes[i]) ? R.string.service_free : R.string.service_google);
            rb.setTextSize(22);
            rb.setMinHeight((int) (64 * getResources().getDisplayMetrics().density));
            group.addView(rb);
            if (i == checked) rb.setChecked(true);
        }
        android.widget.LinearLayout box = new android.widget.LinearLayout(this);
        box.setOrientation(android.widget.LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, pad);
        TextView intro = new TextView(this);
        intro.setText(R.string.service_chooser_intro);
        intro.setTextSize(18);
        box.addView(intro);
        box.addView(group);

        final int[] pick = {checked};
        group.setOnCheckedChangeListener((g, id) -> pick[0] = id - 200);

        AlertDialog d = new AlertDialog.Builder(this)
                .setTitle(R.string.service_chooser_title)
                .setView(box)
                .setPositiveButton(R.string.btn_ok, (dlg, w) -> {
                    applyService(modes[pick[0]], firstRun);
                })
                .setOnCancelListener(dlg -> {
                    if (firstRun) {
                        applyService("free", true);
                    }
                })
                .create();
        d.show();
    }

    private void applyService(String mode, boolean firstRun) {
        Prefs.setMode(this, mode);
        Prefs.setModeChosen(this, true);
        updateServiceUi();
        if (firstRun) {
            guidePending = true;
            showTriggerChooser(true);
        }
        if ("google".equals(mode) && Prefs.key(this).isEmpty()) {
            maybeShowGuide();
        }
    }

    private void updateServiceUi() {
        boolean free = !"google".equals(Prefs.mode(this));
        TextView label = findViewById(R.id.serviceMode);
        if (label != null) {
            label.setText(free ? R.string.service_mode_free : R.string.service_mode_google);
        }
        int vis = free ? android.view.View.GONE : android.view.View.VISIBLE;
        int[] ids = {R.id.emailLabel, R.id.email, R.id.btnPickEmail, R.id.apiKeyLabel,
                R.id.apiKey, R.id.btnSaveKey, R.id.btnCopyKey, R.id.btnHowKey,
                R.id.modelLabel, R.id.model};
        for (int id : ids) {
            android.view.View v = findViewById(id);
            if (v != null) v.setVisibility(vis);
        }
        TextView note = findViewById(R.id.privacyNote);
        if (note != null) note.setText(free ? R.string.privacy_note_free : R.string.privacy_note);
    }

    private void maybeShowGuide() {
        if (guideShown) return;
        if (!"google".equals(Prefs.mode(this))) return;
        if (!Prefs.key(this).isEmpty()) return;
        if (apiKey != null && !apiKey.getText().toString().trim().isEmpty()) return;
        showGuide();
    }

    private void showGuide() {
        guideShown = true;
        String msg = getString(R.string.guide_text);
        String em = email.getText().toString().trim();
        if (!em.isEmpty()) msg = getString(R.string.guide_use_email, em) + "\n\n" + msg;
        new AlertDialog.Builder(this)
                .setTitle(R.string.guide_title)
                .setMessage(msg)
                .setPositiveButton(R.string.btn_open_aistudio, (d, w) -> {
                    wentToGoogle = true;
                    tts.speakAll(getString(R.string.step1), getString(R.string.step2),
                            getString(R.string.step3), getString(R.string.step4));
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://aistudio.google.com/app/apikey")));
                })
                .setNegativeButton(R.string.btn_close, null)
                .show();
    }

    private void pickEmail() {
        if (Build.VERSION.SDK_INT >= 23 && checkSelfPermission(Manifest.permission.GET_ACCOUNTS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.GET_ACCOUNTS}, REQ_ACCOUNTS);
            return;
        }
        showAccountPicker();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] perms, int[] grants) {
        super.onRequestPermissionsResult(requestCode, perms, grants);
        if (requestCode == REQ_ACCOUNTS && grants.length > 0
                && grants[0] == PackageManager.PERMISSION_GRANTED) {
            showAccountPicker();
        }
        if (requestCode == REQ_NOTIF) {
            boolean ok = grants.length > 0 && grants[0] == PackageManager.PERMISSION_GRANTED;
            if (ok) {
                if (CaptureService.instance != null) CaptureService.instance.updateNotification();
            } else {
                Toast.makeText(this, R.string.notif_permission, Toast.LENGTH_LONG).show();
                tts.speak(getString(R.string.notif_permission) + " " + getString(R.string.notif_fallback));
                applyTrigger("floating");
            }
        }
    }

    private void showAccountPicker() {
        ArrayList<String> emails = new ArrayList<>();
        try {
            for (Account a : AccountManager.get(this).getAccounts()) {
                if (a.name != null && a.name.contains("@") && !emails.contains(a.name)) {
                    emails.add(a.name);
                }
            }
        } catch (Exception ignored) {}
        if (emails.isEmpty()) {
            Toast.makeText(this, R.string.no_accounts, Toast.LENGTH_LONG).show();
            return;
        }
        String[] items = emails.toArray(new String[0]);
        new AlertDialog.Builder(this)
                .setTitle(R.string.email_label)
                .setItems(items, (d, which) -> {
                    email.setText(items[which]);
                    Prefs.setEmail(this, items[which]);
                    Toast.makeText(this, R.string.email_saved, Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton(R.string.btn_cancel, null)
                .show();
    }

    private void checkUpdates(boolean manual) {
        if (manual) Toast.makeText(this, R.string.checking_update, Toast.LENGTH_SHORT).show();
        UpdateChecker.check(this, new UpdateChecker.Callback() {
            @Override
            public void onUpdate(int versionCode, String versionName, String apkUrl, String notes) {
                String msg = getString(R.string.update_available, versionName);
                if (notes != null && !notes.isEmpty()) msg += "\n\n" + notes;
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle(R.string.whats_new_title)
                        .setMessage(msg)
                        .setPositiveButton(R.string.btn_update_now, (d, w) -> startInstall(apkUrl))
                        .setNegativeButton(R.string.btn_cancel, null)
                        .show();
            }

            @Override
            public void onNone() {
                if (manual) Toast.makeText(MainActivity.this, R.string.update_none, Toast.LENGTH_LONG).show();
            }

            @Override
            public void onError() {
                if (manual) Toast.makeText(MainActivity.this, R.string.update_check_failed, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void startInstall(String apkUrl) {
        if (!getPackageManager().canRequestPackageInstalls()) {
            new AlertDialog.Builder(this)
                    .setMessage(R.string.install_permission)
                    .setPositiveButton(R.string.btn_open_settings, (d, w) -> startActivity(new Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:" + getPackageName()))))
                    .setNegativeButton(R.string.btn_cancel, null)
                    .show();
            return;
        }
        Toast.makeText(this, R.string.update_downloading, Toast.LENGTH_LONG).show();
        tts.speak(getString(R.string.update_downloading));
        UpdateChecker.downloadAndInstall(this, apkUrl, new UpdateChecker.InstallCallback() {
            @Override public void onStarted() {}
            @Override public void onFailed() {
                Toast.makeText(MainActivity.this, R.string.update_failed, Toast.LENGTH_LONG).show();
            }
        });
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
        if (!guidePending) maybeShowGuide();
        if ("google".equals(Prefs.mode(this))
                && Prefs.key(this).isEmpty() && apiKey.getText().toString().trim().isEmpty()) {
            String clip = readClipboardKey();
            if (clip != null) {
                apiKey.setText(clip);
                wentToGoogle = false;
                Toast.makeText(this, R.string.step_return_ok, Toast.LENGTH_LONG).show();
                tts.speak(getString(R.string.step_return_ok));
            } else if (wentToGoogle) {
                wentToGoogle = false;
                Toast.makeText(this, R.string.step_return_none, Toast.LENGTH_LONG).show();
                tts.speak(getString(R.string.step_return_none));
            }
        }
    }

    private String readClipboardKey() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null || !cm.hasPrimaryClip() || cm.getPrimaryClip() == null) return null;
            CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
            if (cs == null) return null;
            String k = cs.toString().trim();
            return looksLikeKey(k) ? k : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean looksLikeKey(String s) {
        if (s == null) return false;
        if (s.length() < 20 || s.length() > 200) return false;
        if (s.contains(" ") || s.startsWith("http")) return false;
        return s.matches("[A-Za-z0-9_.\\-]+");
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
