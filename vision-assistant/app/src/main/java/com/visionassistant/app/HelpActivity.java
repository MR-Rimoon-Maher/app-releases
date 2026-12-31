package com.visionassistant.app;

import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.Toast;

/**
 * The help screen: what the app does, the shortcuts, and how to report a problem.
 * The WhatsApp number is on it, the same as the other programs.
 */
public class HelpActivity extends BaseActivity {
    private static final String FEEDBACK_FORM = "https://tally.so/r/vXyd0l";
    private static final String FEEDBACK_WHATSAPP = "https://wa.me/201228114668";

    private TtsSpeaker tts;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_help);
        tts = new TtsSpeaker(this);

        findViewById(R.id.btnHelpWa).setOnClickListener(v -> openUrl(FEEDBACK_WHATSAPP));
        findViewById(R.id.btnHelpForm).setOnClickListener(v -> {
            Toast.makeText(this, R.string.feedback_opened, Toast.LENGTH_LONG).show();
            tts.speak(getString(R.string.feedback_opened));
            openUrl(FEEDBACK_FORM);
        });
        findViewById(R.id.btnHelpVersion).setOnClickListener(v -> showAbout());
        findViewById(R.id.btnHelpClose).setOnClickListener(v -> finish());

        tts.speakAll(getString(R.string.help_title),
                getString(R.string.help_what_header) + ". " + getString(R.string.help_what_body),
                getString(R.string.help_keys_header) + ". " + getString(R.string.help_keys_body),
                getString(R.string.help_report_header) + ". " + getString(R.string.help_report_body));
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
        tts.speak(getString(R.string.about_body, BuildConfig.VERSION_NAME));
    }

    @Override
    protected void onDestroy() {
        if (tts != null) tts.shutdown();
        super.onDestroy();
    }
}
