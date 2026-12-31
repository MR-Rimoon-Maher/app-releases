package com.visionassistant.app;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.os.Bundle;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

/**
 * Two fields, never one mixed answer: the text inside the picture, and the description of
 * the picture. Each is read on its own and Tab moves between them. Two buttons only:
 * OK copies both fields, Cancel closes.
 */
public class ResultActivity extends BaseActivity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_result);

        final String text = ResultStore.text == null ? "" : ResultStore.text.trim();
        final String desc = ResultStore.description == null ? "" : ResultStore.description.trim();

        final TextView textField = findViewById(R.id.resultText);
        final TextView descField = findViewById(R.id.resultDesc);
        textField.setText(text.isEmpty() ? getString(R.string.no_text) : text);
        descField.setText(desc);

        // Rimoon's rule, Dec 31: two buttons only. OK copies both fields, Cancel closes.
        Button ok = findViewById(R.id.btnOk);
        ok.setContentDescription(getString(R.string.desc_ok_copy_both));
        ok.setOnClickListener(v -> {
            String both = text.isEmpty() ? desc : (desc.isEmpty() ? text : text + "\n\n" + desc);
            if (both.isEmpty()) return;
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText(getString(R.string.result_title), both));
            int said = text.isEmpty() ? R.string.copied_desc : R.string.copied_both;
            Toast.makeText(this, said, Toast.LENGTH_SHORT).show();
            ok.announceForAccessibility(getString(said));
        });

        Button cancel = findViewById(R.id.btnCancel);
        cancel.setContentDescription(getString(R.string.desc_cancel_close));
        cancel.setOnClickListener(v -> finish());

        textField.post(() -> {
            textField.requestFocus();
            textField.announceForAccessibility(text.isEmpty() ? getString(R.string.no_text) : text);
        });
    }

}
