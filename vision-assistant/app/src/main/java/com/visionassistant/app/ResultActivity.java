package com.visionassistant.app;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.os.Bundle;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

public class ResultActivity extends BaseActivity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_result);
        TextView resultText = findViewById(R.id.resultText);
        resultText.setText(ResultStore.text);
        Button copy = findViewById(R.id.btnCopyText);
        copy.setContentDescription(getString(R.string.desc_copy_text));
        copy.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText(getString(R.string.result_title), ResultStore.text));
            Toast.makeText(this, R.string.copied_text, Toast.LENGTH_SHORT).show();
        });
        Button ok = findViewById(R.id.btnOk);
        ok.setContentDescription(getString(R.string.desc_ok_close));
        ok.setOnClickListener(v -> finish());
        findViewById(R.id.btnCancel).setOnClickListener(v -> finish());
        resultText.post(() -> {
            resultText.requestFocus();
            resultText.announceForAccessibility(ResultStore.text);
        });
    }
}
