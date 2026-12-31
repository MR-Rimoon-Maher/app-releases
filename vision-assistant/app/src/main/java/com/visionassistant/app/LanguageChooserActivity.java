package com.visionassistant.app;

import android.content.Intent;
import android.os.Bundle;
import android.widget.Button;

public class LanguageChooserActivity extends BaseActivity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_language_chooser);
        Button ar = findViewById(R.id.btnArabic);
        Button en = findViewById(R.id.btnEnglish);
        ar.setOnClickListener(v -> pick("ar"));
        en.setOnClickListener(v -> pick("en"));
    }

    private void pick(String lang) {
        Prefs.setLang(this, lang);
        startActivity(new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
        finish();
    }
}
