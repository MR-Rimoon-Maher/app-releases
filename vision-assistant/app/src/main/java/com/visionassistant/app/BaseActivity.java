package com.visionassistant.app;

import android.app.Activity;
import android.content.Context;
import android.content.res.Configuration;
import android.os.Bundle;

import java.util.Locale;

public abstract class BaseActivity extends Activity {
    @Override
    protected void attachBaseContext(Context base) {
        Locale loc = "en".equals(Prefs.lang(base)) ? Locale.ENGLISH : new Locale("ar");
        Locale.setDefault(loc);
        Configuration cfg = new Configuration(base.getResources().getConfiguration());
        cfg.setLocale(loc);
        cfg.setLayoutDirection(loc);
        // Rimoon's rule, Dec 31: the app has its own text size, saved between launches.
        cfg.fontScale = FontScale.clamp(Prefs.fontScale(base));
        super.attachBaseContext(base.createConfigurationContext(cfg));
    }

    @Override
    protected void onCreate(Bundle b) {
        setTheme(Prefs.dark(this) ? R.style.AppTheme_Dark : R.style.AppTheme_Light);
        super.onCreate(b);
    }
}
