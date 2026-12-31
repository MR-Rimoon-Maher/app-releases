package com.visionassistant.app;

/**
 * The font size of the whole app, declared here so a check can find it without guessing.
 *
 * DECLARED KEYS (also listed in DECLARED-KEYS.txt at the source root)
 *   preference key : "font_scale"  (SharedPreferences file "va_prefs", a float)
 *   default        : 1.0f          (the normal size, restored exactly by the reset button)
 *   smallest       : 0.8f
 *   largest        : 2.0f
 *   step           : 0.1f
 *   view ids       : btnFontUp, btnFontDown, btnFontReset, fontScaleStatus
 *   string names   : font_scale_header, font_scale_status, btn_font_up, btn_font_down,
 *                    btn_font_reset, desc_font_up, desc_font_down, desc_font_reset
 */
public class FontScale {
    public static final String PREF_KEY = "font_scale";
    public static final float DEFAULT = 1.0f;
    public static final float MIN = 0.8f;
    public static final float MAX = 2.0f;
    public static final float STEP = 0.1f;

    public static float clamp(float v) {
        if (v < MIN) return MIN;
        if (v > MAX) return MAX;
        return Math.round(v * 10f) / 10f;
    }

    public static float up(float v) { return clamp(clamp(v) + STEP); }

    public static float down(float v) { return clamp(clamp(v) - STEP); }

    public static int percent(float v) { return Math.round(clamp(v) * 100f); }
}
