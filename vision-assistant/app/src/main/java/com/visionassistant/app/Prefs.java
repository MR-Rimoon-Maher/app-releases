package com.visionassistant.app;

import android.content.Context;
import android.content.SharedPreferences;

public class Prefs {
    private static final String F = "va_prefs";

    public static SharedPreferences p(Context c) { return c.getSharedPreferences(F, Context.MODE_PRIVATE); }
    public static String lang(Context c) { return p(c).getString("lang", "ar"); }
    public static void setLang(Context c, String l) { p(c).edit().putString("lang", l).apply(); }
    public static boolean dark(Context c) { return p(c).getBoolean("dark", false); }
    public static void setDark(Context c, boolean v) { p(c).edit().putBoolean("dark", v).apply(); }
    public static String mode(Context c) { return p(c).getString("mode", "free"); }
    public static void setMode(Context c, String v) { p(c).edit().putString("mode", v).apply(); }
    public static boolean modeChosen(Context c) { return p(c).getBoolean("mode_chosen", false); }
    public static void setModeChosen(Context c, boolean v) { p(c).edit().putBoolean("mode_chosen", v).apply(); }
    public static String key(Context c) { return p(c).getString("api_key", ""); }
    public static void setKey(Context c, String v) { p(c).edit().putString("api_key", v.trim()).apply(); }
    public static String model(Context c) { return p(c).getString("model", "gemini-3.8-flash"); }
    public static void setModel(Context c, String v) { p(c).edit().putString("model", v.trim()).apply(); }
    public static boolean floating(Context c) { return p(c).getBoolean("floating", true); }
    public static void setFloating(Context c, boolean v) { p(c).edit().putBoolean("floating", v).apply(); }
    public static boolean volume(Context c) { return p(c).getBoolean("volume", true); }
    public static void setVolume(Context c, boolean v) { p(c).edit().putBoolean("volume", v).apply(); }
    public static boolean notif(Context c) { return p(c).getBoolean("notif", false); }
    public static void setNotif(Context c, boolean v) { p(c).edit().putBoolean("notif", v).apply(); }
    public static boolean triggerChosen(Context c) { return p(c).getBoolean("trigger_chosen", false); }
    public static void setTriggerChosen(Context c, boolean v) { p(c).edit().putBoolean("trigger_chosen", v).apply(); }
    public static float rate(Context c) { return p(c).getFloat("rate", 1.0f); }
    public static void setRate(Context c, float v) { p(c).edit().putFloat("rate", v).apply(); }
    public static int lastSeenVersion(Context c) { return p(c).getInt("lastSeen", 0); }
    public static void setLastSeenVersion(Context c, int v) { p(c).edit().putInt("lastSeen", v).apply(); }
    public static String email(Context c) { return p(c).getString("email", ""); }
    public static void setEmail(Context c, String v) { p(c).edit().putString("email", v.trim()).apply(); }
    public static float fontScale(Context c) { return p(c).getFloat(FontScale.PREF_KEY, FontScale.DEFAULT); }
    public static void setFontScale(Context c, float v) { p(c).edit().putFloat(FontScale.PREF_KEY, FontScale.clamp(v)).apply(); }
    public static int overlayX(Context c) { return p(c).getInt("ox", -1); }
    public static int overlayY(Context c) { return p(c).getInt("oy", -1); }
    public static void setOverlayPos(Context c, int x, int y) { p(c).edit().putInt("ox", x).putInt("oy", y).apply(); }
}
