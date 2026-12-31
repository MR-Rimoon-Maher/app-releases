package com.visionassistant.app;

import android.content.Context;
import android.speech.tts.TextToSpeech;

import java.util.Locale;

public class TtsSpeaker implements TextToSpeech.OnInitListener {
    private final Context ctx;
    private TextToSpeech tts;
    private boolean ready;
    private String pending;

    public TtsSpeaker(Context c) {
        ctx = c.getApplicationContext();
        tts = new TextToSpeech(ctx, this);
    }

    @Override
    public void onInit(int status) {
        ready = status == TextToSpeech.SUCCESS;
        if (ready) {
            applySettings();
            if (pending != null) {
                speak(pending);
                pending = null;
            }
        }
    }

    public void applySettings() {
        if (!ready) return;
        Locale loc = "en".equals(Prefs.lang(ctx)) ? Locale.ENGLISH : new Locale("ar");
        int r = tts.setLanguage(loc);
        if (r == TextToSpeech.LANG_MISSING_DATA || r == TextToSpeech.LANG_NOT_SUPPORTED) {
            tts.setLanguage(Locale.getDefault());
        }
        tts.setSpeechRate(Prefs.rate(ctx));
    }

    public void speak(String text) {
        if (text == null || text.isEmpty()) return;
        if (!ready) { pending = text; return; }
        applySettings();
        tts.speak(text, TextToSpeech.QUEUE_FLUSH, null, "va_utterance");
    }

    public void speakAll(String... parts) {
        if (!ready) { if (parts.length > 0) pending = parts[0]; return; }
        applySettings();
        for (int i = 0; i < parts.length; i++) {
            if (parts[i] == null || parts[i].isEmpty()) continue;
            tts.speak(parts[i], TextToSpeech.QUEUE_ADD, null, "va_utterance_" + i);
        }
    }

    public void stop() { if (tts != null) tts.stop(); }

    public void shutdown() {
        if (tts != null) { tts.stop(); tts.shutdown(); }
    }
}
