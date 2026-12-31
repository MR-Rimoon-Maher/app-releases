package com.visionassistant.app;

import android.accessibilityservice.AccessibilityService;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Display;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.widget.ImageView;

import java.io.ByteArrayOutputStream;

public class CaptureService extends AccessibilityService {
    public static CaptureService instance;

    private WindowManager wm;
    private View overlay;
    private TtsSpeaker tts;
    private NotificationManager nm;
    private static final String CHANNEL = "va_trigger";
    private static final int NOTIF_ID = 1001;
    private volatile boolean busy;
    private long lastVolDown;

    @Override
    public void onServiceConnected() {
        instance = this;
        wm = getSystemService(WindowManager.class);
        tts = new TtsSpeaker(this);
        AccessibilityServiceInfo info = getServiceInfo();
        if (info != null) {
            info.flags |= AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS;
            setServiceInfo(info);
        }
        nm = getSystemService(NotificationManager.class);
        try {
            if (nm != null) {
                NotificationChannel ch = new NotificationChannel(CHANNEL,
                        getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW);
                ch.setDescription(getString(R.string.notif_channel_desc));
                ch.setShowBadge(false);
                nm.createNotificationChannel(ch);
            }
        } catch (Exception ignored) {}
        updateOverlay();
        updateNotification();
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {}

    @Override
    public void onInterrupt() {}

    public void updateNotification() {
        try {
            if (nm == null) nm = getSystemService(NotificationManager.class);
            if (nm == null) return;
            if (!Prefs.notif(this)) {
                nm.cancel(NOTIF_ID);
                return;
            }
            Intent i = new Intent(this, CaptureTriggerReceiver.class);
            i.setAction(CaptureTriggerReceiver.ACTION_TRIGGER);
            PendingIntent pi = PendingIntent.getBroadcast(this, 0, i,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification.Builder b = new Notification.Builder(this, CHANNEL)
                    .setSmallIcon(R.drawable.ic_tile)
                    .setContentTitle(getString(R.string.notif_title))
                    .setContentText(getString(R.string.notif_text))
                    .setContentIntent(pi)
                    .setOngoing(true)
                    .setOnlyAlertOnce(true)
                    .setShowWhen(false);
            try {
                b.addAction(new Notification.Action.Builder(
                        Icon.createWithResource(this, R.drawable.ic_tile),
                        getString(R.string.notif_action), pi).build());
            } catch (Exception ignored) {}
            nm.notify(NOTIF_ID, b.build());
        } catch (Exception ignored) {}
    }

    @Override
    public void onDestroy() {
        try { if (nm != null) nm.cancel(NOTIF_ID); } catch (Exception ignored) {}
        removeOverlay();
        if (tts != null) tts.shutdown();
        instance = null;
        super.onDestroy();
    }

    @Override
    public boolean onKeyEvent(KeyEvent event) {
        if (Prefs.volume(this) && event.getKeyCode() == KeyEvent.KEYCODE_VOLUME_DOWN
                && event.getAction() == KeyEvent.ACTION_DOWN) {
            long now = SystemClock.uptimeMillis();
            if (now - lastVolDown < 600) {
                lastVolDown = 0;
                requestCapture();
                return true;
            }
            lastVolDown = now;
        }
        return false;
    }

    public void updateOverlay() {
        if (Prefs.floating(this)) {
            if (overlay == null) addOverlay();
        } else {
            removeOverlay();
        }
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private void addOverlay() {
        ImageView b = new ImageView(this);
        b.setImageResource(R.drawable.ic_fab);
        b.setContentDescription(getString(R.string.desc_floating_button));
        b.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
        b.setFocusable(true);
        final WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                dp(64), dp(64),
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
                PixelFormat.TRANSLUCENT);
        lp.gravity = Gravity.TOP | Gravity.START;
        lp.x = Prefs.overlayX(this) >= 0 ? Prefs.overlayX(this) : dp(8);
        lp.y = Prefs.overlayY(this) >= 0 ? Prefs.overlayY(this) : dp(240);
        b.setOnClickListener(v -> requestCapture());
        b.setOnTouchListener(new View.OnTouchListener() {
            private float downX, downY, startX, startY;
            private boolean moved;
            @Override
            public boolean onTouch(View v, MotionEvent e) {
                switch (e.getAction()) {
                    case MotionEvent.ACTION_DOWN:
                        downX = e.getRawX(); downY = e.getRawY();
                        startX = lp.x; startY = lp.y;
                        moved = false;
                        return true;
                    case MotionEvent.ACTION_MOVE:
                        float dx = e.getRawX() - downX, dy = e.getRawY() - downY;
                        if (Math.abs(dx) > 12 || Math.abs(dy) > 12) moved = true;
                        if (moved) {
                            lp.x = (int) (startX + dx);
                            lp.y = (int) (startY + dy);
                            wm.updateViewLayout(v, lp);
                        }
                        return true;
                    case MotionEvent.ACTION_UP:
                        if (moved) {
                            Prefs.setOverlayPos(CaptureService.this, lp.x, lp.y);
                        } else {
                            v.performClick();
                        }
                        return true;
                }
                return false;
            }
        });
        wm.addView(b, lp);
        overlay = b;
    }

    private void removeOverlay() {
        if (overlay != null) {
            try { wm.removeView(overlay); } catch (Exception ignored) {}
            overlay = null;
        }
    }

    public void requestCapture() {
        if (busy) return;
        boolean freeMode = "free".equals(Prefs.mode(this));
        if (!freeMode && Prefs.key(this).isEmpty()) {
            tts.speak(getString(R.string.no_key));
            Intent i = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(i);
            return;
        }
        busy = true;
        // If the screenshot callback never comes back (some secure screens), do not stay
        // stuck forever: release the guard after two minutes, past the 90 s read timeout.
        new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> busy = false, 120000L);
        tts.speak(getString(R.string.analyzing));
        try {
            takeScreenshot(Display.DEFAULT_DISPLAY, getMainExecutor(), new TakeScreenshotCallback() {
                @Override
                public void onSuccess(ScreenshotResult result) {
                    Bitmap hw = Bitmap.wrapHardwareBuffer(result.getHardwareBuffer(), result.getColorSpace());
                    result.getHardwareBuffer().close();
                    if (hw == null) { fail(getString(R.string.capture_failed)); return; }
                    Bitmap soft = hw.copy(Bitmap.Config.ARGB_8888, false);
                    hw.recycle();
                    if (soft == null) { fail(getString(R.string.capture_failed)); return; }
                    Bitmap scaled = scale(soft, 1024);
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    scaled.compress(Bitmap.CompressFormat.JPEG, 75, bos);
                    if (scaled != soft) scaled.recycle();
                    soft.recycle();
                    final byte[] jpeg = bos.toByteArray();
                    new Thread(() -> {
                        try {
                            String raw;
                            if ("free".equals(Prefs.mode(CaptureService.this))) {
                                raw = FreeClient.describe(jpeg, getString(R.string.vision_prompt_split));
                            } else {
                                raw = GeminiClient.describe(jpeg, Prefs.key(CaptureService.this),
                                        Prefs.model(CaptureService.this), getString(R.string.vision_prompt_split));
                            }
                            VisionSplit split = VisionSplit.of(raw);
                            done(split.text, split.description);
                        } catch (FreeClient.BusyException e) {
                            fail(getString(R.string.api_error_busy_free));
                        } catch (FreeClient.AuthException e) {
                            fail(getString(R.string.api_error_busy_free));
                        } catch (GeminiClient.KeyException e) {
                            fail(getString(R.string.api_error_key));
                        } catch (GeminiClient.BusyException e) {
                            fail(getString(R.string.api_error_limit));
                        } catch (Exception e) {
                            fail(getString(R.string.network_error));
                        }
                    }).start();
                }

                @Override
                public void onFailure(int errorCode) {
                    fail(getString(R.string.capture_failed));
                }
            });
        } catch (Exception e) {
            fail(getString(R.string.capture_failed));
        }
    }

    private static Bitmap scale(Bitmap src, int max) {
        int w = src.getWidth(), h = src.getHeight();
        if (Math.max(w, h) <= max) return src;
        float f = (float) max / Math.max(w, h);
        return Bitmap.createScaledBitmap(src, Math.round(w * f), Math.round(h * f), true);
    }

    private void done(String text, String description) {
        busy = false;
        ResultStore.text = text == null ? "" : text;
        ResultStore.description = description == null ? "" : description;
        // Two fields, read in order: the text first (or "there is no text"), then the picture.
        String first = ResultStore.text.isEmpty()
                ? getString(R.string.no_text)
                : getString(R.string.result_text_label) + ": " + ResultStore.text;
        tts.speakAll(first, getString(R.string.result_desc_label) + ": " + ResultStore.description);
        Intent i = new Intent(this, ResultActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        startActivity(i);
    }

    private void fail(String msg) {
        busy = false;
        tts.speak(msg);
    }
}
