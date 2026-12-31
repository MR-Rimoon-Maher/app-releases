package com.visionassistant.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class CaptureTriggerReceiver extends BroadcastReceiver {
    public static final String ACTION_TRIGGER = "com.visionassistant.app.TRIGGER";

    @Override
    public void onReceive(Context c, Intent i) {
        if (CaptureService.instance != null) {
            CaptureService.instance.requestCapture();
        } else {
            c.startActivity(new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        }
    }
}
