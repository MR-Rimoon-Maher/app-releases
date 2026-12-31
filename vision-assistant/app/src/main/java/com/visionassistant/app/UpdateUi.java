package com.visionassistant.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.provider.Settings;
import android.widget.Toast;

/**
 * The update dialog and the installer, shared by the main screen and the settings screen
 * so the two can never say different things.
 */
public class UpdateUi {

    public static void check(Activity a, boolean manual, TtsSpeaker tts) {
        if (manual) Toast.makeText(a, R.string.checking_update, Toast.LENGTH_SHORT).show();
        UpdateChecker.check(a, new UpdateChecker.Callback() {
            @Override
            public void onUpdate(int versionCode, String versionName, String apkUrl, String sha256, String notes) {
                if (a.isFinishing() || a.isDestroyed()) return;
                // Rimoon's rule, Dec 31: the box names both the new version and the one you are on.
                String msg = a.getString(R.string.update_available, versionName, BuildConfig.VERSION_NAME);
                if (notes != null && !notes.isEmpty()) msg += "\n\n" + notes;
                new AlertDialog.Builder(a)
                        .setTitle(R.string.whats_new_title)
                        .setMessage(msg)
                        .setPositiveButton(R.string.btn_update_now, (d, w) -> install(a, apkUrl, sha256, tts))
                        .setNegativeButton(R.string.btn_cancel, null)
                        .show();
                if (tts != null) tts.speak(a.getString(R.string.update_available, versionName, BuildConfig.VERSION_NAME));
            }

            @Override
            public void onNone() {
                if (manual) Toast.makeText(a, R.string.update_none, Toast.LENGTH_LONG).show();
            }

            @Override
            public void onError() {
                if (manual) Toast.makeText(a, R.string.update_check_failed, Toast.LENGTH_LONG).show();
            }
        });
    }

    public static void install(Activity a, String apkUrl, String sha256, TtsSpeaker tts) {
        if (!a.getPackageManager().canRequestPackageInstalls()) {
            new AlertDialog.Builder(a)
                    .setMessage(R.string.install_permission)
                    .setPositiveButton(R.string.btn_open_settings, (d, w) -> a.startActivity(new Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:" + a.getPackageName()))))
                    .setNegativeButton(R.string.btn_cancel, null)
                    .show();
            return;
        }
        Toast.makeText(a, R.string.update_downloading, Toast.LENGTH_LONG).show();
        if (tts != null) tts.speak(a.getString(R.string.update_downloading));
        UpdateChecker.downloadAndInstall(a, apkUrl, sha256, new UpdateChecker.InstallCallback() {
            @Override public void onStarted() {}
            @Override public void onFailed() {
                Toast.makeText(a, R.string.update_failed, Toast.LENGTH_LONG).show();
            }
            @Override public void onChecksumFailed() {
                Toast.makeText(a, R.string.update_incomplete, Toast.LENGTH_LONG).show();
                if (tts != null) tts.speak(a.getString(R.string.update_incomplete));
            }
            @Override public void onNoChecksum() {
                Toast.makeText(a, R.string.update_no_checksum, Toast.LENGTH_LONG).show();
                if (tts != null) tts.speak(a.getString(R.string.update_no_checksum));
            }
        });
    }
}
