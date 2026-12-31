package com.visionassistant.app;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Handler;
import android.os.Looper;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

public class UpdateChecker {
    private static final String VERSION_URL =
            "https://raw.githubusercontent.com/MR-Rimoon-Maher/app-releases/main/vision-assistant.json";

    public interface Callback {
        void onUpdate(int versionCode, String versionName, String apkUrl, String notes);
        void onNone();
        void onError();
    }

    public static void check(Context ctx, Callback cb) {
        Handler h = new Handler(Looper.getMainLooper());
        new Thread(() -> {
            try {
                // The manifest is served from a CDN that caches for minutes. Without these the
                // app can read an old copy and wrongly say there is no update.
                String fresh = VERSION_URL + "?v=" + System.currentTimeMillis();
                HttpURLConnection c = (HttpURLConnection) new URL(fresh).openConnection();
                c.setConnectTimeout(10000);
                c.setReadTimeout(10000);
                c.setUseCaches(false);
                c.setRequestProperty("Cache-Control", "no-cache, no-store, max-age=0");
                c.setRequestProperty("Pragma", "no-cache");
                if (c.getResponseCode() != 200) { h.post(cb::onError); return; }
                JSONObject j = new JSONObject(readAll(c.getInputStream()));
                int vc = j.getInt("versionCode");
                if (vc > BuildConfig.VERSION_CODE) {
                    String notes = j.optString("ar".equals(Prefs.lang(ctx)) ? "notesAr" : "notesEn", "");
                    String vname = j.optString("versionName", "" + vc);
                    String apkUrl = j.getString("apkUrl");
                    h.post(() -> cb.onUpdate(vc, vname, apkUrl, notes));
                } else {
                    h.post(cb::onNone);
                }
            } catch (Exception e) {
                h.post(cb::onError);
            }
        }).start();
    }

    public interface InstallCallback {
        void onStarted();
        void onFailed();
    }

    public static void downloadAndInstall(Context ctx, String apkUrl, InstallCallback cb) {
        Handler h = new Handler(Looper.getMainLooper());
        new Thread(() -> {
            try {
                File out = new File(ctx.getCacheDir(), "update.apk");
                HttpURLConnection c = (HttpURLConnection) new URL(apkUrl).openConnection();
                c.setConnectTimeout(15000);
                c.setReadTimeout(60000);
                c.setUseCaches(false);
                c.setRequestProperty("Cache-Control", "no-cache");
                if (c.getResponseCode() != 200) { h.post(cb::onFailed); return; }
                InputStream in = c.getInputStream();
                OutputStream fos = new java.io.FileOutputStream(out);
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
                fos.close();
                in.close();

                PackageInstaller installer = ctx.getPackageManager().getPackageInstaller();
                PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                        PackageInstaller.SessionParams.MODE_FULL_INSTALL);
                int sessionId = installer.createSession(params);
                PackageInstaller.Session session = installer.openSession(sessionId);
                OutputStream sessOut = session.openWrite("package", 0, out.length());
                FileInputStream fis = new FileInputStream(out);
                while ((n = fis.read(buf)) != -1) sessOut.write(buf, 0, n);
                fis.close();
                session.fsync(sessOut);
                sessOut.close();

                Intent intent = new Intent(ctx, InstallReceiver.class);
                PendingIntent pi = PendingIntent.getBroadcast(ctx, sessionId, intent,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
                session.commit(pi.getIntentSender());
                session.close();
                h.post(cb::onStarted);
            } catch (Exception e) {
                h.post(cb::onFailed);
            }
        }).start();
    }

    private static String readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        in.close();
        return bos.toString("UTF-8");
    }
}
