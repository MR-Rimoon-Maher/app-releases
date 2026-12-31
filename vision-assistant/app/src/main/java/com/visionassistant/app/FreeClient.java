package com.visionassistant.app;

import android.util.Base64;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/** The free service: a small relay we run. No key, no signup. */
public class FreeClient {
    public static final String URL = "https://vision-desc.pages.dev/";
    private static final String TOKEN = "vdob63ifovegqnzsghpalfrs";

    public static class BusyException extends Exception {}
    public static class AuthException extends Exception {}

    public static String describe(byte[] jpeg, String prompt) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(URL).openConnection();
        try {
            c.setRequestMethod("POST");
            c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            c.setRequestProperty("x-va-token", TOKEN);
            c.setConnectTimeout(20000);
            c.setReadTimeout(90000);
            c.setDoOutput(true);

            JSONObject body = new JSONObject()
                    .put("image", Base64.encodeToString(jpeg, Base64.NO_WRAP))
                    .put("prompt", prompt)
                    // Ask the relay for the two fields apart: the text in the picture, then the picture.
                    .put("split", true);

            OutputStream os = c.getOutputStream();
            os.write(body.toString().getBytes(StandardCharsets.UTF_8));
            os.close();

            int code = c.getResponseCode();
            if (code == 200) {
                String raw = readAll(c.getInputStream());
                JSONObject j = new JSONObject(raw);
                if (j.has("error")) {
                    String e = j.optString("error", "");
                    if ("unauthorized".equals(e)) throw new AuthException();
                    throw new BusyException();
                }
                String t = j.optString("text", "").trim();
                String d = j.optString("description", "").trim();
                if (t.isEmpty() && d.isEmpty()) throw new Exception("empty");
                // The whole body goes back, so the caller reads both fields.
                return raw;
            } else if (code == 401 || code == 403) {
                throw new AuthException();
            } else {
                throw new BusyException();
            }
        } finally {
            c.disconnect();
        }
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
