package com.visionassistant.app;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public class GeminiClient {
    public static class KeyException extends Exception {}
    public static class BusyException extends Exception {}

    public static String describe(byte[] jpeg, String key, String model, String prompt) throws Exception {
        if (model == null || model.isEmpty()) model = "gemini-3.8-flash";
        URL u = new URL("https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent");
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        try {
            c.setRequestMethod("POST");
            c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            c.setRequestProperty("x-goog-api-key", key);
            c.setConnectTimeout(20000);
            c.setReadTimeout(90000);
            c.setDoOutput(true);

            JSONObject inline = new JSONObject()
                    .put("mime_type", "image/jpeg")
                    .put("data", Base64.encodeToString(jpeg, Base64.NO_WRAP));
            JSONObject content = new JSONObject().put("parts", new JSONArray()
                    .put(new JSONObject().put("text", prompt))
                    .put(new JSONObject().put("inline_data", inline)));
            JSONObject body = new JSONObject().put("contents", new JSONArray().put(content));

            OutputStream os = c.getOutputStream();
            os.write(body.toString().getBytes(StandardCharsets.UTF_8));
            os.close();

            int code = c.getResponseCode();
            if (code == 200) {
                String resp = readAll(c.getInputStream());
                JSONObject j = new JSONObject(resp);
                JSONArray candidates = j.optJSONArray("candidates");
                if (candidates == null || candidates.length() == 0) throw new Exception("empty");
                JSONArray parts = candidates.getJSONObject(0).optJSONObject("content") != null
                        ? candidates.getJSONObject(0).getJSONObject("content").optJSONArray("parts") : null;
                if (parts == null) throw new Exception("empty");
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < parts.length(); i++) {
                    String t = parts.getJSONObject(i).optString("text", "");
                    if (!t.isEmpty()) { if (sb.length() > 0) sb.append('\n'); sb.append(t); }
                }
                if (sb.length() == 0) throw new Exception("empty");
                return sb.toString();
            } else if (code == 400 || code == 401 || code == 403) {
                throw new KeyException();
            } else if (code == 429 || code == 503) {
                throw new BusyException();
            } else {
                throw new Exception("http " + code);
            }
        } finally {
            c.disconnect();
        }
    }

    /** Returns the HTTP status code of a tiny text request: 200 key works,
     *  400/401/403 key rejected, any other value or -1 means it could not be checked. */
    public static int checkKey(String key, String model) {
        if (model == null || model.isEmpty()) model = "gemini-3.8-flash";
        HttpURLConnection c = null;
        try {
            URL u = new URL("https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent");
            c = (HttpURLConnection) u.openConnection();
            c.setRequestMethod("POST");
            c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            c.setRequestProperty("x-goog-api-key", key);
            c.setConnectTimeout(15000);
            c.setReadTimeout(30000);
            c.setDoOutput(true);
            JSONObject body = new JSONObject().put("contents", new JSONArray().put(
                    new JSONObject().put("parts", new JSONArray()
                            .put(new JSONObject().put("text", "ping")))));
            OutputStream os = c.getOutputStream();
            os.write(body.toString().getBytes(StandardCharsets.UTF_8));
            os.close();
            return c.getResponseCode();
        } catch (Exception e) {
            return -1;
        } finally {
            if (c != null) c.disconnect();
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
