package com.visionassistant.app;

import org.json.JSONObject;

/**
 * Separates the two things the model is asked for: the text inside the picture and the
 * description of the picture. Rimoon's rule, Dec 31: two fields, never one mixed answer.
 */
public class VisionSplit {
    public final String text;
    public final String description;
    /** True when the answer came back in the two-field form. */
    public final boolean split;

    private VisionSplit(String text, String description, boolean split) {
        this.text = text == null ? "" : text;
        this.description = description == null ? "" : description;
        this.split = split;
    }

    public static VisionSplit of(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty()) return new VisionSplit("", "", false);
        s = stripFences(s);
        int start = s.indexOf('{');
        int end = s.lastIndexOf('}');
        if (start >= 0 && end > start) {
            String candidate = s.substring(start, end + 1);
            try {
                JSONObject j = new JSONObject(candidate);
                String t = clean(j.optString("text", ""));
                String d = clean(j.optString("description", ""));
                if (!t.isEmpty() || !d.isEmpty()) return new VisionSplit(t, d, true);
            } catch (Exception ignored) {
                // fall through to the plain answer below
            }
        }
        return new VisionSplit("", s, false);
    }

    private static String stripFences(String s) {
        String t = s;
        if (t.startsWith("```")) {
            int nl = t.indexOf('\n');
            if (nl > 0) t = t.substring(nl + 1);
            int close = t.lastIndexOf("```");
            if (close >= 0) t = t.substring(0, close);
        }
        return t.trim();
    }

    private static String clean(String v) {
        String s = v == null ? "" : v.trim();
        if (s.equalsIgnoreCase("null") || s.equalsIgnoreCase("none")
                || s.equals("-") || s.equals("لا يوجد") || s.equals("لا شيء")) return "";
        return s;
    }
}
