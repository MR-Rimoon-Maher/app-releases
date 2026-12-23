#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
probe.py — بيقترح بروفايل للبوابة من شجرة سورس برنامج.

بيدوّر على: مكان عنوان النافذة، تسجيل الاختصارات، لافتات عناصر الحالة،
جدول الترجمة، ملفات README. المخرَج مسودة بروفايل بتتراجع بالإيد قبل
الاستخدام — البوابة مش بتستخدم أي حاجة من غير مراجعة.

  python3 probe.py --program windows-cleaner --src /path/to/tree [-o profiles/x.json]
"""

import argparse
import json
import os
import re
import sys

STATE_WORDS = {
    "dark": ["الوضع الغامق", "الوضع الفاتح", "Dark mode", "Light mode"],
    "sound": ["كتم الصوت", "تشغيل الصوت", "Mute sound", "Unmute sound"],
    "startup": ["بدء ويندوز", "Start with Windows", "يشتغل مع"],
    "font": ["حجم الخط", "تكبير الخط", "تصغير الخط", "Font size"],
}

KEY_PATTERNS = [
    r"RegisterAlt\(\s*'(?P<key>[A-Z])'",
    r"Keys\.Alt\s*\|\s*Keys\.(?P<key>[A-Z0-9])",
    r"Key\.(?:Alt|A)\(?[^)]*?(?P<key>[A-Z])\b",
]

LANG_HINTS = [
    ("cs_lt", r"\bL\.T\(\s*\"[^\"]+\"\s*,\s*\"[^\"]+\""),
    ("cs_en_dict", r"Dictionary<string,\s*string>\s+en\b"),
    ("resx_keys", r'\bLoc\.T\(\s*"'),
    ("inline_bilingual", r'[a-zA-Z_]\w*\s*\?\s*"[^"]*[\u0600-\u06ff][^"]*"\s*:\s*"'),
]


def read(path):
    with open(path, "rb") as f:
        raw = f.read()
    for enc in ("utf-8-sig", "utf-8", "cp1256", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--program", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--name-ar", default="")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()

    files = {}
    for dirpath, dirnames, filenames in os.walk(a.src):
        dirnames[:] = [d for d in dirnames if d not in ("bin", "obj", ".git", "node_modules")]
        for fn in filenames:
            if fn.endswith((".cs", ".go")):
                p = os.path.join(dirpath, fn)
                files[p] = read(p)

    out = {"program": a.program, "name_ar": a.name_ar, "labels": [], "presence": {}}

    # READMEs
    readmes = sorted({os.path.relpath(os.path.join(dp, f), a.src)
                      for dp, _, fs in os.walk(a.src) for f in fs
                      if f.lower().startswith("readme") and f.lower().endswith(".txt")})
    out["readmes"] = readmes

    # عنوان النافذة
    titles = []
    for p, t in files.items():
        for i, line in enumerate(t.splitlines(), 1):
            if re.search(r'\bText\s*=\s*[^;]*(?:Version|VERSION|appVersion)', line):
                titles.append(f"{os.path.relpath(p, a.src)}:{i}: {line.strip()[:120]}")
    out["title_candidates"] = titles[:5]

    # الاختصارات
    regs = {}
    for p, t in files.items():
        for i, line in enumerate(t.splitlines(), 1):
            for pat in KEY_PATTERNS:
                for m in re.finditer(pat, line):
                    k = m.groupdict().get("key")
                    if k:
                        regs.setdefault(k, []).append(f"{os.path.relpath(p, a.src)}:{i}")
    out["key_registrations_found"] = {k: v[:3] for k, v in sorted(regs.items())}

    # لافتات عناصر الحالة
    for cid, words in STATE_WORDS.items():
        hits = []
        for p, t in files.items():
            for i, line in enumerate(t.splitlines(), 1):
                if any(w in line for w in words) and re.search(r"AccessibleName|\.Text\s*=", line):
                    hits.append((os.path.relpath(p, a.src), i, line.strip()[:150]))
        if hits:
            out["labels"].append({
                "id": cid,
                "name_ar": cid,
                "files": sorted({h[0] for h in hits})[:2],
                "candidates": [f"{h[0]}:{h[1]}: {h[2]}" for h in hits[:3]],
            })

    # الترجمة
    kinds = []
    for kind, pat in LANG_HINTS:
        n = sum(1 for t in files.values() if re.search(pat, t))
        if n:
            kinds.append({"kind": kind, "files": n})
    out["language_candidates"] = kinds

    txt = json.dumps(out, ensure_ascii=False, indent=2)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        open(a.out, "w", encoding="utf-8").write(txt + "\n")
        print(f"كتبت مسودة البروفايل في {a.out}")
    else:
        print(txt)


if __name__ == "__main__":
    main()
