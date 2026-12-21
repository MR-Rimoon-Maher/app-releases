#!/usr/bin/env python3
"""بوابة اتساق النشر — تتشغّل بعد أي ريلليز وقبل ما تقول «خلص».

بتفحص حاجتين:
  1) كل ملف `*-latest` في الريبو: بصمته لازم تساوي بصمة المانيفست اللي التطبيق بيقراه.
  2) كل استمارة Tally فيها رقم نسخة أو لينك تحميل: الرقم لازم يساوي نسخة المانيفست،
     واللينك مايكونش مثبّت على كوميت قديم ولا على إصدار قديم.

الاستخدام:  python3 tools/check-publish.py
الخروج: 0 لو كله سليم · 1 لو فيه ✗ (النشر ناقص) · 2 لو حصل خطأ في الفحص نفسه.
"""
import hashlib
import json
import re
import sys
import os
import urllib.request

WARNED = False

RAW = "https://raw.githubusercontent.com/MR-Rimoon-Maher/app-releases/main/"
TALLY = "https://tally.so/r/"

# app, manifest, latest files, tally form code (or None)
APPS = [
    ("Windows Cleaner", "windows-cleaner-version.txt", ["WindowsCleanerSetup-latest.exe"], None, "windows-cleaner"),
    ("Text Editor", "TextEditor-version.txt", ["TextEditor-Setup-latest.exe"], None, "text-editor"),
    ("Knowledge Quest", "knowledgequest-version.txt", ["KnowledgeQuestSetup-latest.exe"], None, "knowledgequest"),
    ("Knowledge Quest Android", "knowledgequest-android-version.txt", ["KnowledgeQuest-Android-latest.apk"], None, "knowledgequest-android"),
    ("Orthodox Quiz", "orthodox-quiz-version.txt", ["OrthodoxQuizSetup-latest.exe"], None, "orthodox-quiz"),
    ("Orthodox Quiz Android", "orthodox-quiz-android-version.txt", ["OrthodoxQuiz-Android-latest.apk"], None, "orthodox-quiz-android"),
    ("Orthodox Quiz PK", "orthodox-quiz-pk-version.txt", ["OrthodoxQuizPKSetup-latest.exe"], None, "orthodox-quiz-pk"),
    ("Orthodox Quiz PK Android", "orthodox-quiz-pk-android-version.txt", ["OrthodoxQuizPK-Android-latest.apk"], None, "orthodox-quiz-pk-android"),
    ("Qanawati Android", "qanawati-android-version.txt", ["Qanawati-Android-latest.apk"], None, "qanawati-android"),
    ("ISO Customizer", "ISOCustomizer-version.txt", ["ISOCustomizerSetup-latest.exe"], None, "isocustomizer"),
    ("USB Doctor", "usb-doctor-version.txt", ["USBDoctorSetup-latest.exe"], "0Vxvbj", "usb-doctor"),
    ("Contacts Cleaner", "contacts-cleaner/version.txt", ["ContactsCleanerSetup-latest.exe"], "Vp0Vey", "contacts-cleaner"),
    ("Vision Assistant", "vision-assistant.json", ["VisionAssistant-latest.apk"], "vXyd0l", "vision-assistant"),
    ("Vision Assistant Add-on", "vision-assistant-jieshuo.json", ["VisionAssistant-JieShuo-latest.ppk"], "0VMbBP", "vision-assistant-jieshuo"),
    ("YouTube Tools Android", "youtube-tools-android/latest.json", ["YouTubeTools-Android-latest.apk"], None, "youtube-tools-android"),
    ("YouTube Tools", "youtube-tools/latest.json", [], "M1bL4A", "youtube-tools"),
    ("Download Manager", "download-manager/latest.json", [], None, "download-manager"),
    ("iPhone Companion", "iphone-companion/latest.json", [], None, "iphone-companion"),
    ("Virus Scanner", "virus-scanner/latest.json", [], None, "virus-scanner"),
    ("Media Player", "media-player.json", [], None, "media-player"),
    ("Channel Updater", "channel-updater/version.txt", [], None, "channel-updater"),
    ("Al-Rawi", "al-rawi/latest.json", [], None, "al-rawi"),
    ("Driver Manager", "driver-doctor-version.json", [], None, "driver-manager"),
]

OK, BAD, WARN = "✓", "✗", "⚠"


UA = "Mozilla/5.0 (compatible; instinct-publish-check/1.0)"
API = "https://api.github.com/repos/MR-Rimoon-Maher/app-releases/contents/"


def fetch(url, tries=3, headers=None):
    last = None
    hdrs = {"User-Agent": UA, "Cache-Control": "no-cache"}
    hdrs.update(headers or {})
    for _ in range(tries):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=60).read()
        except Exception as exc:  # noqa: BLE001
            last = exc
    raise last


def repo_file(path):
    """ملف من الريبو عبر الـAPI (مش raw، لأن raw بيكاش لحد ٥ دقايق وبيخلي الفحص يكدب)."""
    import base64
    import os
    hdrs = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        # من غير توكن: مفيش API (حد ٦٠ طلب في الساعة)، فبنقرا raw — مع إنه بيكاش لحد ٥ دقايق
        return fetch(RAW + path + "?cb=check")
    hdrs["Authorization"] = "Bearer " + token
    data = json.loads(fetch(API + path + "?ref=main", headers=hdrs))
    if data.get("content"):
        return base64.b64decode(data["content"])
    # ملفات أكبر من ١ ميجا: الـcontents API بيرجّع content فاضي، فبنجيب الـblob نفسه
    blob = json.loads(fetch("https://api.github.com/repos/MR-Rimoon-Maher/app-releases/git/blobs/" + data["sha"], headers=hdrs))
    return base64.b64decode(blob["content"])


def newest_tags():
    """أحدث تاج لكل برنامج من الـAPI (مش raw)، عشان نقارن المانيفست بالمنشور الحقيقي."""
    tags = {}
    for page in (1, 2, 3):
        data = json.loads(fetch(
            "https://api.github.com/repos/MR-Rimoon-Maher/app-releases/releases?per_page=100&page=%d" % page,
            headers={"Accept": "application/vnd.github+json",
                     "Authorization": "Bearer " + os.environ.get("GITHUB_TOKEN", "")}))
        if not data:
            break
        for rel in data:
            m = re.match(r"^(.*?)-?v?(\d+(?:\.\d+)*)$", rel["tag_name"])
            if not m:
                continue
            key, ver = m.group(1), m.group(2)
            if key not in tags or _vt(ver) > _vt(tags[key]):
                tags[key] = ver
    return tags


def _vt(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def manifest_facts(body):
    text = body.decode("utf-8", "replace")
    sha = re.search(r"\b([0-9a-f]{64})\b", text)
    ver = re.search(r'"?version(?:Name)?"?\s*[:=]\s*"?([0-9][0-9.]*)', text)
    if not ver:  # 3-line manifests start with the version on line 1
        first = text.strip().splitlines()[0] if text.strip() else ""
        if re.fullmatch(r"[0-9][0-9.]*", first.strip()):
            ver = re.match(r"([0-9][0-9.]*)", first.strip())
    return (sha.group(1) if sha else None), (ver.group(1) if ver else None)


def main():
    errors, warnings = [], []
    tags = newest_tags() if os.environ.get("GITHUB_TOKEN") else {}
    if not tags:
        warnings.append("من غير GITHUB_TOKEN مش بقدر أقارن المانيفست بأحدث تاج ريلز — الفحص ناقص")
    for app, manifest, latest_files, form, relkey in APPS:
        if not os.environ.get("GITHUB_TOKEN") and not WARNED:
            print(f"{WARN} من غير GITHUB_TOKEN: الفحص بيقرا raw، وممكن يقرا نسخة قديمة لحد ٥ دقايق.\n")
            WARNED = True
        try:
            msha, mver = manifest_facts(repo_file(manifest))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{app}: المانيفست {manifest} مش مقروء ({exc})")
            continue
        print(f"{app}: manifest {mver or '?'} {msha[:12] if msha else '?'}")
        if tags and mver and relkey in tags and _vt(tags[relkey]) != _vt(mver):
            errors.append(f"{app}: المانيفست {mver} وأحدث ريلز {tags[relkey]} — التطبيق مش هيعرض التحديث")
            print(f"  {BAD} manifest {mver} < newest release {tags[relkey]}")
        for name in latest_files:
            try:
                body = repo_file(name)
            except Exception:  # noqa: BLE001
                errors.append(f"{app}: {name} مش موجود في الريبو")
                continue
            lsha = hashlib.sha256(body).hexdigest()
            if msha and lsha != msha:
                errors.append(f"{app}: {name} بصمته {lsha[:12]} والمانيفست {msha[:12]} — النشر ناقص")
                print(f"  {BAD} {name} stale")
            else:
                print(f"  {OK} {name} {len(body)}")
        if form and mver:
            try:
                html = fetch(TALLY + form).decode("utf-8", "replace")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{app}: استمارة {form} مش مقروءة ({exc})")
                continue
            vers = set(re.findall(r'"(1\.[0-9]+\.[0-9]+|0\.9\.[0-9]+)"', html))
            wrong = {v for v in vers if v != mver}
            if wrong:
                errors.append(f"{app}: استمارة {form} فيها نسخة {sorted(wrong)} والمنشور {mver}")
                print(f"  {BAD} form {form} version {sorted(wrong)}")
            else:
                print(f"  {OK} form {form}")
            for url in set(re.findall(r"https://raw\.githubusercontent\.com/[^\"\\ ]+", html)):
                if "/main/" not in url:
                    warnings.append(f"{app}: استمارة {form} فيها لينك مثبّت على كوميت — {url}")
            for url in set(re.findall(r"releases/download/([a-z0-9-]+?)-([0-9][0-9.]*)/", html)):
                slug, v = url
                if mver and v != mver and slug.split("-")[0] in app.lower().replace(" ", ""):
                    warnings.append(f"{app}: استمارة {form} فيها لينك على إصدار {v} (المنشور {mver}) — {slug}-{v}")

    print()
    for w in warnings:
        print(f"{WARN} {w}")
    for e in errors:
        print(f"{BAD} {e}")
    if errors:
        print(f"\nالنشر ناقص: {len(errors)} خطأ، {len(warnings)} تنبيه.")
        return 1
    print(f"\nكله متسق: 0 خطأ، {len(warnings)} تنبيه.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"فحص النشر نفسه فشل: {exc}", file=sys.stderr)
        sys.exit(2)
