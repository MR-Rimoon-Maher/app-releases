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
import concurrent.futures, json
import re
import sys
import os
import urllib.request

WARNED = False

RAW = "https://raw.githubusercontent.com/MR-Rimoon-Maher/app-releases/main/"
TALLY = "https://tally.so/r/"

# app, manifest, latest files, tally form code (or None)
APPS = [
    ("Windows Cleaner", "windows-cleaner-version.txt", ["WindowsCleanerSetup-latest.exe"], "1WV5zL", "windows-cleaner"),
    ("Text Editor", "TextEditor-version.txt", ["TextEditor-Setup-latest.exe"], None, "text-editor"),
    ("Knowledge Quest", "knowledgequest-version.txt", ["KnowledgeQuestSetup-latest.exe"], "X5W2MP", "knowledgequest"),
    ("Knowledge Quest Android", "knowledgequest-android-version.txt", ["KnowledgeQuest-Android-latest.apk"], None, "knowledgequest-android"),
    ("Orthodox Quiz", "orthodox-quiz-version.txt", ["OrthodoxQuizSetup-latest.exe"], None, "orthodox-quiz"),
    ("Orthodox Quiz Android", "orthodox-quiz-android-version.txt", ["OrthodoxQuiz-Android-latest.apk"], None, "orthodox-quiz-android"),
    ("Orthodox Quiz PK", "orthodox-quiz-pk-version.txt", ["OrthodoxQuizPKSetup-latest.exe"], None, "orthodox-quiz-pk"),
    ("Orthodox Quiz PK Android", "orthodox-quiz-pk-android-version.txt", ["OrthodoxQuizPK-Android-latest.apk"], None, "orthodox-quiz-pk-android"),
    ("Qanawati Android", "qanawati-android-version.txt", ["Qanawati-Android-latest.apk"], None, "qanawati-android"),
    ("ISO Customizer", "ISOCustomizer-version.txt", ["ISOCustomizerSetup-latest.exe", "ISOCustomizerSetup.exe"], None, "isocustomizer"),
    ("USB Doctor", "usb-doctor-version.txt", ["USBDoctorSetup-latest.exe"], "0Vxvbj", "usb-doctor"),
    ("Contacts Cleaner", "contacts-cleaner/version.txt", ["ContactsCleanerSetup-latest.exe"], "Vp0Vey", "contacts-cleaner"),
    ("Vision Assistant", "vision-assistant.json", ["VisionAssistant-latest.apk"], "vXyd0l", "vision-assistant"),
    ("Vision Assistant Add-on", "vision-assistant-jieshuo.json", ["VisionAssistant-JieShuo-latest.ppk"], "0VMbBP", "vision-assistant-jieshuo"),
    ("YouTube Tools Android", "youtube-tools-android/latest.json", ["YouTubeTools-Android-latest.apk"], None, "youtube-tools-android"),
    ("YouTube Tools", "youtube-tools/latest.json", [], "M1bL4A", "youtube-tools"),
    ("Download Manager", "download-manager/latest.json", ["DownloadManagerSetup.exe"], None, "download-manager"),
    ("iPhone Companion", "iphone-companion/latest.json", [], None, "iphone-companion"),
    ("Virus Scanner", "virus-scanner/latest.json", ["ActiveAntivirusSetup-latest.exe"], None, "virus-scanner"),
    ("Media Player", "media-player.json", ["MediaPlayerSetup.exe"], None, "media-player"),
    ("Channel Updater", "channel-updater/version.txt", ["ChannelUpdaterSetup-latest.exe"], None, "channel-updater"),
    ("Al-Rawi", "al-rawi/latest.json", [], None, "al-rawi"),
    ("Driver Manager", "driver-doctor-version.json", ["DriverManagerSetup.exe"], None, "driver-manager"),
    ("PC Speed Up", "pc-speed-up-version.txt", ["PCSpeedUpSetup-latest.exe"], "X5GM04", "pc-speed-up"),
]

OK, BAD, WARN = "✓", "✗", "⚠"


# ─── بوابة التقرير: مفيش نشر من غير تقرير فحص مطابق ────────────────────────
# وكيل الفحص بيطلّع تقرير اسمه <program>-<version>-<setup_sha256>.json (أو .txt)،
# وبيتأرشف في gate-reports/ جوه الريبو نفسه — يعني في نفس تاريخ النسخة، ومحدش
# محتاج يفتكر إنه اتعمل.
GATE_DIR = "gate-reports"
GATE_SCHEMA = "release-gate-report/1"
GATE_MARKER = GATE_DIR + "/LATEST_GATE"
GATE_ZIP = "gate-tool/release-gate-latest.zip"

# خط الأساس: النسخ اللي اتنشرت قبل ٢١ ديسمبر ٢٠٢٦، قبل ما التقرير يبقى شرط نشر.
# دي مسجّلة صريحة عشان الفحص يبقى أخضر من غير ما نكدب على نفسه؛ وأي نسخة أحدث
# من اللي هنا لازم يكون معاها تقرير مطابق، وإلا النشر يترفض.
GATE_BASELINE = {
    "windows-cleaner": "0.9.47",
    "text-editor": "1.14.10",
    "knowledgequest": "1.0.24",
    "knowledgequest-android": "1.0.7",
    "orthodox-quiz": "1.8.10",
    "orthodox-quiz-android": "1.0.11",
    "orthodox-quiz-pk": "1.0.8",
    "orthodox-quiz-pk-android": "1.0.3",
    "qanawati-android": "1.1.0",
    "isocustomizer": "1.2.8",
    "usb-doctor": "1.4.14",
    "contacts-cleaner": "1.0.23",
    "vision-assistant": "1.6.1",
    "vision-assistant-jieshuo": "1.3.3",
    "youtube-tools-android": "1.1.3",
    "youtube-tools": "2.2.10",
    "download-manager": "1.0.16",
    "iphone-companion": "1.4.2",
    "virus-scanner": "1.2.0",
    "media-player": "1.2.20",
    "channel-updater": "1.0.6",
    "al-rawi": "0.2.19",
    "driver-manager": "1.0.10",
}


GATE_ALIASES = {
    "virus-scanner": "active antivirus",
    "driver-manager": "driver manager",
    "iphone-companion": "iphone companion",
    "text-editor": "محرر النصوص",
}

# مسارات مطلقة بتفضح اسم مستخدم أو مجلد مؤقت — التقرير بيروح ريلز عامة
PRIVACY_PATTERNS = [
    (re.compile(r"/home/[A-Za-z0-9._-]+"), "مسار /home بمستخدم"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+"), "مسار /Users بمستخدم"),
    (re.compile(r"/tmp/[^\s\"'<>|]*"), "مسار /tmp"),
    (re.compile(r"[A-Za-z]:\\\\?Users\\\\?[A-Za-z0-9._-]+"), "مسار Users على ويندوز"),
    (re.compile(r"\\\\Users\\\\[A-Za-z0-9._-]+"), "مسار Users على ويندوز"),
]


def privacy_scan(text):
    """بيرجّع قائمة مسارات مطلقة فيها اسم مستخدم أو مجلد مؤقت."""
    hits = []
    for rx, label in PRIVACY_PATTERNS:
        for m in rx.finditer(text):
            hits.append(f"{label}: {m.group(0)}")
    return hits


def _norm(s):
    return re.sub(r"[^a-z0-9\u0600-\u06ff]", "", str(s).lower())


def _program_matches(app, key, program):
    if not program:
        return True
    n = _norm(program)
    if n in (_norm(app), _norm(key)):
        return True
    if _norm(key) in n or n in _norm(app):
        return True
    alias = GATE_ALIASES.get(key)
    if alias and _norm(alias) in n:
        return True
    return False


def list_reports(report_dir=GATE_DIR, local=False):
    """أسماء ملفات التقارير في المجلد (محلي أو من الريبو)."""
    if local:
        try:
            return sorted(os.listdir(report_dir))
        except OSError:
            return []
    try:
        hdrs = {"Accept": "application/vnd.github+json"}
        _tok = os.environ.get("GITHUB_TOKEN")
        if _tok:
            hdrs["Authorization"] = "Bearer " + _tok
        data = json.loads(fetch(API + report_dir + "?ref=main", headers=hdrs))
        return sorted(item["name"] for item in data if item.get("type") == "file")
    except Exception:  # noqa: BLE001
        return []


def gate_report_paths(key, version, sha, report_dir=GATE_DIR):
    """الأسماء المتوقعة لتقرير البوابة (بالبصمة، عشان أي ملف تاني مايلزمش)."""
    names = [key]
    alias = GATE_ALIASES.get(key)
    if alias:
        names.append(re.sub(r"[^a-z0-9]+", "-", alias.lower()).strip("-"))
    out = []
    for n in names:
        out += [f"{report_dir}/{n}-{version}-{sha}.json",
                f"{report_dir}/{n}-{version}-{sha}.txt",
                f"{report_dir}/{n}-{version}-{sha}.md"]
    return out


def _candidates(key, version, sha, report_dir, local):
    """كل ملف تقرير في المجلد، وأولهم اللي اسمه فيه النسخة والبصمة.
    البصمة اللي جوه الملف هي المرجع — الاسم سهل يتغيّر."""
    tail = f"{version}-{sha}"
    named = list(gate_report_paths(key, version, sha, report_dir))
    out = list(named)
    # مش بنقرا الـ١١٤ تقرير كلهم لكل تطبيق: بنقرا اللي اسمه فيه النسخة أو اسم البرنامج بس.
    # ده نفس الحكم — التقرير اللي مالوش علاقة بالنسخة مش هيطابقها — بس من غير ١١٤ نداء شبكة.
    related = []
    for name in list_reports(report_dir, local):
        if not name.lower().endswith((".json", ".txt", ".md")):
            continue
        path = f"{report_dir}/{name}"
        if path in out:
            continue
        if tail in name:
            out.insert(0, path)  # الاسم مطابق = أول واحد
        elif version in name or key in name or re.sub(r"[^a-z0-9]+", "-", key) in name:
            # تقرير اسمه بيسمّي نسخة تانية مش دليل على النسخة دي — مش بننزّله أصلاً
            m = re.search(r"-(\d+(?:\.\d+)*)-", name)
            if m and m.group(1) != version:
                continue
            related.append(path)
    out.extend(sorted(related))
    return out


BAD_ITEM_STATUS = {"fail", "failed", "✗", "unsure", "unknown", "مش متأكد", "متوقف", "مخالفة"}


def parse_gate_report(raw):
    """يقرا تقرير البوابة (شكل release-gate-report أو JSON بسيط أو نص).
    بيرجّع dict: version, sha256, verdict (pass/fail/unknown), program, schema."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    body = text.strip()
    version = sha = program = schema = None
    verdict = None
    if body.startswith("{"):
        try:
            data = json.loads(body)
        except Exception:  # noqa: BLE001
            data = None
        if isinstance(data, dict):
            schema = data.get("schema")
            program = data.get("program_key") or data.get("program")
            version = str(data.get("version") or "") or None
            sha = str(data.get("setup_sha256") or data.get("sha256") or "").lower() or None
            v = str(data.get("verdict") or data.get("result") or data.get("status") or "").strip().lower()
            blocked = data.get("blocked")
            # العدادات: أي مفتاح معناه مخالفة أو «مش متأكد» لازم يكون صفر
            bad_counts = 0
            unknown_counts = 0
            counts = data.get("counts")
            for source in (counts, data.get("notes")):
                if not isinstance(source, dict):
                    continue
                for k, val in source.items():
                    kl = str(k).lower()
                    if not isinstance(val, (int, float)):
                        continue
                    if "fail" in kl or "viol" in kl or "مخالف" in kl:
                        bad_counts += val
                    elif "unsure" in kl or "unknown" in kl or "متأكد" in kl:
                        unknown_counts += val
            bad_items = 0
            unknowns = []
            for item in (data.get("items") or []):
                if not isinstance(item, dict):
                    continue
                st = str(item.get("status") or item.get("verdict")
                         or item.get("status_ar") or "").strip().lower()
                label = f"{item.get('rule')}: {str(item.get('msg') or item.get('note') or '')[:120]}"
                if any(b in st for b in ("fail", "✗", "مخالفة", "متوقف")):
                    bad_items += 1
                elif any(b in st for b in ("unsure", "unknown", "مش متأكد")):
                    unknowns.append(label)
            # تقرير البوابة الحقيقي بيقول مين حكم وإمتى وبكام بند.
            # ورقة فيها "pass" وبس مش تقرير — مفيش حاجة تثبت إن بوابة فحصتها.
            gv = str(data.get("gate_version") or "").strip()
            judged = str(data.get("judged_at") or "").strip()
            cnt = data.get("counts")
            its = data.get("items")
            struct_missing = []
            if not re.match(r"^\d", gv):
                struct_missing.append("gate_version")
            if not isinstance(cnt, dict) or not cnt:
                struct_missing.append("counts")
            if not isinstance(its, list) or not its:
                struct_missing.append("items")
            if not judged:
                struct_missing.append("judged_at")
            viol = data.get("violations")
            if v in ("pass", "ok", "✓", "success") and blocked is not True \
                    and not bad_counts and not bad_items and not viol:
                verdict = "pass"
            elif v in ("pending", "awaiting", "waiting", "⏳") and blocked is not True \
                    and not bad_counts and not bad_items and not viol:
                # «مستني تأكيد تشغيل»: صفر مخالفات وblocked=false، بس فيه فحوصات تشغيل
                # لسه متأكدتش. سياسة ريمون: الشرط الحقيقي صفر مخالفات — بيتنشر بتنبيه.
                verdict = "pending"
            elif struct_missing:
                verdict = "fail"
            elif v in ("fail", "✗", "failed", "blocked") or blocked is True \
                    or bad_counts or bad_items or viol:
                verdict = "fail"
            else:
                verdict = "unknown"
    if verdict is None:
        low = body.lower()
        m = re.search(r'"?version"?\s*[:=]\s*"?([0-9][0-9.]*)', body) or \
            re.search(r"(?:النسخة|الإصدار)\s*[:：]?\s*([0-9][0-9.]*)", body)
        if m:
            version = m.group(1)
        m = re.search(r"\b([0-9a-fA-F]{64})\b", body)
        if m:
            sha = m.group(1).lower()
        if "✗" in body or re.search(r"\bfail(ed)?\b", low) or "blocked" in low:
            verdict = "fail"
        elif "مش متأكد" in body or "غير حاسم" in body:
            verdict = "unknown"
        elif "✓" in body:
            verdict = "pass"
        else:
            verdict = "unknown"
    return {"version": version, "sha256": sha, "verdict": verdict,
            "program": program, "schema": schema,
            "unknowns": locals().get("unknowns", []),
            "struct_missing": locals().get("struct_missing", []),
            "gate_version": locals().get("gv")}


_GATE_VER_CACHE = []


def latest_gate_version():
    """أقل إصدار بوابة مقبول — بيتقري من `gate-tool/release-gate-latest.zip` المنشور
    نفسه وقت الفحص، مش من ملف محلي، عشان وكيلين مايختلفوش على أنهي بوابة هي الحالية.
    لو الـzip مش متاح (شبكة/توكن)، بيرجع لملف `gate-reports/LATEST_GATE`."""
    if _GATE_VER_CACHE:
        return _GATE_VER_CACHE[0]
    ver = None
    try:
        import io
        import zipfile
        blob = repo_file(GATE_ZIP)
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            ver = z.read("VERSION").decode("utf-8", "replace").strip() or None
    except Exception:  # noqa: BLE001
        ver = None
    if not ver:
        try:
            with open(GATE_MARKER, encoding="utf-8") as fh:
                ver = fh.read().strip() or None
        except OSError:
            ver = None
    _GATE_VER_CACHE.append(ver)
    return ver


def _vnum(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4])


def gate_check(app, key, version, sha, report_dir=GATE_DIR, local=False, privacy=True, enforce_floor=False):
    """(ok, message). ok=False معناها: مفيش نشر.
    البصمة اللي جوه التقرير هي اللي بتربطه بالملف؛ الاسم مش حجّة."""
    if not version or not sha:
        return False, f"{app}: مش عارف النسخة أو البصمة — مش هقدر أطابق تقرير بوابة"
    base = GATE_BASELINE.get(key)
    best = None  # أقرب سبب رفض: تقرير بيتكلم عن نفس الملف
    about_this_file = 0
    for path in _candidates(key, version, sha, report_dir, local):
        try:
            if local:
                with open(path, "rb") as fh:
                    raw = fh.read()
            else:
                raw = repo_file(path)
        except Exception:  # noqa: BLE001
            continue
        rep = parse_gate_report(raw)
        rver, rsha, verdict, program = rep["version"], rep["sha256"], rep["verdict"], rep["program"]
        # تقرير نصي بيسمّي بصمة السيتاب وبصمة البرنامج مع بعض؛ المطابقة بأي بصمة
        # جوه التقرير مقبولة، لأن السيتاب هو اللي بينشر. الاسم مش حجّة، البصمة هي.
        _shas = {x.lower() for x in re.findall(r"[0-9a-fA-F]{64}", raw.decode("utf-8", "replace"))}
        about_this_file = 1 if sha.lower() in _shas else 0
        if rep["schema"] != GATE_SCHEMA:
            # شكل مش معروف = خطر. الحقول الزيادة بتتعدّى، الشكل الغلط لأ.
            reason = (f"{app}: تقرير البوابة {path} شكله {rep['schema']!r} مش {GATE_SCHEMA} — "
                      f"منع (الحقول الزيادة عادي، الشكل الغلط لأ)")
            if about_this_file and best is None:
                best = reason
            continue
        if rep["schema"]:
            missing = [f for f, v in (("version", rver), ("setup_sha256", rsha),
                                      ("program", program), ("verdict", verdict)) if not v]
            if missing:
                reason = (f"{app}: تقرير البوابة {path} ناقص حقول {missing} — "
                          f"الشكل مش مطابق، بلّغ البوابة (مش هعدّيه)")
                if about_this_file and best is None:
                    best = reason
                continue
        if rsha and not about_this_file:
            continue  # تقرير عن ملف تاني — مش دليل على ده
        if rver and _vt(rver) != _vt(version):
            continue  # تقرير عن نسخة تانية
        if not _program_matches(app, key, program):
            best = best or f"{app}: تقرير البوابة {path} لبرنامج تاني ({program}) — منع"
            continue
        floor = latest_gate_version() if enforce_floor else None
        if floor and rep.get("schema") == GATE_SCHEMA and rep.get("gate_version") \
                and _vnum(rep["gate_version"]) < _vnum(floor):
            return False, (f"{app}: تقرير البوابة {path} من بوابة {rep['gate_version']} "
                           f"وأقل حاجة {floor} — تقرير قديم، منع")
        if rep.get("struct_missing"):
            return False, (f"{app}: تقرير البوابة {path} ناقص {rep['struct_missing']} — "
                           f"ده مش تقرير بوابة، ده ورقة فيها كلمة. منع")
        if verdict not in ("pass", "pending"):
            best = best or (f"{app}: تقرير البوابة {path} حكمه {verdict} "
                            f"(blocked/counts/items) — منع")
            continue
        unknown_items = rep.get("unknowns") or []
        if privacy:
            leaks = privacy_scan(raw.decode("utf-8", "replace"))
            if leaks:
                best = best or (f"{app}: تقرير البوابة {path} فيه مسار مكشوف — "
                                f"{'; '.join(leaks[:3])} — ميروحش ريلز عامة، بلّغ البوابة")
                continue
        msg = f"{app}: تقرير بوابة مطابق ({path})"
        if verdict == "pending":
            msg += ("\n     ⚠ التقرير «مستني تأكيد تشغيل» (pending) — صفر مخالفات وblocked=false، "
                    "فالنشر مسموح بتنبيه")
        if unknown_items:
            msg += "\n     مش مقاس (بيتنقل للتقرير، مش بيمنع): " + " | ".join(unknown_items[:8])
        return True, msg
    if best:
        return False, best
    if base and _vt(version) <= _vt(base):
        return True, f"{app}: خط أساس قبل شرط التقرير ({version})"
    return False, (f"{app}: مفيش تقرير بوابة للنسخة {version} ({sha[:12]}) — "
                   f"المطلوب {gate_report_paths(key, version, sha, report_dir)[0]}")


UA = "Mozilla/5.0 (compatible; instinct-publish-check/1.0)"

# فوق الحجم ده بنقارن الحجم بس ونكتبها صريحة، بدل ما ننزّل عشرات الميجا في كل فحص
BYTE_CHECK_LIMIT = 3 * 1024 * 1024
API = "https://api.github.com/repos/MR-Rimoon-Maher/app-releases/contents/"


def fetch(url, tries=2, headers=None):
    last = None
    hdrs = {"User-Agent": UA, "Cache-Control": "no-cache"}
    hdrs.update(headers or {})
    for _ in range(tries):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=20).read()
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



def repo_meta(path):
    """حجم الملف وبصمة الـblob من غير تنزيل — الحجم بييجي مع أي رد من الـcontents API."""
    import os
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        return None
    hdrs = {"Accept": "application/vnd.github+json", "Authorization": "Bearer " + token}
    data = json.loads(fetch(API + path + "?ref=main", headers=hdrs))
    return {"size": int(data.get("size") or 0), "sha": data.get("sha")}


def expected_version(slug, tags, mver):
    """النسخة المتوقعة للينك اللي شايل الـslug: لو الـslug ده برنامج معروف في الريلز،
    نسخته هو؛ وإلا يبقى نفس نسخة البرنامج اللي بنفحصه (زي youtube-tools نفسها)."""
    if slug in tags:
        return tags[slug]
    return mver


def link_versions(html):
    """(slug, version) لكل لينك تحميل في الاستمارة — النص الظاهر وتعابير الفورمولا."""
    found = set()
    for slug, v in re.findall(r"releases/download/([a-z0-9-]+?)-(\d+(?:\.\d+)*)/", html):
        found.add((slug, v))
    for expr in re.findall(r'"expression"\s*:\s*"((?:[^"\\]|\\.)*)"', html):
        for slug, v in re.findall(r"releases/download/([a-z0-9-]+?)-(\d+(?:\.\d+)*)/", expr):
            found.add((slug, v))
    return found


def newest_tags():
    """أحدث تاج لكل برنامج من الـAPI (مش raw)، عشان نقارن المانيفست بالمنشور الحقيقي.
    وبيرجّع كمان بصمات أصول الريلز، عشان نتأكد إن الأصل المنشور هو نفسه اللي في المانيفست."""
    tags = {}
    assets = {}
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
            # الأصل المقصود هو السيتاب (.exe) بس — التقرير JSON بيتحط على نفس الريل،
            # وبصمته كانت بتغطي بصمة السيتاب في المقارنة.
            best = None
            for asset in rel.get("assets") or []:
                if not (asset.get("name") or "").lower().endswith(".exe"):
                    continue
                dig = (asset.get("digest") or "").lower()
                if not dig.startswith("sha256:"):
                    continue
                if best is None or (asset.get("size") or 0) > (best.get("size") or 0):
                    best = asset
            if best is not None:
                assets.setdefault(key, {})[ver] = ((best.get("digest") or "").lower().split(":", 1)[1],
                                                   int(best.get("size") or 0))
    return tags, assets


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


SHARED_VERSIONS_URL = ("https://github.com/MR-Rimoon-Maher/app-releases/"
                      "releases/download/versions/versions.json")


def shared_versions_check():
    """الأصل versions.json في الريل الثابت `versions` لازم يطابق versions.json في main.
    البرامج بتقرا التحديثات من الرابط الثابت ده، فلو اتنشر ريل ونسي يحدّثه، كل البرامج
    بتشوف قايمة قديمة. (ok, msg)."""
    try:
        want = repo_file("versions.json")
    except Exception as exc:  # noqa: BLE001
        return False, f"versions.json في الريبو مش مقروء ({exc}) — مش هقدر أطابق الأصل المشترك"
    try:
        got = fetch(SHARED_VERSIONS_URL + "?cb=check")
    except Exception as exc:  # noqa: BLE001
        return False, (f"الأصل المشترك versions.json مش موجود على {SHARED_VERSIONS_URL} ({exc}) — "
                       f"البرامج اللي بتقرا منه مش هتلاقي حاجة")
    if got != want:
        wsha = hashlib.sha256(want).hexdigest()
        gsha = hashlib.sha256(got).hexdigest()
        return False, (f"الأصل المشترك versions.json ({len(got)} بايت · {gsha[:12]}) مش مطابق "
                       f"لـmain ({len(want)} بايت · {wsha[:12]}) — النشر ناقص، حدّث الريل `versions`")
    return True, f"الأصل المشترك versions.json مطابق لـmain ({len(want)} بايت)"



def repo_root_duplicates():
    """ملفات في جذر الريبو باسم فيه (2)/(3)… — رفع من الواجهة بيضيف نسخة بدل ما يستبدل."""
    token = os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        return []
    try:
        raw = fetch("https://api.github.com/repos/MR-Rimoon-Maher/app-releases/contents/",
                    headers={"Accept": "application/vnd.github+json",
                             "Authorization": "token " + token})
        data = json.loads(raw)
    except Exception:  # noqa: BLE001
        return []
    return [f.get("name", "") for f in data if re.search(r"\(\d+\)", f.get("name", ""))]


def main():
    global WARNED
    argv = sys.argv[1:]
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    report_dir = GATE_DIR
    only = None
    local = False
    if "--report-dir" in argv:
        report_dir = argv[argv.index("--report-dir") + 1]
    if "--only" in argv:
        only = argv[argv.index("--only") + 1]
    if "--local-reports" in argv:
        local = True
    if "--scan" in argv:
        # فحص تقرير قبل ما يروح ريلز عامة: --scan <report-file>
        path = argv[argv.index("--scan") + 1]
        with open(path, "rb") as fh:
            leaks = privacy_scan(fh.read().decode("utf-8", "replace"))
        if leaks:
            print(f"{BAD} {path}: فيه مسار مكشوف — " + "; ".join(leaks[:5]))
            print("\nميروحش ريلز عامة: بلّغ البوابة تنضّف المسارات.")
            return 1
        print(f"{OK} {path}: مفيش مسارات مكشوفة")
        return 0
    if "--pre" in argv:
        # نشر مرفوض من غير تقرير: --pre <key> <version> <setup-file>
        i = argv.index("--pre")
        key, version, setup = argv[i + 1], argv[i + 2], argv[i + 3]
        app = next((a for a, _m, _l, _f, k in APPS if k == key), key)
        with open(setup, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        ok, msg = gate_check(app, key, version, sha, report_dir, local or True, enforce_floor=True)
        print(f"{OK if ok else BAD} {msg}")
        if not ok:
            print("\nالنشر مرفوض: مفيش تقرير بوابة مطابق.")
            return 1
        print("\nالنشر مسموح: التقرير مطابق.")
        return 0
    errors, warnings = [], []
    sv_ok, sv_msg = shared_versions_check()
    print(f"{OK if sv_ok else BAD} {sv_msg}")
    if not sv_ok:
        errors.append(sv_msg)
    dups = repo_root_duplicates()
    if dups:
        msg = ("ملفات مكررة في جذر الريبو (الرفع من الواجهة بيضيف نسخة بدل ما يستبدل): "
               + ", ".join(dups[:6]))
        print(f"{BAD} {msg}")
        errors.append(msg)
    else:
        print(f"{OK} مفيش ملفات مكررة (2)/(3) في جذر الريبو")
    tags, rel_assets = newest_tags() if os.environ.get("GITHUB_TOKEN") else ({}, {})
    if not tags:
        warnings.append("من غير GITHUB_TOKEN مش بقدر أقارن المانيفست بأحدث تاج ريلز — الفحص ناقص")
    def _one(spec):
        app, manifest, latest_files, form, relkey = spec
        out, errs, warns = [], [], []
        if only and relkey != only:
            return out, errs, warns
        if not os.environ.get("GITHUB_TOKEN") and not WARNED:
            out.append(f"{WARN} من غير GITHUB_TOKEN: الفحص بيقرا raw، وممكن يقرا نسخة قديمة لحد ٥ دقايق.\n")
            WARNED = True
        try:
            msha, mver = manifest_facts(repo_file(manifest))
        except Exception as exc:  # noqa: BLE001
            errs.append(f"{app}: المانيفست {manifest} مش مقروء ({exc})")
            return out, errs, warns
        out.append(f"{app}: manifest {mver or '?'} {msha[:12] if msha else '?'}")
        if mver and msha and relkey in rel_assets:
            asha = (rel_assets[relkey].get(mver) or (None, 0))[0]
            if asha and asha != msha:
                msg = (f"{app}: الأصل المنشور {mver} بصمته {asha[:12]} والمانيفست {msha[:12]} — "
                       f"اللي بيتحمّل مش اللي التطبيق بيتأكد منه")
                errs.append(msg)
                out.append(f"  {BAD} {msg}")
            elif asha:
                out.append(f"  {OK} الأصل المنشور {mver} = المانيفست")
            else:
                warns.append(f"{app}: مفيش أصل منشور للنسخة {mver} (أو من غير بصمة) — مش قادر أقارن")
        gok, gmsg = gate_check(app, relkey, mver, msha, report_dir, local)
        out.append(f"  {OK if gok else BAD} {gmsg}")
        if not gok:
            errs.append(gmsg)
        if tags and mver and relkey in tags and _vt(tags[relkey]) != _vt(mver):
            errs.append(f"{app}: المانيفست {mver} وأحدث ريلز {tags[relkey]} — التطبيق مش هيعرض التحديث")
            out.append(f"  {BAD} manifest {mver} < newest release {tags[relkey]}")
        asset_size = (rel_assets.get(relkey, {}).get(mver) or (None, 0))[1] if (relkey and mver) else 0
        for name in latest_files:
            meta = None
            try:
                meta = repo_meta(name)
            except Exception:  # noqa: BLE001
                meta = None
            if meta and asset_size and meta["size"] != asset_size:
                errs.append(f"{app}: {name} حجمه {meta['size']} والأصل المنشور {asset_size} — النشر ناقص")
                out.append(f"  {BAD} {name} size {meta['size']} != {asset_size}")
                continue
            if meta and meta["size"] > BYTE_CHECK_LIMIT:
                # مقارنة حجم بس: أسرع، ومسجّلة صريحة — مش تحقق كامل
                warns.append(f"{app}: {name} اتأكد بالحجم بس ({meta['size']} بايت) — "
                                f"البايتات مش مقارنة (أكبر من {BYTE_CHECK_LIMIT} بايت)")
                out.append(f"  {OK} {name} {meta['size']} (حجم بس)")
                continue
            try:
                body = repo_file(name)
            except Exception:  # noqa: BLE001
                errs.append(f"{app}: {name} مش موجود في الريبو")
                continue
            lsha = hashlib.sha256(body).hexdigest()
            if msha and lsha != msha:
                errs.append(f"{app}: {name} بصمته {lsha[:12]} والمانيفست {msha[:12]} — النشر ناقص")
                out.append(f"  {BAD} {name} stale")
            else:
                out.append(f"  {OK} {name} {len(body)}")
        if form and mver:
            try:
                html = fetch(TALLY + form).decode("utf-8", "replace")
            except Exception as exc:  # noqa: BLE001
                warns.append(f"{app}: استمارة {form} مش مقروءة ({exc})")
                return out, errs, warns
            vers = set(re.findall(r'"(1\.[0-9]+\.[0-9]+|0\.9\.[0-9]+)"', html))
            wrong = {v for v in vers if v != mver}
            if wrong:
                errs.append(f"{app}: استمارة {form} فيها نسخة {sorted(wrong)} والمنشور {mver}")
                out.append(f"  {BAD} form {form} version {sorted(wrong)}")
            else:
                out.append(f"  {OK} form {form}")
            for url in set(re.findall(r"https://raw\.githubusercontent\.com/[^\"\\ ]+", html)):
                if "/main/" not in url:
                    warns.append(f"{app}: استمارة {form} فيها لينك مثبّت على كوميت — {url}")
            # كل منصة بتتقارن بنسختها: لينك أندرويد على إصدار أندرويد، مش على نسخة الويندوز.
            # وبندور جوه تعابير الفورمولا كمان، لأن اللي بيتبعت للمجرّب ممكن يكون جوّه منطق شرطي.
            for slug, v in sorted(link_versions(html)):
                want = expected_version(slug, tags, mver) if tags else mver
                if not want:
                    continue
                if v != want:
                    warns.append(f"{app}: استمارة {form} فيها لينك {slug}-{v} والمتوقع {want}")

        return out, errs, warns

    # التوازي على التطبيقات بس — جوه التطبيق الواحد كل حاجة لسه بالترتيب.
    # والطباعة بعد ما الكل يخلص، بترتيب APPS، عشان التقرير مايتلخبطش.
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_one, APPS))
    for out, errs, warns in results:
        for line in out:
            print(line)
        errors.extend(errs)
        warnings.extend(warns)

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
