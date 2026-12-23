#!/usr/bin/env python3
"""سلسلة النشر: المانيفست = الأصل اللي في الريل = السيتاب اللي في دروبكس.

الاستخدام:
    python3 tools/verify-chain.py --key youtube-tools
    python3 tools/verify-chain.py --all

بيقرا:  GITHUB_TOKEN · ملف مفتاح دروبكس · ملف اعتماد دروبكس
        (DBX_APP_KEY_FILE / DBX_CRED_FILE، أو الافتراضي /tmp/pub/dbx_key و/tmp/pub/dbx_cred.json)

الخروج: 0 لو السلسلة سليمة · 1 لو حلقة مكسورة.
"""
import base64
import hashlib
import json
import os
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cp", os.path.join(HERE, "check-publish.py"))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

OK, BAD, WARN = cp.OK, cp.BAD, cp.WARN
API = cp.API
TAGS_API = "https://api.github.com/repos/MR-Rimoon-Maher/app-releases/releases?per_page=100&page=%d"

# relkey -> (مجلد دروبكس، بادئة اسم السيتاب)
DROPBOX = {
    "windows-cleaner": ("Windows Cleaner", "WindowsCleanerSetup-"),
    "text-editor": ("Text Editor", "TextEditor-Setup-"),
    "knowledgequest": ("Knowledge Quest", "KnowledgeQuestSetup-"),
    "knowledgequest-android": ("Knowledge Quest", "KnowledgeQuest-Android-"),
    "orthodox-quiz": ("Orthodox Quiz", "OrthodoxQuizSetup-"),
    "orthodox-quiz-android": ("Orthodox Quiz", "OrthodoxQuiz-Android-"),
    "qanawati-android": ("Qanawati", "Qanawati-"),
    "orthodox-quiz-pk": ("Orthodox Quiz Pakistan", "OrthodoxQuizPKSetup-"),
    "isocustomizer": ("ISO Customizer", "ISOCustomizerSetup-"),
    "usb-doctor": ("USB Doctor", "USBDoctorSetup-"),
    "contacts-cleaner": ("Contacts Cleaner", "ContactsCleanerSetup-"),
    "vision-assistant": ("Vision Assistant", "VisionAssistant-"),
    "vision-assistant-jieshuo": ("Vision Assistant", "VisionAssistant-JieShuo-"),
    "youtube-tools": ("YouTube Tools", "YouTubeToolsSetup-"),
    "youtube-tools-android": ("YouTube Tools", "YouTubeTools-Android-"),
    "download-manager": ("Download Manager", "DownloadManagerSetup-"),
    "iphone-companion": ("iPhone Companion", "iPhoneCompanion-Setup-"),
    "virus-scanner": ("Active Antivirus", "ActiveAntivirusSetup-"),
    "media-player": ("Media Player", "MediaPlayerSetup-"),
    "channel-updater": ("Channel Updater", "ChannelUpdaterSetup-"),
    "pc-speed-up": ("PC Speed Up", "PCSpeedUpSetup-"),
    "al-rawi": ("Al-Rawi", "Al-Rawi-Setup-"),
    "driver-manager": ("Driver Manager", "DriverManagerSetup-"),
}

GH_TOKEN = os.environ.get("GITHUB_TOKEN", "")
TAGS = {}

# relkey -> كود استمارة المجرّبين على Tally (الاستمارات كلها، مش اللي في APPS بس)
FORMS = {
    "youtube-tools": "M1bL4A",
    "vision-assistant": "vXyd0l",
    "vision-assistant-jieshuo": "0VMbBP",
    "usb-doctor": "0Vxvbj",
    "contacts-cleaner": "Vp0Vey",
    "iphone-companion": "5Xx5ob",
    "al-rawi": "X5DEjg",
    "pc-speed-up": "X5GM04",
    "virus-scanner": "VpZkJl",
    "channel-updater": "RWz7DP",
    "text-editor": "OQAW4p",
    "knowledgequest": "X5W2MP",
    "download-manager": "2j4DEj",
    "media-player": "8Nd67z",
    "orthodox-quiz": "rDPWQL",
    "windows-cleaner": "1WV5zL",
    "isocustomizer": "7XWoAR",
}
DBX_KEY_FILE = os.environ.get("DBX_APP_KEY_FILE", "/tmp/pub/dbx_key")
DBX_CRED_FILE = os.environ.get("DBX_CRED_FILE", "/tmp/pub/dbx_cred.json")


def gh(url):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                              "Authorization": "Bearer " + GH_TOKEN,
                                              "User-Agent": "instinct-verify-chain"})
    return json.loads(urllib.request.urlopen(req, timeout=60).read())


def release_assets(relkey, version):
    """كل أصول الريل للنسخة دي: [(اسم، بصمة)] — فيها السيتاب وتقرير البوابة."""
    for page in (1, 2, 3):
        data = gh(TAGS_API % page)
        if not data:
            break
        for rel in data:
            tag = rel["tag_name"]
            if not tag.startswith(relkey):
                continue
            if not (tag.endswith("-" + version) or tag == version):
                continue
            out = []
            for asset in rel.get("assets") or []:
                dig = (asset.get("digest") or "").lower()
                if dig.startswith("sha256:"):
                    out.append((asset.get("name"), dig.split(":", 1)[1]))
            return out
    return []


class Dropbox:
    def __init__(self):
        self.key = open(DBX_KEY_FILE).read().strip()
        self.cred = json.load(open(DBX_CRED_FILE))
        data = urllib.parse.urlencode({"grant_type": "refresh_token",
                                       "refresh_token": self.cred["refresh_token"]}).encode()
        auth = base64.b64encode(f'{self.key}:{self.cred["app_secret"]}'.encode()).decode()
        req = urllib.request.Request("https://api.dropboxapi.com/oauth2/token", data=data,
                                     headers={"Authorization": "Basic " + auth})
        self.tok = json.loads(urllib.request.urlopen(req, timeout=60).read())["access_token"]

    def _call(self, url, arg=None, body=None, content=False):
        hdr = {"Authorization": "Bearer " + self.tok}
        if arg is not None:
            hdr["Dropbox-API-Arg"] = json.dumps(arg, ensure_ascii=True)
        if content:
            hdr["Content-Type"] = "application/octet-stream"
        elif body is not None:
            hdr["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=hdr, method="POST")
        return urllib.request.urlopen(req, timeout=180).read()

    def ls(self, path):
        r = json.loads(self._call("https://api.dropboxapi.com/2/files/list_folder",
                                  body=json.dumps({"path": path, "limit": 2000}).encode()))
        out = r["entries"]
        while r.get("has_more"):
            r = json.loads(self._call("https://api.dropboxapi.com/2/files/list_folder/continue",
                                      body=json.dumps({"cursor": r["cursor"]}).encode()))
            out += r["entries"]
        return out

    def sha256(self, path):
        b = self._call("https://content.dropboxapi.com/2/files/download", arg={"path": path})
        return hashlib.sha256(b).hexdigest(), len(b)


def check(key, dbx, manifest_cache):
    app = next((a for a, _m, _l, _f, k in cp.APPS if k == key), key)
    manifest = next((m for a, m, _l, _f, k in cp.APPS if k == key), None)
    if manifest is None:
        return False, f"{key}: مش في جدول APPS"
    if manifest not in manifest_cache:
        manifest_cache[manifest] = cp.repo_file(manifest)
    msha, mver = cp.manifest_facts(manifest_cache[manifest])
    if not mver or not msha:
        return False, f"{app}: المانيفست مش مقروء"
    lines = [f"{app} {mver} — المانيفست {msha[:12]}"]
    ok = True

    assets = release_assets(key, mver)
    setups = [(n, d) for n, d in assets if str(n).lower().endswith((".exe", ".apk", ".ppk", ".zip"))]
    if not setups:
        lines.append(f"  {WARN} مفيش أصل سيتاب في الريل للنسخة {mver}")
    elif any(d == msha for _n, d in setups):
        name = next(n for n, d in setups if d == msha)
        lines.append(f"  {OK} الريل: {name} = المانيفست")
    else:
        ok = False
        name, dig = setups[0]
        lines.append(f"  {BAD} الريل: {name} بصمته {dig[:12]} ≠ المانيفست {msha[:12]}")
    others = [n for n, _d in assets if n not in dict(setups)]
    if others:
        lines.append(f"  {OK} الريل: ومعاه {', '.join(others)}")

    # 4) الملف الثابت (-latest) في الريبو
    latests = next((l for a, m, l, f, k in cp.APPS if k == key), [])
    for name in latests:
        try:
            body = cp.repo_file(name)
        except Exception:  # noqa: BLE001
            ok = False
            lines.append(f"  {BAD} الملف الثابت: {name} مش موجود")
            continue
        lsha = hashlib.sha256(body).hexdigest()
        if lsha != msha:
            ok = False
            lines.append(f"  {BAD} الملف الثابت: {name} ({len(body)}) بصمته {lsha[:12]} ≠ المانيفست {msha[:12]}")
        else:
            lines.append(f"  {OK} الملف الثابت: {name} = المانيفست")

    # 5) استمارة المجرّبين على الصفحة العامة
    form = FORMS.get(key) or next((f for a, m, l, f, k in cp.APPS if k == key), None)
    if form:
        try:
            req = urllib.request.Request("https://tally.so/r/" + form,
                                         headers={"User-Agent": "Mozilla/5.0", "Cache-Control": "no-cache"})
            html = urllib.request.urlopen(req, timeout=45).read().decode("utf-8", "replace")
            import re as _re
            pairs = sorted(set(_re.findall(r"releases/download/([a-z0-9-]+?)-(\d+(?:\.\d+)*)/", html)))
            known = {k for _a, _m, _l, _f, k in cp.APPS}
            def want_for(sl):
                # slug بيخص برنامج تاني معروف (زي نسخة أندرويد) = نسخته هو؛
                # وأي slug تاني (اسم قديم لنفس البرنامج) = نسخة البرنامج اللي بنفحصه
                return TAGS.get(sl) if (sl in known and sl != key) else mver
            stale = [(sl, v) for sl, v in pairs if want_for(sl) and v != want_for(sl)]
            if stale:
                ok = False
                for sl, v in stale:
                    lines.append(f"  {BAD} الاستمارة {form}: لينك {sl}-{v} والمتوقع {want_for(sl)}")
            else:
                lines.append(f"  {OK} الاستمارة {form}: كل اللينكات على النسخة الحالية")
        except Exception as exc:  # noqa: BLE001
            lines.append(f"  {WARN} الاستمارة {form}: مش مقروءة ({exc})")

    if key not in DROPBOX:
        lines.append(f"  {WARN} مفيش مجلد دروبكس مسجّل للبرنامج ده")
        return ok, "\n".join(lines)
    folder, prefix = DROPBOX[key]
    path = "/Instinct/" + folder
    try:
        files = [e for e in dbx.ls(path) if e.get(".tag") == "file"]
    except Exception as exc:  # noqa: BLE001
        return False, "\n".join(lines + [f"  {BAD} دروبكس: مش قادر أقرا {path} ({exc})"])
    setups = [f["name"] for f in files if f["name"].startswith(prefix) and f["name"].endswith((".exe", ".apk", ".ppk"))]
    want = [n for n in setups if mver in n]
    if not want:
        # بعض البرامج بتحط كل إصدار في فولدر باسمه (زي Knowledge Quest/1.0.27/) —
        # الملف موجود بس مش في الجذر، وده مش كسر في السلسلة.
        try:
            subs = [e["name"] for e in dbx.ls(path) if e.get(".tag") == "folder"]
        except Exception:  # noqa: BLE001
            subs = []
        for sub in subs:
            subpath = f"{path}/{sub}"
            try:
                sfiles = [e for e in dbx.ls(subpath) if e.get(".tag") == "file"]
            except Exception:  # noqa: BLE001
                continue
            cand = [f["name"] for f in sfiles
                    if f["name"].startswith(prefix) and f["name"].endswith((".exe", ".apk", ".ppk"))]
            hit = [n for n in cand if mver in n]
            if hit:
                path, setups, want = subpath, cand, hit
                break
    if not want:
        ok = False
        lines.append(f"  {BAD} دروبكس: مفيش {prefix}{mver}… في {folder} (الموجود: {setups})")
    else:
        for name in want:
            dsha, size = dbx.sha256(f"{path}/{name}")
            if dsha != msha:
                ok = False
                lines.append(f"  {BAD} دروبكس: {name} ({size}) بصمته {dsha[:12]} ≠ المانيفست {msha[:12]}")
            else:
                lines.append(f"  {OK} دروبكس: {name} ({size}) = المانيفست")
        extra = [n for n in setups if n not in want]
        if extra:
            lines.append(f"  {WARN} دروبكس: نسخ تانية في نفس المجلد — {extra}")
    return ok, "\n".join(lines)


def main():
    argv = sys.argv[1:]
    if not GH_TOKEN:
        print("GITHUB_TOKEN مطلوب", file=sys.stderr)
        return 2
    if "--all" in argv:
        keys = [k for _a, _m, _l, _f, k in cp.APPS if k in DROPBOX]
    elif "--key" in argv:
        keys = [argv[argv.index("--key") + 1]]
    else:
        print(__doc__)
        return 2
    global TAGS
    TAGS = cp.newest_tags()[0] if GH_TOKEN else {}
    dbx = Dropbox()
    cache, bad = {}, 0
    for key in keys:
        ok, text = check(key, dbx, cache)
        print(text)
        bad += 0 if ok else 1
    print()
    if bad:
        print(f"السلسلة مكسورة في {bad} برنامج.")
        return 1
    print("السلسلة سليمة: المانيفست = الريل = دروبكس.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
