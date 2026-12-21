#!/usr/bin/env python3
"""جردة استمارات المجرّبين: كل استمارة بتشاور على أي نسخة، وهل هي المنشورة.

الاستخدام: python3 tools/form-audit.py [--json]
الخروج: 0 لو كلهم مطابقين · 1 لو فيه استمارة متأخرة.
"""
import importlib.util
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cp", os.path.join(HERE, "check-publish.py"))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

# relkey -> كود الاستمارة
FORMS = {
    "youtube-tools": "M1bL4A", "vision-assistant": "vXyd0l",
    "vision-assistant-jieshuo": "0VMbBP", "usb-doctor": "0Vxvbj",
    "contacts-cleaner": "Vp0Vey", "iphone-companion": "5Xx5ob",
    "al-rawi": "X5DEjg", "pc-speed-up": "X5GM04", "virus-scanner": "VpZkJl",
    "channel-updater": "RWz7DP", "text-editor": "OQAW4p",
    "knowledgequest": "X5W2MP", "download-manager": "2j4DEj",
    "media-player": "8Nd67z", "orthodox-quiz": "rDPWQL",
    "windows-cleaner": "1WV5zL", "isocustomizer": "7XWoAR",
}
APPNAME = {k: a for a, _m, _l, _f, k in cp.APPS}


def versions():
    out = {}
    for app, manifest, _l, _f, key in cp.APPS:
        try:
            out[key] = cp.manifest_facts(open(manifest, "rb").read())[1]
        except Exception:  # noqa: BLE001
            out[key] = None
    return out


def audit():
    ver = versions()
    known = set(ver)
    rows = []
    for key, code in FORMS.items():
        try:
            req = urllib.request.Request("https://tally.so/r/" + code,
                                         headers={"User-Agent": "Mozilla/5.0", "Cache-Control": "no-cache"})
            html = urllib.request.urlopen(req, timeout=45).read().decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            rows.append({"form": code, "app": APPNAME.get(key, key), "manifest": ver.get(key),
                         "serves": "", "status": "ERR", "detail": str(exc)})
            continue
        urls = sorted(set(
            re.findall(r"releases/download/[a-z0-9-]+?-\d+(?:\.\d+)*/[^\"\\\s<>]+", html)
            + re.findall(r"raw\.githubusercontent\.com/MR-Rimoon-Maher/app-releases/[^\"\\\s<>]+", html)))
        serves, bad = [], []
        for u in urls:
            m = re.search(r"releases/download/([a-z0-9-]+?)-(\d+(?:\.\d+)*)/", u)
            if m:
                slug, v = m.group(1), m.group(2)
                want = ver.get(slug) if (slug in known and slug != key) else ver.get(key)
                serves.append(f"{slug}-{v}")
                if want and v != want:
                    bad.append(f"{slug}-{v} ≠ {want}")
            else:
                fname = u.split("/")[-1]
                serves.append(fname)
                # ملف إضافة برنامج تاني: يتقارن بنسخة برنامجه
                owner = key
                if "jieshuo" in fname.lower():
                    owner = "vision-assistant-jieshuo"
                mm = re.search(r"(\d+\.\d+(?:\.\d+)?)", fname)
                if mm and ver.get(owner) and mm.group(1) != ver[owner]:
                    bad.append(f"{fname} ≠ {ver[owner]}")
        rows.append({"form": code, "app": APPNAME.get(key, key), "manifest": ver.get(key),
                     "serves": ", ".join(serves) or "-", "status": "OK" if not bad else "STALE",
                     "detail": ", ".join(bad)})
    return rows


def main():
    rows = audit()
    if "--json" in sys.argv:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        print(f'{"form":8} {"app":24} {"منشور":10} الحالة')
        for r in rows:
            mark = {"OK": "✓", "STALE": "✗", "ERR": "?"}[r["status"]]
            print(f'{mark} {r["form"]:7} {r["app"][:24]:24} {str(r["manifest"]):10} {r["serves"][:60]}')
            if r["detail"]:
                print(f'{"":42} → {r["detail"]}')
    bad = [r for r in rows if r["status"] != "OK"]
    print(f'\n{len(rows)} استمارة، متأخرة: {len(bad)}' + ("" if not bad else " — " + ", ".join(r["form"] for r in bad)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
