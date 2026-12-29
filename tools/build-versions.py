#!/usr/bin/env python3
"""Regenerate versions.json from the per-app manifests, then fill sizes from GitHub releases.

Run from the repo root:  python3 tools/build-versions.py
It reads catalog.json (id -> manifest path), parses each manifest, resolves the asset size
from the releases API, and writes versions.json. It never invents a version or a hash: if a
manifest cannot be parsed, that app keeps its previous entry and a warning is printed.
"""
import json, os, re, subprocess, sys, datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN_FILE = os.environ.get('GH_TOKEN_FILE', '/tmp/pub/gh_token')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')

def api(path):
    token = open(TOKEN_FILE).read().strip()
    out = subprocess.run(['curl', '-s', '-H', f'Authorization: token {token}',
                          f'https://api.github.com{path}'], capture_output=True, text=True).stdout
    return json.loads(out)

def parse_manifest(path):
    raw = open(path, encoding='utf-8-sig').read()
    if path.endswith('.json'):
        d = json.loads(raw)
        # JSON manifests come in three shapes: version/url, versionName/apkUrl (Android), versionName/ppkUrl (add-ons).
        ver = d.get('version') or d.get('versionName')
        url = d.get('url') or d.get('url_win') or d.get('apkUrl') or d.get('ppkUrl')
        return (ver, d.get('sha256') or d.get('sha'),
                url, d.get('size'))
    lines = [l.strip() for l in raw.split('\n') if l.strip() and not l.startswith('#')]
    kv = {}
    for l in lines:
        m = re.match(r'^([A-Za-z0-9_]+)\s*=\s*(.+)$', l)
        if m: kv[m.group(1)] = m.group(2).strip()
    if 'version' in kv and ('url' in kv or 'sha256' in kv):
        return kv.get('version'), kv.get('sha256') or kv.get('sha'), kv.get('url'), None
    sha = next((l for l in lines if SHA_RE.match(l)), None)
    url = next((l for l in lines if l.startswith('http')), None)
    ver = next((l for l in lines if re.match(r'^\d+\.\d+', l)), None)
    return ver, sha, url, None


def _vt(v):
    """نسخة قابلة للمقارنة: '1.2.24' -> (1,2,24)."""
    parts = []
    for chunk in str(v or '').split('.'):
        num = ''.join(ch for ch in chunk if ch.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts)


def guard_no_downgrade(old, out, allow_downgrade=False, why=''):
    """حاجز: مفيش رقم ينزل لورا ولا تاريخ يرجع لورا — إلا بسويتش صريح.

    الملف ده بيتقرا من كل برامج ريمون، فنسخة قديمة فيه معناها إن كل البرامج
    بتقول «مفيش جديد» وفيه جديد. الحاجز بيمنع ده قبل الكتابة، مش بعد الرفع.
    """
    bad = []
    old_by_id = {a['id']: a for a in old.get('apps', [])}
    for rec in out.get('apps', []):
        prev = old_by_id.get(rec['id'])
        if not prev:
            continue
        pv, nv = prev.get('version'), rec.get('version')
        if not pv or not nv:
            continue
        if _vt(nv) < _vt(pv):
            bad.append(f"{rec['id']} كان {pv} وبقى {nv} — مرفوض")
        elif _vt(nv) == _vt(pv) and prev.get('sha256') and rec.get('sha256') != prev.get('sha256'):
            bad.append(f"{rec['id']} {nv}: نفس الرقم ببصمة مختلفة ({prev.get('sha256')[:12]} -> {rec.get('sha256')[:12]}) — مرفوض")
    old_up, new_up = str(old.get('updated') or ''), str(out.get('updated') or '')
    if old_up and new_up and new_up < old_up:
        bad.append(f"updated رجع لورا: {old_up} -> {new_up} — مرفوض")
    if bad:
        print('الحاجز وقف الملف:')
        for b in bad:
            print('  ✗', b)
        if allow_downgrade:
            print(f'  --allow-downgrade مقبول: {why or "(من غير سبب مكتوب)"}')
            return True
        print('  الملف مااتكتبش. لو التنزيل متعمّد: --allow-downgrade "السبب".')
        return False
    return True


def main():
    catalog = json.load(open(os.path.join(ROOT, 'catalog.json'), encoding='utf-8'))
    vpath = os.path.join(ROOT, 'versions.json')
    old = json.load(open(vpath, encoding='utf-8'))
    old_by_id = {a['id']: a for a in old['apps']}

    sizes = {}
    page = 1
    while True:
        batch = api(f'/repos/MR-Rimoon-Maher/app-releases/releases?per_page=100&page={page}')
        if not batch: break
        for rel in batch:
            for a in rel.get('assets', []):
                sizes[a['browser_download_url']] = a['size']
        page += 1

    apps, problems = [], []
    for entry in catalog['apps']:
        aid, manifest = entry['id'], entry.get('manifest')
        prev = old_by_id.get(aid, {})
        if not manifest or not os.path.exists(os.path.join(ROOT, manifest)):
            apps.append(prev); problems.append(f'{aid}: manifest missing ({manifest})'); continue
        try:
            ver, sha, url, declared_size = parse_manifest(os.path.join(ROOT, manifest))
        except Exception as e:
            apps.append(prev); problems.append(f'{aid}: unreadable manifest ({e})'); continue
        if not ver or not sha or not url:
            apps.append(prev); problems.append(f'{aid}: incomplete manifest'); continue
        size = sizes.get(url) or declared_size or (prev.get('size') if prev.get('version') == ver else None)
        if size is None:
            problems.append(f'{aid}: size not found for {url}')
        rec = {'id': aid, 'version': ver, 'sha256': sha, 'url': url}
        if manifest != aid:
            rec['manifest'] = manifest
        if size: rec['size'] = size
        apps.append(rec)

    out = {'schema': old.get('schema', 1),
           'updated': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
           'apps': apps}
    if old.get('published_broken'): out['published_broken'] = old['published_broken']
    allow = '--allow-downgrade' in sys.argv
    why = ''
    if allow:
        i = sys.argv.index('--allow-downgrade')
        why = sys.argv[i + 1] if len(sys.argv) > i + 1 else ''
    if not guard_no_downgrade(old, out, allow, why):
        sys.exit(1)
    json.dump(out, open(vpath, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    open(vpath, 'a').write('\n')
    for p in problems: print('WARN', p)
    print('wrote', vpath, len(apps), 'apps')

if __name__ == '__main__':
    main()
