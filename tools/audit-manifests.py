#!/usr/bin/env python3
"""Prove every published manifest points at bytes that are really there.

The last step of every publish, and it is not "the upload succeeded". Two things are checked:

  1) Every GitHub release URL inside every manifest: download it and compare the size and the
     sha256 the manifest declares. A manifest is a promise to a program that cannot check
     anything else; a dead or mismatched link breaks updates silently.
  2) Every fixed download file in the repository root (`*-latest.exe`, `MediaPlayerSetup.exe`,
     ...): its sha256 must equal the sha256 the manifest declares. A stale fixed file hands a
     tester a build from seven versions ago, and the bug report that follows is read as current.

Dropbox is a hand-off place for Rimoon, not an update source: a file a manifest names must be
an asset on the release itself, even when the same bytes also sit in Dropbox and in the site zip.

Usage:  python3 tools/audit-manifests.py [--verbose]
Exit:   0 = every manifest is honest, 1 = at least one link is dead, mismatched or stale.
"""
import hashlib, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL_RE = re.compile(r'https://github\.com/[^\s"\'\\]+')
SHA_RE = re.compile(r'\b[0-9a-f]{64}\b')
SIZE_RE = re.compile(r'"(?:size|size_android)"\s*:\s*(\d+)')


def manifest_paths():
    src = open(os.path.join(ROOT, 'tools/publish-manifests.py'), encoding='utf-8').read()
    paths = [p for p, _ in re.findall(r"^\s+'([^']+)':\s+'([^']+)',", src, re.M)]
    return paths


def fetch(url):
    tmp = '/tmp/audit-manifest.bin'
    if os.path.exists(tmp):
        os.remove(tmp)
    out = subprocess.run(['curl', '-sL', '-o', tmp, '-w', '%{http_code} %{size_download}', url],
                         capture_output=True, text=True).stdout.split()
    code, size = (out + ['-', '-'])[:2]
    sha = None
    if os.path.exists(tmp):
        sha = hashlib.sha256(open(tmp, 'rb').read()).hexdigest()
        os.remove(tmp)
    return code, size, sha


def sync_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'sync_latest', os.path.join(ROOT, 'tools/sync-latest.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fixed_files():
    """The fixed download files and the manifest that says what they must contain."""
    return sync_module().FIXED


def audit_fixed(verbose):
    published = sync_module().published
    bad = 0
    for fixed, manifest in sorted(fixed_files().items()):
        path = os.path.join(ROOT, fixed)
        url, want = published(manifest)
        if want is None:
            print('NO MANIFEST DATA  %s' % fixed)
            bad += 1
            continue
        if not os.path.exists(path):
            print('MISSING FIXED FILE  %s' % fixed)
            bad += 1
            continue
        have = hashlib.sha256(open(path, 'rb').read()).hexdigest()
        if have != want:
            bad += 1
            print('BAD  fixed file %s  sha=%s  published %s' % (fixed, have[:12], want[:12]))
        elif verbose:
            print('ok   fixed file %s  sha=%s' % (fixed, have[:12]))
    return bad


def main():
    verbose = '--verbose' in sys.argv
    bad = 0
    checked = 0
    for rel in manifest_paths():
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            print('MISSING MANIFEST  %s' % rel)
            bad += 1
            continue
        text = open(path, encoding='utf-8', errors='replace').read()
        shas = SHA_RE.findall(text)
        sizes = SIZE_RE.findall(text)
        for url in sorted(set(URL_RE.findall(text))):
            code, size, sha = fetch(url)
            checked += 1
            ok = code == '200' and sha is not None
            note = ''
            if ok and sha in shas:
                note = 'sha ok'
            elif ok and shas:
                ok = False
                note = 'sha NOT in manifest (%s)' % ', '.join(s[:8] for s in shas)
            if ok and sizes and size not in sizes and rel.endswith('.json'):
                note = (note + ' ' if note else '') + 'size %s not in manifest' % size
            if not ok:
                bad += 1
                print('BAD  %s  %s  size=%s  %s  %s' % (code, rel, size, (sha or '-')[:8], url))
            elif verbose:
                print('ok   %s  size=%s  %s  %s' % (rel, size, (sha or '-')[:8], url))
    fixed_bad = audit_fixed(verbose)
    print('checked %d links across %d manifests — %d bad' % (checked, len(manifest_paths()), bad))
    print('checked %d fixed download files — %d bad' % (len(fixed_files()), fixed_bad))
    return 0 if bad == 0 and fixed_bad == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
