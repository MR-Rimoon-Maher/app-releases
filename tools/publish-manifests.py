#!/usr/bin/env python3
"""Mirror every per-program manifest into the fixed `versions` release as an asset.

Why: the gate reads a manifest from the source tree, while the program reads it from
raw.githubusercontent.com or the contents API. Two readers, two places, so a judgement can
land on bytes the program never sees. This copies each manifest, byte for byte, onto one
fixed link inside the release that already carries versions.json:

    https://github.com/MR-Rimoon-Maher/app-releases/releases/download/versions/<asset>

Run it in the same commit that changes a manifest: the mirror must never be a version behind.
Text manifests keep their own file name (already <app>-version.txt). JSON manifests keep the
.json extension, because a JSON body under a .txt name is a trap for any parser.

Usage:  python3 tools/publish-manifests.py [--dry-run]
"""
import json, os, sys, urllib.request, urllib.error

REPO = 'MR-Rimoon-Maher/app-releases'
TAG = 'versions'
TOKEN = open('/tmp/pub/gh_token').read().strip()
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# manifest path in the repo -> asset name in the `versions` release
MANIFESTS = {
    'ISOCustomizer-version.txt':            'iso-customizer-version.txt',
    'TextEditor-version.txt':               'text-editor-version.txt',
    'al-rawi/latest.json':                  'al-rawi-latest.json',
    'channel-updater/version.txt':          'channel-updater-version.txt',
    'contacts-cleaner/version.txt':         'contacts-cleaner-version.txt',
    'contacts-cleaner/android-version.txt': 'contacts-cleaner-android-version.txt',
    'download-manager/latest.json':         'download-manager-latest.json',
    'driver-doctor-version.json':           'driver-manager-version.json',
    'iphone-companion-version.json':        'iphone-companion-version.json',
    'iphone-companion/latest.json':         'iphone-companion-latest.json',
    'knowledgequest-version.txt':           'knowledge-quest-version.txt',
    'knowledgequest-android-version.txt':   'knowledge-quest-android-version.txt',
    'orthodox-quiz-version.txt':            'orthodox-quiz-version.txt',
    'orthodox-quiz-android-version.txt':    'orthodox-quiz-android-version.txt',
    'orthodox-quiz-pk-version.txt':         'orthodox-quiz-pk-version.txt',
    'orthodox-quiz-pk-android-version.txt': 'orthodox-quiz-pk-android-version.txt',
    'pc-speed-up-version.txt':              'pc-speed-up-version.txt',
    'qanawati-android-version.txt':         'qanawati-android-version.txt',
    'usb-doctor-version.txt':               'usb-doctor-version.txt',
    'virus-scanner/latest.json':            'virus-scanner-latest.json',
    'windows-cleaner-version.txt':          'windows-cleaner-version.txt',
    'youtube-tools/latest.json':            'youtube-tools-latest.json',
    'youtube-tools-android/latest.json':    'youtube-tools-android-latest.json',
    'media-player.json':                    'media-player.json',
    'vision-assistant.json':                'vision-assistant.json',
    'vision-assistant-jieshuo.json':        'vision-assistant-jieshuo.json',
    'istimarat.json':                       'istimarat.json',
}


def api(method, url, data=None, raw=None, ctype=None):
    hdr = {'Authorization': 'token ' + TOKEN, 'User-Agent': 'instinct',
           'Accept': 'application/vnd.github+json'}
    body = None
    if data is not None:
        body = json.dumps(data).encode(); hdr['Content-Type'] = 'application/json'
    if raw is not None:
        body = raw; hdr['Content-Type'] = ctype or 'application/octet-stream'
    req = urllib.request.Request(url, data=body, headers=hdr, method=method)
    try:
        return json.loads(urllib.request.urlopen(req, timeout=600).read() or '{}')
    except urllib.error.HTTPError as e:
        print('HTTP', e.code, e.read()[:200].decode('utf-8', 'replace')); raise


def main():
    dry = '--dry-run' in sys.argv
    rel = api('GET', 'https://api.github.com/repos/%s/releases/tags/%s' % (REPO, TAG))
    have = {a['name']: a for a in rel['assets']}
    upload = rel['upload_url'].split('{')[0]
    for path, asset in sorted(MANIFESTS.items()):
        src = os.path.join(ROOT, path)
        body = open(src, 'rb').read()
        if dry:
            print('%-42s -> %-38s %6d bytes' % (path, asset, len(body))); continue
        old = have.get(asset)
        if old:
            api('DELETE', 'https://api.github.com/repos/%s/releases/assets/%d' % (REPO, old['id']))
        api('POST', upload + '?name=' + asset, raw=body, ctype='text/plain; charset=utf-8')
        print('%-42s -> %-38s %6d bytes' % (path, asset, len(body)))
    if not dry:
        print('fixed links: https://github.com/%s/releases/download/%s/<asset>' % (REPO, TAG))


if __name__ == '__main__':
    main()
