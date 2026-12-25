#!/usr/bin/env python3
"""Make every fixed download file in the repo be the published build, not a copy of a guess.

The repository root carries files whose name never changes (`USBDoctorSetup-latest.exe`,
`MediaPlayerSetup.exe`, ...). A form or a page links to one of them, so whatever bytes sit
there are what a tester installs. Written by hand, they drift: the link looks fine and hands
out a build from seven versions ago, the tester reports a bug that was fixed a week earlier,
and the report is read as current.

This script copies the published asset over each fixed file and checks the bytes against the
sha256 the manifest declares. The file is derived from the release; nothing here is typed.

Usage:  python3 tools/sync-latest.py [--dry-run]
Exit:   0 = every fixed file matches the published build, 1 = something could not be synced.
"""
import hashlib, os, re, subprocess, sys, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# fixed download file in the repo -> the manifest that says what is published for that program
FIXED = {
    'WindowsCleanerSetup-latest.exe':      'windows-cleaner-version.txt',
    'TextEditor-Setup-latest.exe':         'TextEditor-version.txt',
    'KnowledgeQuestSetup-latest.exe':      'knowledgequest-version.txt',
    'KnowledgeQuest-Android-latest.apk':   'knowledgequest-android-version.txt',
    'OrthodoxQuizSetup-latest.exe':        'orthodox-quiz-version.txt',
    'OrthodoxQuiz-Android-latest.apk':     'orthodox-quiz-android-version.txt',
    'OrthodoxQuizPKSetup-latest.exe':      'orthodox-quiz-pk-version.txt',
    'OrthodoxQuizPK-Android-latest.apk':   'orthodox-quiz-pk-android-version.txt',
    'Qanawati-Android-latest.apk':         'qanawati-android-version.txt',
    'ISOCustomizerSetup-latest.exe':       'ISOCustomizer-version.txt',
    'ISOCustomizerSetup.exe':              'ISOCustomizer-version.txt',
    'USBDoctorSetup-latest.exe':           'usb-doctor-version.txt',
    'ContactsCleanerSetup-latest.exe':     'contacts-cleaner/version.txt',
    'VisionAssistant-latest.apk':          'vision-assistant.json',
    'VisionAssistant-JieShuo-latest.ppk':  'vision-assistant-jieshuo.json',
    'YouTubeTools-Android-latest.apk':     'youtube-tools-android/latest.json',
    'YouTubeToolsSetup-latest.exe':        'youtube-tools/latest.json',
    'DownloadManagerSetup.exe':            'download-manager/latest.json',
    'ActiveAntivirusSetup-latest.exe':     'virus-scanner/latest.json',
    'MediaPlayerSetup.exe':                'media-player.json',
    'ChannelUpdaterSetup-latest.exe':      'channel-updater/version.txt',
    'DriverManagerSetup.exe':              'driver-doctor-version.json',
    'PCSpeedUpSetup-latest.exe':           'pc-speed-up-version.txt',
}

URL_RE = re.compile(r'https://github\.com/[^\s"\'\\]+')
SHA_RE = re.compile(r'\b[0-9a-f]{64}\b')


def sha_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def published(manifest):
    text = open(os.path.join(ROOT, manifest), encoding='utf-8', errors='replace').read()
    urls = URL_RE.findall(text)
    shas = SHA_RE.findall(text)
    if not urls or not shas:
        return None, None
    return urls[0], shas[0]


def main():
    dry = '--dry-run' in sys.argv
    bad = 0
    changed = []
    for fixed, manifest in sorted(FIXED.items()):
        path = os.path.join(ROOT, fixed)
        url, want = published(manifest)
        if url is None:
            print('NO MANIFEST DATA  %s (%s)' % (fixed, manifest))
            bad += 1
            continue
        have = sha_file(path) if os.path.exists(path) else None
        if have == want:
            continue
        print('%s  %s\n   was %s\n   new %s\n   %s' % ('STALE' if have else 'MISSING', fixed,
                                                      (have or '-')[:12], want[:12], url))
        if dry:
            changed.append(fixed)
            continue
        data = urllib.request.urlopen(url, timeout=600).read()
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            print('   REFUSED: downloaded sha %s != manifest %s' % (got[:12], want[:12]))
            bad += 1
            continue
        with open(path, 'wb') as f:
            f.write(data)
        print('   wrote %d bytes, sha %s' % (len(data), got[:12]))
        changed.append(fixed)
    print('%d fixed files checked, %d %s' % (len(FIXED), len(changed), 'to change' if dry else 'changed'))
    return 0 if bad == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
