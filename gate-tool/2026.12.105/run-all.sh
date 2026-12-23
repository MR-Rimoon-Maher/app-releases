#!/bin/sh
# كل فحص لازم يقول على أي نسخة منشورة هو. الشجرة اللي مش هي المنشورة مش بتتفحص هنا.
g() { python3 gate.py --program "$1" --version "$2" --src "$3" --published-version "$4" \
        ${5:+--keys-report "$5"} --quiet --out "out/$1-$2.txt" --json-out "out/$1-$2.json"; echo "  exit=$?"; }
echo "== windows-cleaner 0.9.47"; g windows-cleaner 0.9.47 /tmp/wc47/WindowsCleaner-0.9.47 0.9.47
echo "== media-player 1.2.20";    g media-player 1.2.20 /tmp/mp120/media-player-src-1.2.20 1.2.20
echo "== active-antivirus 1.2.0"; g active-antivirus 1.2.0 /tmp/av120 1.2.0
echo "== contacts-cleaner 1.0.15"; g contacts-cleaner 1.0.15 /tmp/x-contacts-cleaner-src-1.0.15 1.0.15
echo "== knowledge-quest 1.0.19"; g knowledge-quest 1.0.19 /tmp/x-knowledgequest-1.0.19-src 1.0.19
echo "== text-editor 1.14.5";     g text-editor 1.14.5 /tmp/te145/TextEditor-1.14.5 1.14.5
echo "== usb-doctor 1.4.10";      g usb-doctor 1.4.10 /tmp/ud110/USBDoctor_v1.4.10_source 1.4.10
echo "-- أشجار قديمة عن المنشور، مش بتتفحص:"
echo "   windows-cleaner 0.9.43 (المنشور 0.9.47) | driver-manager 1.0.8 (1.0.9) | orthodox-quiz 1.8.7 (1.8.10)"
echo "   virus-scanner 1.0.6 (1.2.0) | knowledgequest 1.0.19 (1.0.24) | usb-doctor 1.4.10 (1.4.14)"
