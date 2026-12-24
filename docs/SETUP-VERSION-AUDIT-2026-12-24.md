# فحص رقم النسخة جوه السيتابات — 2026-12-24

الطريقة: قراءة مورد النسخة (VS_VERSIONINFO) من **ملف السيتاب المنشور نفسه** — مش من الشجرة، ومش من الـexe اللي جوه السيتاب.
المرجع للمقارنة: `versions.json` وقت الفحص (2026-12-24، بوابة 2026.12.112).

| البرنامج | المنشور | رقم السيتاب المقروء | الحكم |
|---|---|---|---|
| contacts-cleaner | 1.0.34 | ProductVersion 1.0.31 · FileVersion 1.0.31.0 | ✗ رقم قديم |
| windows-cleaner | 0.9.51 | ProductVersion 0.9.48 · FileVersion 0.9.48.0 | ✗ رقم قديم |
| knowledge-quest | 1.0.31 | مفيش مورد نسخة | ✗ خصائص فاضية |
| orthodox-quiz | 1.8.14 | مفيش مورد نسخة | ✗ خصائص فاضية |
| orthodox-quiz-pk | 1.0.18 | مفيش مورد نسخة | ✗ خصائص فاضية |
| al-rawi | 0.2.23 | مفيش مورد نسخة | ✗ خصائص فاضية |
| iso-customizer | 1.2.14 | 1.2.14 / 1.2.14.0 | ✓ |
| driver-manager | 1.0.13 | 1.0.13 / 1.0.13.0 | ✓ |
| text-editor | 1.15.8 | 1.15.8 / 1.15.8.0 | ✓ |
| download-manager | 1.0.21 | 1.0.21 / 1.0.21 | ✓ |
| channel-updater | 1.0.10 | 1.0.10 / 1.0.10.0 | ✓ |
| usb-doctor | 1.4.18 | 1.4.18 / 1.4.18.0 | ✓ |
| youtube-tools | 2.2.13 | 2.2.13 / 2.2.13.0 | ✓ |
| virus-scanner | 1.3.2 | 1.3.2 / 1.3.2.0 | ✓ |
| media-player | 1.2.26 | 1.2.26 / 1.2.26.0 | ✓ |

ملاحظة: في media-player السيتاب بيحمل كمان `ProductVersion 26.04` و`FileVersion 26.04` — دي بتاعة غلاف NSIS نفسه، مش رقم البرنامج؛ رقم البرنامج هو 1.2.26.0.

## المطلوب في البناء الجاي
- contacts-cleaner → **1.0.35** برقم سيتاب 1.0.35.
- windows-cleaner → **0.9.52** برقم سيتاب 0.9.52.
- knowledge-quest · orthodox-quiz · orthodox-quiz-pk · al-rawi → لازم يبقى في السيتاب مورد نسخة برقم البرنامج.
- قاعدة: أي سيتاب بيطلع من البناء لازم يكون فيه مورد نسخة، وإلا البوابة تحجب.

## فحص رقم النسخة جوه الـexe المثبَّت (مكمّل، مش بديل)
اتعمل للخمسة اللي اتنشروا في دفعة 2026-12-24 (download-manager 1.0.21 · driver-manager 1.0.13 · iso-customizer 1.2.14 · orthodox-quiz 1.8.14 · orthodox-quiz-pk 1.0.18) — كلهم طابقوا الرقم المنشور في AssemblyVersion وFileVersion وProductVersion.
