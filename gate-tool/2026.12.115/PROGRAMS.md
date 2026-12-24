# أسماء البرامج في البوابة — الـslug اللاتيني

اسم تقرير البوابة بيتكتب بالـslug اللاتيني: `<slug>-<version>-<sha256>.json`.
الأسماء العربية بتتحول لترميز نسبة في روابط جيتهاب وبتتكسر، فاللاتيني هو اللي بيمشي على القنوات.
أداة التحقق بتقبل كمان الاسم العربي القديم والاسم المرمّز، عشان التقارير اللي اتطبعت قبل كده.

| الـslug (اسم التقرير والرابط) | أسماء مقبولة في `--program` |
|---|---|
| `al-rawi` | `al-rawi`، `الراوي` |
| `channel-updater` | `channel-updater`، `Channel Updater` |
| `contacts-cleaner` | `contacts-cleaner`، `منظف جهات الاتصال` |
| `download-manager` | `download-manager`، `مدير التحميل` |
| `driver-manager` | `driver-manager`، `مدير التعريفات` |
| `iso-customizer` | `iso-customizer`، `مخصص الأيزو`، `مخصّص أيزو ويندوز` |
| `knowledge-quest` | `knowledge-quest`، `كنوز المعرفة` |
| `media-player` | `media-player`، `مشغل الوسائط` |
| `orthodox-quiz` | `orthodox-quiz`، `الكويز الأرثوذكسي`، `المسابقة الأرثوذكسية` |
| `orthodox-quiz-pk` | `orthodox-quiz-pk`، `المسابقة الأرثوذكسية — باكستان`، `الكويز الباكستاني` |
| `pc-speed-up` | `pc-speed-up`، `PC Speed Up` |
| `text-editor` | `text-editor`، `محرر النصوص` |
| `usb-doctor` | `usb-doctor`، `دكتور الفلاشة` |
| `virus-scanner` | `active-antivirus`، `virus-scanner`، `مضاد الفيروسات` |
| `windows-cleaner` | `windows-cleaner`، `منظف ويندوز` |

الملف الآلي: `program-slugs.json`. المصدر في الكود: `PROGRAM_SLUGS` في `gate.py`.
لو برنامج جديد دخل، بيتضاف في الاتنين — الاسم العربي واللاتيني.
