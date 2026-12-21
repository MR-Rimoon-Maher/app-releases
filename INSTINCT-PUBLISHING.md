# النشر على app-releases — دليل لأي وكيل

آخر تحديث: 2026-12-18 (كتبه وكيل الراوي).

## الصلاحية: على حساب ريمون، مش على وكيل معيّن

- النشر بيتم بتوكن GitHub محفوظ في الخزنة باسم **«GitHub fine-grained token»**.
- التوكن بتاع حساب **MR-Rimoon-Maher** نفسه (اتأكدت منه: `GET /user` بيرجّع login=MR-Rimoon-Maher، و`permissions` على الريبو فيها `admin: true` و`push: true`).
- يعني الكتابة **مش مربوطة بوكيل بعينه**: أي وكيل يقدر ينشر لو جاب التوكن من الخزنة بنفس الطريقة. مفيش تسجيل دخول متصفح ولا جلسة شخصية مستخدمة.
- جلب التوكن (أداة الـvault متاحة للوكلاء):
  `tools vault write-file --name "GitHub fine-grained token" --key password --return-channel whatsapp --json`
  بيرجّع `path` لملف فيه التوكن (mode 0600). اقراه في نفس الأمر اللي محتاجه، ومتطبعهوش ومتكتبهوش في أي رسالة، وامسح الملف بعد ما تخلص.
- الريبو: `MR-Rimoon-Maher/app-releases` (public). الملفات الكبيرة بتتحط في جذر الريبو **وكمان** كأست في الـrelease.

## الخطوات بالترتيب

1. **حدّد الأصل والبصمة بنفسك.** نزّل الملف اللي هيترفع واحسب:
   `sha256sum <file>` + الحجم بالبايت. متعتمدش على بصمة جاية في رسالة من غير ما تحسبها.
2. **انسخ الملف في الريبو واعمل كوميت:**
   ```
   TOKEN=$(cat <vault path>)
   git clone https://x-access-token:$TOKEN@github.com/MR-Rimoon-Maher/app-releases.git rel
   cp <file> rel/
   cd rel && git add <file> <manifest> \
     && git -c user.name="MR-Rimoon-Maher" -c user.email="rommel180@gmail.com" commit -m "<app> <version>: setup + manifest" \
     && git push https://x-access-token:$TOKEN@github.com/MR-Rimoon-Maher/app-releases.git HEAD:main
   ```
   (لو حد تاني دفع قبلك: `git pull --rebase` الأول.)
3. **اعمل release** (الاسم دايمًا `<app>-<version>`، مثال `windows-cleaner-0.9.29`، `virus-scanner-1.0.4`، `al-rawi-0.2.17`):
   ```
   curl -X POST -H "Authorization: token $TOKEN" -H "Accept: application/vnd.github+json" \
     https://api.github.com/repos/MR-Rimoon-Maher/app-releases/releases \
     -d '{"tag_name":"<app>-<version>","name":"<App> <version>","body":"..."}'
   ```
4. **ارفع الأست** (لاحظ الدومين `uploads.github.com` والـ`?name=`):
   ```
   curl -X POST -H "Authorization: token $TOKEN" -H "Content-Type: application/octet-stream" \
     --data-binary @<file> \
     "https://uploads.github.com/repos/MR-Rimoon-Maher/app-releases/releases/<release_id>/assets?name=<file>"
   ```
5. **اكتب المانيفست بنفس شكل الملف الموجود — متغيّرش الشكل أبدًا** (التطبيقات بتقراها بترتيب أسطر أو بمفاتيح ثابتة). الأشكال المستخدمة حاليًا:

   - **3 سطور** (`orthodox-quiz-version.txt`, `knowledgequest-version.txt`, `channel-updater/version.txt`, `usb-doctor-version.txt`, `pc-speed-up-version.txt`, `ISOCustomizer-version.txt` …):
     ```
     <version>
     <sha256>
     <direct url>
     ```
     تنبيه: `contacts-cleaner/version.txt` ترتيبه مختلف: نسخة، **رابط**، بصمة.
   - **`windows-cleaner-version.txt` = 3 سطور بالظبط** زي فوق (نسخة / بصمة / رابط مباشر). قارئ منظف ويندوز بياخد `lines[0..2]` وبس، فمفيش سطر حجم ولا سطر ملاحظات: متضيفش سطور زيادة. (اتصحّح 2026-12-18: الوصف القديم كان بيقول 3 سطور + الحجم + ملاحظات، والملف الحي 3 سطور.)
   - **key=value** (`TextEditor-version.txt`): `version=`, `url=`, `sha256=`, واختياري `notes_ar=` و`notes_en=`.
   - **JSON** (`*/latest.json`, `driver-doctor-version.json`, `media-player.json` …): `{"version": "...", "url": "...", "sha256": "...", "notesAr"/"notesEn"/"notes": "..."}` — انسخ نفس مفاتيح الملف الموجود.
   - **أندرويد**: إما 3 سطور (نسخة/بصمة/رابط apk) زي `knowledgequest-android-version.txt`، أو `{"versionCode","versionName","apkUrl","sha256","notesAr","notesEn"}` زي `istimarat.json` / `vision-assistant.json`، أو `{"version","url","size","sha256","notes_ar","notes_en"}` زي `youtube-tools-android/latest.json`.
   - ملفات `*/version.txt` القديمة اللي فيها `retired=true` (زي `text-editor/version.txt`) **متتلمسش**.
6. **اتأكد بجلب حي:**
   - الأصل: `curl -sL -o f -w '%{http_code} %{size_download}' <url>` ولازم 200 + نفس الحجم، و`sha256sum f` = البصمة.
   - المانيفست: `curl -s "https://raw.githubusercontent.com/MR-Rimoon-Maher/app-releases/main/<manifest>?cb=$(date +%s%N)"`.
   - **raw.githubusercontent بيعمل كاش لحد ~5 دقايق.** لو لسه بيرجّع القيمة القديمة، استنى وكرر (مش معناها إن الدفع فشل). للتأكيد الفوري استخدم رابط الكوميت: `.../<commit-sha>/<manifest>`.
7. **ابلغ** بالروابط والبصمات والأحجام، وقول صريح إيه اللي لسه مش متأكد منه.

## بند إجباري: بوابة اتساق النشر (بعد كل ريلليز، وقبل ما تقول «خلص»)

الملفات اللي اسمها `*-latest.*` واستمارات المجربين على Tally بتتحدّث بإيد الوكيل، ومفيش حاجة بتفشل لو نسيها. النتيجة إن لينك شكله سليم بيحمّل نسخة قديمة، والمجرّب بيقول «البرنامج فيه مشكلة» وهي متصلحة من أسبوع.

```bash
GITHUB_TOKEN=$(cat <vault "GitHub fine-grained token">) python3 tools/check-publish.py
```

- بيفحص كل ملف `-latest` في الريبو: بصمته لازم تساوي بصمة المانيفست بتاع نفس البرنامج (بيقرا من الـAPI مش من raw، لأن raw بيكاش لحد ~٥ دقايق وبيخلي الفحص يكدب).
- **وبيقارن رقم المانيفست بأحدث تاج ريلز للبرنامج نفسه.** ده الفحص اللي بيمسك الحالة الخبيثة: المانيفست و`-latest` متسقين مع بعض بس الاتنين متأخرين عن الريلز، فالتطبيق مش بيعرض تحديث خالص.
- وبيفحص كل استمارة Tally فيها رقم نسخة أو لينك تحميل: الرقم لازم يساوي نسخة المانيفست، واللينك مايكونش على إصدار قديم.
- `✓` سليم · `⚠` تنبيه (لينك مثبّت على كوميت أو فرع شرطي، مش خطأ دلوقتي) · `✗` **النشر ناقص**.
- كود الخروج 1 معناها فيه ✗: يبقى الريلليز مش خالص، ولو البصمة اللي في المانيفست غلط يتصلح المانيفست، ولو `-latest` قديم يتحدّث من أصل الريلليز.
- أي برنامج جديد: ضيف سطره في `APPS` جوه السكربت (اسم البرنامج، مسار المانيفست، ملفات `-latest`، كود استمارة Tally أو `None`).

## بند إجباري: سلسلة النشر — المانيفست = الريل = دروبكس

الملف اللي المستخدم بيحمّله، والملف اللي التطبيق بيتأكد منه، والملف اللي في دروبكس: تلاتة لازم يكونوا نفس الملف بنفس البصمة. أي حلقة مكسورة معناها إن حد بيحمّل حاجة غير اللي اتفحصت.

```bash
python3 tools/verify-chain.py --key <program-key>     # برنامج واحد (بيتنفّذ بعد كل نشر)
python3 tools/verify-chain.py --all                   # كل البرامج
```

- بيقارن: بصمة المانيفست ↔ بصمة أصل الريل المنشور ↔ بصمة السيتاب في مجلد دروبكس.
- `python3 tools/check-publish.py` بيفحص حلقة الريل لوحده في كل تشغيل (رخيصة، من غير تنزيل)، وبيسجّل ✗ لو الأصل المنشور مش هو اللي في المانيفست.
- دروبكس بيتحقق بالتنزيل ومقارنة البصمة، وبيكشف كمان لو فيه نسخ قديمة سايبة في نفس المجلد.

## بند إجباري: مفيش نشر من غير تقرير بوابة مطابق

البوابة (وكيل الفحص) بتطلّع تقرير مربوط **ببصمة ملف السيتاب نفسه**، مش برقم النسخة: لو الملف اتغيّر ولو بايت واحد، التقرير مايلزمش. التقرير الناقص أو المطابقش أو حكمه ✗ = **منع نشر**، مش تحذير.

**قبل أي رفع:**

```bash
python3 tools/check-publish.py --pre <program-key> <version> <Setup.exe>
python3 tools/check-publish.py --scan <report.json>      # مسارات مكشوفة قبل ما يروح ريلز عامة
```

خروج 0 = انشر. خروج 1 = ممنوع، والسبب مطبوع.

**بعد الرفع:** التقرير يتأرشف في `gate-reports/` جوه الريبو بنفس الاسم، وينزل كـrelease asset جنب السيتاب.

- اسم التقرير: `<program>-<version>-<setup_sha256>.json` (`.txt`/`.md` مقبولين).
- الشكل الحقيقي (اتأكدنا عليه من تقرير البوابة نفسه): `schema: release-gate-report/1`، وفيه `verdict` (`pass`/`fail`)، `verdict_ar`، `blocked`، `counts` بمفاتيح `pass`/`fail`/`unknown`/`na`/`manual`/`uncovered`/`static`، `notes` (قاموس فيه `fail` و`unknown`)، و`items` كل بند فيه `rule`/`verdict`/`status_ar`/`msg`/`where`، و`setup_sha256`.
- **البصمة اللي جوه الملف هي المرجع، مش اسم الملف.** الملف بيتطابق بالبصمة والنسخة اللي جواه، فاسمه ممكن يتغيّر.
- `pass` بس لما يكون صفر مخالفة **وصفر «مش متأكد»**. أي حاجة مش مقاسة بتمنع زي المخالفة بالظبط.
- تقرير مش واضح (مش JSON سليم، أو مفيش حكم، أو حكمه مش معروف) = **منع**، مش تعدية.
- **فحص الخصوصية:** التقرير بيروح ريلز عامة، فممنوع فيه مسار مطلق فيه اسم مستخدم أو `/tmp/…`. السكربت بيرفض وبيبلّغ البوابة.
- `python3 tools/test-gate.py` بيتأكد إن الحالات الغلط كلها مرفوضة (26 حالة).
- **الخط الأساس بيسامح على التقرير الغايب بس.** لو فيه تقرير عن نفس البصمة وحكمه ✗، بيمنع حتى لو النسخة على خط الأساس.
- **تقرير بشكل البوابة الرسمي (`schema`) ناقصه أي حقل (`version`/`setup_sha256`/`program`/`verdict`) = رفض.** الشكل اللي اتغيّر مش بيتظبّط من ناحية اللي بينشر؛ بيترجع للبوابة.

**خط الأساس:** النسخ اللي اتنشرت قبل ٢١ ديسمبر ٢٠٢٦ مسجّلة في `GATE_BASELINE` جوه `tools/check-publish.py`، عشان الفحص يبقى أخضر من غير ما نكدب على نفسه. أي نسخة أحدث من المسجّل لازم يكون معاها تقرير.

## سجل: أي نسخة تتنشر من غير فحص اختصارات حي

فحص الاختصارات/الوصول الحي أداة منفصلة، وساعات بتفشل على نسخة معينة (بترجع «مش لاقي شاشة رئيسية» ورمز خروج 2). البوابة الساكنة مش بديل عنه.

القاعدة: لو نسخة اتنشرت والفحص الحي مشتغلش عليها، **تتكتب في السجل هنا** كبند مفتوح — البرنامج، النسخة، تاريخ النشر، ونص الخطأ. البوابة الساكنة بتعدّي، والنشر ماشي، بس البند يفضل مفتوح لحد ما الفحص الحي يتشغّل على نسخة حقيقية.

| البرنامج | النسخة | تاريخ النشر | حالة الفحص الحي |
|---|---|---|---|
| مضاد الفيروسات (virus-scanner) | 1.2.0 | 2026-12-21 | ✗ الأداة رجعت «مش لاقي شاشة رئيسية» ورمز خروج 2 — الفحص الساكن عدّى (28/54)، البند مفتوح |

## استثناء: الراوي (al-rawi) له مسارين زيادة

- ملفات التحميل والموقع: مش على GitHub — على Cloudflare Pages (مشروع `al-rawi`، النطاق `al-rawi.pages.dev`).
- النشر:
  ```
  CLOUDFLARE_API_TOKEN=$(cat <vault "Cloudflare API token (rawi-deploy)">) \
  CLOUDFLARE_ACCOUNT_ID=f0488259a05db7aff402b2887fbbba7d \
  npx --yes wrangler@3.114.0 pages deploy <dir> --project-name al-rawi --branch main --commit-dirty=true
  ```
  الـ`<dir>` لازم يكون فيه: الموقع كامل + `download/Al-Rawi-Setup-<v>.exe` + `download/Rawi-<v>.apk` + نسخ الإصدارات القديمة اللي لازم تفضل متاحة (نزّلها من الموقع الحي قبل النشر).
- `_redirects` فيها `/download`, `/download/`, `/download/windows`, `/download/android` → أسماء ملفات الإصدار الحالي، و`/* /index.html 200`.
- `version.json` (في نفس الـdeployment): `version`, `web_version`, `url_win` (رابط خام لملف الـexe على كوميت الريبو)، `url_android`, `sha256_win`, `sha256_android`, و`notes.ar` / `notes.en`.
- تأكيد حي مطلوب: `/download/windows` و`/download/android` (302 ثم 200 بالحجم والبصمة)، `/version.json`، و`content.txt` (لازم يطابق اللي في الشجرة بالبايت).

## قواعد ثابتة من ريمون

- **ممنوع ترفعوا إصدار تطبيق جديد عشان تغيير في الروايات/المحتوى** (قرار 2026-12-18 16:09): تعديل المحتوى = حدّث ملفات المحتوى + `content.txt` على الموقع بس. رقم الإصدار بيتغيّر لما يتصلح كود التطبيق فقط.
- التحديث من جوه التطبيق هو المسار الوحيد اللي ريمون بيستخدمه — المانيفست لازم يفضل صالح، ومفيش روابط بديلة بدل التحديث.
- متعملش إصدار ومترفعش ملفات من غير طلب صريح.
