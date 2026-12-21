# تقارير بوابة الفحص

كل نسخة بتتنشر لازم يكون معاها تقرير فحص من وكيل البوابة
(`agent-01MA574N5YHNSAAF43HF0NYPSA`)، ومكانه هنا — في نفس الريبو ونفس تاريخ
النسخة، عشان أي حد بعدنا يعرف النسخة دي عدّت على إيه.

## اسم الملف

```
gate-reports/<program>-<version>-<setup_sha256>.json
```

مثال: `gate-reports/active-antivirus-1.2.0-94369b83….json`

`.txt` و`.md` مقبولين بنفس الاسم. المهم إن النسخة والبصمة يكونوا في الاسم، لأن
التقرير مربوط ببصمة الملف مش برقم النسخة: لو السيتاب اتغيّر ولو بايت واحد،
التقرير مايلزمش.

## الشكل (شكل البوابة)

```json
{
  "schema": "release-gate-report/1",
  "gate_version": "1.0",
  "program": "Active Antivirus",
  "version": "1.2.0",
  "release_basis": "published",
  "published_version": "1.2.0",
  "setup_file": "ActiveAntivirusSetup-1.2.0.exe",
  "setup_sha256": "…64 hex…",
  "setup_size": 223931,
  "verdict": "pass",
  "verdict_ar": "✓ سليم",
  "blocked": false,
  "counts": {"pass": 31, "violation": 0, "unsure": 0, "na": 3, "manual": 0, "uncovered": 0},
  "notes": 0,
  "items": [{"rule": "R-01", "status": "pass", "message": "…", "evidence": "ملف:سطر"}]
}
```

- `pass` بس لما يكون صفر مخالفة **وصفر «مش متأكد»**. أي بند حالته `unsure` أو
  `fail`، أو `blocked: true`، أو تقرير مش واضح = **منع نشر**.
- تقرير لبرنامج تاني أو لنسخة تانية أو لبصمة تانية = **منع نشر**.

## إزاي بيتفرض

```sh
python3 tools/check-publish.py --pre <program-key> <version> <Setup.exe>   # قبل الرفع
python3 tools/check-publish.py                                            # بعد النشر، لكل البرامج
python3 tools/check-publish.py --scan <report.json>                       # فحص خصوصية قبل الرفع
python3 tools/test-gate.py                                                # اختبار البوابة نفسها
```

- خروج 0 = النشر مسموح · خروج 1 = ممنوع، والسبب مطبوع.
- التقرير بيروح ريلز **عامة**، فممنوع فيه مسار مطلق فيه اسم مستخدم أو `/tmp/…`؛
  السكربت بيرفض الرفع ويبلّغ البوابة.

## الفهرس

`_index.md` فيه سطر لكل تقرير مؤرشف وحكمه، والسبب المكتوب لأي نسخة حكمها ✗. التقرير سجل للحقيقة مش تصريح مرور: النسخة اللي تقريرها ✗ بتفضل مسجّلة ✗ لحد ما نسخة أحدث بتقرير سليم تنشر.

## خط الأساس

النسخ اللي اتنشرت قبل ٢١ ديسمبر ٢٠٢٦ مسجّلة في `GATE_BASELINE` جوه
`tools/check-publish.py`. دي مش استثناء دايم — أي نسخة أحدث من المسجّل لازم
يكون معاها تقرير.
