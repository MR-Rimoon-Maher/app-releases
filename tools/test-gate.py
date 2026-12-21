#!/usr/bin/env python3
"""اختبار بوابة التقرير — بيتأكد إن النشر بيترفض فعلاً في الحالات الغلط.

الاستخدام:  python3 tools/test-gate.py
الخروج: 0 لو كل الحالات زي المتوقع · 1 لو فيه حالة فشلت.
"""
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cp", os.path.join(HERE, "check-publish.py"))
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

APP, KEY = "Driver Manager", "driver-manager"
VER = "1.0.11"
SHA = "a" * 64
OTHER = "b" * 64


def simple(**over):
    data = {"program": APP, "program_key": KEY, "version": VER, "setup_sha256": SHA,
            "verdict": "pass", "violations": []}
    data.update(over)
    return json.dumps(data, ensure_ascii=False)


def gate_schema(**over):
    """شكل البوابة الحقيقي: release-gate-report/1."""
    data = {
        "schema": "release-gate-report/1", "gate_version": "1.0",
        "program": "Driver Manager", "version": VER, "release_basis": "candidate",
        "published_version": "1.0.10", "setup_file": "DriverManagerSetup-1.0.11.exe",
        "setup_sha256": SHA, "setup_size": 223931,
        "verdict": "pass", "verdict_ar": "✓ سليم", "blocked": False,
        "counts": {"pass": 31, "fail": 0, "unknown": 0, "na": 3, "manual": 0, "uncovered": 0},
        "notes": {"fail": 0, "unknown": 0},
        "items": [{"rule": "R-01", "verdict": "pass", "msg": "ok", "where": "app.xaml.cs:12"}],
    }
    data.update(over)
    return json.dumps(data, ensure_ascii=False)


CASES = []


def case(name, expect_ok, files, version=VER, sha=SHA, app=APP, key=KEY):
    CASES.append((name, expect_ok, files, version, sha, app, key))


def fn(k, v, s, ext="json"):
    return f"{k}-{v}-{s}.{ext}"


case("مفيش تقرير خالص", False, {})
case("تقرير مطابق", True, {fn(KEY, VER, SHA): simple()})
case("تقرير البوابة بشكلها الحقيقي", True, {fn(KEY, VER, SHA): gate_schema()})
case("تقرير البوابة: فيه «مش متأكد»", False,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 29, "fail": 0, "unknown": 2})})
case("تقرير البوابة: بند حالته مش متأكد", False,
     {fn(KEY, VER, SHA): gate_schema(items=[{"rule": "R-14", "verdict": "unknown"}])})
case("تقرير البوابة: بند unsure وcounts كلها أصفار", False,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 30, "fail": 0, "unknown": 0},
                                     items=[{"rule": "R-14", "verdict": "unknown",
                                             "msg": "محتاج تشغيل على ويندوز"}])})
case("تقرير البوابة: بند R-17 حالته مش متأكد", False,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 30, "fail": 0, "unknown": 0},
                                     items=[{"rule": "R-17", "status_ar": "مش متأكد"}])})
case("تقرير البوابة: notes فيها unknown وcounts أصفار", False,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 30, "fail": 0, "unknown": 0},
                                     notes={"fail": 0, "unknown": 1})})
case("اسم الملف مالوش بصمة، والبصمة جوه الملف هي المرجع", True,
     {f"{KEY}-{VER}-report-973d4a81.json": gate_schema()})
case("تقرير البوابة: ناقص setup_sha256", False,
     {fn(KEY, VER, SHA): gate_schema(setup_sha256=None)})
case("تقرير البوابة: ناقص program", False,
     {fn(KEY, VER, SHA): gate_schema(program=None)})
case("تقرير البوابة: ناقص version", False,
     {fn(KEY, VER, SHA): gate_schema(version=None)})
case("تقرير البوابة: blocked", False, {fn(KEY, VER, SHA): gate_schema(blocked=True, verdict="fail", verdict_ar="✗ متوقف")})
case("تقرير البوابة: حكمه ✗", False, {fn(KEY, VER, SHA): gate_schema(verdict="fail")})
case("تقرير البوابة: مسار /tmp جواه", False,
     {fn(KEY, VER, SHA): gate_schema(items=[{"rule": "R-01", "status": "pass",
                                             "where": "/tmp/build/setup.exe:1"}])})
case("تقرير البوابة: مسار /home باسم مستخدم", False,
     {fn(KEY, VER, SHA): gate_schema(setup_file="/home/rimoon/build/x.exe")})
case("تقرير لبصمة تانية", False, {fn(KEY, VER, OTHER): simple(setup_sha256=OTHER)})
case("تقرير مطابق لكن البصمة اللي بننشرها مختلفة", False, {fn(KEY, VER, SHA): simple()}, sha=OTHER)
case("تقرير لنسخة تانية", False, {fn(KEY, "1.0.12", SHA): simple(version="1.0.12")})
case("تقرير لبرنامج تاني", False, {fn(KEY, VER, SHA): simple(program="Qanawati",
                                                            program_key="qanawati-android")})
case("اسم الملف باسم البوابة (active-antivirus) والبرنامج Active Antivirus", True,
     {fn("active-antivirus", "1.2.1", SHA): gate_schema(program="Active Antivirus", version="1.2.1")},
     version="1.2.1", app="Virus Scanner", key="virus-scanner")
case("تقرير مش متأكد", False, {fn(KEY, VER, SHA): simple(verdict="unknown")})
case("تقرير JSON بايظ", False, {fn(KEY, VER, SHA): '{"version": "1.0.11" '})
case("تقرير نصي فيه ✓", True,
     {fn(KEY, VER, SHA, "txt"): f"فحص النسخة {VER}\nsha256: {SHA}\nالنتيجة ✓ 0 مخالفات\n"})
case("تقرير نصي فيه ✗", False, {fn(KEY, VER, SHA, "txt"): f"النسخة {VER}\nsha256: {SHA}\n✗ بند\n"})
case("نسخة على خط الأساس من غير تقرير", True, {}, version=cp.GATE_BASELINE[KEY])

fails = 0
for name, expect_ok, files, version, sha, app, key in CASES:
    with tempfile.TemporaryDirectory() as d:
        for fname, body in files.items():
            with open(os.path.join(d, fname), "w", encoding="utf-8") as fh:
                fh.write(body)
        ok, msg = cp.gate_check(app, key, version, sha, d, local=True)
    good = ok == expect_ok
    fails += 0 if good else 1
    print(f"{cp.OK if good else cp.BAD} {name}: {'مسموح' if ok else 'مرفوض'} — {msg}")

print()
if fails:
    print(f"الاختبار فشل: {fails} حالة مش زي المتوقع من {len(CASES)}.")
    sys.exit(1)
print(f"كل الحالات زي المتوقع ({len(CASES)} حالة).")
