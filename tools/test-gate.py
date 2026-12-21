#!/usr/bin/env python3
"""اختبار بوابة التقرير — بيتأكد إن النشر بيترفض فعلاً في الحالات الغلط.

القاعدة: الحقول الزيادة بتتعدّى، والشكل الغلط بيترفض، والحكم ✗/مش متأكد بيمنع.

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


def gate_schema(**over):
    """شكل البوابة الحقيقي: release-gate-report/1."""
    data = {
        "schema": cp.GATE_SCHEMA, "gate_version": "2026.12.99",
        "program": "driver-manager", "version": VER, "release_basis": "candidate",
        "published_version": "1.0.10", "tree_name": "driver-manager-1.0.11",
        "setup_file": "DriverManagerSetup-1.0.11.exe",
        "setup_sha256": SHA, "setup_size": 223931,
        "judged_at": "2026-12-21T15:00:00+02:00",
        "verdict": "pass", "verdict_ar": "✓ سليم", "blocked": False,
        "counts": {"pass": 31, "fail": 0, "unknown": 0, "na": 3, "manual": 0,
                   "uncovered": 0, "static": 0},
        "notes": {"fail": 0, "unknown": 0},
        "tree_provenance": {"method": "rebuild", "matched": True, "detail": "إعادة بناء طلعت نفس البصمة"},
        "windows_run_verified": False,
        "items": [{"rule": "R-01", "verdict": "pass", "status_ar": "سليم",
                   "msg": "ok", "where": "app.xaml.cs:12"}],
    }
    data.update(over)
    return json.dumps(data, ensure_ascii=False)


CASES = []


def case(name, expect_ok, files, version=VER, sha=SHA, app=APP, key=KEY, enforce_floor=False):
    CASES.append((name, expect_ok, files, version, sha, app, key, enforce_floor))


def fn(k, v, s, ext="json"):
    return f"{k}-{v}-{s}.{ext}"


case("مفيش تقرير خالص", False, {})
case("تقرير مطابق", True, {fn(KEY, VER, SHA): gate_schema()})
case("حقل زيادة (tree_provenance=rebuild) — بيتعدّى", True,
     {fn(KEY, VER, SHA): gate_schema(tree_provenance={"method": "rebuild", "matched": True})})
case("حقل زيادة (tree_provenance=build_txt) — بيتعدّى", True,
     {fn(KEY, VER, SHA): gate_schema(tree_provenance={"method": "build_txt", "matched": True,
                                                      "detail": "بصمة BUILD.txt مطابقة"})})
case("حقل زيادة (tree_provenance=none) — بيتعدّى لو الحكم ✓", True,
     {fn(KEY, VER, SHA): gate_schema(tree_provenance={"method": "none", "matched": False})})
case("حقل زيادة غريب تماماً — بيتعدّى", True,
     {fn(KEY, VER, SHA): gate_schema(future_field={"whatever": [1, 2, 3]})})
case("schema غلط (نسخة ٢) — يترفض", False, {fn(KEY, VER, SHA): gate_schema(schema="release-gate-report/2")})
case("schema فاضي — يترفض", False, {fn(KEY, VER, SHA): gate_schema(schema="")})
case("تقرير JSON من غير schema — يترفض", False,
     {fn(KEY, VER, SHA): json.dumps({"program": KEY, "version": VER,
                                     "setup_sha256": SHA, "verdict": "pass"})})
case("تقرير البوابة: فيه «مش متأكد» في العدادات — بيتعدّى ويتطبع", True,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 29, "fail": 0, "unknown": 2})})
case("تقرير البوابة: بند حالته مش متأكد — بيتعدّى ويتطبع", True,
     {fn(KEY, VER, SHA): gate_schema(items=[{"rule": "R-14", "verdict": "unknown"}])})
case("تقرير البوابة: بند unsure وcounts كلها أصفار — بيتعدّى", True,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 30, "fail": 0, "unknown": 0},
                                     items=[{"rule": "R-14", "verdict": "unknown",
                                             "msg": "محتاج تشغيل على ويندوز"}])})
case("تقرير البوابة: بند R-17 حالته مش متأكد — بيتعدّى", True,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 30, "fail": 0, "unknown": 0},
                                     items=[{"rule": "R-17", "status_ar": "مش متأكد"}])})
case("تقرير البوابة: notes فيها unknown وcounts أصفار — بيتعدّى", True,
     {fn(KEY, VER, SHA): gate_schema(counts={"pass": 30, "fail": 0, "unknown": 0},
                                     notes={"fail": 0, "unknown": 1})})
case("تقرير البوابة: blocked", False,
     {fn(KEY, VER, SHA): gate_schema(blocked=True, verdict="fail", verdict_ar="✗ متوقف")})
case("تقرير البوابة: حكمه ✗", False, {fn(KEY, VER, SHA): gate_schema(verdict="fail")})
case("تقرير البوابة: مسار /tmp جواه", False,
     {fn(KEY, VER, SHA): gate_schema(items=[{"rule": "R-01", "verdict": "pass",
                                             "where": "/tmp/build/setup.exe:1"}])})
case("تقرير البوابة: مسار /home باسم مستخدم", False,
     {fn(KEY, VER, SHA): gate_schema(setup_file="/home/rimoon/build/x.exe")})
case("تقرير البوابة: من بوابة أقدم من الحد الأدنى — بيترفض وقت النشر بس", False,
     {fn(KEY, VER, SHA): gate_schema(gate_version="2026.1.1")}, enforce_floor=True)
case("تقرير البوابة: من غير gate_version", False, {fn(KEY, VER, SHA): gate_schema(gate_version=None)})
case("تقرير البوابة: من غير counts", False, {fn(KEY, VER, SHA): gate_schema(counts=None)})
case("تقرير البوابة: من غير items", False, {fn(KEY, VER, SHA): gate_schema(items=[])})
case("تقرير البوابة: من غير judged_at", False, {fn(KEY, VER, SHA): gate_schema(judged_at=None)})
case("ورقة فيها pass وبس — مش تقرير", False,
     {fn(KEY, VER, SHA): json.dumps({"schema": cp.GATE_SCHEMA, "program": KEY, "version": VER,
                                     "setup_sha256": SHA, "verdict": "pass", "blocked": False})})
case("تقرير البوابة: ناقص setup_sha256", False, {fn(KEY, VER, SHA): gate_schema(setup_sha256=None)})
case("تقرير البوابة: ناقص program", False, {fn(KEY, VER, SHA): gate_schema(program=None)})
case("تقرير البوابة: ناقص version", False, {fn(KEY, VER, SHA): gate_schema(version=None)})
case("تقرير لبصمة تانية", False, {fn(KEY, VER, OTHER): gate_schema(setup_sha256=OTHER)})
case("تقرير مطابق لكن البصمة اللي بننشرها مختلفة", False, {fn(KEY, VER, SHA): gate_schema()}, sha=OTHER)
case("تقرير لنسخة تانية", False, {fn(KEY, "1.0.12", SHA): gate_schema(version="1.0.12")})
case("تقرير لبرنامج تاني", False,
     {fn(KEY, VER, SHA): gate_schema(program="qanawati-android")})
case("اسم الملف باسم البوابة (active-antivirus) والبرنامج Active Antivirus", True,
     {fn("active-antivirus", "1.2.1", SHA): gate_schema(program="Active Antivirus", version="1.2.1")},
     version="1.2.1", app="Virus Scanner", key="virus-scanner")
case("اسم الملف مالوش بصمة، والبصمة جوه الملف هي المرجع", True,
     {f"{KEY}-{VER}-report-973d4a81.json": gate_schema()})
case("تقرير JSON بايظ", False, {fn(KEY, VER, SHA): '{"version": "1.0.11" '})
case("تقرير نصي من غير schema — يترفض", False,
     {fn(KEY, VER, SHA, "txt"): f"فحص النسخة {VER}\nsha256: {SHA}\nالنتيجة ✓ 0 مخالفات\n"})
case("نسخة على خط الأساس من غير تقرير", True, {}, version=cp.GATE_BASELINE[KEY])

fails = 0
for name, expect_ok, files, version, sha, app, key, enforce_floor in CASES:
    with tempfile.TemporaryDirectory() as d:
        for fname, body in files.items():
            with open(os.path.join(d, fname), "w", encoding="utf-8") as fh:
                fh.write(body)
        ok, msg = cp.gate_check(app, key, version, sha, d, local=True, enforce_floor=enforce_floor)
    good = ok == expect_ok
    fails += 0 if good else 1
    print(f"{cp.OK if good else cp.BAD} {name}: {'مسموح' if ok else 'مرفوض'} — {msg}")

print()
if fails:
    print(f"الاختبار فشل: {fails} حالة مش زي المتوقع من {len(CASES)}.")
    sys.exit(1)
print(f"كل الحالات زي المتوقع ({len(CASES)} حالة).")
