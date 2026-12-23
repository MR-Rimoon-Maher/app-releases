#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""يتأكد إن تقرير البوابة مطابق لملف السيتاب اللي عايز تنشره.

الاستخدام:
  python3 verify-release-report.py --setup <Setup.exe> --report <report.json>
  python3 verify-release-report.py --setup <Setup.exe> --report-dir <مجلد التقارير>

بيرجع 0 لو النشر مسموح، و1 لو ممنوع (وطابع السبب).
مبني على نفس دالة الفحص اللي جوه البوابة، عشان مفيش نسختين من المنطق.
"""
import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gate  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="فحص تقرير البوابة قبل النشر")
    ap.add_argument("--setup", required=True, help="ملف السيتاب اللي عايز تنشره")
    ap.add_argument("--report", help="مسار تقرير البوابة")
    ap.add_argument("--report-dir", help="مجلد التقارير (بيدور على التقرير بالبصمة)")
    ap.add_argument("--strict-pass", action="store_true",
                    help="زي check-publish.py --pre بالظبط: يقبل verdict=pass بس، وأي حكم تاني مرفوض")
    a = ap.parse_args()

    if not os.path.exists(a.setup):
        print("✗ مرفوض: مفيش ملف سيتاب بالمسار ده")
        return 1
    sha = gate.sha256_file(a.setup)
    report = a.report
    if not report and a.report_dir:
        hits = glob.glob(os.path.join(a.report_dir, "*-" + sha + ".json"))
        report = hits[0] if hits else ""
    if not report:
        print("✗ مرفوض: مفيش تقرير بوابة للبصمة " + sha[:16] + "… — متصدرش من غير تقرير")
        return 1

    if a.strict_pass:
        try:
            doc = json.load(open(report, encoding="utf-8"))
            if doc.get("verdict") != "pass":
                lab = {"pending": "⏳ مستني تأكيد تشغيل", "fail": "✗ متوقف"}.get(
                    doc.get("verdict"), "حكم غير معروف: " + str(doc.get("verdict")))
                print("✗ مرفوض: الحكم " + lab + " مش pass — check-publish --pre بيرفضه")
                return 1
        except Exception:
            print("✗ مرفوض: التقرير مش مقروء (JSON غلط)")
            return 1
    ok, why = gate.check_release_report(report, a.setup)
    # سطر واحد للناشر: ✓ ينفع أو ✗ مرفوض والسبب. الباقي تفاصيل تحت، مش مطلوبة عشان تقرر.
    print(("✓ ينفع: " if ok else "✗ مرفوض: ") + why)
    print("  التفاصيل: التقرير " + os.path.basename(report) + " — البصمة " + sha[:16] + "…")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
