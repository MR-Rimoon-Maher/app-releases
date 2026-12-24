#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""يصدّر قايمة القواعد من rules.json (المصدر الوحيد) لـCSV وJSON.

  python3 export-rules.py -o rules-export.csv --json rules-export.json

الأرقام والنصوص بس — مفيش أي حكم على برامج. أي حد عايز يطابق الشيت مع البوابة
يستخدم الملفين دول، ويعدّل rules.json لو فيه تصحيح، ويصدّر تاني.
"""
import argparse
import csv
import json
import os
from collections import Counter

KINDS = {"version": "نسخ", "labels": "عناصر التبديل", "labels_all": "كل العناصر",
         "keys": "مفاتيح", "language": "لغة", "audit": "تقرير فحص وصول",
         "files": "ملفات", "installer": "مثبّت", "ui": "واجهة", "help": "مساعدة",
         "present": "موجود في السورس", "update": "تحديث", "manual": "يدوي",
         "na": "ملغاة", "unimplemented": "مش متنفذة"}


def status(rule):
    kind = (rule.get("check") or {}).get("kind")
    if kind == "na":
        return "ملغاة"
    if kind == "unimplemented":
        return "شغالة — مش متنفذة آلية"
    return "شغالة"


def main():
    ap = argparse.ArgumentParser(description="تصدير قايمة القواعد")
    ap.add_argument("--rules", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json"))
    ap.add_argument("-o", "--out", default="rules-export.csv")
    ap.add_argument("--json", dest="json_out")
    a = ap.parse_args()

    doc = json.load(open(a.rules, encoding="utf-8"))
    rules = doc["rules"] if isinstance(doc, dict) else doc
    rules = sorted(rules, key=lambda r: int(r["no"]))

    rows = []
    for r in rules:
        chk = r.get("check") or {}
        detail = KINDS.get(chk.get("kind"), chk.get("kind", ""))
        params = chk.get("params") or {}
        if params.get("what"):
            detail += " / " + params["what"]
        rows.append({"no": r["no"], "id": r["id"], "name": r.get("name", ""),
                     "text": r.get("text", ""), "notes": r.get("notes", ""),
                     "status": status(r), "agreed": r.get("agreed", ""),
                     "check": detail})

    with open(a.out, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["الرقم", "المعرّف", "الاسم", "نص القاعدة", "الملاحظات", "الحالة",
                    "تاريخ الاتفاق", "طريقة الفحص"])
        for r in rows:
            w.writerow([r["no"], r["id"], r["name"], r["text"], r["notes"],
                        r["status"], r["agreed"], r["check"]])

    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump({"count": len(rows), "rules": rows}, f, ensure_ascii=False, indent=2)

    nums = {r["no"] for r in rows}
    gaps = [n for n in range(1, max(nums) + 1) if n not in nums] if nums else []
    print(f"{len(rows)} قاعدة — {a.out}")
    print("الحالات: " + "، ".join(f"{k}: {v}" for k, v in sorted(Counter(r['status'] for r in rows).items())))
    if gaps:
        print("أرقام ناقصة: " + ", ".join(map(str, gaps)))


if __name__ == "__main__":
    main()
