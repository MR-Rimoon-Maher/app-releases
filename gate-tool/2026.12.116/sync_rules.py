#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
بيولّد rules.json من CSV شيت القواعد («قواعد التطبيقات» في ملف
«المجربين وتاريخ التعديلات.xlsx»).

الشيت مش بيتعدل: بنقراه بس. كل قاعدة بتطلع في rules.json بمعرّفها وصفّها
وطريقة فحصها. القاعدة اللي لسه ملهاش فحص آلي بتتكتب «unimplemented»، يعني
بتظهر في تقرير البوابة «مش متأكد» — مش «سليم».

  python3 sync_rules.py rules_القواعد.csv -o rules.json
"""

import argparse
import csv
import json
import os
from datetime import datetime

# رقم القاعدة في الشيت -> طريقة الفحص
# kind: version | labels | labels_all | keys | language | audit | files |
#       installer | manual | na | unimplemented
MAP = {
    1:  ("installer", {"what": "path"}),
    2:  ("manual", None),
    3:  ("manual", None),
    4:  ("update", {"what": "check"}),
    5:  ("update", {"what": "latest"}),
    6:  ("update", {"what": "check"}),
    7:  ("update", {"what": "whatsnew"}),
    8:  ("files", {"what": "trial"}),
    9:  ("manual", None),
    10: ("manual", None),
    11: ("keys", {"what": "toggle_key"}),
    12: ("manual", None),
    13: ("present", {"what": "font"}),
    14: ("keys", {"what": "key", "key": "L"}),
    15: ("keys", {"what": "runtime"}),
    16: ("manual", None),
    17: ("audit", None),
    18: ("labels_all", None),
    19: ("ui", {"what": "menu_bar"}),
    20: ("ui", {"what": "settings_in_menu"}),
    21: ("help", {"what": "menu"}),
    22: ("help", {"what": "contact"}),
    23: ("help", {"what": "feedback"}),
    24: ("manual", None),
    25: ("manual", None),
    26: ("language", None),
    27: ("language", {"what": "checkmark"}),
    28: ("ui", {"what": "shift_f10"}),
    29: ("tabs", None),
    30: ("ui", {"what": "focus_first"}),
    31: ("select_all", None),
    32: ("single_tick", None),
    33: ("files", {"what": "readme"}),
    34: ("files", {"what": "phone"}),
    35: ("manual", None),
    36: ("files", {"what": "name"}),
    37: ("manual", None),
    38: ("platforms", None),
    39: ("manual", None),
    40: ("manual", None),
    41: ("manual", None),
    42: ("manual", None),
    43: ("present", {"what": "startup"}),
    44: ("rename", {"program": "driver-manager", "old": "دكتور الفلاشة", "new": ["مدير التعريفات", "Driver Manager"]}),
    45: ("na", None),
    46: ("na", None),
    47: ("manual", None),
    48: ("shortcuts", None),
    49: ("keys", {"what": "dup"}),
    50: ("keys", {"what": "runtime"}),
    51: ("deep_format", None),
    52: ("manual", None),
    53: ("version", {"what": "title"}),
    54: ("files", {"what": "name_text"}),
    55: ("language", {"what": "startup"}),
    56: ("audit", {"what": "bilingual"}),
    57: ("glyphs", None),
    58: ("dupkeys", None),
    59: ("runs", None),
    60: ("install_run", None),
    61: ("installed_sha", None),
    62: ("audit_lang", None),
    63: ("setup_pe", None),
    64: ("manifest", None),
    65: ("name_state", None),
    66: ("version_consistency", None),
    67: ("setup_version", None),
    68: ("tree_provenance", None),
}

# قواعد اتجاهها متسجل بس لسه مستني تأكيد صاحب المشروع: المخالفة بتتسجل «بانتظار قرار»،
# مابتوقفش النشر، ومابتتبعتش لصاحب البرنامج كأنها حكم.
PENDING = {}

MANUAL_REASON = {
    2: "واجهة التثبيت محتاجة ويندوز حقيقي",
    3: "إنهاء التثبيت وفتح البرنامج محتاج ويندوز حقيقي",
    9: "إن الوضع الغامق بيغطي كل شاشة حكم بالعين",
    10: "لون رأس القائمة والفواصل حكم بالعين",
    12: "الخط الكبير العريض ووضوحه حكم بالعين",
    16: "الاختصارات مع لوحة مفاتيح عربي/فرنسي محتاجة جهاز حقيقي",
    24: "شكل الأيقونة وتمييزها حكم بالعين",
    25: "سلوك إزالة التثبيت محتاج تثبيت حقيقي",
    35: "البرنامج مجاني: قاعدة إدارية مش في الكود",
    37: "إعداد الريبو والفحص قبل الرفع إجراء مش في الكود",
    39: "تطبيق إصلاح على كل البرامج إجراء متابعة",
    40: "تجميع التغييرات في إصدار إجراء متابعة",
    41: "المحتوى من غير تحديث معماري، محتاج مراجعة",
    42: "أرشيف المصدر والمفاتيح إجراء تخزين",
    47: "SmartScreen محتاج شهادة/توقيع مش فحص كود",
    52: "رسم الشاشة العربي (RTL) وقطع النص حكم بالعين",
}

NA_REASON = {
    45: "ملغاة في الشيت",
    46: "ملغاة في الشيت",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("-o", "--out", default="rules.json")
    a = ap.parse_args()

    with open(a.csv, encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    header, body = rows[0], rows[1:]
    prog_cols = header[7:]

    rules = []
    for r in body:
        if not r or not r[0].strip():
            continue
        sheet_row = int(r[0])
        no = int(r[1])
        kind, params = MAP.get(no, ("unimplemented", None))
        check = {"kind": kind}
        if params:
            check["params"] = params
        rule = {
            "id": f"R-{no:02d}",
            "sheet_row": sheet_row,
            "no": no,
            "name": r[2].strip(),
            "text": r[3].strip(),
            "agreed": r[4].strip(),
            "status": r[5].strip(),
            "notes": r[6].strip(),
            "check": check,
        }
        if kind == "manual":
            rule["manual_reason"] = MANUAL_REASON.get(no, "محتاج عين أو جهاز حقيقي")
        if kind == "na":
            rule["na_reason"] = NA_REASON.get(no, "ملغاة")
        if kind == "unimplemented":
            rule["todo"] = "فحص آلي في المرحلة الجاية"
        # حالة الشيت لكل برنامج: بنحفظها للمقارنة بس، مش بنستخدمها كدليل
        rule["sheet_state"] = {c: r[7 + i].strip() for i, c in enumerate(prog_cols)}
        if "موقوفة" in (r[idx_status] if 'idx_status' in dir() else rule.get("status", "")):
            rule["paused"] = True
        if no in PENDING:
            rule["pending_decision"] = True
            rule["pending_reason"] = PENDING[no]
        rules.append(rule)

    doc = {
        "schema": 1,
        "source": {
            "file": "المجربين وتاريخ التعديلات.xlsx",
            "sheet": "القواعد",
            "csv": os.path.basename(a.csv),
            "synced_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "note": "الشيت بيتقرا بس. حالة الشيت مش دليل: البوابة بتقرر من الفحص.",
        },
        "rules": rules,
    }
    # بصمة القواعد: أي نسخة قديمة في إيد باني تبان من أول نظرة
    import hashlib as _h
    body = json.dumps(doc["rules"], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    stamp = _h.sha256(body.encode("utf-8")).hexdigest()
    doc["source"]["rules_stamp"] = stamp
    doc["source"]["rules_count"] = len(doc["rules"])
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    ver_path = os.path.join(os.path.dirname(os.path.abspath(a.out)), "RULES-VERSION.txt")
    with open(ver_path, "w", encoding="utf-8") as f:
        f.write("قواعد التطبيقات — الإصدار المرجعي\n")
        f.write("rules_stamp: " + stamp + "\n")
        f.write("rules_count: " + str(len(doc["rules"])) + "\n")
        f.write("synced_at: " + doc["source"]["synced_at"] + "\n")
        f.write("الملف المرجعي: rules.json (البوابة بتقرا ده). الشيت: rules-sheet.csv.\n"
                "لو النسخة اللي في إيدك rules_stamp بتاعها مختلف، نسختك قديمة: "
                "شغّل python3 gate.py --check-rules <مسار rules.json>\n")
    kinds = {}
    for r in rules:
        kinds[r["check"]["kind"]] = kinds.get(r["check"]["kind"], 0) + 1
    print(f"كتبت {len(rules)} قاعدة في {a.out}")
    for k, v in sorted(kinds.items(), key=lambda x: -x[1]):
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
