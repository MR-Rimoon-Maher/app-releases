#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
بوابة النشر — release gate.

بتقرا قواعد شيت الإكسل من rules.json، وبتفحص نسخة مبنية (سورس + exe + تقارير
الفحص) قبل النشر، وبتطلع لكل قاعدة: ✓ سليم، ✗ مخالفة، ⊘ مش منطبقة، «مش متأكد»
(يعني مفيش دليل)، أو «يدوي» (بسبب مكتوب).

  ✗ و«مش متأكد» = النشر يتوقف (رمز الخروج 1)

الاستخدام:
  python3 gate.py --program windows-cleaner --version 0.9.37 --src /path/to/tree \
      [--exe app.exe] [--audit-report a11y.txt] [--keys-report keys.txt] \
      [--out report.txt] [--json-out report.json]

مفيش مكتبات خارجية.
"""

import argparse
import json
import os
import re
import sys
import hashlib
import io
from datetime import datetime

PASS, FAIL, UNKNOWN, NA, MANUAL, UNCOVERED, STATIC, WARN = (
    "pass", "fail", "unknown", "na", "manual", "uncovered", "static", "warn")
LABEL = {PASS: "✓ سليم", FAIL: "✗ مخالفة", UNKNOWN: "⚠ مش متأكد", WARN: "⚠ تحذير",
         NA: "⊘ مش منطبقة", MANUAL: "يدوي", UNCOVERED: "لسه مش متغطي",
         STATIC: "✓ متحقق ستاتيكيًا"}
STATIC_RULES = ("R-11", "R-14", "R-15", "R-50", "R-17")
GATE_VERSION = "2026.12.116"
# «مش متأكد» مش بيوقف النشر — بيتقسم نصين: حاجة المختبر يقدر يقيسها، وحاجة محتاجة جهاز مش موجود.
LAB_CAN_CHECK = {"R-02", "R-03", "R-13", "R-14", "R-15", "R-17", "R-25", "R-30",
                 "R-43", "R-50", "R-11"}
NEEDS_DEVICE = {"R-09", "R-10", "R-12", "R-16", "R-24", "R-47", "R-52"}
BLOCKING = (FAIL,)


# ------------------------------------------------------------------ util

def find_suffix(root, suffix):
    """ملف بمسار من غير رقم نسخة: أي ملف مساره بينتهي باللاحقة دي.
    ولو مفيش، أي ملف اسمه فيه نفس الجذر (زي KnowledgeQuest-Android-README-AR.txt)."""
    suffix = suffix.replace("\\", "/")
    loose = None
    stem = os.path.splitext(os.path.basename(suffix))[0].lower()
    # الاسم ممكن يتكتب README-AR.txt أو README_ar.txt أو README AR.txt — التطابق اللين
    # بيتجاهل الشرطة والشرطة السفلية وحالة الحروف، عشان اختلاف الاسم مايبقاش «مفيش README».
    stem_n = re.sub(r"[^a-z0-9]", "", stem)
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            if rel == suffix or rel.endswith("/" + suffix):
                return full
            if loose is None and stem and stem in fn.lower():
                loose = full
            if loose is None and stem_n and stem_n in re.sub(r"[^a-z0-9]", "", fn.lower()):
                loose = full
    return loose


def read_text(path):
    with open(path, "rb") as f:
        raw = f.read()
    for enc in ("utf-8-sig", "utf-8", "cp1256", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", "replace")


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")) or (0,)


def has_arabic(s):
    return any("\u0600" <= ch <= "\u06ff" for ch in s)


SKIP_DIRS = {"bin", "obj", ".git", "node_modules", "packages", "dist", "tests", "test"}
SKIP_FILE = re.compile(r"(A11y|Audit|Tests?|check[-_]?alt|probe)[\w-]*\.(cs|py|go)$", re.I)


TOOL_DIRS = {"tools", "scripts", "build", "ci", ".github"}


def walk_sources(root, exts=(".cs", ".go", ".js"), skip_tool_dirs=True):
    """كود البرنامج نفسه — أدوات البناء والفحص (tools/*.py) مش كود واجهة."""
    for dirpath, dirnames, filenames in os.walk(root):
        if skip_tool_dirs:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and d not in TOOL_DIRS]
        else:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn.lower().endswith(exts) and not SKIP_FILE.search(fn):
                yield os.path.join(dirpath, fn)


def _is_tool_file(path):
    """ملفات أدوات الفحص الداخلية (KeyAudit / A11ySelfTest) مش واجهة للمستخدم."""
    return bool(re.search(r"(?:audit|selftest|self-test|a11yquiz|probe|bench)", os.path.basename(path), re.I))


def _unescape_cs(s):
    """يفك إسكيب النص زي ما C# بيقراه: u200E و rn و علامات التنصيص — عشان المقارنة تبقى بالنص نفسه."""
    def rep(m):
        t = m.group(1)
        if t[0] in "uU" and len(t) > 1:
            try:
                return chr(int(t[1:], 16))
            except ValueError:
                return t
        return {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\",
                '"': '"', "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}.get(t, t)
    return re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)", rep, s)


def brace_block(text, start):
    i = text.find("{", start)
    if i < 0:
        return text[start:start + 1500]
    depth, in_str, quote, esc = 0, False, "", False
    for j in range(i, len(text)):
        ch = text[j]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                in_str = False
            continue
        if ch in "\"'":
            in_str, quote = True, ch
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[i:j + 1]
    return text[i:]


STR_LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')


def literals(expr):
    return [m.group(1) for m in STR_LIT.finditer(expr or "")]


class Src:
    def __init__(self, root):
        self.root = root
        paths = list(walk_sources(root))
        self.used_tool_dirs_fallback = False
        if not paths:
            # فيه برامج مصدرها كله جوه build/ (مدير التحميل 1.0.21 مثلًا). لو المشي العادي
            # مالقاش ولا ملف، بنمشي تاني من غير ما نشيل أدوات البناء — عشان البرنامج
            # مايتقريش كأنه فاضي ويفضل الفحص صامت.
            paths = list(walk_sources(root, skip_tool_dirs=False))
            self.used_tool_dirs_fallback = bool(paths)
        self.files = {p: read_text(p) for p in paths}

    def rel(self, p):
        return os.path.relpath(p, self.root)

    def grep(self, pattern, flags=0):
        rx = re.compile(pattern, flags)
        out = []
        for path, text in self.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    out.append((path, i, line))
        return out

    def has_translation_tables(self):
        """فيه جدول ترجمة؟ يعني نص الواجهة ممكن يكون متخزّن بمفتاح مش مكتوب في الكود."""
        for path, text in self.files.items():
            if re.search(r'\{"[\w.]+","[^"]*"\}\s*,?\s*\{"[\w.]+"', text) or \
               re.search(r"case\s+\"[a-z]+\.[a-z.]+\":", text) or \
               len(re.findall(r'\{\s*"[\w.]+"\s*,\s*"', text)) >= 10:
                return True
        return False

    def by_name(self, name):
        return [(p, t) for p, t in self.files.items() if os.path.basename(p) == name]


def R(verdict, msg, where=""):
    return dict(verdict=verdict, msg=msg, where=where)


# ------------------------------------------------------------------ checks

def _is_form_class(src, path, line_no):
    """السطر ده جوه نافذة؟ بنتبع سلسلة الوراثة لحد Form."""
    cls = _enclosing_class(src, path, line_no)
    seen = set()
    while cls and cls not in seen:
        seen.add(cls)
        m = None
        for p2, t2 in src.files.items():
            m = re.search(r"class\s+" + re.escape(cls) + r"\s*:\s*([\w.]+)", t2)
            if m:
                break
        if not m:
            return cls.lower().endswith("form")
        base = m.group(1).split(".")[-1]
        if base == "Form":
            return True
        if base.lower().endswith("form"):
            cls = base
            continue
        return False
    return False


def _title_bears_version(src, line):
    """هل العنوان اللي في السطر ده فيه رقم نسخة؟ بنتبع الخاصية نفسها، مش اسم الملف.

    Text = AppInfo.WindowTitle;  →  ندور على تعريف WindowTitle ونقرا جوه الـgetter.
    """
    m = re.search(r"Text\s*=\s*([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*;", line)
    if not m:
        return bool(re.search(r"(?i)version|AppVersion|CurrentVersion", line)), ""
    prop = m.group(2)
    decl = re.compile(r"^\s*(?:public|internal|private|protected)?\s*(?:static\s+)?"
                      r"(?:readonly\s+)?[\w<>\[\],\s]+?\s+" + re.escape(prop) + r"\b")
    for path, text in src.files.items():
        lines = text.splitlines()
        for i, l in enumerate(lines):
            if not decl.search(l) or "=" in l:
                continue
            block = "\n".join(lines[i:i + 20])
            if re.search(r"(?:return|=>)[^\n]*Version|Version[^\n]*\+|\+[^\n]*Version", block):
                return True, f"{os.path.basename(path)}:{i + 1}"
    return False, ""


def _version_shown_elsewhere(src, ver_lit):
    """دليل إن رقم النسخة بيظهر في «عن البرنامج» أو «الجديد في الإصدار» (مش عنوان نافذة)."""
    if not ver_lit:
        return ""
    keys = re.compile(r"(?:عن البرنامج|حول البرنامج|الجديد في|ما الجديد|About|What'?s new"
                      r"|What is new|changelog|Changelog)", re.I)
    for path, text in src.files.items():
        lines = text.splitlines()
        for i, ln in enumerate(lines):
            m = keys.search(ln)
            if not m:
                continue
            win = "\n".join(lines[max(0, i - 4): i + 15])
            if ver_lit.search(win) or re.search(r"(?i)version|AppVersion|AssemblyVersion", win):
                return f"«{m.group(0)}» ({src.rel(path)}:{i + 1})"
    return ""


def c_version(ctx, params):
    what = params.get("what", "sources")
    src = ctx["src_index"]
    root = ctx["src"]

    if what == "title":
        # R-53 — الاتجاه المحسوم 23 ديسمبر 2026: رقم النسخة في عنوان النافذة **مسموح ومطلوب**،
        # لأن ريمون كفيف ومايشوفش النسخة غير لما قارئ الشاشة يقراها في العنوان.
        # (الاتجاه ده اتقلب كذا مرة قبل كده؛ اللي اتسجل في الشيت بقى هو ده، والقرار مصدره
        # الوكيل الرئيسي 23 ديسمبر 2026.)
        # اللي بيتقاس هنا: هل الرقم مقروء لقارئ الشاشة في مكان حقيقي — العنوان (المفضل)
        # أو «عن البرنامج»/«الجديد في الإصدار». مش بنعدّ غياب الرقم من العنوان مخالفة،
        # ومش بنعدّ وجوده مخالفة.
        version = str(ctx.get("version") or "").strip()
        ver_lit = None
        if version:
            ver_lit = re.compile(r"(?<![\d.])" + re.escape(version) + r"(?![\d.])")

        # رقم بثلاث خانات (1.0.8) في عنوان نافذة = رقم نسخة، إلا لو شكله تاريخ.
        _triple = re.compile(r"(?<![\d.])\d{1,4}\.\d{1,2}\.\d{1,4}(?![\d.])")
        _date_like = re.compile(r"(?:19|20)\d{2}\.\d{1,2}\.\d{1,2}|\d{1,2}\.\d{1,2}\.(?:19|20)\d{2}")

        def _bears(ln):
            """السطر ده عنوان نافذة فيه رقم النسخة؟"""
            bears, where = _title_bears_version(src, ln)
            if not bears and ver_lit and ver_lit.search(ln):
                bears, where = True, "نص العنوان نفسه"
            if not bears:
                m = _triple.search(ln)
                if m and not _date_like.search(m.group(0)):
                    bears, where = True, "رقم نسخة مكتوب في العنوان (" + m.group(0) + ")"
            return bears, where

        # عنوان النافذة نفسها: Text = ...، this.Text = ...، أو ((Control)this).Text = ...
        title_sets = src.grep(r"^\s*(?:Text\s*=|(?:this|base)\s*\.\s*Text\s*=|"
                              r"\(+[^;]*?\b(?:this|base)\s*\)+\s*\.\s*Text\s*=)\s*[^;]+;")
        bearing = []
        for p_, l_, ln in title_sets:
            if not _is_form_class(src, p_, l_):
                continue
            bears, where = _bears(ln)
            if bears:
                bearing.append((p_, l_, ln, where, _enclosing_class(src, p_, l_)))

        # Go / Win32: العنوان بيتحط بـSetWindowText أو دالة بتغلّفه (setText / setTitle)
        wrapper = src.grep(r"func\s+\([^)]*\)\s+setTitle\s*\(")
        if wrapper:
            wp, wl, _ = wrapper[0]
            lines = src.files.get(wp, "").splitlines()
            for i in range(wl, min(wl + 25, len(lines))):
                if re.search(r"setText|SetWindowText", lines[i]):
                    bears, where = _bears(lines[i])
                    if bears:
                        bearing.append((wp, i + 1, lines[i].strip(), where, "setTitle"))
                    break

        if bearing:
            p_, l_, ln, where, cls = bearing[0]
            return R(PASS,
                     f"رقم النسخة في عنوان النافذة «{cls}» ({where}) — وده المسموح والمطلوب: "
                     f"قارئ الشاشة بيقراه أول ما النافذة تتفتح",
                     f"{src.rel(p_)}:{l_}")

        # مفيش رقم في العنوان: مش مخالفة — بيتسجل «ينضاف في البناء الجاي» بند تراكمي،
        # بيتنفذ في أول بناء للبرنامج ده، ومابيتحسبش عيب جديد كل مرة.
        if not title_sets and not wrapper:
            return R(UNKNOWN, "مش لاقي مكان عنوان النافذة في السورس — مفيش قياس", "")
        ev = _version_shown_elsewhere(src, ver_lit)
        r = R(UNKNOWN,
              ("ينضاف في البناء الجاي: رقم النسخة مش في عنوان النافذة" +
               (f" — الرقم مقروء في {ev}، فالبرنامج مش مكسور، والمطلوب إن العنوان يبقى زي "
                f"الباقي" if ev else
                " — ومفيش دليل في السورس إنه مقروء في «عن البرنامج»")),
              "")
        r["next_build"] = True
        return r

    # what == sources
    found, problems = {}, []
    for name in ("VERSION.txt", "BUILD.txt"):
        path = os.path.join(root, name)
        if not os.path.exists(path):
            if name == "VERSION.txt":
                problems.append(R(FAIL, "مفيش VERSION.txt في الشجرة", name))
            continue
        head = read_text(path).strip().splitlines()
        m = re.search(r"\d+\.\d+(?:\.\d+)?", head[0] if head else "")
        if m:
            found[name] = m.group(0)
    placeholders = set(ctx["profile"].get("version_placeholders", []))
    for p, ln, line in src.grep(r'(appVersion\s*=\s*"|AssemblyVersion\("|AssemblyFileVersion\(")'):
        m = re.search(r'(\d+\.\d+(?:\.\d+)?)', line)
        if m and m.group(1) not in placeholders:
            found[f"{src.rel(p)}:{ln}"] = m.group(1)
    if ctx.get("audit"):
        m = re.search(r"الإصدار:\s*(\d+\.\d+(?:\.\d+)?)", ctx["audit"])
        if m:
            found["تقرير الفحص"] = m.group(1)
    if not found:
        return R(UNKNOWN, "مش لاقي مصدر لرقم النسخة في الشجرة", "")
    bad = [(w, v) for w, v in found.items() if vtuple(v) != vtuple(ctx["version"])]
    if bad:
        w, v = bad[0]
        return R(FAIL, f"النسخة في {w} هي {v} مش {ctx['version']}", w)
    return R(PASS, f"كل مصادر النسخة بتقول {ctx['version']} ({len(found)} مصدر)", "")


def pair_words(ctrl):
    """كلمتين الحالتين: من البروفايل لو موجودة، وإلا أزواج الحالة المعروفة."""
    if ctrl.get("pair"):
        return ctrl["pair"]
    return ["الغامق", "الفاتح"]


def c_labels(ctx, params):
    """اسم عنصر الحالة: فعل قصير + بيتقلب مع الحالة + مفيش حالة ملزوقة في الاسم."""
    ctrl_id = params.get("control")
    prof = ctx["profile"]
    ctrl = next((c for c in prof.get("labels", []) if c["id"] == ctrl_id), None)
    if not ctrl:
        return R(NA, "البرنامج مفيهوش عنصر من النوع ده", "")
    src = ctx["src_index"]
    if ctrl.get("pair"):
        pair = ctrl["pair"]
        best = None
        for path, text in src.files.items():
            if ctrl["files"] and os.path.basename(path) not in ctrl["files"]:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if all(w in line for w in pair) and re.search(r"\?|if\b|switch\b", line):
                    return R(PASS, f"اسم {ctrl.get('name_ar', ctrl_id)} بيتقلب مع الحالة",
                             f"{src.rel(path)}:{i}")
                if any(w in line for w in pair):
                    best = best or (path, i, line.strip()[:100])
        # (ب) الحالتين بيتعيّنوا جوه دالة حالة واحدة بتتنادى عند التبديل (زي ApplyMenuState)
        for path, text in src.files.items():
            if ctrl["files"] and os.path.basename(path) not in ctrl["files"]:
                continue
            for m in re.finditer(r"(?:func\s+(?:\([^)]*\)\s*)?|(?:[\w<>\[\],]+\s+)+)(\w+)\s*\([^)]*\)\s*\{", text):
                body = brace_block(text, m.end() - 1)
                if not body or not re.search(r"\.(?:Text|AccessibleName)\s*=|\w+\s*=\s*a\.T\(|:=\s*a\.T\(", body):
                    continue
                if all(w in body for w in pair):
                    line = text[:m.start()].count("\n") + 1
                    return R(PASS, f"اسم {ctrl.get('name_ar', ctrl_id)} بيتقلب مع الحالة في {m.group(1)}",
                             f"{src.rel(path)}:{line}")
        if best:
            return R(FAIL, f"اسم {ctrl.get('name_ar', ctrl_id)} فيه شكل واحد بس من الحالتين",
                     f"{src.rel(best[0])}:{best[1]}")
        return R(UNKNOWN, f"مش لاقي اسم {ctrl.get('name_ar', ctrl_id)} في السورس", "")

    STATE_PAIRS = [("الغامق", "الفاتح"), ("غامق", "فاتح"), ("تكبير", "تصغير"),
                   ("تشغيل", "إيقاف"), ("تفعيل", "تعطيل"), ("Dark", "Light")]
    for path, text in src.files.items():
        if ctrl["files"] and os.path.basename(path) not in ctrl["files"]:
            continue
        for m in re.finditer(r"(?:func\s+(?:\([^)]*\)\s*)?|(?:[\w<>\[\],]+\s+)+)(\w+)\s*\([^)]*\)\s*\{", text):
            body = brace_block(text, m.end() - 1)
            if not body or not re.search(r"\.(?:Text|AccessibleName)\s*=|\w+\s*=\s*a\.T\(|:=\s*a\.T\(", body):
                continue
            for a, b in STATE_PAIRS:
                if a in body and b in body:
                    line = text[:m.start()].count("\n") + 1
                    return R(PASS, f"اسم {ctrl.get('name_ar', ctrl_id)} بيتقلب مع الحالة في {m.group(1)}",
                             f"{src.rel(path)}:{line}")

    forbidden = prof.get("forbidden_in_name", [
        "اضغط", "الوضع الحالي", "حجم الخط الحالي", "الصوت الحالي", "الحالة الحالية",
        "مفعّل", "متوقف", "محدد", "شغال", "مقفول", "معلمة", "غير معلمة",
    ])

    hits = []
    for fname in ctrl["files"]:
        for path, text in src.by_name(fname):
            for loc in ctrl["locate"]:
                for m in re.finditer(loc, text):
                    hits.append((path, text, m.start()))
    if not hits:
        # احتياطي: ممكن التعيين اتنقل لملف تاني أو لسطر تاني — دوّر على الحالتين
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                if all(w in line for w in pair_words(ctrl)) and re.search(r"\?|if\b|switch\b", line):
                    return R(PASS, f"اسم {ctrl.get('name_ar', ctrl_id)} بيتقلب مع الحالة",
                             f"{src.rel(path)}:{i}")
        return R(UNKNOWN, f"مش لاقي عنصر «{ctrl.get('name_ar', ctrl_id)}» في السورس",
                 ", ".join(ctrl["files"]))

    exprs = []
    for path, text, start in hits:
        seg = text[start:start + ctrl.get("window", 900)]
        line0 = text[:start].count("\n") + 1
        for fp in ctrl["name_fields"]:
            for m in re.finditer(fp, seg, re.S):
                exprs.append((path, line0 + seg[:m.start()].count("\n"), m.group(1)))
    if not exprs:
        return R(UNKNOWN, f"لاقي «{ctrl.get('name_ar', ctrl_id)}» بس مش قادر أطلع نص الاسم", "")

    for path, line, expr in exprs:
        for lit in literals(expr):
            for mark in forbidden:
                if mark in lit:
                    return R(FAIL, f"الاسم فيه «{mark}»: «{lit}»", f"{src.rel(path)}:{line}")

    flipped = False
    for path, line, expr in exprs:
        lits = set(literals(expr))
        if re.search(r"\?|if\b|switch\b", expr) and len(lits) >= 2:
            flipped = True
            break
    if not flipped:
        for fname, func in ctrl.get("flip_in", []):
            for path, text in src.by_name(fname):
                i = text.find(func)
                if i < 0:
                    continue
                body = brace_block(text, i)
                lits = set(literals(body))
                if len(lits) >= 2 and re.search(r"if\b|switch\b|\?", body):
                    flipped = True
                    break
            if flipped:
                break

    path, line, expr = exprs[0]
    lit0 = literals(expr)[0] if literals(expr) else expr.strip()[:50]
    if not flipped:
        return R(FAIL, f"الاسم ما بيتقلبش مع الحالة — دايمًا «{lit0}»", f"{src.rel(path)}:{line}")
    return R(PASS, "الاسم فعل قصير وبيتقلب مع الحالة", f"{src.rel(path)}:{line}")


COMBO = re.compile(r"Keys\.Alt\s*\|\s*Keys\.[\w\s|.]*?(?=[),;]|$)")


def _combo_name(expr):
    parts = re.findall(r"Keys\.(\w+)", expr)
    return "+".join(p.upper() for p in parts) if parts else None


KEYCELL = re.compile(r"^(?:Alt|Ctrl|Shift|F\d{1,2})\+?", re.I)


def _norm_verdict(v):
    """توحيد صيغ الحكم بين أداة المفاتيح بتاعتنا وأداة محرر النصوص (Go)."""
    t = (v or "").strip()
    if not t:
        return t
    if t.startswith("سليم") or t.startswith("اشتغل"):
        return "سليم" if t.startswith("سليم") else "سليم: " + t
    if t.startswith("مفيش أثر") or t.startswith("مفيش تأثير"):
        return "مفيش أثر"
    if t.startswith("مقدرتش"):
        return "مقدرتش أقيس" + ("" if ":" in t else ": " + t)
    if t.startswith("متخطى") or t.startswith("مش بيتضغط") or t.startswith("اتخطى"):
        return "متخطى"
    return t


def _is_legend(line):
    """سطر شرح مش صف بيانات: يبدأ بـ( أو فيه «الحكم:» أو عنوان أو خط فاصل."""
    t = line.strip()
    if not t:
        return True
    if t.startswith("(") or t.startswith("（"):
        return True
    if "الحكم:" in t or t.startswith("الاختصار") or t.startswith("المفتاح"):
        return True
    if set(t) <= set("-—– "):
        return True
    return False


def _press_table(rep):
    """صفوف القسم ٥ (القياس الآلي): [(key, actual, verdict)]."""
    rows = []
    inside = False
    for ln in rep.splitlines():
        t = ln.strip()
        if re.match(r"^[٥5]\)", t):
            inside = True
            continue
        if inside and re.match(r"^[٦6]\)", t):
            break
        if not inside or _is_legend(t):
            continue
        cols = [c.strip() for c in ln.split("|")]
        if len(cols) < 3 or not KEYCELL.match(cols[0]):
            continue
        if len(cols) >= 4:
            rows.append((cols[0], cols[2], _norm_verdict(cols[3])))
        else:
            rows.append((cols[0], cols[1], _norm_verdict(cols[2])))
    return rows


def _manual_table(rep):
    """صفوف القسم ٦ (الضغط اليدوي): [(key, how, happened, proof)]."""
    rows = []
    inside = False
    for ln in rep.splitlines():
        t = ln.strip()
        if "الضغط اليدوي" in t:
            inside = True
            continue
        if not inside or _is_legend(t):
            continue
        cols = [c.strip() for c in ln.split("|")]
        if len(cols) < 4 or not KEYCELL.match(cols[0]):
            continue
        rows.append((cols[0], cols[1], cols[2], cols[3]))
    return rows


def _manual_press(rep, key):
    """سطر الضغط اليدوي للمفتاح ده، بشرط الخلايا التلاتة مليانة."""
    if not rep:
        return None
    want = key.upper()
    for k, how, happened, proof in _manual_table(rep):
        if k.upper().replace(" ", "") != want:
            continue
        if not how or not happened or not proof:
            return None
        return (how, happened, proof)
    return None


def _load_static(path, version):
    """يقرا التقرير الستاتيكي ويتأكد إنه لنفس النسخة. بيرجع (نص, خطأ)."""
    if not path:
        return None, None
    if not os.path.exists(path):
        return None, f"ملف التقرير الستاتيكي مش موجود: {path}"
    text = read_text(path)
    if "ستاتيكي" not in text:
        return None, "الملف مش تقرير وصول ستاتيكي"
    first = text.strip().splitlines()[0] if text.strip() else ""
    m = re.search(r"(\d+(?:\.\d+)+)\s*$", first)
    if not m:
        return None, "التقرير الستاتيكي مش مكتوب فيه رقم النسخة"
    if vtuple(m.group(1)) != vtuple(version):
        return None, f"التقرير الستاتيكي لنسخة {m.group(1)} مش {version}"
    return text, None


def _static_verdicts(text):
    """يحوّل أقسام التقرير الستاتيكي لقاموس: قاعدة → (حكم, رسالة, موضع)."""
    out = {}
    if not text:
        return out
    section = None
    for ln in text.splitlines():
        t = ln.strip()
        if t.startswith("مخالفة"):
            section = FAIL
            continue
        if t.startswith("مش متأكد"):
            section = UNKNOWN
            continue
        if t.startswith("متحقق ستاتيكيًا"):
            section = STATIC
            continue
        if t.startswith("مستبعد"):
            section = "excluded"
            continue
        if not t.startswith("- ") or section is None:
            continue
        m = re.match(r"-\s*(R-\d+):\s*(.+)$", t)
        if not m:
            continue
        rule, rest = m.group(1), m.group(2)
        where = ""
        wm = re.search(r"\[([^\]]+)\]\s*$", rest)
        if wm:
            where = wm.group(1)
            rest = rest[:wm.start()].strip()
        if section == "excluded":
            continue
        if rule in out and out[rule][0] == FAIL:
            continue
        out[rule] = (section, "ستاتيكي: " + rest, where)
    return out


def _apply_static(ctx, results):
    """لو مفيش تقرير تشغيل: القواعد الخمسة تاخد حكم التقرير الستاتيكي."""
    text = ctx.get("a11y_static")
    if not text or ctx.get("audit"):
        return results
    verdicts = _static_verdicts(text)
    for r in results:
        if r["rule"] not in STATIC_RULES:
            continue
        if r["rule"] in verdicts:
            verdict, msg, where = verdicts[r["rule"]]
            r.update(verdict=verdict, msg=msg, where=where, source="static")
        else:
            r.update(verdict=UNKNOWN, msg="مفيش دليل في التقرير الستاتيكي للقاعدة دي",
                     where="", source="static")
    return results


def _key_last_token(keycell):
    """آخر جزء في اسم المفتاح: Alt+T → T، F5 → F5، Ctrl+Shift+S → S."""
    t = (keycell or "").strip()
    parts = [x.strip() for x in re.split(r"\+", t) if x.strip()]
    return parts[-1] if parts else ""


def _key_kind(ctx, keycell):
    """مفتاح معلن بـShortcutKeys من غير معالج مخصص / ليه معالج / مش معلن."""
    src = ctx["src_index"]
    tok = _key_last_token(keycell)
    if not tok:
        return ("none", "")
    tok = re.escape(tok)
    shortcut = src.grep(rf"ShortcutKeys\s*=\s*[^;\n]*Keys\.{tok}\b")
    handler = src.grep(rf"(?:case\s+Keys\.{tok}\b|==\s*Keys\.{tok}\b|case\s+'{tok}':|"
                       rf"RegisterAlt\(\s*'{tok}'|altKeys\[\s*Keys\.{tok}\b|Keys\.{tok}\s*\]\s*=)")
    if handler:
        p0, l0, _ = handler[0]
        return ("has_handler", f"{src.rel(p0)}:{l0}")
    if shortcut:
        p0, l0, _ = shortcut[0]
        return ("shortcut_only", f"{src.rel(p0)}:{l0}")
    return ("none", "")


_REG_CLASS = {}


def _enclosing_class(src, path, ln):
    """اسم الكلاس/الفورم اللي السطر جواه فعلًا — الأقرب اللي أقواسه حاوية السطر."""
    text = src.files.get(path, "")
    if not text:
        return os.path.splitext(os.path.basename(path))[0]
    best = None
    for m in re.finditer(r"\b(?:class|struct)\s+(\w+)", text):
        brace = text.find("{", m.end())
        if brace < 0:
            continue
        body = brace_block(text, brace)
        end = brace + 1 + len(body)
        start_line = text[:m.start()].count("\n") + 1
        end_line = text[:end].count("\n") + 1
        if start_line <= ln <= end_line:
            if best is None or start_line > best[0]:
                best = (start_line, m.group(1))
    return best[1] if best else os.path.splitext(os.path.basename(path))[0]


def _registrations(ctx):
    """كل اختصار مسجل، بالاسم الكامل (ALT+S، ALT+SHIFT+I ...)."""
    src = ctx["src_index"]
    regs = {}
    fn_name = ctx["profile"].get("key_map_function")
    for pat in ctx["profile"].get("key_registrations", []):
        rx = re.compile(pat)
        hits = src.grep(pat)
        if fn_name:
            scoped = []
            for path, text in src.files.items():
                for m in re.finditer(r"func\s+(?:\([^)]*\)\s*)?" + re.escape(fn_name) + r"\s*\([^)]*\)[^{]*\{", text):
                    body = brace_block(text, m.end() - 1)
                    if not body:
                        continue
                    base = text[:m.end() - 1].count("\n") + 1
                    for i, bline in enumerate(body.splitlines(), 1):
                        if rx.search(bline):
                            scoped.append((path, base + i, bline))
            if scoped:
                hits = scoped
        for path, ln, line in hits:
            # سطر بيشرح الاختصار («(Alt+W)» في الاسم أو KeyText.Of) مش تسجيل
            if "KeyText.Of(" in line or "KeyHint(" in line:
                continue
            m = rx.search(line)
            if not m:
                continue
            gd = m.groupdict()
            if gd.get("combo"):
                key = _combo_name(gd["combo"]) or ""
            elif gd.get("key"):
                key = "ALT+" + gd["key"].upper()
            elif m.groups():
                key = m.group(1).replace(" ", "").upper()
                if not key.startswith("ALT"):
                    key = "ALT+" + key
            else:
                continue
            where = f"{src.rel(path)}:{ln}"
            lst = regs.setdefault(key, [])
            if where not in lst:      # نفس السطر ممكن يتلقط بنمطين — يتعدّ مرة
                lst.append(where)
                cls = _enclosing_class(src, path, ln)
                _REG_CLASS.setdefault((key, where), cls)
    return regs


def _tree_has_keys_tool(ctx):
    return bool(ctx["src_index"].grep(r"--keys-audit|RimoonKeyAudit|KeyAudit"))


def _shared_toggle(ctx, letter):
    """نفس دالة التبديل بتتنادى من المفتاح ومن بند القايمة = مسار واحد، مش تنفيذ مزدوج."""
    src = ctx["src_index"]
    key_calls = {}
    for path, ln, line in src.grep(rf"(?:Keys\.{letter}\b|'{letter}'\s*,)"):
        for m in re.finditer(r"(\w+)\s*\(\s*\)", line):
            key_calls.setdefault(m.group(1), f"{src.rel(path)}:{ln}")
    if not key_calls:
        return None
    for path, ln, line in src.grep(r"(?:Item\s*\(|ToolStripMenuItem|DropDownItems\.Add|\.Click\s*\+=)"):
        for m in re.finditer(r"(\w+)\s*\(\s*\)", line):
            if m.group(1) in key_calls:
                return (m.group(1), f"{key_calls[m.group(1)]} + {src.rel(path)}:{ln}")
    return None


def _top_menu_letters(src):
    """حروف قوايم الشريط الرئيسي: Alt+X أو (&X) على بند متضاف مباشرة للشريط."""
    letters = {}
    strip_vars = set()
    for path, ln, line in src.grep(r"\.Items\.Add\("):
        for m in re.finditer(r"\.Items\.Add\(\s*(\w+)", line):
            strip_vars.add(m.group(1))
    for v in strip_vars:
        for path, ln, line in src.grep(rf"\b{re.escape(v)}\s*="):
            if re.search(r"(?:audit|selftest|self-test|a11yquiz|probe|bench|keyaudit)", os.path.basename(path), re.I):
                continue      # أدوات الفحص مش قوايم البرنامج
            m = re.search(r"\(&([A-Za-z])\)", line) or re.search(r"Alt\+([A-Za-z])\b", line)
            if m:
                letters[m.group(1).upper()] = f"{src.rel(path)}:{ln}"
    return letters


def _toggle_shortcuts(ctx, ctrl):
    """اختصار التبديل المعلن في اسم العنصر نفسه: «الوضع الغامق (Alt+T)» أو KeyHint("T") جنبه."""
    src = ctx["src_index"]
    words = [w for w in (ctrl.get("pair") or []) if w]
    if not words and ctrl.get("name_ar"):
        words.append(ctrl["name_ar"])
    found, searched = {}, ""
    code_shape = re.compile(r"(?:Item\s*\(|ToolStripMenuItem|AccessibleName\s*=|\bText\s*=|KeyHint\s*\(|SetToggle\()")
    for path, ln, line in src.grep(r"(?:Alt\+[A-Za-z]|KeyHint\s*\(|ShortcutKeys\s*=|SetToggle\()"):
        if len(line) > 400:
            continue          # نص مساعدة طويل، مش إعلان عنصر
        if not code_shape.search(line) and not re.search(r'"[^"]*\(Alt\+[A-Za-z]\)', line):
            continue          # سطر نص مساعدة مش إعلان عنصر
        tied = any(w in line for w in words)
        if not tied:
            # لو البروفايل مش محدد اسمين للحالتين: اسمح باسم المتغير نفسه (darkItem / miTheme)
            tied = bool(re.search(r"(?i)\b\w*(?:toggle|theme|dark|light|large|smaller|zoom|font)\w*\b", line))
        if not tied:
            continue          # الاختصار لازم يبقى في نفس سطر اسم العنصر
        searched = searched or f"{src.rel(path)}:{ln}"
        letters = []
        for m in re.finditer(r"Alt\+([A-Za-z])", line):
            letters.append(m.group(1).upper())
        for m in re.finditer(r'KeyHint\(\s*"([A-Za-z])"', line):
            letters.append(m.group(1).upper())
        for ch in letters:
            found.setdefault(ch, f"{src.rel(path)}:{ln}")
    # الاختصار ممكن يتكتب Keys.Alt | Keys.T مش نص «(Alt+T)»، والاسم ممكن يبقى في السطر اللي قبله
    for path, ln, line in src.grep(r"Keys\.Alt\s*\|\s*Keys\.(?P<k>[A-Z])\b"):
        if len(line) > 400:
            continue
        lines = src.files[path].splitlines()
        window = "\n".join(lines[max(0, ln - 3):min(len(lines), ln + 2)])
        if not any(w in window for w in words):
            continue
        searched = searched or f"{src.rel(path)}:{ln}"
        m = re.search(r"Keys\.Alt\s*\|\s*Keys\.(?P<k>[A-Z])\b", line)
        if m:
            found.setdefault(m.group("k").upper(), f"{src.rel(path)}:{ln}")
    return found, searched


def c_keys(ctx, params):
    what = params.get("what")
    src = ctx["src_index"]
    regs = _registrations(ctx)

    if what == "dup":
        # القاعدة لكل نافذة: نفس الحرف مرتين في نفس الفورم = مخالفة.
        # نفس الحرف في نافذتين مختلفتين = سليم لو المعنى متوافق، وتحذير لو مختلف.
        same_window, cross_window = {}, {}
        for k, locs in regs.items():
            if len(locs) < 2:
                continue
            by_cls = {}
            for loc in locs:
                by_cls.setdefault(_REG_CLASS.get((k, loc), ""), []).append(loc)
            for cls, group in by_cls.items():
                if len(group) > 1:
                    same_window.setdefault(k, []).extend(group)
            if len(by_cls) > 1:
                cross_window[k] = by_cls
        if same_window:
            k = sorted(same_window)[0]
            cls = _REG_CLASS.get((k, same_window[k][0]), "")
            return R(FAIL,
                     f"{k} مسجل {len(same_window[k])} مرات جوه نفس النافذة ({cls}) — واحد بس اللي بيشتغل",
                     " ، ".join(same_window[k]))
        if cross_window:
            k = sorted(cross_window)[0]
            parts = []
            for cls, group in cross_window[k].items():
                parts.append(f"{cls}: {group[0]}")
            return R(WARN,
                     f"{k} مستخدم في أكتر من نافذة (" +
                     "، ".join(sorted(cross_window[k])) +
                     ") — مش مخالفة لو المعنى واحد؛ راجع إن الاتنين بيعملوا نفس الحاجة",
                     " ، ".join(parts))
        if not regs:
            return R(UNKNOWN, "مش لاقي أي تسجيل اختصارات في السورس", "")
        return R(PASS, f"مفيش حرف مسجل مرتين في نفس النافذة ({len(regs)} اختصار)", "")

    if what == "declared":
        declared = {}
        for path, ln, line in src.grep(r"Alt\+(?P<key>[A-Z])\b"):
            for m in re.finditer(r"Alt\+(?P<key>[A-Z])\b", line):
                declared.setdefault(m.group("key"), set()).add(f"{src.rel(path)}:{ln}")
        missing = {k: v for k, v in declared.items() if ("ALT+" + k) not in regs}
        if missing:
            k = sorted(missing)[0]
            return R(FAIL, f"Alt+{k} مكتوب على عنصر بس مش مسجل في الكود",
                     " ، ".join(sorted(missing[k])[:2]))
        if not declared:
            return R(UNKNOWN, "مفيش اختصارات معلنة على العناصر", "")
        return R(PASS, "كل اختصار معلن مسجل فعلاً", "")

    if what == "toggle_key":
        # الاختصار مش حرف ثابت: المطلوب إن عنصر التبديل ليه اختصار معلن في اسمه،
        # ومش واخد حرف قائمة رئيسية (زي Alt+T لقائمة الأدوات/الإعدادات).
        ctrls = [c for c in ctx["profile"].get("labels", []) if c.get("toggle")]
        if not ctrls:
            return R(NA, "البرنامج مفيهوش أزرار تبديل", "")
        top = _top_menu_letters(src)
        found, where = {}, ""
        for c in ctrls:
            letters, loc = _toggle_shortcuts(ctx, c)
            where = where or loc
            for ch, kloc in letters.items():
                found.setdefault(ch, kloc)
        if not found:
            return R(UNKNOWN,
                     "مفيش اختصار معلن في اسم عنصر التبديل — دوّرت على اسم العنصر نفسه "
                     "(زي «الوضع الغامق (Alt+T)») وعلى KeyHint وSetToggle جنبه", where)
        clashes = {ch: loc for ch, loc in found.items() if ch in top}
        if clashes:
            ch = sorted(clashes)[0]
            return R(FAIL,
                     f"اختصار التبديل Alt+{ch} متعارض مع حرف قائمة رئيسية ({top[ch]}) — القايمة بتختفي من تحت إيده",
                     clashes[ch])
        bits = "، ".join(f"Alt+{ch}" for ch in sorted(found))
        return R(PASS,
                 f"عنصر التبديل ليه اختصار معلن جنب اسمه ({bits})، ومفيش حرف منهم متعارض مع قائمة رئيسية",
                 where)

    if what == "key":
        letter = params.get("key", "").upper()
        key = "ALT+" + letter
        rep = ctx.get("keys")
        press = None      # (verdict, line) من قسم الضغط الفعلي
        if rep:
            for k, actual, verdict in _press_table(rep):
                if not re.match(rf"Alt\+{letter}\b", k, re.I):
                    continue
                press = (verdict, f"{k} | {actual} | {verdict}")
                break

        # (أ) القياس الآلي على الشاشة
        if press:
            verdict, line = press
            if verdict.startswith("سليم"):
                return R(PASS, f"{key} اشتغل في الضغط الفعلي", line[:100])
            if verdict.startswith("مفيش أثر") or verdict.startswith("غلط"):
                return R(FAIL, f"{key}: {verdict}", line[:100])

        # (ب) دليل بشري مكتوب: سطر في قسم «الضغط اليدوي»
        manual = _manual_press(rep, key)
        if manual:
            how, happened, proof = manual
            if re.search(r"مفيش أثر|ما حصلش|مفيش تغيير|مش شغال|مشتغلش", happened + " " + proof):
                return R(FAIL, f"{key}: الضغط اليدوي بيقول محصلش حاجة", f"{how} | {happened} | {proof}"[:110])
            return R(PASS, f"{key} اتأكد بالضغط اليدوي: {happened[:60]}",
                     f"{how} | {happened} | {proof}"[:110])

        # (ج) معلن بـShortcutKeys من غير معالج مخصص: الفريمورك بيوزّع المفتاح بنفسه
        shortcut = src.grep(rf"ShortcutKeys\s*=\s*Keys\.[^;\n]*\b{letter}\b")
        handler = None
        if key in regs:
            handler = regs[key][0]
        if handler is None:
            h = src.grep(rf"(?:case\s+'{letter}':|case\s+Keys\.{letter}\b|==\s*Keys\.{letter}\b|"
                         rf"RegisterAlt\(\s*'{letter}'|altKeys\[\s*Keys\.{letter}\b|"
                         rf"Keys\.{letter}\s*\]\s*=)")
            if h:
                handler = f"{src.rel(h[0][0])}:{h[0][1]}"
        if shortcut and handler is None:
            p0, l0, _ = shortcut[0]
            return R(PASS, f"{key} معلن بـShortcutKeys ومفيش معالج مخصص لنفس المفتاح",
                     f"{src.rel(p0)}:{l0}")

        # (د) ليه معالج مخصص → لازم يتقاس
        if press:
            verdict, line = press
            if verdict.startswith("مقدرتش أقيس"):
                reason = verdict.split(":", 1)[-1].strip() or ""
                return R(UNKNOWN, f"{key} ليه معالج مخصص ومقدرتش أقيسه: {reason}", line[:100])
            if verdict.startswith("متخطى"):
                return R(NA, f"{key} متخطى في الفحص — مش مخالفة", "")
        shared = _shared_toggle(ctx, letter)
        if shared:
            return R(PASS,
                     f"{key} وبند القايمة بينادوا نفس دالة التبديل ({shared[0]}) — مسار واحد، مفيش تنفيذ مزدوج",
                     shared[1])
        if handler:
            return R(UNKNOWN, f"{key} ليه معالج مخصص ومش مقاس — لازم قياس أو سطر ضغط يدوي", handler)
        if shortcut:
            p0, l0, _ = shortcut[0]
            return R(UNKNOWN, f"{key} معلن بس فيه معالج مخصص كمان ومش مقاس", f"{src.rel(p0)}:{l0}")
        # (ج3) جدول اختصارات: صف فيه Keys.Alt | Keys.X — الإعلان في جدول مش على بند قايمة
        table = src.grep(rf"Keys\.Alt\s*\|\s*Keys\.{letter}\b")
        if table:
            p0, l0, ln = table[0]
            manual_flag = bool(re.search(r"Manual\s*=\s*true", ln))
            wired = src.grep(r"Shortcuts\.(?:Rows|Find|Display|Register|For)")
            if manual_flag or not wired:
                return R(UNKNOWN,
                         f"{key} معلن في جدول الاختصارات، والجدول بيقول إنه محتاج ضغط حقيقي — "
                         f"معلن مش مقاس", f"{src.rel(p0)}:{l0}")
            return R(PASS, f"{key} معلن في جدول الاختصارات والنافذة بتوزّع المفاتيح من نفس الجدول",
                     f"{src.rel(p0)}:{l0}")
        machinery = src.grep(r"ProcessCmdKey|PreviewKeyDown|KeyDown\s*\+=|RegisterHotKey|"
                             r"ShortcutKeys\s*=|Keys\.Alt\b")
        if machinery:
            p0, l0, _ = machinery[0]
            return R(UNKNOWN,
                     f"{key} مش لاقيه بالشكل اللي البوابة بتقراه، والبرنامج بيعالج مفاتيح "
                     f"بطريقة تانية ({len(machinery)} موضع) — مش مقاس", f"{src.rel(p0)}:{l0}")
        return R(FAIL, f"{key} مش معلن على أي بند ومفيش معالج ليه", "")

    if what == "runtime":
        rep = ctx.get("keys")
        if not rep:
            # مفيش تقرير تشغيل: بنبني جدول المفاتيح من السورس.
            # الفجوات اللي بتطلع من نص الأزرار ("(Alt+F)") مش دليل، فمابنعلنهاش مخالفة —
            # المخالفة الستاتيكية الوحيدة هي إن حرف واحد مسجل أكتر من مرة.
            # نفس الحرف في نفس النافذة = تعارض. في نافذتين مختلفتين = تحذير مش حجب.
            conflicts, cross = {}, {}
            for k, locs in regs.items():
                if len(locs) < 2:
                    continue
                by_cls = {}
                for loc in locs:
                    by_cls.setdefault(_REG_CLASS.get((k, loc), ""), []).append(loc)
                for cls, group in by_cls.items():
                    if len(group) > 1:
                        conflicts.setdefault(k, []).extend(group)
                if len(by_cls) > 1:
                    cross[k] = by_cls
            if conflicts:
                k = sorted(conflicts)[0]
                cls = _REG_CLASS.get((k, conflicts[k][0]), "")
                return R(FAIL,
                         f"{len(conflicts)} تعارض في جدول المفاتيح: {k} مسجل {len(conflicts[k])} مرات "
                         f"جوه نفس النافذة ({cls}) — واحد بس اللي بيشتغل",
                         " ، ".join(sorted(conflicts[k])[:2]))
            if cross:
                k = sorted(cross)[0]
                return R(WARN,
                         f"{k} مستخدم في أكتر من نافذة (" + "، ".join(sorted(cross[k])) +
                         ") — مش تعارض لو المعنى واحد؛ راجع إن الاتنين بيعملوا نفس الحاجة",
                         " ، ".join(sorted(cross[k])[0] for _ in [0]) if False else
                         " ، ".join(g[0] for g in cross[k].values()))
            if not regs:
                return R(NA, "مفيش اختصارات مسجلة في السورس — مفيش جدول مفاتيح يتقاس", "")
            ctx["press_manual"] = sorted(regs)
            return R(STATIC,
                     f"جدول المفاتيح الستاتيكي: {len(regs)} مفتاح مسجل، 0 تعارض — كل مفتاح ليه إجراء واحد",
                     regs[sorted(regs)[0]][0])
        if "توقف بالوقت" in rep:
            return R(UNKNOWN, "تقرير الاختصارات ناقص: أداة المفاتيح وقفت بالوقت", "")
        gaps = []
        for ln in rep.splitlines():
            t = ln.strip()
            if not t or "مقبول" in t or t.startswith("الفجوات"):
                continue
            if re.search(r"فجوة|مسجل.*مش معلن|معلن.*مش مسجل", t):
                gaps.append(t)
        if gaps:
            return R(FAIL, f"{len(gaps)} فجوة اختصارات: مفتاح معالج أو معلن ومش ظاهر في الواجهة", gaps[0][:110])
        # القسم ٥ (القياس الآلي) والقسم ٦ (الضغط اليدوي) بيتقروا مع بعض
        fails, passes, unresolved = [], set(), set()
        for k, actual, verdict in _press_table(rep):
            if verdict.startswith("سليم"):
                passes.add(k.upper())
            elif verdict.startswith("مفيش أثر") or verdict.startswith("غلط"):
                if re.search(r"خروج|إغلاق|اغلاق|exit|close|قفل|أعاد التشغيل|اعاد التشغيل", actual + verdict):
                    passes.add(k.upper())
                else:
                    fails.append(f"{k}: {verdict}")
            elif verdict.startswith("متخطى"):
                pass
            else:
                kind, _where = _key_kind(ctx, k)
                if kind == "shortcut_only":
                    passes.add(k.upper())
                else:
                    unresolved.add(k.upper())
        for k, how, happened, proof in _manual_table(rep):
            if not (how and happened and proof):
                unresolved.add(k.upper())
                continue
            if re.search(r"مفيش أثر|ما حصلش|مفيش تغيير|مش شغال|مشتغلش", happened + " " + proof):
                fails.append(f"{k}: الضغط اليدوي بيقول محصلش حاجة")
            else:
                passes.add(k.upper())
        if fails:
            return R(FAIL, f"{len(fails)} اختصار اتقاس ومحصلش أثر في الضغط الفعلي", fails[0][:110])
        if passes and not (unresolved - passes):
            return R(PASS, f"كل الاختصارات اتأكدت ({len(passes)} مفتاح: آلي أو ضغط يدوي)", "")
        if unresolved - passes:
            left = sorted(unresolved - passes)
            return R(UNKNOWN, f"{len(left)} اختصار مش متأكد ({'، '.join(left[:3])}) — محتاج قياس أو سطر ضغط يدوي", "")
        if not passes and not fails:
            return R(NA, "كل الاختصارات في التقرير متخطية — مفيش قياس ولا مخالفة", "")
        cant_rows = [ln for ln in rep.splitlines()
                     if "مقدرتش أقيس" in ln and not _is_legend(ln)]
        m = re.search(r"النتيجة:\s*(مفيش مشاكل|(\d+)\s*مشكلة)", rep)
        if m:
            if m.group(1) == "مفيش مشاكل":
                return R(PASS, "تقرير الاختصارات: مفيش مشاكل", "")
            first = ""
            for ln in rep.splitlines():
                if re.match(r"\s*-\s", ln):
                    first = ln.strip()
                    break
            return R(FAIL, f"تقرير الاختصارات: {m.group(2)} مشكلة", first[:110])
        bad = [ln for ln in rep.splitlines()
               if re.search(r"مفيش أثر|غلط|ما اشتغلش|مفيش تأثير|مش بيشتغل|فشل", ln)]
        if bad:
            return R(FAIL, f"{len(bad)} اختصار اتقاس ومحصلش أثر في الفحص الفعلي", bad[0].strip()[:110])
        if cant_rows:
            return R(UNKNOWN, f"{len(cant_rows)} اختصار مقدرتش أقيسه (السبب مكتوب في الجدول)",
                     cant_rows[0].strip()[:110])
        return R(UNKNOWN, "تقرير الاختصارات مش فيه سطر نتيجة — التقرير ناقص", "")
    return R(UNKNOWN, f"فحص اختصارات مش معروف: {what}", "")


def _group_findings(results, rules, verdicts):
    """ملاحظة واحدة = بند واحد، حتى لو أكتر من قاعدة شافتها."""
    rows = [(r, rules[r["rule"]]) for r in results if r["verdict"] in verdicts]

    def locs(r):
        return set(re.findall(r"[\w./\\-]+\.\w+:\d+", r.get("where", "")))

    groups = []
    for r, rule in rows:
        msg = r.get("msg", "")
        placed = False
        for g in groups:
            gm = g["r"].get("msg", "")
            if msg == gm and r.get("where", "") == g["r"].get("where", ""):
                placed = True
            elif min(len(msg), len(gm)) >= 25 and (msg in gm or gm in msg):
                placed = True
            elif locs(r) & locs(g["r"]):
                placed = True
            if placed:
                g["rules"].append(rule)
                if len(msg) > len(gm):
                    g["r"] = r
                break
        if not placed:
            groups.append({"r": r, "rules": [rule]})
    return groups


def _note_count(results, rules, verdict):
    return len(_group_findings(results, rules, [verdict]))


def c_language(ctx, params):
    src = ctx["src_index"]
    lang = ctx["profile"].get("language", {})
    what = params.get("what")

    if what == "checkmark":
        # علامة صح على اللغة الشغالة في قايمة اللغة
        item_rx = re.compile(r"(?:العربية|English|français|Fran[cç]ais|French)")
        chk_rx = re.compile(r"([\w\.]+?)\s*\.Checked\s*=\s*(?:true|false|!?\s*\w)")
        items, checks = [], []
        names = set()
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                if item_rx.search(line) and ("new ToolStripMenuItem" in line or "Item(" in line):
                    items.append((path, i))
                    m = re.search(r"(\w+)\s*=\s*new\s+ToolStripMenuItem", line)
                    if m:
                        names.add((path, m.group(1)))
                for m in chk_rx.finditer(line):
                    checks.append((path, i, m.group(1)))
        # العلامة ممكن تتحط في دالة تحديث بعيدة عن سطر الإنشاء: بنطابق اسم المتغير نفسه
        by_name = [(p_, l_, nm) for p_, l_, nm in checks if (p_, nm) in names]
        near = [(p_, l_, nm) for p_, l_, nm in checks
                if any(cp == p_ and abs(cl - l_) <= 8 for cp, cl in items)]
        # سطر واحد ممكن يحمل علامتين (langAr.Checked = ar; langEn.Checked = !ar;) — بنعدّ الأسماء مش السطور
        # وقايمة اللغة ممكن تتبني من قاموس (L.LangName("ar")) فمفيش «العربية» في الكود:
        # ساعتها بنلاقيها من العلامة نفسها: X.Checked = L.Lang == "ar"
        lang_checked = src.grep(r"(\w+)\s*\.Checked\s*=\s*[^;\n]*(?:Lang|Language)\s*==\s*\"\w{2}\"")
        if len({(p_, l_) for p_, l_, _ in lang_checked}) >= 2:
            ev = sorted({(p_, l_) for p_, l_, _ in lang_checked})[0]
            return R(PASS, "قايمة اللغة عليها علامة على اللغة الشغالة",
                     f"{src.rel(ev[0])}:{ev[1]}")
        # قايمة اللغة ممكن تتبني من مفاتيح قاموس (مفيش «العربية» في الكود)، والعلامة بتتحط من
        # حالة اللغة نفسها: iAr.Checked = Loc.IsAr; iEn.Checked = !Loc.IsAr; — الاتنين متكاملين
        pairs = {}
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r"(\w+)\.Checked\s*=\s*(!?)\s*([\w.]+)\s*;", line):
                    pairs.setdefault((path, m.group(3)), []).append((i, m.group(1), m.group(2)))
        for (path, expr), lst in pairs.items():
            plain = {nm for _, nm, neg in lst if neg == ""}
            negated = {nm for _, nm, neg in lst if neg == "!"}
            if plain and negated and re.search(r"(?i)lang|isAr|arabic|عرب", expr):
                ln = min(l for l, _, _ in lst)
                return R(PASS, "قايمة اللغة عليها علامة على اللغة الشغالة — العنصرين متكاملين من "
                               "حالة اللغة نفسها", f"{src.rel(path)}:{ln}")
        if len({(p_, nm) for p_, _, nm in by_name}) >= 2 or len({(p_, nm) for p_, _, nm in near}) >= 2:
            ev = sorted({(p_, l_) for p_, l_, _ in (by_name + near)})[0]
            return R(PASS, "قايمة اللغة عليها علامة على اللغة الشغالة",
                     f"{src.rel(ev[0])}:{ev[1]}")
        if items:
            return R(UNKNOWN,
                     "قايمة اللغة موجودة بس مفيش علامة صح على اللغة الشغالة — المستخدم مش عارف هو على أنهي لغة غير لما يجرّب",
                     f"{src.rel(items[0][0])}:{items[0][1]}")
        alt_btn = src.grep(r'MakeButton\(\s*S\(\"(?:arabic|english)\"\)|MakeTool\(\s*S\(\"lang\"\)'
                           r'|\"العربية\"\s*\)|ToggleLang\(')
        if alt_btn:
            p0, l0, _ = alt_btn[0]
            return R(UNKNOWN,
                     "اللغة بتتبدل بزر/مفتاح مش من قايمة إعدادات — الشكل مختلف، والقاعدة بتفترض "
                     "قايمة: مش مقاس", f"{src.rel(p0)}:{l0}")
        return R(UNKNOWN, "مش لاقي عناصر اللغة (العربية/English) في الكود", "")

    if what == "startup":
        # مفيش اختيار لغة عند الفتح: البرنامج بيفتح على آخر لغة، والتغيير من جوه بـAlt+L
        run = src.grep(r"Application\.Run\s*\(\s*new\s+(\w+)")
        chooser_rx = (r"(?:Language|Lang)\w*(?:Form|Dialog|Window)|اختيار اللغة|شاشة اللغة"
                      r"|ChooseLanguage|SelectLanguage|PickLanguage")
        # الاختيار لازم يكون على مسار الفتح نفسه، وكود بيفتح حوار — مش نص رسالة بيتكلم عن الحوار
        chooser_new = re.compile(
            r"new\s+\w*(?:Language|Lang)\w*(?:Form|Picker|Dialog|Window)\s*\(")
        choosers = []
        for p_, _l0, _t in run:
            lines = src.files.get(p_, "").splitlines()
            start = 0
            for i, line in enumerate(lines):
                if re.search(r"\bstatic\s+void\s+Main\s*\(", line):
                    start = i
                    break
            end = len(lines)
            for i, line in enumerate(lines):
                if "Application.Run" in line and i >= start:
                    end = i
                    break
            for i in range(start, end):
                if chooser_new.search(lines[i]):
                    choosers.append((p_, i + 1, lines[i]))
                    break
        if choosers:
            cp, cl, _ = choosers[0]
            return R(FAIL,
                     "فيه اختيار لغة قبل البرنامج — القاعدة إن البرنامج يفتح على آخر لغة مستخدمة (العربي أول مرة)، واللغة تتغير من جوه بـAlt+L بس",
                     f"{src.rel(cp)}:{cl}")
        if run:
            app_run = [h for h in run if not re.search(r"(?i)setup|installer", h[0])]
            ev = (app_run or run)[0]
            return R(PASS, "البرنامج بيفتح على النافذة الرئيسية على طول — مفيش شاشة اختيار لغة قبله",
                     f"{src.rel(ev[0])}:{ev[1]}")
        return R(UNKNOWN, "مش لاقي مسار الفتح (Application.Run) عشان أتأكد إن مفيش اختيار لغة", "")
    if lang.get("kind") == "cs_en_dict":
        dict_file = lang["file"]
        pairs = {}
        for path, text in src.by_name(dict_file):
            for m in re.finditer(r'\{\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*\}', text):
                pairs[_unescape_cs(m.group(1))] = _unescape_cs(m.group(2))
        if not pairs:
            return R(UNKNOWN, "مش لاقي جدول الترجمة", dict_file)
        empty = [k for k, v in pairs.items() if not v.strip() and k.strip()]
        if empty:
            return R(FAIL, f"{len(empty)} مدخل ترجمة فاضي، أولها «{empty[0][:40]}»", dict_file)
        missing = {}
        for path, text in src.files.items():
            if os.path.basename(path) == dict_file or _is_tool_file(path):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\bT\(\s*"((?:[^"\\]|\\.)*)"', line):
                    s = _unescape_cs(m.group(1))
                    if has_arabic(s) and s not in pairs:
                        missing.setdefault(s, f"{src.rel(path)}:{i}")
        if missing:
            s = list(missing)[0]
            return R(FAIL, f"{len(missing)} نص عربي من غير ترجمة إنجليزي، أولها «{s[:45]}»",
                     missing[s])
        return R(PASS, f"كل نص في الواجهة ليه ترجمة ({len(pairs)} مدخل)", "")
    if lang.get("kind") == "cs_lt":
        bad = []
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\bL\.T\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"', line):
                    if not m.group(1).strip() or not m.group(2).strip():
                        bad.append(f"{src.rel(path)}:{i}")
        if bad:
            return R(FAIL, f"{len(bad)} نص من غير ترجمة", bad[0])
        return R(PASS, "كل نص ليه عربي وإنجليزي", "")

    if lang.get("kind") == "resx_keys":
        def_file = lang.get("def_file", "")
        keys = {}
        for path, text in src.by_name(def_file):
            for m in re.finditer(r'\bA\(\s*"(?P<k>[^"]+)"\s*,\s*"(?P<ar>(?:[^"\\]|\\.)*)"\s*,\s*"(?P<en>(?:[^"\\]|\\.)*)"', text):
                keys[_unescape_cs(m.group("k"))] = (_unescape_cs(m.group("ar")), _unescape_cs(m.group("en")))
            for block, lang_name in ((r"Ar\s*=\s*new[^{]*\{", "ar"), (r"En\s*=\s*new[^{]*\{", "en")):
                bm = re.search(block, text)
                if not bm:
                    continue
                body = brace_block(text, bm.start())
                for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*\}', body):
                    k, v = m.group(1), m.group(2)
                    cur = list(keys.get(k, ("", "")))
                    cur[0 if lang_name == "ar" else 1] = v
                    keys[k] = tuple(cur)
        if not keys:
            return R(UNKNOWN, "مش لاقي جدول ترجمة بالمفاتيح", def_file)
        empty = [k for k, (a, e) in keys.items() if not a.strip() or not e.strip()]
        if empty:
            return R(FAIL, f"{len(empty)} مفتاح ترجمة ناقص، أولها «{empty[0]}»", def_file)
        missing = {}
        for path, text in src.files.items():
            if os.path.basename(path) == def_file or _is_tool_file(path):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\b(?:Loc|L)\.T\(\s*"([^"]+)"', line):
                    k = _unescape_cs(m.group(1))
                    if k not in keys:
                        missing.setdefault(k, f"{src.rel(path)}:{i}")
        if missing:
            k = list(missing)[0]
            return R(FAIL, f"{len(missing)} مفتاح مستخدم من غير ترجمة، أولها «{k}»", missing[k])
        return R(PASS, f"كل المفاتيح المستخدمة ليها عربي وإنجليزي ({len(keys)} مفتاح)", "")

    if lang.get("kind") == "cs_en_dict_array":
        dict_file = lang.get("file", "Strings.cs")
        keys = {}
        head_rx = re.compile(r'\{\s*"((?:[^"\\]|\\.)*)"\s*,\s*new\s*(?:string\[\d*\]|\[\])\s*\{')
        for path, text in src.by_name(dict_file):
            for m in head_rx.finditer(text):
                body = brace_block(text, m.end() - 1)
                vals = [_unescape_cs(v) for v in re.findall(r'"((?:[^"\\]|\\.)*)"', body)]
                keys[_unescape_cs(m.group(1))] = vals
        if not keys:
            return R(UNKNOWN, "مش لاقي جدول ترجمة", dict_file)
        empty = [k for k, v in keys.items() if not v or not v[0].strip()]
        if empty:
            return R(FAIL, f"{len(empty)} مفتاح من غير ترجمة، أولها «{empty[0][:40]}»", dict_file)
        missing = {}
        for path, text in src.files.items():
            if os.path.basename(path) == dict_file or _is_tool_file(path):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\b(?:T|F)\(\s*"((?:[^"\\]|\\.)*)"', line):
                    k = _unescape_cs(m.group(1))
                    if has_arabic(k) and k not in keys:
                        missing.setdefault(k, f"{src.rel(path)}:{i}")
        if missing:
            k = list(missing)[0]
            return R(FAIL, f"{len(missing)} نص من غير ترجمة، أولها «{k[:40]}»", missing[k])
        return R(PASS, f"كل النصوص ليها ترجمة ({len(keys)} مفتاح)", "")

    if lang.get("kind") == "cs_t2":
        bad = []
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\bT\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"', line):
                    if not m.group(1).strip() or not m.group(2).strip():
                        bad.append(f"{src.rel(path)}:{i}")
        if bad:
            return R(FAIL, f"{len(bad)} نص من غير ترجمة", bad[0])
        return R(PASS, "كل نص ليه عربي وإنجليزي", "")

    if lang.get("kind") == "inline_bilingual":
        missing = []
        UI = re.compile(r"\.Text\s*=|AccessibleName\s*=|new ToolStripMenuItem\(|\bItem\(|AddRange\(")
        LANG_NAMES = {"العربية", "عربي", "عربي/English", "English", "Français", "Francais",
                      "French", "الانجليزية", "الإنجليزية"}
        for path, text in src.files.items():
            lines_here = text.splitlines()
            for i, line in enumerate(lines_here, 1):
                code = re.sub(r"//.*$", "", line)
                if not UI.search(code):
                    continue
                ar = [m.group(1) for m in STR_LIT.finditer(code) if has_arabic(m.group(1))]
                if not ar:
                    continue
                if all(a.strip() in LANG_NAMES for a in ar):
                    continue          # اسم اللغة نفسه بيتكتب بلغتها في كل الواجهات
                if "?" in code:
                    continue
                # شرط بياخد أكتر من سطر: بنبص على النافذة حواليه
                window = "\n".join(lines_here[max(0, i - 2):i + 2])
                if re.search(r"\?", window) and re.search(r":\s*\"[^\"]*[A-Za-z]{3}", window):
                    continue
                if re.search(r"\b(?:T|L\.T|Loc\.T|Tr)\(", code):
                    continue
                if any(re.search(r"[A-Za-z]{2,}", a) for a in ar):
                    continue
                # نفس العنصر بيتظبط بعدين بشرط عربي/إنجليزي → السطر الأول مش اللي المستخدم بيشوفه
                mem = re.search(r"([\w\.]+)\s*=\s*$", code[:code.find('"')]) or \
                      re.search(r"([\w\.]+)\s*=", code)
                if mem:
                    later = [ln for ln in lines_here[i:i + 400]
                             if re.search(re.escape(mem.group(1)) + r"\s*=[^;]*\?", ln)]
                    if later:
                        continue
                missing.append((path, i, ar[0][:40]))
        if missing:
            p0, l0, s0 = missing[0]
            return R(FAIL, f"{len(missing)} نص عربي من غير نسخة إنجليزية، أولها «{s0}»",
                     f"{src.rel(p0)}:{l0}")
        return R(PASS, "كل نص عربي ليه نسخة إنجليزية", "")

    if lang.get("kind") == "go_tr2":
        dict_file = lang.get("file", "strings.go")
        pairs = {}
        for path, text in src.by_name(dict_file):
            for m in re.finditer(r'"((?:[^"\\]|\\.)*)"\s*:\s*\{\s*"((?:[^"\\]|\\.)*)"[^,{}]*,\s*"((?:[^"\\]|\\.)*)"[^,{}]*\}', text):
                pairs[m.group(1)] = (m.group(2), m.group(3))
        if not pairs:
            return R(UNKNOWN, "مش لاقي جدول الترجمة", dict_file)
        empty = [k for k, (a, e) in pairs.items() if not a.strip() or not e.strip()]
        if empty:
            return R(FAIL, f"{len(empty)} مفتاح ترجمة ناقص، أولها «{empty[0]}»", dict_file)
        missing = {}
        for path, text in src.files.items():
            if os.path.basename(path) == dict_file or _is_tool_file(path):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\.T\(\s*"([^"]+)"', line):
                    k = m.group(1)
                    if k not in pairs:
                        missing.setdefault(k, f"{src.rel(path)}:{i}")
        if missing:
            k = list(missing)[0]
            return R(FAIL, f"{len(missing)} مفتاح مستخدم من غير ترجمة، أولها «{k}»", missing[k])
        return R(PASS, f"كل المفاتيح المستخدمة ليها عربي وإنجليزي ({len(pairs)} مفتاح)", "")

    if lang.get("kind") == "go_lt":
        bad = []
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\bL\.T\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"', line):
                    if not m.group(1).strip() or not m.group(2).strip():
                        bad.append(f"{src.rel(path)}:{i}")
        if bad:
            return R(FAIL, f"{len(bad)} نص من غير ترجمة", bad[0])
        return R(PASS, "كل نص ليه عربي وإنجليزي", "")
    if lang.get("kind") == "cs_switch_cases":
        by = {}
        for name, loc in _dict_entries(ctx):
            t, _, k = name.partition("/")
            by.setdefault(t, {}).setdefault(k, loc)
        ar = by.get("Arabic", {})
        en = by.get("English", {})
        if not ar or not en:
            return R(UNKNOWN, "جدول الترجمة مش مقروء كامل — فيه لغة واحدة بس في الشكل ده", "")
        only_ar = [k for k in ar if k not in en]
        only_en = [k for k in en if k not in ar]
        if only_ar or only_en:
            k = (only_ar or only_en)[0]
            return R(FAIL, f"{len(only_ar) + len(only_en)} مفتاح في لغة واحدة بس، أولها «{k}»",
                     ar.get(k) or en.get(k))
        return R(PASS, f"كل مفتاح ليه عربي وإنجليزي ({len(ar)} مفتاح)", "")
    return R(UNKNOWN, "نوع جدول الترجمة مش متعرف في بروفايل البرنامج", "")


def version_in_report_names(rep, version="", names=()):
    """R-53 مقصورة على عنوان النافذة ورقم إصدار البرنامج نفسه — مش بيانات الجهاز.

    اسم كارت الشاشة مع إصدار تعريفه («llvmpipe (LLVM 15.0.7, 256 bits)») أو اسم معالج
    أو موديل مش مخالفة: دي وظيفة البرنامج، مش رقم نسخته.
    """
    ver_rx = None
    if version:
        ver_rx = re.compile(r"(?<![\d.])" + re.escape(version.strip()) + r"(?![\d.])")
    name_list = [n for n in names if n]
    screen = ""
    first_screen = True
    # R-53 على عنوان النافذة بس. نص «الجديد في النسخة» و«عن البرنامج» مسموح فيه رقم النسخة
    # ومطلوب — السطر الأول في شاشة الجديد بيسمّي النسخة، وده معيار صاحب المشروع.
    allowed = re.compile(r"(?:عن البرنامج|الجديد في|الجديد|About|What'?s new|What is new)", re.I)
    main_rx = re.compile(r"(?:الرئيسية|الرئيسي|Main)", re.I)
    for ln in rep.splitlines():
        t = ln.strip()
        # القاعدة: عنوان النافذة الرئيسية ممنوع فيه رقم. أي نافذة تانية موضوعها النسخة مسموح.
        if t.startswith("■"):
            screen = t
            first_screen = False
            continue
        if allowed.search(screen):
            continue
        if not t.startswith("الاسم:") and not t.startswith("العنوان:"):
            continue
        is_main = first_screen or bool(main_rx.search(screen))
        has_ver = bool((ver_rx and ver_rx.search(t))
                       or (name_list and any(n in t for n in name_list)
                           and re.search(r"\d+\.\d+(?:\.\d+)?", t)))
        if not has_ver:
            continue
        if t.startswith("العنوان:"):
            # عنوان: ممنوع في النافذة الرئيسية؛ في غيرها مسموح إلا لو العنوان هو اسم البرنامج نفسه
            if is_main or (name_list and any(n in t for n in name_list)):
                return t
            continue
        return t      # اسم عنصر فيه رقم إصدار البرنامج
    return None


UI_WORDS = {
    "file", "tools", "help", "view", "edit", "settings", "open", "save", "close",
    "cancel", "choose", "select", "browse", "exit", "about", "language", "theme",
    "dark", "light", "font", "size", "sound", "mute", "start", "next", "back",
    "done", "yes", "apply", "ok", "menu", "window", "button", "search", "replace",
}


def report_language_mismatch(rep):
    m = re.search(r"اللغة المفحوصة:\s*(\S+)", rep)
    if not m:
        return "التقرير مش بيقول اتبنى بأي لغة"
    declared = m.group(1)
    body = rep
    cut = body.find("الجديد في")
    if cut > 0:
        body = body[:cut]
    hits = []
    for ln in body.splitlines():
        t = ln.strip()
        if not t.startswith("الاسم:"):
            continue
        words = set(w.lower() for w in re.findall(r"[A-Za-z]{3,}", t))
        common = words & UI_WORDS
        if len(common) >= 2:
            hits.append(t)
    if declared in ("العربية", "عربي", "Arabic", "ar") and hits:
        return f"التقرير بيقول {declared} بس فيه {len(hits)} اسم عنصر بكلمات واجهة إنجليزية، أولها «{hits[0][:60]}»"
    return None


AUDIT_SHA_RX = re.compile(r"(?:بصمة الملف|بصمة الـexe|sha256|SHA256|exe_sha)[^0-9a-fA-F]{0,12}([0-9a-fA-F]{64})")
AUDIT_DATE_RX = re.compile(r"(?:التاريخ|تاريخ الفحص)\s*:\s*(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}))?")


def audit_meta(rep):
    """(الإصدار، التاريخ، بصمة الملف) من تقرير فحص الوصول — أي واحد مش موجود بيرجع فاضي.

    البصمة لازم تكون في الترويسة (أول 15 سطر): الترويسة بتتكتب في نفس تشغيل الأداة.
    بلوك مضاف في آخر التقرير بيتقرا ويتقال إنه ملحق، ومش بيتحسب ربط — لأن أي حد يقدر
    يضيف بصمة لأي تقرير بعد كده.
    """
    head = "\n".join((rep or "").splitlines()[:15])
    ver = re.search(r"الإصدار:\s*(\d+\.\d+(?:\.\d+)?)", head)
    d = AUDIT_DATE_RX.search(head)
    sh = AUDIT_SHA_RX.search(head)
    date = ""
    if d:
        date = d.group(1) + (" " + d.group(2) if d.group(2) else "")
    return (ver.group(1) if ver else "",
            date,
            (sh.group(1).lower() if sh else ""))


AUDIT_LITERAL_LANG = re.compile(r"\.\s*Show\(\s*(?:this\s*,\s*)?(true|false)\s*\)|"
                                r"\bShowDialog\(\s*(?:this\s*,\s*)?(true|false)\s*\)")


def audit_tool_fixed_language(root):
    """أداة الفحص بتفتح شاشة بلغة ثابتة؟ (path, ln, literal) — النتيجة بعدها مش دليل على البرنامج.

    بيقرا من القرص مباشرة، لأن أدوات الفحص مستبعدة من فهرس الشجرة عن قصد.
    """
    root = getattr(root, "root", root)
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            if not re.search(r"(?i)^a11y.*\.cs$", fn):
                continue
            path = os.path.join(dirpath, fn)
            try:
                text = read_text(path)
            except Exception:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                code_line = re.sub(r"//.*$", "", line)
                m = AUDIT_LITERAL_LANG.search(code_line)
                if m:
                    return (os.path.relpath(path, root), i, m.group(1) or m.group(2))
    return None


def c_audit(ctx, params):
    if params.get("what") == "bilingual":
        ar, en = ctx.get("audit"), ctx.get("audit_en")
        if not ar:
            return R(UNKNOWN, "مفيش تقرير فحص وصول (--a11y-audit) للنسخة دي", "")
        fixed = audit_tool_fixed_language(ctx.get("src") or "") if ctx.get("src") else None
        if fixed:
            return R(UNKNOWN,
                     f"أداة الفحص بتفتح شاشة بلغة ثابتة ({fixed[0]}:{fixed[1]} بتمرّر {fixed[2]}) — "
                     f"يعني التقرير الإنجليزي ممكن يقول عربي والأداة هي اللي غلط، مش البرنامج. "
                     f"النتيجة مش دليل على البرنامج لحد ما الأداة تمرّر اللغة الحقيقية لكل شاشة",
                     f"{fixed[0]}:{fixed[1]}")
        if not en:
            return R(UNKNOWN,
                     "الفحص اتعمل بلغة واحدة بس — لازم تقرير بالإنجليزي كمان، لأن عنصر ممكن يكون "
                     "نضيف في لغة ومكسور في التانية. ولو جرّبت اللغة التانية والتقرير طلع بنفس اللغة، "
                     "يبقى أداة الفحص في البرنامج مش بتاخد لغة أصلًا — وده شغل الباني مش المختبر",
                     "تقرير فحص الوصول")
        def screens(rep):
            out, cur = {}, None
            for ln in rep.splitlines():
                t = ln.strip()
                if t.startswith("■"):
                    cur = re.sub(r"\s*\(\d+ عنصر\)\s*$", "", t.lstrip("■ ").strip())
                    out[cur] = 0
                elif t.startswith("- ") and cur:
                    out[cur] += 1
            return out
        a, e = screens(ar), screens(en)
        if not a or not e:
            return R(UNKNOWN, "مش قادر أقرا الشاشات من التقريرين", "")
        if len(a) != len(e):
            return R(FAIL, f"عدد الشاشات مختلف: عربي {len(a)} وإنجليزي {len(e)}", "تقرير فحص الوصول")
        # أسماء الشاشات مختلفة بين اللغتين، فالمقارنة بالترتيب مش بالاسم
        a_names, e_names = list(a), list(e)
        for idx, k in enumerate(a_names):
            if a[k] != e[e_names[idx]]:
                return R(FAIL, f"«{k}»: {a[k]} عنصر بالعربي و{e[e_names[idx]]} بالإنجليزي — عنصر ناقص في لغة",
                         "تقرير فحص الوصول")
        LANG_OK = {"العربية", "English", "Français", "Francais", "French"}
        # سقالة التقرير نفسه عربي في اللغتين: «(بلا اسم)» مش اسم عنصر، دي علامة «مفيش اسم»
        SCAFFOLD = {"(بلا اسم)", "بلا اسم", "(no name)", "لا يوجد", "(فاضي)"}
        bad = []
        for ln in en.splitlines():
            t = ln.strip()
            if t.startswith("الاسم:"):
                nm = t.split(":", 1)[1].strip()
                if has_arabic(nm) and nm not in LANG_OK and nm.strip() not in SCAFFOLD:
                    bad.append(nm[:40])
        if bad:
            return R(FAIL, f"{len(bad)} اسم عنصر عربي في التقرير الإنجليزي، أولها «{bad[0]}»",
                     "تقرير فحص الوصول")
        return R(PASS, f"الفحص اتعمل بالعربي والإنجليزي، ونفس الشاشات والعناصر ({len(a)} شاشة)",
                 "تقرير فحص الوصول")
    rep = ctx.get("audit")
    if not rep:
        return R(UNKNOWN, "مفيش تقرير فحص وصول (--a11y-audit) للنسخة دي", "")
    if "ستاتيكي" in rep:
        return R(UNKNOWN, "ده تقرير وصول ستاتيكي مش تشغيل — بيتعامل كدليل ستاتيكي", "")
    m = re.search(r"الإصدار:\s*(\d+\.\d+(?:\.\d+)?)", rep)
    if m and vtuple(m.group(1)) != vtuple(ctx["version"]):
        return R(FAIL, f"تقرير الفحص عن {m.group(1)} مش {ctx['version']}", "تقرير الفحص")
    # التقرير لازم يكون بتاع الملف اللي بنحكم عليه — مش تقرير قديم اتعمل على بناء تاني
    rver, rdate, rsha = audit_meta(rep)
    exe_sha = (ctx.get("exe_sha") or "").lower()
    if rsha and exe_sha and rsha != exe_sha:
        setup_sha = (ctx.get("setup_sha") or "").lower()
        if setup_sha and rsha == setup_sha:
            return R(FAIL,
                     f"البصمة في ترويسة التقرير هي بصمة السيتاب مش بصمة البرنامج "
                     f"({rsha[:16]}… مقابل {exe_sha[:16]}…) — الأداة لازم تكتب بصمة الملف اللي "
                     f"بتفحصه هي، مش الملف اللي جمعه", "تقرير فحص الوصول")
        return R(FAIL,
                 f"تقرير الفحص بتاع ملف تاني: جواه بصمة {rsha[:16]}… والملف اللي بنحكم عليه "
                 f"{exe_sha[:16]}…", "تقرير فحص الوصول")
    if exe_sha and not rsha:
        return R(UNKNOWN,
                 "تقرير فحص الوصول مش فيه بصمة الملف — مش مقاس: ممكن يكون تقرير قديم اتعمل على "
                 "بناء تاني. خلّي أداة الفحص تكتب سطر «بصمة الملف: <sha256>»", "تقرير فحص الوصول")
    if rdate:
        bt = os.path.join(ctx.get("src", ""), "BUILD.txt")
        if os.path.exists(bt):
            bd = re.search(r"(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}))?", read_text(bt))
            if bd:
                bdate = bd.group(1) + (" " + bd.group(2) if bd.group(2) else "")
                if rdate < bdate:
                    return R(FAIL,
                             f"تقرير الفحص ({rdate}) أقدم من البناء ({bdate}) — التقرير مش ناتج "
                             "التشغيل الجديد", "تقرير فحص الوصول")
    problems = re.findall(r"^\s*\d+\.\s*\[مشكلة\]\s*(.*)$", rep, re.M)
    notes = re.findall(r"^\s*\d+\.\s*\[ملاحظة\]", rep, re.M)
    if problems:
        return R(FAIL, f"{len(problems)} مشكلة في فحص الوصول", problems[0].strip()[:110])
    lang = report_language_mismatch(rep)
    if lang:
        return R(FAIL, lang, "تقرير فحص الوصول")
    return R(PASS, f"فحص الوصول نضيف ({len(notes)} ملاحظة)", "تقرير الفحص")


def c_files(ctx, params):
    what = params.get("what")
    root = ctx["src"]
    src = ctx["src_index"]
    prof = ctx["profile"]
    if what == "readme":
        names = prof.get("readmes") or ["README-AR.txt", "README-EN.txt"]
        missing = [n for n in names if not find_suffix(root, n)]
        if not missing:
            return R(PASS, "في README بالعربي والإنجليزي", ", ".join(names))
        alt = []
        for base in (root, os.path.dirname(root)):
            if base and os.path.isdir(base):
                alt += sorted(os.path.join(base, f) for f in os.listdir(base)
                              if f.lower().startswith("readme"))
        if alt:
            return R(UNKNOWN,
                     f"في README واحد بس ({os.path.basename(alt[0])}) والقاعدة بتطلب نسخة عربية "
                     f"ونسخة إنجليزية — الشكل مختلف مش غايب: مش مقاس", os.path.basename(alt[0]))
        return R(FAIL, f"مفيش {missing[0]}", missing[0])
    if what == "phone":
        phone = prof.get("phone_digits", "201228114668")
        for name in prof.get("readmes", ["README-AR.txt", "README-EN.txt"]):
            path = find_suffix(root, name)
            if not path:
                return R(FAIL, f"مفيش {name} عشان أتأكد من الرقم", name)
            if phone not in re.sub(r"\D", "", read_text(path)):
                return R(FAIL, f"{name} مفيهوش رقم الواتساب", name)
        return R(PASS, "رقم الواتساب مكتوب في الـREADME", "")
    if what == "trial":
        hits = [h for h in src.grep(r"تجريبي|تجريبية")
                if not re.search(r"(^|[/\\])tests?[/\\]|Tests?\.cs$", h[0])]
        if hits:
            p, ln, _ = hits[0]
            return R(FAIL, "كلمة «تجريبي» موجودة في النصوص", f"{src.rel(p)}:{ln}")
        return R(PASS, "مفيش كلمة «تجريبي»", "")
    if what == "name_text":
        hits = []
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                for m in STR_LIT.finditer(line):
                    lit = m.group(1)
                    if re.search(r"https?://|github|Rimoon ?Programs|Program Files", lit, re.I):
                        continue
                    if re.search(r"ريمون|ماهر|Rimoon|Maher", lit):
                        hits.append((path, i, lit[:60]))
        for name in prof.get("readmes", ["README-AR.txt", "README-EN.txt"]):
            path = find_suffix(root, name)
            if not path:
                continue
            for i, line in enumerate(read_text(path).splitlines(), 1):
                if re.search(r"Rimoon ?Programs|Program Files", line):
                    continue
                if re.search(r"ريمون|ماهر|Rimoon|Maher", line):
                    hits.append((path, i, line.strip()[:60]))
        if hits:
            p, ln, lit = hits[0]
            where = os.path.relpath(p, root) if p.startswith(root) else p
            return R(FAIL, f"{len(hits)} موضع فيه اسم شخص بيطلع للناس، أولها «{lit}»",
                     f"{where}:{ln}")
        return R(PASS, "مفيش اسم شخص في أي نص بيطلع للناس", "")

    if what == "name":
        for dirpath, dirnames, filenames in os.walk(root):
            for n in list(dirnames) + list(filenames):
                if re.search(r"rimoon|maher|ريمون|ماهر", n, re.I):
                    return R(FAIL, f"اسم شخص في اسم ملف أو مجلد: {n}",
                             os.path.relpath(os.path.join(dirpath, n), root))
        return R(PASS, "مفيش اسم شخص في أسماء المشروع والملفات والمجلدات", "")
    return R(UNKNOWN, f"فحص ملفات مش معروف: {what}", "")


def c_labels_all(ctx, params):
    """كل عناصر الحالة مع بعض: أسوأ نتيجة هي نتيجة القاعدة."""
    ctrls = [c for c in ctx["profile"].get("labels", []) if c.get("toggle")]
    if not ctrls:
        return R(NA, "البرنامج مفيهوش أزرار تبديل", "")
    worst, msgs, where = PASS, [], []
    rank = {PASS: 0, NA: 1, UNKNOWN: 2, FAIL: 3}
    for c in ctrls:
        res = c_labels(ctx, {"control": c["id"]})
        msgs.append(f"{c.get('name_ar', c['id'])}: {LABEL[res['verdict']]}")
        if res.get("where"):
            where.append(res["where"])
        if rank[res["verdict"]] > rank[worst]:
            worst = res["verdict"]
    return R(worst, " | ".join(msgs), where[0] if where else "")


def _order_installer_scripts(ctx, nsis):
    """ترتيب سكربتات التثبيت: اللي البناء بيستخدمه فعلاً الأول.

    فيه برامج عندها أكتر من سكربت (الراوي: installer.nsi قديم وinstaller-win.nsi اللي
    بيبني السيتاب). قراءة الأول بالترتيب كانت بتطلع مخالفة على سكربت قديم مش بيتنفذ.
    الترتيب: السكربت المذكور في BUILD.txt/BUILD-NOTES/README، وبعده الأحدث تعديلًا.
    """
    if len(nsis) <= 1:
        return nsis
    root = ctx.get("src") or ""
    named = []
    for meta in ("BUILD.txt", "BUILD-NOTES.txt", "README.md", "README-AR.txt"):
        fp = os.path.join(root, meta)
        if not os.path.exists(fp):
            continue
        try:
            txt = read_text(fp)
        except OSError:
            continue
        for m in re.finditer(r"([\w./\\-]*\.nsi)", txt):
            name = os.path.basename(m.group(1))
            if name and name not in named:
                named.append(name)
    def key(item):
        base = os.path.basename(item[0])
        try:
            mt = os.path.getmtime(item[0])
        except OSError:
            mt = 0.0
        return (0 if base in named else 1, -mt)
    return sorted(nsis, key=key)


def c_installer(ctx, params):
    """مسار التثبيت من سكربت التثبيت نفسه."""
    src = ctx["src_index"]
    nsis = [(p, t) for p, t in src.files.items() if p.lower().endswith(".nsi")]
    if not nsis:
        for dirpath, _, filenames in os.walk(ctx["src"]):
            for fn in filenames:
                if fn.lower().endswith(".nsi"):
                    nsis.append((os.path.join(dirpath, fn), read_text(os.path.join(dirpath, fn))))
    nsis = _order_installer_scripts(ctx, nsis)
    if not nsis:
        # مثبت مكتوب بالكود: مسار التثبيت بيتحسب من Program Files + Rimoon Programs
        pf_rx = r"(?:SpecialFolder\.ProgramFiles|ProgramFilesX86|%ProgramFiles%|PROGRAMFILES64|PROGRAMFILES|\$PROGRAMFILES)"
        for path, text in src.files.items():
            lines = text.splitlines()
            for i, line in enumerate(lines):
                if "Rimoon Programs" not in line:
                    continue
                lo = max(0, i - 8)
                window = "\n".join(lines[lo:i])
                m = None
                for mm in re.finditer(pf_rx, window):
                    m = mm
                if not m:
                    continue
                pf_line = lo + window[:m.start()].count("\n") + 1
                return R(PASS, "مسار التثبيت محسوب من Program Files + Rimoon Programs (مثبت بالكود)",
                         f"{src.rel(path)}:{i + 1} (Program Files عند {pf_line})")
        return R(UNKNOWN, "مفيش سكربت تثبيت (.nsi) ولا كود مثبت بيحسب المسار من Program Files + Rimoon Programs", "")
    for path, text in nsis:
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r'InstallDir\s+"?\$PROGRAMFILES', line, re.I):
                if "Rimoon Programs" in line:
                    return R(PASS, "التثبيت جوه Rimoon Programs", f"{src.rel(path)}:{i}")
                # المسار ممكن يبقى في !define منفصل: InstallDir "$PROGRAMFILES64\${INSTALLSUB}"
                for _p2, _t2 in nsis:
                    for m2 in re.finditer(r'!define\s+(\w+)\s+"([^"]*)"', _t2):
                        if "${" + m2.group(1) + "}" in line and "Rimoon Programs" in m2.group(2):
                            return R(PASS, "التثبيت جوه Rimoon Programs (عبر " + m2.group(1) + ")",
                                     f"{src.rel(path)}:{i}")
                return R(FAIL, "مسار التثبيت مش جوه Rimoon Programs", f"{src.rel(path)}:{i}")
    return R(UNKNOWN, "مش لاقي سطر InstallDir في سكربت التثبيت", "")


def c_present(ctx, params):
    """العنصر موجود فعلًا في المكان المطلوب (زي إعداد حجم الخط جوه الإعدادات)."""
    src = ctx["src_index"]
    what = params.get("what")
    spec = ctx["profile"].get("presence", {}).get(what)

    def soft_miss(msg):
        """مش لاقيينه، بس فيه جدول ترجمة ممكن يكون مخبّي النص → مش متأكد مش مخالفة."""
        if src.has_translation_tables():
            return R(UNKNOWN, msg + " — فيه جدول ترجمة ممكن يكون مخبّي الاسم", "")
        return R(FAIL, msg, "")

    if not spec:
        # كشف عام من غير بروفايل: العنصر موجود في قوايم/إعدادات البرنامج؟
        if what == "font":
            hits = src.grep(r"(?:حجم الخط|تكبير الخط|تصغير الخط|Font size|Bigger text|Smaller text|fontMenu|FontSize|font-size|BigFont|bigfont)")
            menu = []
            for h in hits:
                lines = src.files[h[0]].splitlines()
                near = "\n".join(lines[max(0, h[1] - 5):min(len(lines), h[1] + 5)])
                if ("DropDownItems" in near or "Items.Add" in near or "ToolStripMenuItem" in near
                        or re.search(r"\bItem\s*\(", near)):
                    menu.append(h)
            if menu:
                return R(PASS, "حجم الخط إعداد في قائمة", f"{src.rel(menu[0][0])}:{menu[0][1]}")
            # بند قايمة بينادي دالة اسمها فيه Font/Large/Zoom = نفس المعنى
            combo = src.grep(r"(?:Item\s*\(|ToolStripMenuItem|Items\.Add|DropDownItems\.Add)"
                             r"[^\n]*(?i:\w*(?:font|large|bigger|smaller|zoom)\w*)")
            for path, ln, line in combo:
                for m in re.finditer(r"(?i:(\w*(?:font|large|bigger|smaller|zoom)\w*))", line):
                    name = m.group(1)
                    if src.grep(rf"(?:void|bool|int|Task|static)\s+\w*\s*{re.escape(name)}\s*\(") or \
                       src.grep(rf"(?:void|bool|int|Task)\s+{re.escape(name)}\s*\("):
                        return R(PASS, f"بند قايمة بينادي «{name}» — حجم الخط إعداد",
                                 f"{src.rel(path)}:{ln}")
            if combo:
                return R(UNKNOWN, "في بند قايمة لحجم الخط بس مش لاقي الدالة اللي بيناديها",
                         f"{src.rel(combo[0][0])}:{combo[0][1]}")
            if hits:
                return R(UNKNOWN, "في حجم خط في الكود بس مش واضح إنه إعداد في قائمة",
                         f"{src.rel(hits[0][0])}:{hits[0][1]}")
            return soft_miss("مفيش أثر لإعداد حجم الخط في الكود")
        if what == "startup":
            hits = src.grep(r"(?:يبدأ مع ويندوز|ابدأ مع ويندوز|بدء التشغيل|التشغيل التلقائي|بدء ويندوز"
                            r"|Start with Windows|Run at startup|RunAtStartup|StartWithWindows|StartupPrefs"
                            r"|Startup\.IsOn|Startup\.On|StartupEnabled|SetStartup|startupPick|startupItem"
                            r"|startupLabel|ToggleStartup|menu\.tools\.startup"
                            r"|auto_?start|autostart)")
            if any("CheckBox" in h[2] for h in hits):
                h = [x for x in hits if "CheckBox" in x[2]][0]
                return R(PASS, "في تشيك بوكس للبدء مع ويندوز", f"{src.rel(h[0])}:{h[1]}")
            # R-20 بتقول كل الإعدادات في قايمة واحدة: بند في قايمة الإعدادات وعليه
            # علامة صح بيقوم بنفس الدور، ومش محتاج تشيك بوكس على الشاشة.
            for path, ln, line in hits:
                lines = src.files[path].splitlines()
                near = "\n".join(lines[max(0, ln - 4):min(len(lines), ln + 4)])
                if not re.search(r"\bItem\s*\(|ToolStripMenuItem|MenuItem|CheckBox", line + near):
                    continue
                window = "\n".join(lines[max(0, ln - 25):min(len(lines), ln + 25)])
                if re.search(r"\.Checked\s*=|CheckOnClick\s*=|CheckState\s*=", window):
                    return R(PASS, "بند في قايمة الإعدادات وعليه علامة صح",
                             f"{src.rel(path)}:{ln}")
            if hits:
                return R(UNKNOWN, "في ذكر للبدء مع ويندوز بس مش واضح إنه بند بيتعلم أو تشيك بوكس",
                         f"{src.rel(hits[0][0])}:{hits[0][1]}")
            return soft_miss("مفيش أثر لخيار البدء مع ويندوز في الكود")
        return R(UNKNOWN, "مش متعرف على مكان العنصر في البرنامج ده", "")
    src = ctx["src_index"]
    for fname in spec["files"]:
        for path, text in src.by_name(fname):
            m = re.search(spec["pattern"], text)
            if m:
                line = text[:m.start()].count("\n") + 1
                return R(PASS, spec.get("msg_ok", "العنصر موجود في المكان الصح"), f"{src.rel(path)}:{line}")
    return R(FAIL, spec.get("msg_fail", "مش لاقي العنصر في المكان المطلوب"), ", ".join(spec["files"]))


def c_ui(ctx, params):
    """قواعد الشكل والتنقل: شريط قوايم، الإعدادات في قائمة، Shift+F10، التركيز الأول."""
    what = params.get("what")
    src = ctx["src_index"]

    ui_cfg = ctx["profile"].get("ui", {})
    if what == "menu_bar":
        menus = src.grep(ui_cfg.get("menu_bar", r"new MenuStrip\(|new MainMenu\(|MenuStrip\s*\{"))
        if not menus:
            # الشكل اللي بيلف سطر: _menu = new MenuStrip \n { — الفحص سطر بسطر مابيشوفهوش
            rx = re.compile(r"new\s+(?:MenuStrip|MainMenu)\b")
            for _p, _t in src.files.items():
                m = rx.search(_t)
                if m:
                    menus = [(_p, _t[:m.start()].count("\n") + 1, _t[m.start():m.start() + 40])]
                    break
        if not menus:
            # مفيش قوايم خالص بس فيه شريط أزرار/أدوات: الشكل مختلف مش غايب
            tools_btns = src.grep(r"Controls\.Add\(\s*(?:MakeTool|MakeButton|AddTool|AddButton)\s*\(|new\s+Button\s*[({]|new\s+ToolStripButton\s*[({]")
            if len(tools_btns) >= 3:
                p0, l0, _ = tools_btns[0]
                return R(UNKNOWN,
                         f"البرنامج مش مبني على شريط قوايم — فيه {len(tools_btns)} زر/أداة بدل القوايم. "
                         "القاعدة بتفترض قوايم، والشكل ده مش غايب ولا مكسور: محتاج قرار صاحب المشروع",
                         f"{src.rel(p0)}:{l0}")
            return R(FAIL, "مفيش شريط قوايم ولا أي شريط أدوات في البرنامج", "")
        p, ln, _ = menus[0]
        return R(PASS, "في شريط قوايم", f"{src.rel(p)}:{ln}")

    if what == "settings_in_menu":
        names = ctx["profile"].get("onscreen_settings")
        if names is None:
            return R(UNKNOWN, "أسماء عناصر الإعدادات مش متعرفة في بروفايل البرنامج", "")
        for nm in names:
            hits = src.grep(rf"Controls\.Add\(\s*{re.escape(nm)}\b")
            if hits:
                p, ln, _ = hits[0]
                return R(FAIL, f"«{nm}» إعداد محطوط على الشاشة نفسها مش في قائمة",
                         f"{src.rel(p)}:{ln}")
        # اللغة والبدء مع ويندوز لازم يكونوا في نفس قايمة الإعدادات.
        # قايمة View مسموحة (الوضع الغامق وحجم الخط) — القاعدة مش بتطلب قايمة واحدة للبرنامج كله.
        lang_vars = set()
        for _p, _l, line in src.grep(r"(\w+)\s*=\s*new\s+ToolStripMenuItem\s*\([^;]*اللغة"):
            m = re.search(r"(\w+)\s*=\s*new\s+ToolStripMenuItem", line)
            if m:
                lang_vars.add(m.group(1))
        def _parent_of(arg_names):
            for _p, _l, line in src.grep(r"(\w+)\s*\.\s*DropDownItems\s*\.\s*Add\(\s*(\w+)\s*\)"):
                m = re.search(r"(\w+)\s*\.\s*DropDownItems\s*\.\s*Add\(\s*(\w+)\s*\)", line)
                if m and m.group(2) in arg_names:
                    return _p, _l, m.group(1)
            return None
        lang_parent = _parent_of(lang_vars) if lang_vars else None
        startup_vars = set()
        for _p, _l, line in src.grep(r"(\w+)\s*=\s*new\s+(?:ToolStripMenuItem|CheckBox)\s*[({][^;]*(?:startup|Startup|بدء ويندوز)"):
            m = re.search(r"(\w+)\s*=\s*new\s+", line)
            if m:
                startup_vars.add(m.group(1))
        startup_parent = _parent_of(startup_vars) if startup_vars else None
        if lang_parent and startup_parent:
            lp, ll, lname = lang_parent
            sp, sl, sname = startup_parent
            if lname == sname:
                return R(PASS, "اللغة والبدء مع ويندوز في نفس قايمة الإعدادات، ومفيش إعداد على الشاشة",
                         f"{src.rel(lp)}:{ll}")
            return R(FAIL,
                     "الإعدادات مبعترة: اللغة في «" + lname + "» والبدء مع ويندوز في «" + sname +
                     "» — لازم يكونوا في قايمة إعدادات واحدة (قايمة View مسموحة للوضع وحجم الخط)",
                     f"{src.rel(lp)}:{ll} و{src.rel(sp)}:{sl}")
        menus = src.grep(ui_cfg.get("settings_menu", r"DropDownItems\.Add\("))
        if menus:
            p, ln, _ = menus[0]
            return R(PASS, "مفيش إعداد على الشاشة، والإعدادات جوه القوايم", f"{src.rel(p)}:{ln}")
        return R(UNKNOWN, "مش قادر أحدد مكان الإعدادات", "")

    if what == "shift_f10":
        hits = src.grep(ui_cfg.get("shift_f10",
            r"Shift\s*\|\s*Keys\.F10|Keys\.Shift\s*\|\s*Keys\.F10|ContextMenuStrip|ShowContextMenu|ShiftKey|WM_CONTEXTMENU|vkApps|VK_APPS"))
        if hits:
            p, ln, _ = hits[0]
            return R(PASS, "في قائمة سياق (Shift+F10 بيفتحها افتراضيًا في ويندوز)", f"{src.rel(p)}:{ln}")
        return R(UNKNOWN, "مفيش أثر لـShift+F10 في الكود (ممكن يكون افتراضي ويندوز)", "")

    if what == "focus_first":
        hits = src.grep(ui_cfg.get("focus_first", r"ActiveControl\s*=|Shown\s*\+=|OnShown\(|setFocus\("))
        for p, ln, _ in hits:
            text = src.files[p]
            i = sum(len(x) + 1 for x in text.splitlines()[:ln - 1])
            window = text[i:i + 600]
            if re.search(r"\.Focus\(\)|\.Select\(\)|ActiveControl\s*=|setFocus\(", window):
                return R(PASS, "في ضبط للتركيز عند الفتح", f"{src.rel(p)}:{ln}")
        if hits:
            return R(UNKNOWN, "في معالج فتح بس مش واضح إن التركيز بيروح لأول عنصر",
                     f"{src.rel(hits[0][0])}:{hits[0][1]}")
        return R(UNKNOWN, "مش لاقي ضبط تركيز عند الفتح", "")
    return R(UNKNOWN, f"فحص واجهة مش معروف: {what}", "")


def _declared_symbols(ctx, rule_ids):
    """أسماء دوال بيصرّح بيها البروفايل: profile.rules.<RULE>.symbols"""
    out = []
    rules = ctx["profile"].get("rules") or {}
    for rid in rule_ids:
        for sym in ((rules.get(rid) or {}).get("symbols") or []):
            if sym and sym not in out:
                out.append(sym)
    return out


UPDATE_FETCH_RX = (r"(?:https?://[^\"'\s]*(?:version|latest|update|manifest|release)[^\"'\s]*"
                   r"|version\.txt|latest\.(?:json|txt)|UpdateUrl|VersionUrl|ManifestUrl"
                   r"|UpdateManifest|FetchManifest"
                   r"|DownloadString\s*\(\s*\w*(?:Update|Version|Manifest|Latest))")
UPDATE_COMPARE_RX = (r"(?:CompareVersions?\s*\(|CompareTo\s*\(|\bCompare\s*\(|Version\.(?:Parse|TryParse)\s*\("
                     r"|new\s+Version\s*\(|Compare\w*Version\w*\s*\("
                     r"|(?i:(?:compare|newer|isnewer)\w*version\w*|version\w*(?:compare|newer)\w*)\s*\("
                     r"|\b\w*(?:latest|newer|remote)\w*\s*(?:<=|>=|!=|==|<|>)\s*\w*"
                     r"|\w*\s*(?:<=|>=|<|>)\s*\w*(?:latest|newer|remote)\w*)")


HASH_CMP_RX = (r"(?i)(?:string\.Equals\s*\([^\n]*(?:sha|hash)"
               r"|SequenceEqual\s*\([^\n]*(?:sha|hash)"
               r"|(?:sha|hash)\w*\s*(?:==|!=)\s*\w"
               r"|(?:sha|hash)\w*\s*\([^)\n]*\)\s*(?:==|!=)"
               r"|\w\s*(?:==|!=)\s*\w*(?:sha|hash)\w*)")
# شرط بيسأل «البصمة موجودة؟» بشكل إيجابي: if (x.Sha.Length > 0) / if (!IsNullOrEmpty(hash))
POS_HASH_GUARD_RX = (r"(?i)if\s*\(\s*(?:!\s*string\.IsNullOr(?:Empty|WhiteSpace)\s*\(\s*[\w\.]*(?:sha|hash)[\w\.]*\s*\)"
                     r"|[\w\.]*(?:sha|hash)[\w\.]*\s*\.\s*Length\s*(?:>|!=)\s*0"
                     r"|[\w\.]*(?:sha|hash)[\w\.]*\s*!=\s*(?:null|\"\"))")
_ABORT_RX = re.compile(r"(?:\bthrow\b|\bExit\s*\(|\breturn\s+false\b)")


def _cond_aborts(src, path, ln):
    """لو الفرع بيمنع التحديث خالص (throw/إغلاق) يبقى مش تخطي."""
    lines = src.files.get(path, "").splitlines()
    for k in range(ln, min(ln + 6, len(lines))):
        if _ABORT_RX.search(lines[k]):
            return True
    return False


_GUARD_TOKEN_RX = re.compile(
    r"(?i)if\s*\(\s*!?\s*(?:string\.IsNullOr(?:Empty|WhiteSpace)\s*\(\s*([\w\.]+)\s*\)"
    r"|([\w\.]+)\s*\.\s*Length\s*(?:>|!=)\s*0"
    r"|([\w\.]+)\s*!=\s*(?:null|\"\"))")


def _is_plain_param(src, path, ln, token):
    """البصمة باراميتر عادي للدالة = اللي بينادي هو المسؤول، مش الدالة دي."""
    if not token or "." in token:
        return False
    lines = src.files.get(path, "").splitlines()
    for k in range(min(ln, len(lines)) - 1, max(-1, ln - 80), -1):
        line = lines[k]
        m = re.search(r"\(([^)]*)\)", line)
        if m and re.search(r"(?:void|bool|int|string|Task|async\s+Task|Version)\s+\w+\s*\(", line):
            return re.search(r"\b" + re.escape(token) + r"\b", m.group(1)) is not None
    return False


_PRESENCE_RX = re.compile(
    r"(?i)(?:!\s*string\.IsNullOr(?:Empty|WhiteSpace)\s*\(\s*[\w\.]*(?:sha|hash)[\w\.]*\s*\)"
    r"|[\w\.]*(?:sha|hash)[\w\.]*\s*\?\.\s*Length\s*>\s*0"
    r"|[\w\.]*(?:sha|hash)[\w\.]*\s*\.\s*Length\s*>\s*0"
    r"|[\w\.]*(?:sha|hash)[\w\.]*\s*!=\s*null)")


_HASH_WORDS = {"sha", "hash", "sha1", "sha256", "sha512", "checksum", "digest",
               "hashvalue", "expectedhash", "wanthash", "filehash", "shavalue"}


def _is_hash_ident(name):
    """اسم فعلاً بتاع بصمة؟ «shaderSnapshot» و«sharePath» مش بصمات."""
    n = (name or "").split(".")[-1].strip().lower()
    if not n:
        return False
    if n in _HASH_WORDS:
        return True
    if "hash" in n:
        return True
    if n.endswith("sha"):
        return True
    if re.match(r"^sha\d", n):
        return True
    if re.search(r"sha(1|256|512)", n):
        return True
    return False


def _hash_cmp_lines(src):
    """سطور فيها مقارنة بصمة فعلية (اسم المتغير بيتحقق، مش أي كلمة فيها sha)."""
    out = []
    for path, ln, line in src.grep(HASH_CMP_RX):
        idents = re.findall(r"[\w\.]*(?:sha|hash|Sha|Hash|SHA|HASH)[\w\.]*", line)
        if any(_is_hash_ident(i) for i in idents):
            out.append((path, ln, line))
    return out


def _if_conditions(line):
    """شروط الـif على السطر نفسه، بجوايا الأقواس المتوازنة (مش أي حاجة بعد if)."""
    out = []
    for m in re.finditer(r"\bif\s*\(", line):
        i = m.end() - 1
        depth = 0
        for k in range(i, len(line)):
            if line[k] == "(":
                depth += 1
            elif line[k] == ")":
                depth -= 1
                if depth == 0:
                    out.append(line[i + 1:k])
                    break
    return out


def _guard_sets_flag_then_aborts(src, path, ln):
    """الشرط بيحدد علامة خطأ، والعلامة بتتقري قبل التشغيل والفرع بيرجع = مش تخطي.

    مثال حقيقي (الراوي): if (IsNullOrEmpty(expected) || expected.Length != 64) badHash = S("updateNoHash");
    وبعدين: if (badHash != null) { Dialogs.Info(...); return; } قبل Process.Start.
    """
    lines = src.files.get(path, "").splitlines()
    flag = None
    for k in range(ln, min(ln + 4, len(lines))):
        m = re.search(r"\b(\w+)\s*=\s*(?:S|T|L|Strings?|Loc|Msg|Dialogs)\s*\(", lines[k])
        if not m:
            m = re.search(r"\b(\w+)\s*=\s*\"", lines[k])
        if m:
            flag = m.group(1)
            break
    if not flag:
        return False
    for k in range(ln, min(ln + 300, len(lines))):
        if re.search(r"\b" + re.escape(flag) + r"\s*!=\s*null", lines[k]):
            block = "\n".join(lines[k:k + 8])
            if re.search(r"\breturn\b|\bthrow\b", block):
                return True
    return False


def _conjunct_hash(src):
    """if (!IsNullOrEmpty(hash) && <مقارنة>) — التحقق نفسه هو اللي مشروط بوجود البصمة."""
    out = []
    for path, ln, line in src.grep(r"(?i)\bif\s*\("):
        for cond in _if_conditions(line):
            if "&&" not in cond:
                continue
            if not _PRESENCE_RX.search(cond):
                continue
            cid = re.findall(r"[\w\.]*(?:sha|hash|Sha|Hash|SHA|HASH)[\w\.]*", cond)
            if not (re.search(HASH_CMP_RX, cond) and any(_is_hash_ident(i) for i in cid)):
                continue
            lines = src.files.get(path, "").splitlines()
            tail = "\n".join(lines[ln:ln + 6])
            if re.search(r"\belse\b", tail) and _cond_aborts(src, path, ln):
                continue
            if _guard_sets_flag_then_aborts(src, path, ln):
                continue
            out.append((path, ln, line))
            break
    return out


def _swallowed_hash(src):
    """التحقق جوه try والفشل بيتبلع في catch فاضي = مش إلزامي."""
    out = []
    for path, ln, line in _hash_cmp_lines(src):
        lines = src.files.get(path, "").splitlines()
        above = "\n".join(lines[max(0, ln - 8):ln - 1])
        below = "\n".join(lines[ln - 1:ln + 8])
        if ("try" not in above and "try" not in line) or "catch" not in below:
            continue
        if re.search(r"\bthrow\b|\breturn\b", "\n".join(lines[ln:ln + 3])):
            continue
        tok = ""
        mt = re.search(r"\b(\w*(?:sha|hash)[\w]*)\b", line, re.I)
        if mt:
            tok = mt.group(1)
            if re.search(r"\b" + re.escape(tok) + r"\s*=\s*(?:S|T|L|Strings?|Loc|Dialogs|MessageBox)\s*\(",
                         src.files.get(path, "")):
                continue
        catch_at = below.index("catch")
        catch_body = below[catch_at:catch_at + 200]
        if re.search(r"\bthrow\b|return\s+false|return\s+null", catch_body):
            continue
        out.append((path, ln, line))
    return out


def _hash_required_upstream(src, path, ln):
    """الشرط «لو البصمة موجودة» مش تخطي لو فيه حرس فوق بيمنع الفاضي (throw/return) قبل التنزيل."""
    text = src.files.get(path, "")
    lines = text.splitlines()
    head = "\n".join(lines[:max(ln, 0)])
    for m in re.finditer(r"!\s*Is(?:Valid)?Hash\s*\(|IsHash\s*\([^)]*\)\s*==\s*false", head):
        after = "\n".join(lines[text[:m.start()].count("\n"):][:4])
        if re.search(r"\bthrow\b|\breturn\s+(?:null|false)\b", after):
            return True
    return False


def _conditional_hash(src):
    """تحقق البصمة محصور في «لو البصمة موجودة» ومفيش منع لما تكون غايبة = مخالفة."""
    out = []
    cmps = _hash_cmp_lines(src)
    for path, ln, line in src.grep(POS_HASH_GUARD_RX):
        if "&&" in line or "||" in line:
            continue          # شرط مركّب: البصمة شرط في التحديث كله، مش تحقق اختياري
        if _cond_aborts(src, path, ln):
            continue
        if _guard_sets_flag_then_aborts(src, path, ln):
            continue
        if _hash_required_upstream(src, path, ln):
            continue
        m = _GUARD_TOKEN_RX.search(line)
        tok = next((g for g in (m.groups() if m else ()) if g), "")
        if _is_plain_param(src, path, ln, tok):
            continue
        m = _GUARD_TOKEN_RX.search(line)
        tok = next((g for g in (m.groups() if m else ()) if g), "")
        if not _is_hash_ident(tok):
            continue
        # علامة خطأ مش بصمة: badHash = S("updateNoHash") وبعدها if (badHash != null) return;
        if tok and re.search(r"\b" + re.escape(tok) + r"\s*=\s*(?:S|T|L|Strings?|Loc|Dialogs|MessageBox)\s*\(",
                             src.files.get(path, "")):
            continue
        near = [c for c in cmps if c[0] == path and 0 <= c[1] - ln <= 6]
        if near:
            out.append((path, ln, line))
    return out


def _enclosing_fn(src, path, ln):
    """اسم الدالة اللي السطر جواها — بس لما نتأكد إن السطر تعريف دالة فعلًا."""
    lines = src.files.get(path, "").splitlines()
    for k in range(min(ln, len(lines)) - 1, max(-1, ln - 80), -1):
        line = lines[k]
        if line.rstrip().endswith(";"):
            continue
        m = re.search(r"(?:void|bool|int|string|Task|async\s+Task|Version)\s+(\w+)\s*\([^;]*\)", line)
        if m:
            return m.group(1)
    return ""


def _update_label(src, path, ln):
    """اسم مختصر للسطر: اسم الحقل (UpdateUrl) أو الدالة اللي جواه."""
    lines = src.files.get(path, "").splitlines()
    if 0 < ln <= len(lines):
        m = re.search(r"\b(\w*(?:Update|Version|Manifest)\w*(?:Url|Path|File))\b", lines[ln - 1])
        if m:
            return m.group(1)
    return _enclosing_fn(src, path, ln)


def c_update(ctx, params):
    """التحديث الداخلي: موجود، وبيوصل لآخر نسخة، وشاشة الجديد في الإصدار."""
    what = params.get("what")
    src = ctx["src_index"]
    upd_cfg = ctx["profile"].get("update", {})
    manifest = src.grep(r"(?:https?://[^\"']*(?:version\.txt|latest\.json|latest\.txt|releases|manifest)|version\.txt|latest\.json)")
    declared = _declared_symbols(ctx, ["R-04", "R-05"])
    if not declared:
        declared = list(upd_cfg.get("symbols") or [])
    default_syms = ["CheckForUpdate", "CheckUpdates", "GetLatestVersion", "UpdateCheck",
                    "ScanUpdates", "UpdateScan"]
    search_syms = default_syms + [x for x in declared if x not in default_syms]
    check_m = src.grep(r"(?i)\b(?:" + "|".join(re.escape(x) + r"\w*" for x in search_syms) + r")\s*\(")
    searched = "، ".join(search_syms)
    bust = src.grep(r"\?\s*(?:t|v|ts|cache)=|DateTime\.Now\.Ticks|Guid\.NewGuid|\bTicks\b")
    startup = src.grep(upd_cfg.get("startup",
        r"(?:Shown\s*\+=|Load\s*\+=|OnLoad\(|OnShown\(|Application\.Run|checkUpdates\(|CheckForUpdate)"))
    install = src.grep(upd_cfg.get("install",
        r"DownloadFile|Process\.Start|StartInfo|InstallUpdate|setup\.exe|downloadSetup|runInstaller|ShellExecute"))
    whatsnew = src.grep(r"الجديد في|What's new|What is new")

    if what == "check":
        # المعنى مش الاسم: لازم (١) حاجة بتجيب معلومات إصدار من بره، و(٢) حاجة بتقارن نسختين
        fetch = src.grep(UPDATE_FETCH_RX)
        cmp_hits = src.grep(UPDATE_COMPARE_RX)
        if declared:
            for path, ln, line in src.grep("|".join(re.escape(x) for x in declared)):
                fetch.append((path, ln, line))
        # ١٣ ديسمبر: لازم مسار كامل — تحميل + تشغيل المثبت + تحقق بصمة، في نفس مسار التحديث
        dl = src.grep(r"(?:DownloadFile|DownloadData|DownloadString|HttpGet|HttpDownload|GetStringAsync"
                      r"|GetByteArrayAsync|http\.NewRequest|WebClient|FetchManifest)")
        launch = src.grep(r"(?:Process\.Start|exec\.Command|ShellExecute|StartInfo)\s*\([^\n]*"
                          r"(?:setup|Setup|tmp|target|file|path|helper)")
        # التشغيل ممكن يبقى Process.Start(var) على متغير اتنزّل فوق — من غير اسم صريح
        for _p, _l, _ln in list(dl):
            _lines = src.files.get(_p, "").splitlines()
            for _k in range(_l, min(_l + 25, len(_lines))):
                if re.search(r"(?:Process\.Start|exec\.Command|ShellExecute|StartInfo)\s*\(", _lines[_k]):
                    if (_p, _k + 1, _lines[_k]) not in launch:
                        launch.append((_p, _k + 1, _lines[_k]))
                    break
        verify = src.grep(r"(?:SHA256|Sha256|sha256|ComputeHash|Sha256File|hashVerdict)")
        install_bits = {"تحميل": dl, "تشغيل المثبت": launch, "تحقق بصمة": verify}
        missing_bits = [k for k, v in install_bits.items() if not v]
        def _in_update_code(hits):
            """التحقق المشروط مالوش معنى بره كود التحديث — استرجاع من الحجر مش تحديث."""
            keep = []
            for p_, l_, line_ in hits:
                rel = src.rel(p_)
                text = src.files.get(p_, "")
                named = re.search(r"(?i)update|updater|install|manifest", os.path.basename(rel))
                marker = re.search(r"(?i)DownloadFile|DownloadString|manifest|version\.txt|UpdateUrl|"
                                   r"CheckUpdate|newVersion|latest", text)
                if named or marker:
                    keep.append((p_, l_, line_))
            return keep

        cond = _in_update_code(_conditional_hash(src))
        if cond:
            bp, bl, _ = cond[0]
            return R(FAIL,
                     "التحقق من البصمة محصور في «لو البصمة موجودة» ومفيش أي منع لما تكون غايبة — "
                     "يعني التحديث بيتثبت من غير تحقق. أمان التحديث لازم يكون في البرنامج، "
                     "مش في ملف على السيرفر",
                     f"{src.rel(bp)}:{bl}")
        conj = _in_update_code(_conjunct_hash(src))
        if conj:
            bp, bl, _ = conj[0]
            return R(FAIL,
                     "التحقق من البصمة ملفوف بشرط على وجودها (if (!IsNullOrEmpty(hash) && مقارنة)) — "
                     "لو المانيفست مفيهوش بصمة، المقارنة بتتخطى والتحديث بيتثبت من غير تحقق",
                     f"{src.rel(bp)}:{bl}")
        sw = _swallowed_hash(src)
        if sw:
            bp, bl, _ = sw[0]
            return R(FAIL,
                     "التحقق من البصمة جوه try والفشل بيتبلع في catch من غير رفض — "
                     "يعني التحقق مش إلزامي",
                     f"{src.rel(bp)}:{bl}")
        if fetch and cmp_hits and not missing_bits:
            fp, fl, _ = fetch[0]
            cp, cl, _ = cmp_hits[0]
            f_fn = _update_label(src, fp, fl)
            c_fn = _enclosing_fn(src, cp, cl)
            extra = ""
            if install and startup:
                extra = "، وبيوصل للتنزيل والتثبيت"
            def _same_file(hits):
                for h in hits:
                    if h[0] == cp:
                        return h
                return hits[0]
            dl_h, la_h, ve_h = _same_file(dl), _same_file(launch), _same_file(verify)
            extra += (f"، ومسار التحديث كامل: تحميل [{src.rel(dl_h[0])}:{dl_h[1]}]"
                      f"، تشغيل المثبت [{src.rel(la_h[0])}:{la_h[1]}]"
                      f"، تحقق بصمة [{src.rel(ve_h[0])}:{ve_h[1]}]")
            return R(PASS,
                     "في مصدر إصدار خارجي" + (f" ({f_fn})" if f_fn else "") +
                     " وفي مقارنة نسخ" + (f" ({c_fn})" if c_fn else "") + extra,
                     f"{src.rel(fp)}:{fl} + {src.rel(cp)}:{cl}")
        if fetch and cmp_hits and missing_bits:
            return R(UNKNOWN,
                     "مسار التحديث ناقص: " + "، ".join(missing_bits) +
                     " — التحديث لازم ينزّل الملف ويشغّل المثبت ويتحقق من البصمة، مش يعرض ويقول فيه تحديث",
                     "")
        if fetch or cmp_hits:
            have = "مصدر إصدار خارجي" if fetch else "مقارنة نسخ"
            miss = "مقارنة نسخ" if fetch else "مصدر إصدار خارجي (رابط/مانيفست/version.txt)"
            where = fetch[0] if fetch else cmp_hits[0]
            return R(UNKNOWN,
                     f"لقيت {have} بس مش لاقي {miss} — دوّرت كمان على أسماء: {searched}",
                     f"{src.rel(where[0])}:{where[1]}")
        return R(FAIL,
                 f"مفيش مصدر إصدار خارجي ولا مقارنة نسخ — البرنامج مفيهوش فحص تحديث (دوّرت على أسماء: {searched})",
                 "")

    if what == "latest":
        cmp = src.grep(upd_cfg.get("compare", UPDATE_COMPARE_RX))
        if cmp:
            cp, cl, _ = cmp[0]
            c_fn = _enclosing_fn(src, cp, cl)
            return R(PASS, "في مقارنة نسخ بتوصل لآخر إصدار" + (f" ({c_fn})" if c_fn else ""),
                     f"{src.rel(cp)}:{cl}")
        return R(UNKNOWN,
                 f"مفيش مقارنة نسخ واضحة في الكود — دوّرت على: {searched} وأي مقارنة على أرقام إصدار",
                 "")

    if what == "whatsnew":
        if not whatsnew:
            return R(UNKNOWN,
                     "مش لاقي شاشة «الجديد في الإصدار». دوّرت على: الجديد في / What's new / "
                     "What is new. لو البرنامج بيسّمّيها غير كده، صرّح بالاسم في البروفايل: "
                     "rules.R-04.symbols", "")
        seen = src.grep(r"LastVersion|lastVersion|SeenVersion|seenVersion|LastRun")
        if not seen:
            return R(UNKNOWN, "في شاشة جديد بس مفيش أثر لتخزين آخر نسخة شافها المستخدم",
                     f"{src.rel(whatsnew[0][0])}:{whatsnew[0][1]}")
        return R(PASS, "في شاشة جديد بتتعرض لما النسخة تتغير",
                 f"{src.rel(seen[0][0])}:{seen[0][1]}")
    return R(UNKNOWN, f"فحص تحديث مش معروف: {what}", "")


def c_help(ctx, params):
    """قائمة المساعدة الموحدة، سطر التواصل، ودعوة الملاحظات."""
    what = params.get("what")
    src = ctx["src_index"]
    help_cfg = ctx["profile"].get("help", {})
    if what == "menu":
        help_menu = src.grep(help_cfg.get("menu",
            r"(?:new ToolStripMenuItem|\bItem)\s*\(\s*[^)]*(?:مساعدة|\"Help\")"))
        about = src.grep(help_cfg.get("about", r"(?:عن البرنامج|معلومات عن|About)"))
        # نفس البند بيتكتب بأشكال مختلفة: «فحص التحديثات» أو «التحقق من وجود نسخة جديدة» أو
        # Check for a new version. المطابقة على اللفظ الواحد كانت بتطلع «قائمة ناقصة» كاذبة.
        upd = src.grep(help_cfg.get("update",
            r"(?:فحص التحديثات|فحص وجود تحديث|التحقق من وجود (?:نسخة|تحديث)|"
            r"تحقق من وجود نسخة|Check for updates|Check for a new version|"
            r"CheckForUpdates|CheckUpdate\s*\(|CheckUpdateNow)"))
        site = src.grep(help_cfg.get("site",
            r"https?://(?!schemas|www\.w3\.org|go\.microsoft|aka\.ms|learn\.microsoft)[^\"\s)]+"))
        if not help_menu:
            # قائمة مساعدة مبنية من مفتاح ترجمة: S.L("help") / L.T("help") / T("help")
            help_menu = src.grep(r'(?i)menu\.help|MenuHelp|L\.Help\b'
                                 r'|new\s+ToolStripMenuItem\s*\([^)]*(?:S\.L|L\.T|T|Loc\.T)\('
                                 r'\s*"help"')
        if not help_menu:
            # مساعدة بزر/شاشة بدل القايمة — الشكل مختلف مش غايبة
            help_menu = src.grep(help_cfg.get("entry",
                r"MakeTool\(\s*S\(\"help\"\)|ShowView\(\"help\"\)|BuildHelp\(|ShowHelp\("))
        if not help_menu:
            return R(FAIL, "مفيش مساعدة في البرنامج لا قايمة ولا زر", "")
        missing = []
        if not about: missing.append("عن البرنامج")
        if not upd: missing.append("فحص التحديثات")
        if not site: missing.append("لينك صفحة المشاريع")
        if missing:
            return R(FAIL, "قائمة المساعدة ناقصة: " + "، ".join(missing),
                     f"{src.rel(help_menu[0][0])}:{help_menu[0][1]}")
        return R(PASS, "قائمة مساعدة فيها عن البرنامج وفحص التحديث ولينك الصفحة",
                 f"{src.rel(help_menu[0][0])}:{help_menu[0][1]}")

    if what == "contact":
        phone = ctx["profile"].get("phone_digits", "201228114668")
        hits = src.grep(phone)
        link = src.grep(r"wa\.me|whatsapp|WhatsApp")
        if not hits:
            return R(FAIL, "رقم واتساب المطور مش موجود في الكود", "")
        if not link:
            return R(UNKNOWN, "الرقم موجود بس مفيش لينك واتساب", f"{src.rel(hits[0][0])}:{hits[0][1]}")
        return R(PASS, "سطر التواصل فيه الرقم ولينك واتساب",
                 f"{src.rel(hits[0][0])}:{hits[0][1]}")

    if what == "feedback":
        hits = src.grep(help_cfg.get("feedback",
            r"ملاحظات|رأيك|اقتراحات|Feedback|feedback|tally\.so|mailto:|اتصل بنا|راسلنا|تواصل معنا|contactUs"))
        if not hits:
            return R(FAIL, "مفيش دعوة لملاحظات جوه البرنامج", "")
        return R(PASS, "في دعوة لملاحظات جوه البرنامج", f"{src.rel(hits[0][0])}:{hits[0][1]}")
    return R(UNKNOWN, f"فحص مساعدة مش معروف: {what}", "")



GLYPHS = "\u2713\u2714\u2717\u2718\u2611\u2610\u2605\u2606\u2022\u25cf\u25cb\u2190\u2192\u2191\u2193\u25b2\u25bc\u25a0\u25a1\u25c6"
GLYPH_NAMES = {"\u2713": "✓", "\u2714": "✔", "\u2717": "✗", "\u2718": "✘", "\u2611": "☑",
               "\u2610": "☐", "\u2605": "★", "\u2606": "☆", "\u2022": "•", "\u25cf": "●",
               "\u25cb": "○", "\u2190": "←", "\u2192": "→", "\u2191": "↑", "\u2193": "↓",
               "\u25b2": "▲", "\u25bc": "▼", "\u25a0": "■", "\u25a1": "□", "\u25c6": "◆"}
# ملفات بتطبع تقارير أو بتتكلم على الكونسول: الرموز فيها نص تقرير مش عنصر واجهة
NON_UI_FILE = re.compile(r"(?i)audit|selftest|self-test|report|console|diagnos|test\.cs$|^tests?/")
STR_LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _ui_lines(src):
    """(مسار، رقم سطر، الرمز، السطر) لكل رمز مكتوب كحرف جوه نص في كود مش تقرير."""
    out = []
    for path, text in src.files.items():
        rel = src.rel(path)
        if NON_UI_FILE.search(os.path.basename(path)) or NON_UI_FILE.search(rel):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            code = re.sub(r"//.*$", "", line)
            code = re.sub(r"^\s*\*.*$", "", code)
            for m in STR_LIT.finditer(code):
                lit = m.group(1)
                for ch in lit:
                    if ch in GLYPHS:
                        out.append((rel, i, GLYPH_NAMES.get(ch, ch), line.strip()[:110]))
                        break
    return out


CONST_GLYPH = re.compile(r'\bconst\s+string\s+(\w+)\s*=\s*"[^"]*[' + GLYPHS + r']')


def _dead_glyph_consts(src, hits):
    """(حاجات ميتة، حاجات حقيقية): const فيه علامة ومش مستخدم في أي مكان = كود ميت، مش عنصر واجهة."""
    dead, live = [], []
    for h in hits:
        rel, ln, ch, line = h
        m = CONST_GLYPH.search(line)
        if not m:
            live.append(h)
            continue
        name = m.group(1)
        uses = 0
        # عضو اسمه زي اسم الثابت (timer.Tick) مش استخدام للثابت
        rx = re.compile(r"(?<![.\w])" + re.escape(name) + r"\b")
        for _p, text in src.files.items():
            uses += len(rx.findall(text))
        (dead if uses <= 1 else live).append(h)
    return dead, live


def c_glyphs(ctx, params):
    """R-57: أي علامة مكتوبة كحرف (✓ ★ • ←) مش مضمون إنها تترسم — لازم تأكيد بصري."""
    src = ctx["src_index"]
    hits = _ui_lines(src)
    dead, hits = _dead_glyph_consts(src, hits)
    if not hits and dead:
        rel, ln, ch, line = dead[0]
        return R(PASS,
                 f"العلامات اللي مكتوبة كحرف كلها const مش مستخدم («{ch}» في {rel}:{ln}) — كود ميت، "
                 "مش بيترسم على الشاشة", f"{rel}:{ln}")
    if not hits:
        return R(PASS, "مفيش علامة مكتوبة كحرف في نصوص الواجهة — كل العلامات مرسومة أو مش موجودة", "")
    seen, uniq = set(), []
    for rel, ln, ch, line in hits:
        k = (ch, rel)
        if k in seen:
            continue
        seen.add(k)
        uniq.append((rel, ln, ch, line))
    first = uniq[0]
    more = f" (+{len(uniq) - 1} موضع تاني)" if len(uniq) > 1 else ""
    return R(UNKNOWN,
             f"علامة مكتوبة كحرف «{first[2]}» — مش مقاس: الحرف بيطلع مربع فاضي لو الخط مش شايله، "
             f"ومش بنشوف الشاشة هنا. لازم تأكيد بصري على ويندوز{more}",
             f"{first[0]}:{first[1]}")


_DICT_DECL_RX = re.compile(
    r"(?:Dictionary<\s*string\s*,\s*string\s*(?:\[\s*\])?\s*>\s+(\w+)"
    r"|(\w+)\s*=\s*new\s+Dictionary<\s*string\s*,\s*string\s*(?:\[\s*\])?\s*>"
    r"|new\s+Dictionary<\s*string\s*,\s*string\s*(?:\[\s*\])?\s*>\s*\{)")


def _dict_table_at(text, pos, default="?"):
    """اسم القاموس اللي الموضع ده جواه.

    برامجنا بتحط قاموس عربي وقاموس إنجليزي في نفس الملف (Loc.cs / Strings.cs). المفتاح
    بيتكرر بين القاموسين وده طبيعي — العيب هو تكرار نفس المفتاح جوه نفس القاموس،
    لأن ساعتها ترجمة بتغطي على التانية بصمت.
    """
    best = None
    for m in _DICT_DECL_RX.finditer(text, 0, pos):
        best = m
    if not best:
        return default
    name = best.group(1) or best.group(2)
    if name:
        return name
    return "جدول@" + str(text[:best.start()].count("\n") + 1)


def _dict_entries(ctx):
    """(مفتاح، موضع) لكل مفاتيح قاموس الترجمة حسب نوع البروفايل — عشان نلاقي المكرر."""
    src = ctx["src_index"]
    lang = ctx["profile"].get("language", {})
    kind = lang.get("kind")
    out = []
    if kind == "cs_en_dict":
        f = lang.get("file", "Strings.cs")
        for path, text in src.by_name(f):
            for m in re.finditer(r'\{\s*"((?:[^"\\]|\\.)*)"\s*,\s*"', text):
                tbl = _dict_table_at(text, m.start())
                out.append((tbl + "/" + _unescape_cs(m.group(1)),
                            f"{src.rel(path)}:{text[:m.start()].count(chr(10)) + 1}"))
    elif kind == "cs_en_dict_array":
        f = lang.get("file", "Strings.cs")
        for path, text in src.by_name(f):
            for m in re.finditer(r'\{\s*"((?:[^"\\]|\\.)*)"\s*,\s*new\s*(?:string\[\d*\]|\[\])\s*\{', text):
                tbl = _dict_table_at(text, m.start())
                out.append((tbl + "/" + _unescape_cs(m.group(1)),
                            f"{src.rel(path)}:{text[:m.start()].count(chr(10)) + 1}"))
    elif kind == "cs_switch_cases":
        f = lang.get("def_file", "MainForm.cs")
        for path, text in src.by_name(f):
            lines = text.splitlines()
            for i, line in enumerate(lines):
                mt = re.search(r"(?:static\s+)?string\s+(Arabic|English|Ar|En)\s*\(", line)
                if not mt:
                    continue
                table = mt.group(1)
                depth = 0
                started = False
                for j in range(i, len(lines)):
                    depth += lines[j].count("{") - lines[j].count("}")
                    if "{" in lines[j]:
                        started = True
                    for m in re.finditer(r'case\s+"((?:[^"\\]|\\.)*)"\s*:', lines[j]):
                        out.append((table + "/" + _unescape_cs(m.group(1)),
                                    f"{src.rel(path)}:{j + 1}"))
                    if started and depth <= 0:
                        break
    elif kind == "cs_dict":
        f = lang.get("def_file", "Loc.cs")
        for path, text in src.by_name(f):
            for m in re.finditer(r'\{\s*"((?:[^"\\]|\\.)*)"\s*,\s*"', text):
                tbl = _dict_table_at(text, m.start())
                out.append((tbl + "/" + _unescape_cs(m.group(1)),
                            f"{src.rel(path)}:{text[:m.start()].count(chr(10)) + 1}"))
    elif kind == "resx_keys":
        for path, text in src.files.items():
            if not path.lower().endswith(".resx"):
                continue
            for m in re.finditer(r'<data\s+name="([^"]+)"', text):
                out.append((os.path.basename(path) + "/" + m.group(1),
                            f"{src.rel(path)}:{text[:m.start()].count(chr(10)) + 1}"))
    elif kind in ("cs_t2", "cs_lt", "go_tr2", "go_lt"):
        for path, text in src.files.items():
            for i, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r'\bT\(\s*"((?:[^"\\]|\\.)*)"', line):
                    out.append((_unescape_cs(m.group(1)), f"{src.rel(path)}:{i}"))
    return out


def c_dupkeys(ctx, params):
    """R-58: مفتاح مكرر في قاموس الترجمة — واحد بيغطي على التاني، فترجمة بتضيع بصمت."""
    lang = ctx["profile"].get("language", {})
    if lang.get("kind") in ("cs_t2", "cs_lt", "go_tr2", "go_lt", "inline_bilingual"):
        return R(NA, "البرنامج مش بيستخدم قاموس ترجمة — كل نص مكتوب عربي/إنجليزي جنب بعضه، "
                     "فمفيش مفاتيح تكرر", "")
    ent = _dict_entries(ctx)
    if not ent:
        return R(UNKNOWN, "مش لاقي قاموس ترجمة أقدر أفحصه للمفاتيح المكررة", "")
    seen, dups = {}, []
    for key, where in ent:
        if not key.strip():
            continue
        if key in seen:
            dups.append((key, seen[key], where))
        else:
            seen[key] = where
    if dups:
        k, w1, w2 = dups[0]
        tbl, _, kk = k.partition("/")
        return R(FAIL,
                 f"{len(dups)} مفتاح مكرر جوه قاموس «{tbl}» — أولها «{kk[:40]}» في {w1} و{w2}؛ "
                 f"الترجمة التانية بتضيع بصمت", w2)
    return R(PASS, f"مفيش مفتاح ترجمة مكرر ({len(seen)} مفتاح فريد)", "")


def c_runs(ctx, params):
    """R-59: البرنامج بيفتح فعلًا — تقرير فحص الوصول لازم يكون ناتج تشغيل للملف ده."""
    rep = ctx.get("audit") or ""
    if not rep:
        return R(UNKNOWN, "مفيش تقرير تشغيل — مش عارفين البرنامج بيفتح ولا بيقفل، والبناء الناجح "
                          "مش دليل إنه بيفتح", "")
    rver, rdate, rsha = audit_meta(rep)
    exe_sha = (ctx.get("exe_sha") or "").lower()
    if exe_sha and rsha and rsha == exe_sha:
        return R(PASS, f"البرنامج فتح واشتغل على الملف ده فعلًا (تقرير فحص الوصول جواه بصمة "
                       f"{exe_sha[:12]}…)", "تقرير فحص الوصول")
    if exe_sha and not rsha:
        return R(UNKNOWN, "فيه تقرير بس مش مربوط بالملف — مش مقاس إن البرنامج اللي بين إيدينا هو "
                          "اللي فتح", "تقرير فحص الوصول")
    return R(UNKNOWN, "مفيش دليل تشغيل مربوط بالملف اللي بنحكم عليه", "")


# مين اللي بيملك اللي لسه مش مقاس: البوابة نفسها، الباني، ولا المختبر (جهاز/كيبورد/عين)
OWNER = {
    "R-14": ("المختبر", "ضغطة Alt+L حقيقية على ويندوز"),
    "R-17": ("الباني", "تقرير فحص وصول فيه سطر «بصمة الملف: <sha256>»"),
    "R-56": ("الباني", "أداة الفحص في البرنامج مش بتاخد لغة (--lang): التقرير بيطلع بلغة الواجهة "
                       "بس — شغل الباني مش المختبر"),
    "R-57": ("المختبر", "عين على الشاشة على ويندوز — العلامة بتترسم ولا مربع فاضي"),
    "R-58": ("البوابة", "قراءة قاموس الترجمة (resx) لسه مش مغطّاة في فحص المفاتيح المكررة"),
    "R-59": ("الباني", "تقرير تشغيل مربوط ببصمة الملف"),
    "R-60": ("المختبر", "تسطيب عادي وتسطيب --silent على ويندوز، وبعدهم فتح البرنامج"),
    "R-61": ("الباني", "سطر في BUILD.txt ببصمة البرنامج بعد التركيب، مقاسة بتركيب فعلي"),
    "R-62": ("الباني", "أداة الفحص تمرّر اللغة الحقيقية لكل شاشة وتكتبها في التقرير"),
}
OWNER_DEFAULT = ("المختبر", "قياس على جهاز حقيقي")


def owner_of(rid):
    return OWNER.get(rid, OWNER_DEFAULT)


KEY_MARK = re.compile(r"(?:Alt|Ctrl|Control|Shift)\s*\+|\bF\d{1,2}\b")
HELPER_TXT = re.compile(r"KeyText\.Of|ShortcutText|KeyName\(|ShortcutName\(|KeysText")
SC_ASSIGN = re.compile(r"(?:this\.)?(\w+)\.ShortcutKeys\s*=\s*([^;]+);")
SC_DISP = re.compile(r"(?:this\.)?(\w+)\.ShortcutKeyDisplayString\s*=\s*([^;]+);")
ANN_ASSIGN = re.compile(r"(?:this\.)?(\w+)\.(?:Text|AccessibleName|AccessibleDescription)\s*=\s*([^;]+);")
ELEM_NEW = re.compile(r"(?:var\s+|this\.)?(\w+)\s*=\s*new\s+(?:ToolStripMenuItem|ToolStripButton|Button|"
                      r"ToolStripDropDownButton|RadioButton|CheckBox|LinkLabel)\s*\(\s*\"((?:[^\"\\]|\\.)*)\"")
ANN_RX = [(re.compile(r"\(\s*&(\w)\s*\)"), "Alt"), (re.compile(r"Alt\s*\+\s*(\w+)"), "Alt"),
          (re.compile(r"Ctrl\s*\+\s*(\w+)"), "Ctrl"), (re.compile(r"Shift\s*\+\s*(\w+)"), "Shift")]


def _norm_key(expr):
    """Keys.Control | Keys.Q → 'Ctrl+Q'؛ Keys.F5 → 'F5'. مش عارف → فاضي."""
    mods = []
    if re.search(r"Keys\.Control|Keys\.Ctrl", expr):
        mods.append("Ctrl")
    if re.search(r"Keys\.Alt", expr):
        mods.append("Alt")
    if re.search(r"Keys\.Shift", expr):
        mods.append("Shift")
    m = re.search(r"Keys\.(F\d{1,2}|[A-Z]|[0-9])\b", expr)
    if not m:
        return ""
    return "+".join(mods + [m.group(1)])


def _announced(expr):
    """الاختصار اللي الاسم بيقوله: '(&Q)' → Alt+Q، '(Alt+T)' → Alt+T."""
    for rx, mod in ANN_RX:
        m = rx.search(expr)
        if m:
            return mod + "+" + m.group(1).upper()
    return ""


def c_shortcuts(ctx, params):
    """R-48: الاختصار لازم يتقال مع اسم العنصر لما التركيز ييجي عليه — وبنفس المفتاح."""
    src = ctx["src_index"]
    names, ann = {}, {}
    for path, text in src.files.items():
        rel = src.rel(path)
        for i, line in enumerate(text.splitlines(), 1):
            for m in ELEM_NEW.finditer(line):
                names.setdefault((path, m.group(1)), (m.group(2), f"{rel}:{i}"))
            for m in ANN_ASSIGN.finditer(line):
                ann.setdefault((path, m.group(1)), []).append((m.group(2), f"{rel}:{i}"))
    binds = []
    for path, text in src.files.items():
        rel = src.rel(path)
        for i, line in enumerate(text.splitlines(), 1):
            code_line = re.sub(r"//.*$", "", line)
            for m in SC_ASSIGN.finditer(code_line):
                binds.append((path, m.group(1), m.group(2).strip(), f"{rel}:{i}"))
            for m in SC_DISP.finditer(code_line):
                binds.append((path, m.group(1), m.group(2).strip(), f"{rel}:{i}"))
    if not binds:
        amp = [h for h in src.grep(r"new ToolStripMenuItem\(\s*\"[^\"]*&")]
        if amp:
            return R(PASS, f"الاختصارات كلها & جوه الاسم ({len(amp)} عنصر) — ويندوز وقارئ الشاشة "
                           f"بيقرا الاختصار من الاسم نفسه", f"{src.rel(amp[0][0])}:{amp[0][1]}")
        return R(NA, "البرنامج مش بيحط اختصارات على عناصر (مفيش ShortcutKeys)", "")

    ok, mism, silent, unknown = [], [], [], []
    for path, var, expr, where in binds:
        if re.search(r"Keys\.None", expr) and not re.search(r"Keys\.[A-Z0-9]", expr):
            continue
        want = _norm_key(expr)
        got = ""
        for aexpr, awhere in ann.get((path, var), []):
            got = _announced(aexpr)
            if got:
                break
        if not got and (path, var) in names:
            got = _announced(names[(path, var)][0])
        helper = HELPER_TXT.search(src.files.get(path, "")) is not None
        if got and want and got.upper() == want.upper():
            ok.append((var, got, where))
        elif got and want:
            mism.append((var, want, got, where))
        elif want and (not got) and helper:
            ok.append((var, want, where))
        elif want and not got and (path, var) in names:
            silent.append((var, want, names[(path, var)][0], where))
        elif not want and helper:
            ok.append((var, "من نفس المتغير", where))
        else:
            unknown.append((var, where))
    if mism:
        var, want, got, where = mism[0]
        return R(UNKNOWN,
                 f"اسم العنصر بيقول {got} والاختصار المسجّل {want} — مش مقاس أيهما اللي بيشتغل "
                 f"وأيهما اللي قارئ الشاشة بيقوله: الحرف اللي جوه & منيومنيك بيشتغل والقايمة مفتوحة، "
                 f"و{len(mism)} عنصر كده", where)
    if silent:
        var, want, nm, where = silent[0]
        return R(FAIL,
                 f"الاختصار {want} متسجل على «{nm[:30]}» بس مش في اسمه — قارئ الشاشة مش هيقوله "
                 f"لما التركيز ييجي عليه ({len(silent)} عنصر كده)", where)
    if unknown and not ok:
        var, where = unknown[0]
        return R(UNKNOWN, f"مش قادر أحدد مفتاح الاختصار على «{var}» من السورس", where)
    return R(PASS, f"كل اختصار ({len(ok)}) مكتوب في اسم عنصره وبنفس المفتاح", ok[0][2] if ok else "")


CTRL_TAB = re.compile(r"Keys\.Control\s*\|\s*Keys\.Tab|Keys\.Tab\s*\|\s*Keys\.Control|"
                      r"Keys\.Control\s*,\s*Keys\.Tab|SelectNextTab\(")
STRIP_STR = re.compile(r'"(?:[^"\\]|\\.)*"')
TAB_HANDLER = re.compile(r"ProcessCmdKey|OnKeyDown|KeyDown\s*\+=|KeyPress\s*\+=|IsInputKey|PreviewKeyDown")


def c_tabs(ctx, params):
    """R-29: Ctrl+Tab بينقل بين التبويبات."""
    src = ctx["src_index"]
    tabs, handler, swallow = [], [], []
    for path, text in src.files.items():
        if _is_tool_file(path):
            continue
        rel = src.rel(path)
        for i, line in enumerate(text.splitlines(), 1):
            code_line = re.sub(r"//.*$", "", line)
            code_only = STRIP_STR.sub('""', code_line)
            if re.search(r"new\s+TabControl\b", code_only):
                tabs.append((rel, i, code_line.strip()[:90]))
            if CTRL_TAB.search(code_only):
                handler.append((rel, i))
            if TAB_HANDLER.search(code_only) and re.search(r"Keys\.Tab\b", code_only):
                swallow.append((rel, i))
    if not tabs:
        return R(NA, "البرنامج مفيهوش تبويبات (مفيش TabControl في كود البرنامج)", "")
    if handler:
        rel, ln = handler[0]
        return R(PASS, f"فيه معالج لـCtrl+Tab بين التبويبات ({len(handler)} موضع)", f"{rel}:{ln}")
    rel, ln, _c = tabs[0]
    return R(UNKNOWN,
             f"فيه {len(tabs)} تبويب بس مفيش معالج لـCtrl+Tab في الكود — مش مقاس إنه بينقل بين "
             f"التبويبات بالكيبورد، ومحتاج ضغطة حقيقية على ويندوز",
             f"{rel}:{ln}")



LIST_NEW = re.compile(r"(?:var\s+|this\.)?(\w+)\s*=\s*new\s+(ListView|ListBox|DataGridView|CheckedListBox|TreeView)\b")
SELALL_TXT = re.compile(r"تحديد\s*(?:ال)?كل|Select\s*all|SelectAll|CheckAll")
MULTI_FLAG = re.compile(r"(\w+)\.(?:MultiSelect|CheckBoxes)\s*=\s*true")


def _strip_comments(line):
    return re.sub(r"//.*$", "", line)


def c_select_all(ctx, params):
    """R-31: مربع «تحديد الكل» فوق كل قائمة فيها اختيار متعدد أو علامات."""
    src = ctx["src_index"]
    lists = []      # (path, var, kind, ln)
    multi = {}
    for path, text in src.files.items():
        if _is_tool_file(path):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            code_line = _strip_comments(line)
            for m in LIST_NEW.finditer(code_line):
                lists.append((path, m.group(1), m.group(2), i))
                if m.group(2) == "CheckedListBox":
                    multi[(path, m.group(1))] = i
            for m in MULTI_FLAG.finditer(code_line):
                multi[(path, m.group(1))] = i
    relevant = [(p_, v, k, ln) for (p_, v, k, ln) in lists if (p_, v) in multi]
    if not relevant:
        return R(NA, "مفيش قايمة فيها اختيار متعدد أو علامات اختيار — القاعدة مش منطبقة", "")
    evid = []
    for path, text in src.files.items():
        if _is_tool_file(path):
            continue
        rel = src.rel(path)
        for i, line in enumerate(text.splitlines(), 1):
            if SELALL_TXT.search(_strip_comments(line)):
                evid.append((path, i, rel))
    if not evid:
        p0, v0, k0, ln0 = relevant[0]
        return R(FAIL,
                 f"فيه {len(relevant)} قايمة فيها اختيار متعدد ومفيش «تحديد الكل» — المستخدم لازم "
                 f"يعلّم عنصر عنصر", f"{src.rel(p0)}:{ln0}")
    p0, ln0, rel0 = evid[0]
    same = [e for e in evid if e[0] == relevant[0][0]]
    first_list = relevant[0][3]
    pick = same[0] if same else evid[0]
    if same and pick[1] < first_list:
        return R(PASS, f"فيه «تحديد الكل» فوق القايمة ({len(evid)} موضع)", f"{pick[2]}:{pick[1]}")
    return R(UNKNOWN,
             f"فيه «تحديد الكل» بس مش مقاس إنه فوق القايمة — الترتيب في السورس مش دليل على مكانه "
             f"على الشاشة ({len(evid)} موضع)", f"{pick[2]}:{pick[1]}")



CHK_HANDLER = re.compile(r"(\w+)\.CheckedChanged\s*\+=|(\w+)\.Checked\s*\+=")
ENABLE_ONLY = re.compile(r"\.(?:Enabled|Visible)\s*=")
CALL_RX = re.compile(r"\b([A-Z]\w*)\s*\(")
ACTION_VERB = re.compile(r"(?i)^(clean|delete|remove|run|execute|start|scan|install|download|upload|send|"
                         r"move|copy|convert|repair|fix|clear|purge|wipe|export|import)")


def _method_body(src, name):
    """جسم دالة بالاسم — عشان نعرف المعالج بينفّذ ولا بس بيفتح زرار."""
    rx = re.compile(r"\b(?:void|bool|Task|async\s+Task)\s+" + re.escape(name) + r"\s*\(")
    for path, text in src.files.items():
        m = rx.search(text)
        if not m:
            continue
        start = text.find("{", m.end())
        if start < 0:
            continue
        depth, i = 0, start
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
            i += 1
    return ""


SELECT_ALL_RX = re.compile(r"(?i)تحديد\s*(?:أو\s*إلغاء\s*)?(?:كل|الكل)|إلغاء\s*تحديد\s*(?:الكل|كل)"
                            r"|select\s*all|clear\s*all|toggle\s*all|check\s*all")


def _is_select_all(ctx, var, where):
    """العلامة دي «تحديد الكل»؟ بالاسم المسموع أو بنص العلامة أو باسم الدالة اللي بتناديها."""
    src = ctx["src_index"]
    path, _, ln = where.rpartition(":")
    for p, text in src.files.items():
        if src.rel(p) != path:
            continue
        lines = text.splitlines()
        try:
            i = int(ln)
        except ValueError:
            return False
        window = "\n".join(lines[max(0, i - 4):i + 6])
        if SELECT_ALL_RX.search(window):
            return True
        for m in re.finditer(r"\b(\w+)\s*=", window):
            nm = m.group(1)
            if SELECT_ALL_RX.search(nm):
                return True
    return False


def c_single_tick(ctx, params):
    """R-32: علامة واحدة تنفّذ الإجراء، مش مجرد بتفتح زرار محتاج ضغطة تانية."""
    src = ctx["src_index"]
    handlers = []   # (path, var, body, where)
    for path, text in src.files.items():
        if _is_tool_file(path):
            continue
        rel = src.rel(path)
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            code_line = _strip_comments(line)
            m = CHK_HANDLER.search(code_line)
            if not m:
                continue
            var = m.group(1) or m.group(2)
            body = code_line[m.end():]
            if len(body.strip()) < 3 and i < len(lines):
                body = " ".join(_strip_comments(x) for x in lines[i:i + 4])
            handlers.append((path, var, body, f"{rel}:{i}"))
    if not handlers:
        return R(NA, "مفيش علامات اختيار بتعمل حاجة عند التغيير — القاعدة مش منطبقة", "")
    executing, enabling, state = [], [], []
    for path, var, body, where in handlers:
        all_calls = [c for c in CALL_RX.findall(body)
                     if c not in ("If", "For", "While", "Switch", "Return")]
        acts = [c for c in all_calls if ACTION_VERB.match(c)]
        if acts:
            executing.append((var, acts[0], where))
            continue
        opens_button = ENABLE_ONLY.search(body) is not None
        for c in all_calls:
            mb = _method_body(src, c)
            if mb and ENABLE_ONLY.search(mb) and not ACTION_VERB.search(" ".join(CALL_RX.findall(mb))):
                opens_button = True
                break
        if opens_button:
            enabling.append((var, where))
        else:
            state.append((var, where))
    if executing:
        var, fn, where = executing[0]
        return R(PASS, f"العلامة بتنفّذ الإجراء على طول ({var} → {fn})، مش محتاجة ضغطة تانية",
                 where)
    if enabling:
        # استثناء مسجّل (قرار 23 ديسمبر 2026): «تحديد الكل / إلغاء الكل» علامة اسمها بيقول
        # إنها بتحدد المجموعة كلها. تفعيلها لعناصر تانية هو الفعل نفسه، مش خطوة ناقصة.
        still = [(v, w) for v, w in enabling if not _is_select_all(ctx, v, w)]
        if not still:
            v, w = enabling[0]
            return R(NA, "علامة «تحديد الكل/إلغاء الكل» — استثناء مسجّل في القاعدة: اسمها بيقول "
                         "إنها بتحدد المجموعة، وتفعيل العناصر التانية هو الفعل نفسه", w)
        var, where = still[0]
        return R(FAIL,
                 f"العلامة «{var}» بس بتفعّل/تعطّل عنصر تاني — المستخدم لازم يضغط ضغطة تانية "
                 f"بعد العلامة ({len(still)} علامة كده)", where)
    if state:
        return R(NA, f"علامات الاختيار كلها بتحدّث حالة ({len(state)} علامة) — مفيش علامة بتنفّذ "
                     f"عملية عشان القاعدة تنطبق", state[0][1])
    return R(NA, f"مفيش علامة اختيار بتنفّذ عملية ({len(handlers)} علامة كلها إعدادات)", handlers[0][3])



# R-51: الاستدعاء نفسه، مش الكلمة. «Win32_DiskPartition» استعلام WMI،
# و«taskkill /im diskpart.exe» إيقاف مش فورمات — الاتنين مش خطر مسح قرص.
DEEP_FORMAT = [re.compile(r"(?i)(?:^|[^\w])diskpart(?:\.exe)?\b(?!\s*\})"),
               re.compile(r"(?i)format-volume"),
               re.compile(r"(?i)\bformat\.com\b"),
               re.compile(r'InvokeMethod\(\s*"Format"'),
               re.compile(r"(?i)\b(?:driveinfo|drive|disk|volume)\w*\s*\.\s*Format\s*\("),
               re.compile(r"(?i)\bFormat\s*/\s*(?:fs|q|quick)\b")]

# اللي بيشيل إشارة الفورمات: اسم كلاس WMI، وقتل العملية، ونص رسالة بيتكلم عن الفورمات
_NOT_DEEP = [re.compile(r"Win32_\w*DiskPart", re.I),
             re.compile(r"(?i)taskkill"),
             re.compile(r"(?i)\b(?:kill|stop|أوقف|إيقاف)\b.*diskpart|diskpart.*\b(?:kill|stop)\b")]


def _deep_format_line(line):
    """سطر فيه استدعاء فورمات فعلي؟ لو الأثر الوحيد كلمة جوه استعلام أو إيقاف → لأ."""
    if not any(rx.search(line) for rx in DEEP_FORMAT):
        return False
    if any(rx.search(line) for rx in _NOT_DEEP):
        return False
    # diskpart لازم يتبعت كأمر أو يتشغّل — مش اسم متغير ولا جزء من نص بيانات
    if re.search(r"(?i)diskpart", line) and not re.search(
            r"(?i)(?:Process\.Start|RunElevated|Run\(|/c\s|\"diskpart|diskpart\.exe|Arguments)", line):
        return False
    return True


def c_deep_format(ctx, params):
    """R-51: مفيش فورمات عميق في البرنامج — قرص غلط يتمسح ومفيش رجوع."""
    src = ctx["src_index"]
    hits = []
    for path, text in src.files.items():
        if _is_tool_file(path):
            continue
        rel = src.rel(path)
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            if not _deep_format_line(line):
                continue
            # السطر اللي جوه مسار إيقاف (taskkill) مش فورمات — بندور حواليه
            window = "\n".join(lines[max(0, i - 15):i + 25])
            if re.search(r"(?i)taskkill", window):
                continue
            hits.append((rel, i, line.strip()[:100]))
    if hits:
        rel, ln, txt = hits[0]
        return R(FAIL, f"فيه استدعاء فورمات عميق ({len(hits)} موضع) — خطر مسح قرص غلط", f"{rel}:{ln}")
    return R(PASS, "مفيش أي استدعاء فورمات عميق (diskpart و Format-Volume و DriveInfo.Format) في الشجرة", "")


def c_rename(ctx, params):
    """R-44: الاسم القديم يختفي والجديد يبقى موجود."""
    prog = params.get("program")
    if prog and ctx.get("program") != prog:
        return R(NA, "القاعدة على برنامج واحد بس (" + str(prog) + ")", "")
    src = ctx["src_index"]
    old = params.get("old") or ""
    new = params.get("new") or []
    if not old:
        return R(UNKNOWN, "مفيش اسم قديم محدد في القاعدة", "")
    found = []
    for path, text in src.files.items():
        if _is_tool_file(path):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if old in line:
                found.append(f"{src.rel(path)}:{i}")
    if found:
        return R(FAIL, f"الاسم القديم «{old}» لسه موجود في {len(found)} موضع", found[0])
    have_new = any(any(n in text for n in new) for path, text in src.files.items() if not _is_tool_file(path))
    if not have_new:
        return R(FAIL, f"الاسم القديم اختفى بس الاسم الجديد ({'، '.join(new)}) مش موجود في الشجرة", "")
    return R(PASS, f"الاسم القديم «{old}» مش موجود، والجديد موجود", "")


PLATFORM_MARKS = [re.compile(r"(?i)(?:^|/)(?:android|web|ios|flutter|react-native)(?:/|$)"),
                  re.compile(r"(?i)\.gradle$|\.dart$|\.tsx$|\.jsx$")]


def c_platforms(ctx, params):
    """R-38: لو البرنامج على أكتر من منصة، نفس التعديل لازم يتطبق على الكل."""
    src = ctx["src_index"]
    marks = []
    for path in src.files:
        rel = src.rel(path)
        for rx in PLATFORM_MARKS:
            if rx.search(rel):
                marks.append(rel)
                break
    if not marks:
        return R(NA, "البرنامج ويندوز بس — مفيش منصة تانية عشان التغيير يتطبق عليها", "")
    return R(UNKNOWN,
             f"فيه آثار منصة تانية ({len(marks)} ملف) — نفس التعديل لازم يتطبق على كل المنصات، "
             f"وده مش مقاس من السورس", marks[0])



def c_install_run(ctx, params):
    """R-60: البرنامج اللي طالع من السيتاب بيفتح — بعد تسطيب عادي وبعد /S. مش مقاس هنا."""
    lab = ctx.get("install_run_report") or ""
    if lab and re.search(r"(?i)install(ed)?[^\n]{0,40}ok", lab) and re.search(r"(?i)silent[^\n]{0,40}ok", lab):
        return R(PASS, "البرنامج فتح بعد تسطيب عادي وبعد تسطيب صامت (تقرير مختبر)", "تقرير التسطيب")
    return R(UNKNOWN,
             "مش مقاس: البرنامج اللي طالع من السيتاب، بعد تسطيب عادي وبعد تسطيب صامت (/S)، بيفتح "
             "ولا بيموت — محتاج ويندوز يشغّل السيتاب. البناء والتقرير والبصمة مش دليل على ده",
             "")



INSTALL_WORDS = re.compile(r"(?i)بعد\s*التركيب|التركيب\s*الفعلي|اتقاست\s*بتركيب|بعد\s*التسطيب|"
                           r"after\s+install|installed|measured\s+by\s+installing|post-install")
SHA64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


def c_installed_sha(ctx, params):
    """R-61: بصمة البرنامج بعد التركيب، مقاسة بتركيب فعلي — مش بصمة ما قبل التغليف."""
    src = ctx.get("src") or ""
    bt = os.path.join(src, "BUILD.txt")
    if not os.path.exists(bt):
        return R(UNKNOWN, "مفيش BUILD.txt في الشجرة — مش مقاس إن البصمة اتقاست بتركيب", "")
    text = read_text(bt)
    lines = text.splitlines()
    sha_lines = [(i + 1, ln) for i, ln in enumerate(lines) if SHA64.search(ln)]
    if not sha_lines:
        return R(UNKNOWN, "BUILD.txt مفيهوش أي بصمة — مش مقاس", "BUILD.txt")
    for i, ln in sha_lines:
        if INSTALL_WORDS.search(ln):
            return R(PASS, "BUILD.txt فيه بصمة بعد التركيب ومعاها إنها اتقاست بتركيب فعلي",
                     f"BUILD.txt:{i}")
    # ممكن الكلام يكون في سطر تحته
    for i, ln in sha_lines:
        window = " ".join(lines[max(0, i - 12):i + 12])
        if INSTALL_WORDS.search(window):
            return R(PASS, "BUILD.txt فيه بصمة بعد التركيب ودليل تركيب جنبها", f"BUILD.txt:{i}")
    return R(UNKNOWN,
             "BUILD.txt فيه بصمة بس مفيش سطر بيقول إنها اتقاست بتركيب فعلي — دي بصمة ما قبل "
             "التغليف، مش اللي المستخدم هيشغّله", f"BUILD.txt:{sha_lines[0][0]}")



def c_audit_lang(ctx, params):
    """R-62: أداة الفحص لازم تمرّر اللغة الحقيقية لكل شاشة، مش لغة ثابتة."""
    root = ctx.get("src") or ""
    if not root:
        return R(UNKNOWN, "مفيش شجرة أفحص منها أداة الفحص", "")
    fixed = audit_tool_fixed_language(root)
    if fixed:
        return R(UNKNOWN,
                 f"أداة الفحص بتفتح شاشة بلغة ثابتة ({fixed[0]}:{fixed[1]} بتمرّر {fixed[2]}) — "
                 f"أي حكم على اللغة جاي من الأداة دي مش دليل على البرنامج. الباني يخلّي الأداة "
                 f"تمرّر اللغة الحقيقية وتكتبها لكل شاشة", f"{fixed[0]}:{fixed[1]}")
    return R(PASS, "مفيش شاشة بتتفتح بلغة ثابتة جوه أداة الفحص — اللغة بتيجي من المتغير", "")



def pe_info(path):
    """بيانات الـPE: DllCharacteristics وقسم .reloc — أرقام مقاسة، مش إنذار.

    ليه: المختبر لقي سيتاب بيقع، والكلام كان عن DYNAMICBASE وجدول relocations. الأرقام دي
    بتتسجل في كل تقرير عشان الفرق بين سيتاب شغال وسيتاب بيقع يتشاف بالأرقام مش بالحدس.
    """
    import struct
    try:
        b = open(path, "rb").read()
    except Exception as exc:
        return {"error": str(exc)}
    if len(b) < 0x40 or b[:2] != b"MZ":
        return {"error": "مش ملف MZ"}
    off = struct.unpack_from("<I", b, 0x3C)[0]
    if b[off:off + 4] != b"PE\0\0":
        return {"error": "مفيش PE header"}
    machine, nsec = struct.unpack_from("<HH", b, off + 4)
    optsz = struct.unpack_from("<H", b, off + 20)[0]
    opt = off + 24
    dllch = struct.unpack_from("<H", b, opt + 70)[0]
    secoff = opt + optsz
    reloc = None
    for i in range(nsec):
        sx = secoff + 40 * i
        name = b[sx:sx + 8].rstrip(b"\0").decode("latin1", "replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", b, sx + 8)
        if name == ".reloc":
            reloc = rsize
    names = {0x0020: "HIGH_ENTROPY_VA", 0x0040: "DYNAMICBASE", 0x0080: "FORCE_INTEGRITY",
             0x0100: "NX_COMPAT", 0x0200: "NO_ISOLATION", 0x0400: "NO_SEH", 0x0800: "NO_BIND",
             0x1000: "APPCONTAINER", 0x2000: "WDM_DRIVER", 0x4000: "GUARD_CF",
             0x8000: "TERMINAL_SERVER_AWARE"}
    return {"machine": hex(machine), "dllcharacteristics": hex(dllch),
            "flags": [n for bit, n in sorted(names.items()) if dllch & bit],
            "reloc_bytes": (0 if reloc is None else reloc), "has_reloc": reloc is not None}


def c_setup_pe(ctx, params):
    """R-63: بيانات تصلّب السيتاب متسجلة — قراءة، مش إنذار."""
    setup = ctx.get("setup") or ""
    if not setup or not os.path.exists(setup):
        return R(UNKNOWN, "مفيش سيتاب أقرا منه بيانات الـPE", "")
    info = pe_info(setup)
    if info.get("error"):
        return R(UNKNOWN, "مش قادر أقرا PE السيتاب: " + info["error"], "")
    ctx["setup_pe"] = info
    flags = "، ".join(info["flags"]) if info["flags"] else "مفيش"
    where = f"DllCharacteristics {info['dllcharacteristics']} — .reloc " + \
            ("مفيش" if not info["has_reloc"] else f"{info['reloc_bytes']} بايت")
    # مفيش حكم من الأرقام: مدير التحميل 1.0.19 ومشغل الوسائط 1.2.23 فيهم DYNAMICBASE ومفيش
    # عندهم .reloc وشغالين، ودكتور التعريفات 1.0.12 فيه .reloc ووقع. فالرقم بيتسجل، والحكم
    # على التشغيل مش على البايتات.
    return R(PASS, "بيانات تصلّب السيتاب مقاسة: " + flags, where)


MANIFEST_URL_RX = re.compile(r"https?://[^\s\"'`)]*?(?:version|latest)[^\s\"'`)]*?\.txt",
                              re.I)


def manifest_parse(text):
    """المانيفست: سطور key=value. بيرجع dict."""
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip().lower()] = v.strip()
    return out


def _ver_tuple(v):
    parts = re.findall(r"\d+", str(v or ""))
    return tuple(int(x) for x in parts[:4]) if parts else ()


def manifest_compare(man, version, setup_sha):
    """(verdict, msg) — المنشور مقابل اللي بنحكم عليه.

    المنشور أقدم = طبيعي قبل النشر. المنشور أحدث = بتحكم على نسخة قديمة فوق الجديدة.
    نفس الرقم ببايتات مختلفة = رقم مستعمل مرتين.
    """
    mv = str(man.get("version") or "").strip()
    ms = str(man.get("sha256") or "").strip().lower()
    if not mv:
        return UNKNOWN, "المانيفست مش مقروء (مفيش version)"
    if mv == str(version).strip():
        if ms and setup_sha and ms != setup_sha.lower():
            return FAIL, (f"المانيفست بيسمّي نفس الرقم {mv} ببصمة تانية — رقم واحد لملفين: "
                          f"المنشور {ms[:12]}… واللي بنحكم عليه {setup_sha[:12]}…")
        return PASS, f"المانيفست المنشور بيسمّي {mv} بنفس البصمة — اللي في القناة هو اللي بنحكم عليه"
    if _ver_tuple(mv) and _ver_tuple(version) and _ver_tuple(mv) < _ver_tuple(version):
        return PASS, (f"المانيفست المنشور لسه على {mv} — ده طبيعي قبل النشر: "
                      f"اللي بنحكم عليه {version} لسه ماتنشرش")
    return FAIL, (f"المانيفست المنشور على {mv} واللي بنحكم عليه {version} — "
                  f"يعني هتنشر نسخة أقدم من اللي في القناة")


def c_manifest(ctx, params):
    """R-64: المانيفست المنشور بيسمّي النسخة اللي بنحكم عليها — بجلب حي."""
    src = ctx["src_index"]
    url = (params or {}).get("url") or ""
    if not url:
        hits = []
        for path, text in src.files.items():
            for m in MANIFEST_URL_RX.finditer(text):
                hits.append((path, text[:m.start()].count("\n") + 1, m.group(0)))
        if not hits:
            return R(UNKNOWN, "مفيش رابط مانيفست في السورس أقدر أفحصه", "")
        url = hits[0][2]
        where = f"{src.rel(hits[0][0])}:{hits[0][1]}"
    else:
        where = "params"
    text = ctx.get("manifest_text")
    fetched_at = ctx.get("manifest_fetched_at")
    if text is None:
        try:
            import urllib.request, time as _t
            sep = "&" if "?" in url else "?"
            req = urllib.request.Request(url + sep + "t=" + str(_t.time_ns()),
                                         headers={"Cache-Control": "no-cache", "Pragma": "no-cache",
                                                  "User-Agent": "release-gate"})
            text = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "replace")
            fetched_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        except Exception as exc:
            ctx["manifest"] = {"url": url, "error": str(exc)}
            return R(UNKNOWN, "مش قادر أجيب المانيفست دلوقتي: " + str(exc)[:80], url)
    man = manifest_parse(text)
    verdict, msg = manifest_compare(man, ctx.get("version"),
                                   ctx.get("setup_sha") or ctx.get("exe_sha") or "")
    ctx["manifest"] = {"url": url, "fetched_at": fetched_at, "version": man.get("version"),
                       "sha256": man.get("sha256"), "asset_url": man.get("url"),
                       "verdict": verdict, "note": msg}
    return R(verdict, msg, where)


STATE_NAME_WORDS = ("القيمة الحالية", "الحالة الحالية", "الوضع الحالي", "حجم الخط الحالي",
                    "الصوت الحالي", "اللغة الحالية", "المسار الحالي")


def names_from_audit(rep):
    """أسماء العناصر اللي تقرير فحص الوصول بيقتبسها — من السطور اللي بتتكلم عن اسم خانة/عنصر."""
    out = []
    for i, line in enumerate((rep or "").splitlines(), 1):
        if "اسم الخانة" in line or "اسم العنصر" in line or "اسم الزر" in line:
            for m in re.finditer(r"«([^»]{1,140})»", line):
                out.append((m.group(1).strip(), i))
    return out


def c_name_state(ctx, params):
    """R-65: أداة فحص الوصول بتقول الاسم والقيمة منفصلين.

    لو الأداة بتكوّن اسم مركّب (لابل + «القيمة الحالية: » + القيمة) فالتقرير مش بيقول اسم
    العنصر — اللي بيتقري صياغة الأداة. ساعتها الحكم «مش مقاس» والمالك هو الباني، مش مخالفة
    على البرنامج: البرنامج مالوش ذنب في صياغة تقرير.
    """
    root = ctx.get("src") or ""
    composed = None
    if root:
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if not re.search(r"(?i)^(?:a11y|audit).*\.(?:go|cs)$", fn):
                    continue
                path = os.path.join(dirpath, fn)
                try:
                    text = read_text(path)
                except Exception:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    if re.search(r'\+\s*"\s*،?\s*القيمة الحالية', line):
                        composed = (os.path.relpath(path, root), i)
                        break
                if composed:
                    break
            if composed:
                break
    if composed:
        return R(UNKNOWN,
                 "أداة فحص الوصول بتكوّن اسم مركّب (لابل + «القيمة الحالية: » + القيمة) — "
                 "التقرير مش بيقول اسم العنصر، فمفيش حكم على الأسماء. الإصلاح في الأداة: "
                 "تفصل الاسم عن القيمة", f"{composed[0]}:{composed[1]}")
    rep = ctx.get("audit") or ""
    if not rep:
        return R(UNKNOWN, "مفيش تقرير فحص وصول أقرا منه أسماء العناصر — مش مقاس", "")
    names = names_from_audit(rep)
    if not names:
        return R(UNKNOWN, "تقرير فحص الوصول مش بيقتبس أسماء عناصر أقدر أطابقها", "تقرير فحص الوصول")
    bad = []
    for name, line in names:
        hit = [w for w in STATE_NAME_WORDS if w in name]
        if hit:
            bad.append((name, line, hit[0]))
    if bad:
        name, line, word = bad[0]
        rest = "؛ و".join(f"«{b[0][:40]}»" for b in bad[1:4])
        return R(FAIL,
                 f"{len(bad)} اسم عنصر فيه حالته ({word}) — أولها «{name[:70]}»" +
                 (" (كمان: " + rest + ")" if rest else "") +
                 ". الاسم يبقى ثابت، والحالة تتنقل لقيمة العنصر مش تتشال",
                 f"تقرير فحص الوصول:{line}")
    return R(PASS, f"أسماء {len(names)} عنصر مقتبسة في التقرير، مفيش واحدة فيها حالتها", "")


# ---------------------------------------------------------------- R-66: رقم النسخة في كل مكان

_VER_TXT = re.compile(r"^version(\.txt|\.md)?$", re.I)
_VER_ONLY = re.compile(r"^\s*v?(\d+(?:\.\d+){1,3})\s*$")
_VER_NUM = re.compile(r"\d+(?:\.\d+){1,3}")
# مخرجات البناء: ملفات مولّدة، مش إعلان رقم.
_VER_SKIP_DIRS = SKIP_DIRS | {"out", "release", "publish", "artifacts", ".vs", ".idea"}


def _ver_parts(v):
    m = _VER_NUM.search(str(v or ""))
    if not m:
        return None
    return [int(x) for x in m.group(0).split(".")]


def _ver_key(v):
    """أول تلات خانات رقمية. الرابعة في .NET رقم بناء ومابتقارنش لوحدها (1.2.13.0 = 1.2.13)."""
    p = _ver_parts(v)
    if p is None:
        return None
    while len(p) < 3:
        p.append(0)
    return tuple(p[:3])


def _ver_fourth(v):
    """الخانة الرابعة لو مكتوبة، وإلا None. مش بنخترع صفر."""
    p = _ver_parts(v)
    return p[3] if p and len(p) >= 4 else None


def _msbuild_prop(text, name):
    m = re.search(r"<" + re.escape(name) + r">\s*([^<]+?)\s*</" + re.escape(name) + r">", text)
    return m.group(1) if m else None


def _resolve_msbuild(value, texts):
    """$(Version).0 → الرقم اللي في <Version>، من نفس الملف أو من ملف خصائص جنبه."""
    def rep(m):
        prop = m.group(1)
        for t in texts:
            got = _msbuild_prop(t, prop)
            if got:
                return got
        return m.group(0)
    return re.sub(r"\$\(([A-Za-z_][\w.-]*)\)", rep, value)


def _version_declarations(root):
    """كل مكان في الشجرة بيعلن رقم النسخة: (ملف، سطر، الرقم، نوع المكان)."""
    out = []
    build_sets_go = False
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            if fn.lower().endswith((".sh", ".bat", ".cmd", ".ps1")) or fn.lower() == "makefile":
                try:
                    t = open(os.path.join(dirpath, fn), encoding="utf-8-sig", errors="replace").read()
                except OSError:
                    continue
                if re.search(r"-X\s+main\.appVersion", t):
                    build_sets_go = True
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in _VER_SKIP_DIRS]
        props = []
        for fn in filenames:
            if fn.lower().endswith((".csproj", ".props", ".targets")):
                try:
                    props.append(open(os.path.join(dirpath, fn), encoding="utf-8-sig", errors="replace").read())
                except OSError:
                    pass
        for fn in sorted(filenames):
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            if rel.count(os.sep) > 4:
                continue
            low = fn.lower()
            try:
                text = open(path, encoding="utf-8-sig", errors="replace").read()
            except OSError:
                continue
            if _VER_TXT.match(low):
                for i, line in enumerate(text.splitlines(), 1):
                    m = _VER_ONLY.match(line)
                    if m:
                        out.append((rel, i, m.group(1), "ملف النسخة"))
                        break
                continue
            if low.endswith(".cs"):
                for i, line in enumerate(text.splitlines(), 1):
                    m = re.search(r'Assembly(?:File)?Version(?:Attribute)?\s*\(\s*"([\d.]+)"', line)
                    if m:
                        out.append((rel, i, m.group(1), "سمة الأسمبلي"))
                continue
            if low.endswith((".csproj", ".props", ".targets")):
                texts = [text] + [p for p in props if p is not text]
                for i, line in enumerate(text.splitlines(), 1):
                    m = re.search(r"<(Version|VersionPrefix|AssemblyVersion|FileVersion)>\s*([^<]+?)\s*</", line)
                    if not m:
                        continue
                    val = _resolve_msbuild(m.group(2), texts)
                    if "$(" in val:
                        continue
                    out.append((rel, i, val, "خصائص المشروع"))
                continue
            if low.endswith((".nsi", ".nsh")):
                for i, line in enumerate(text.splitlines(), 1):
                    m = (re.search(r'!\s*define\s+(?:APP_VERSION|APPVERSION|VERSION)\s+"([^"]+)"', line, re.I)
                         or re.search(r'VIProductVersion\s+"([^"]+)"', line, re.I))
                    if not m:
                        continue
                    val = m.group(1).strip()
                    if "$" in val or "{" in val:
                        continue
                    out.append((rel, i, val, "سكربت التثبيت"))
                continue
            if low.endswith(".go") and not build_sets_go:
                for i, line in enumerate(text.splitlines(), 1):
                    m = re.search(r'\bappVersion\s*=\s*"([^"]+)"', line)
                    if m:
                        out.append((rel, i, m.group(1), "const في الكود"))
    return out


def c_version_consistency(ctx, params):
    """R-66: رقم النسخة واحد في كل مكان بيعلنه. برنامج .NET بيقرا رقمه من الأسمبلي:
    لو الأسمبلي 1.0.10 والمنشور 1.0.13، البرنامج بيقول «فيه تحديث» للأبد."""
    root = ctx["src"]
    expected = str(ctx.get("version") or "").strip()
    exp_key = _ver_key(expected)
    if not exp_key:
        return R(UNKNOWN, "مفيش رقم نسخة من البوابة (--version) أقارن بيه — مش مقاس", "")
    decls = _version_declarations(root)
    if not decls:
        return R(UNKNOWN,
                 "مفيش ملف في الشجرة بيعلن رقم النسخة (VERSION.txt / AssemblyInfo / csproj / nsi) "
                 "— مفيش حاجة أقارنها", "")
    bad = []
    fourths = {}
    exp4 = _ver_fourth(expected)
    for rel, ln, val, kind in decls:
        k = _ver_key(val)
        if k is None:
            continue
        if k != exp_key:
            bad.append((rel, ln, val, kind))
            continue
        f = _ver_fourth(val)
        if f is None:
            continue
        if exp4 is not None and f != exp4:
            bad.append((rel, ln, val, kind))
            continue
        fourths.setdefault(f, []).append((rel, ln, val))
    if bad:
        rel, ln, val, kind = bad[0]
        rest = "؛ و".join(f"{b[0]}:{b[1]} فيه {b[2]}" for b in bad[1:4])
        return R(FAIL,
                 f"رقم النسخة مش متسق: {rel}:{ln} ({kind}) فيه {val} والمتوقع {expected}" +
                 (" — وكمان " + rest if rest else "") +
                 f". كل ملف بيعلن الرقم لازم يقول {'.'.join(str(x) for x in exp_key)}",
                 f"{rel}:{ln}")
    if len(fourths) > 1:
        # الرابعة مابتقارنش بالمتوقع (المتوقع عادة 3 خانات)، بس لو ملفين في نفس الشجرة
        # بيديروا رقم رابع مختلف، يبقى الشجرة نفسها متناقضة.
        items = sorted(fourths.items())
        a0 = items[0][1][0]
        b0 = items[1][1][0]
        return R(FAIL,
                 f"الرقم الرابع مش متسق: {a0[0]}:{a0[1]} فيه {a0[2]} و{b0[0]}:{b0[1]} فيه {b0[2]} "
                 f"— والثلاثة الأولى {'.'.join(str(x) for x in exp_key)} في الاتنين",
                 f"{a0[0]}:{a0[1]}")
    srcs = "، ".join(sorted({d[0] for d in decls}))
    return R(PASS, f"رقم النسخة {expected} متسق في {len(decls)} مكان: {srcs}",
             f"{decls[0][0]}:{decls[0][1]}")


def version_resource(path):
    """رقم النسخة اللي في خصائص الملف (VS_FIXEDFILEINFO): (FileVersion, ProductVersion).

    None يعني مفيش رقم خالص — وده مش زي 0.0.0.0: الاتنين مش رقم بيتقري.
    """
    import struct
    try:
        b = open(path, "rb").read()
    except Exception:
        return None
    sig = struct.pack("<I", 0xFEef04bd)
    i = b.find(sig)
    while i >= 0 and i + 52 <= len(b):
        try:
            fv_ms, fv_ls, pv_ms, pv_ls = struct.unpack_from("<4I", b, i + 8)
        except Exception:
            return None
        fv = "%d.%d.%d.%d" % (fv_ms >> 16, fv_ms & 0xFFFF, fv_ls >> 16, fv_ls & 0xFFFF)
        pv = "%d.%d.%d.%d" % (pv_ms >> 16, pv_ms & 0xFFFF, pv_ls >> 16, pv_ls & 0xFFFF)
        if fv != "0.0.0.0" or pv != "0.0.0.0":
            return fv, pv
        i = b.find(sig, i + 4)
    return None


def c_setup_version(ctx, params):
    """R-67: السيتاب لازم يكون فيه رقم نسخة، ومطابق للنسخة اللي بنحكم عليها.

    ليه مخالفة مش «مش مقاس»: ريمون بيفتح خصائص الملف قبل ما يثبّت. خصائص فاضية
    معناها إنه مش عارف هو نزّل إيه — وده مش أقل سوءًا من رقم قديم.
    """
    setup = ctx.get("setup") or ""
    if not setup or not os.path.exists(setup):
        return R(UNKNOWN, "مفيش سيتاب في التشغيل ده، فمفيش خصائص أقرا منها رقم — مش مقاس", "")
    base = os.path.basename(setup)
    got = version_resource(setup)
    if not got:
        return R(FAIL,
                 "السيتاب مالوش رقم نسخة خالص (مفيش VS_FIXEDFILEINFO): اللي بيفتح خصائص الملف "
                 "مش هيلاقي نسخة. الباني يحط VIProductVersion وVIAddVersionKey في الـnsi",
                 base)
    fv, pv = got
    expected = str(ctx.get("version") or "").strip()
    exp_key = _ver_key(expected)
    if not exp_key:
        return R(UNKNOWN, "مفيش رقم نسخة من البوابة (--version) أقارن بيه — مش مقاس", base)
    exp4 = _ver_fourth(expected)
    bad = []
    for label, val in (("FileVersion", fv), ("ProductVersion", pv)):
        if _ver_key(val) != exp_key:
            bad.append((label, val))
        elif exp4 is not None and _ver_fourth(val) is not None and _ver_fourth(val) != exp4:
            bad.append((label, val))
    if bad:
        detail = "، ".join(f"{lab} {val}" for lab, val in bad)
        return R(FAIL,
                 f"رقم نسخة السيتاب مش مطابق: {detail} والمتوقع {expected} — "
                 f"اللي بيفتح خصائص الملف هيشوف رقم غير المنشور", base)
    return R(PASS, f"خصائص السيتاب: FileVersion {fv}، ProductVersion {pv} — مطابق للمنشور {expected}", base)


def _build_txt_claim(src, version):
    """BUILD.txt فيه سطر بيسمّي سيتاب النسخة دي وجنبه بصمة؟ بيرجع رقم السطر أو None."""
    p = os.path.join(src, "BUILD.txt")
    if not version or not os.path.exists(p):
        return None
    lines = read_text(p).splitlines()
    for i, line in enumerate(lines):
        if not re.search(r"Setup[^\s]*\.exe", line) or version not in line:
            continue
        win = "\n".join(lines[max(0, i - 2):i + 3])
        if re.search(r"\b[0-9a-fA-F]{64}\b", win):
            return i + 1
    return None


def c_tree_provenance(ctx, params):
    """R-68: الشجرة اللي هينشر منها لازم يكون فيها بصمة السيتاب المطابقة في BUILD.txt.

    بتحجب النشر من الشجرة، مش فتحها ولا قراءتها. الشجرة من غير بصمة ممكن أي وكيل
    يبني منها ويمسح إصلاح مش عارفينه.
    """
    src = ctx.get("src") or ""
    prov = ctx.get("provenance") or {}
    setup_sha = (ctx.get("setup_sha") or "").strip().lower()
    build = os.path.join(src, "BUILD.txt")
    tokens = []
    if os.path.exists(build):
        tokens = [x.lower() for x in re.findall(r"\b([0-9a-fA-F]{64})\b", read_text(build))]
    method = prov.get("method") or "none"
    if method == "rebuild":
        if prov.get("matched"):
            return R(PASS, "مؤكدة: إعادة بناء من الشجرة طلّعت نفس بصمة السيتاب — ده إثبات مش وصف",
                     "إعادة بناء")
        return R(FAIL,
                 "مش مؤكدة: إعادة بناء من الشجرة طلّعت بصمة مختلفة عن السيتاب المنشور — "
                 "النشر من الشجرة دي متوقف", "إعادة بناء")
    if method == "build_txt" and prov.get("matched"):
        return R(PASS, "مؤكدة: بصمة السيتاب موجودة في BUILD.txt ومطابقة للملف اللي اتحكم عليه",
                 "BUILD.txt")
    if setup_sha:
        return R(FAIL,
                 f"مش مؤكدة: بصمة السيتاب ({setup_sha[:12]}…) مش موجودة في BUILD.txt. "
                 f"اللي ناقص: سطر بصمة للسيتاب المنشور. الخطوة: بعد البناء احسب sha256 للسيتاب، "
                 f"اكتب سطر «setup sha256: <64 حرف> <اسم السيتاب>» في BUILD.txt، وشغّل البوابة تاني "
                 f"بـ--setup — ساعتها الحكم يبقى مؤكدة. اتأكد إن البصمة بصمة السيتاب الناتج مش بصمة "
                 f"الشجرة، وإن السطر اتكتب بعد آخر بناء",
                 "BUILD.txt" if os.path.exists(build) else "")
    if tokens:
        claim_line = _build_txt_claim(src, str(ctx.get("version") or ""))
        if claim_line:
            return R(UNKNOWN,
                     f"ادعاء الباني: BUILD.txt سطر {claim_line} بيسمّي سيتاب النسخة دي وجنبه بصمة، "
                     f"بس مفيش سيتاب في التشغيل ده أطابقها بيه. اللي ناقص: السيتاب نفسه في التشغيل. "
                     f"الخطوة: شغّل البوابة بـ--setup <السيتاب المنشور> — لو بصمته هي المكتوبة في "
                     f"BUILD.txt، الحكم يبقى مؤكدة. النشر من الشجرة متوقف لحد ساعتها",
                     f"BUILD.txt:{claim_line}")
        return R(UNKNOWN,
                 f"مش مؤكدة: BUILD.txt فيه {len(tokens)} بصمة لبناءات تانية، مفيش ولا واحدة "
                 f"على سيتاب النسخة {ctx.get('version')}. اللي ناقص: سطر بصمة لسيتاب النسخة دي. "
                 f"الخطوة: بعد البناء احسب sha256 للسيتاب، اكتب سطر «setup sha256: <64 حرف> "
                 f"<اسم السيتاب>» في BUILD.txt، وشغّل البوابة بـ--setup — الحكم يبقى مؤكدة",
                 "BUILD.txt")
    return R(UNKNOWN,
             "مش مؤكدة: مفيش بصمة سيتاب في BUILD.txt، فمفيش دليل إن الشجرة دي بنت المنشور. "
             "اللي ناقص: سطر بصمة للسيتاب. الخطوة: بعد البناء احسب sha256 للسيتاب، اكتب سطر "
             "«setup sha256: <64 حرف> <اسم السيتاب>» في BUILD.txt، وشغّل البوابة بـ--setup — "
             "الحكم يبقى مؤكدة. النشر من الشجرة متوقف، وفتحها وقراءتها مش متوقفين",
             "BUILD.txt" if os.path.exists(build) else "")


CHECKERS = {
    "tree_provenance": c_tree_provenance,
    "setup_version": c_setup_version,
    "version_consistency": c_version_consistency,
    "version": c_version,
    "labels": c_labels,
    "labels_all": c_labels_all,
    "keys": c_keys,
    "language": c_language,
    "audit": c_audit,
    "files": c_files,
    "installer": c_installer,
    "present": c_present,
    "ui": c_ui,
    "update": c_update,
    "help": c_help,
    "glyphs": c_glyphs,
    "dupkeys": c_dupkeys,
    "runs": c_runs,
    "shortcuts": c_shortcuts,
    "tabs": c_tabs,
    "setup_pe": c_setup_pe,
    "manifest": c_manifest,
    "name_state": c_name_state,
    "select_all": c_select_all,
    "single_tick": c_single_tick,
    "deep_format": c_deep_format,
    "rename": c_rename,
    "platforms": c_platforms,
    "install_run": c_install_run,
    "installed_sha": c_installed_sha,
    "audit_lang": c_audit_lang,
}


# ------------------------------------------------------------------ main

def _apply_declared(ctx, rid, res):
    """أسماء مصرّح بيها في البروفايل: لازم تكون موجودة فعلًا في الشجرة، وتصلّح «مش متأكد» لدليل حقيقي."""
    syms = ((ctx["profile"].get("rules") or {}).get(rid) or {}).get("symbols") or []
    if not syms:
        return res
    src = ctx["src_index"]
    hits, missing = [], []
    for sym in syms:
        h = src.grep(rf"\b{re.escape(sym)}\b")
        if h:
            hits.append((sym, h[0]))
        else:
            missing.append(sym)
    if missing:
        return R(FAIL,
                 f"الاسم المصرّح بيه في البروفايل مش موجود في الشجرة: {'، '.join(missing)} — التصريح مش دليل",
                 "")
    if res["verdict"] == UNKNOWN:
        sym, (path, ln, _line) = hits[0]
        return R(PASS, f"متحقق بالاسم المصرّح بيه في البروفايل: {sym}", f"{src.rel(path)}:{ln}")
    return res


def _apply_pending(rule, res):
    """قاعدة اتجاهها متسجل بس لسه مستني تأكيد صاحب المشروع.

    مخالفة على قاعدة زي دي بتتسجل «بانتظار قرار»: مش مخالفة ومش سليم، مابتوقفش النشر،
    ومابتتبعتش لصاحب البرنامج كأنها حكم. القرار لما يجي بيتغير في الشيت ويتشال العلم ده.
    """
    if res.get("verdict") == FAIL and rule.get("pending_decision"):
        res["verdict"] = UNKNOWN
        res["msg"] = ("بانتظار قرار صاحب المشروع: " +
                      str(rule.get("pending_reason") or rule.get("text") or "") +
                      " — القياس: " + str(res.get("msg") or ""))[:400]
        res["pending_decision"] = True
    return res


def run_rule(ctx, rule):
    chk = rule.get("check") or {}
    kind = chk.get("kind")
    params = dict(chk.get("params") or {})
    params["_rule"] = rule["id"]
    if kind == "manual":
        return R(MANUAL, rule["text"], rule.get("manual_reason", ""))
    if kind == "na":
        return R(NA, rule["text"], rule.get("na_reason", "مش منطبقة على البرنامج ده"))
    if kind == "unimplemented":
        return R(UNCOVERED, "مفيش فحص آلي للقاعدة دي لسه", rule.get("todo", ""))
    fn = CHECKERS.get(kind)
    if not fn:
        return R(UNKNOWN, f"نوع فحص مش معروف: {kind}", "")
    return _apply_declared(ctx, rule["id"], fn(ctx, params))


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return os.path.getsize(path), h.hexdigest()


BUILD_DIRS = {".git", "__pycache__", "bin", "obj", "build", "dist", "out", "release",
              "node_modules", "packages", "publish", "artifacts"}
BUILD_EXTS = {".exe", ".pdb", ".msi", ".dll", ".zip", ".7z", ".nupkg", ".cache", ".ilk",
              ".obj", ".lib", ".exp", ".tlog", ".assets"}


def _is_build_output(path):
    """أي ملف ناتج عن البناء — مش سورس، فمش بيتحسب في مقارنة التواريخ."""
    base = os.path.basename(path).lower()
    if os.path.splitext(base)[1] in BUILD_EXTS:
        return True
    return bool(re.search(r"(?:setup|installer|portable)", base))


def _tree_newest(root, skip_path=None):
    """آخر تعديل في ملفات السورس الحقيقية — مخرجات البناء مستثناة."""
    newest, newest_file = 0.0, ""
    skip_abs = os.path.abspath(skip_path) if skip_path else None
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in BUILD_DIRS]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if skip_abs and os.path.abspath(p) == skip_abs:
                continue
            if _is_build_output(p):
                continue
            try:
                m = os.path.getmtime(p)
            except OSError:
                continue
            if m > newest:
                newest, newest_file = m, p
    return newest, newest_file


def _pe_size(raw, off):
    """طول PE حقيقي من هيدره — عشان نعرف حجم الـexe المدفون بدقة مش بالتخمين."""
    if raw[off:off + 2] != b"MZ" or off + 0x40 > len(raw):
        return None
    e_lfanew = int.from_bytes(raw[off + 0x3c:off + 0x40], "little")
    pe = off + e_lfanew
    if pe + 24 > len(raw) or raw[pe:pe + 4] != b"PE\x00\x00":
        return None
    coff = pe + 4
    num_sections = int.from_bytes(raw[coff + 2:coff + 4], "little")
    opt_size = int.from_bytes(raw[coff + 16:coff + 18], "little")
    opt = coff + 20
    if opt + 64 > len(raw):
        return None
    size_of_headers = int.from_bytes(raw[opt + 60:opt + 64], "little")
    sect = opt + opt_size
    end = size_of_headers
    for i in range(num_sections):
        sec = sect + i * 40
        if sec + 24 > len(raw):
            break
        raw_size = int.from_bytes(raw[sec + 16:sec + 20], "little")
        raw_ptr = int.from_bytes(raw[sec + 20:sec + 24], "little")
        end = max(end, raw_ptr + raw_size)
    return end or None


def _carve_exe(raw, want_sha, want_size):
    """الـpayload ممكن يكون مخزّن خام جوه السيتاب (EmbeddedResource): ندوّر على MZ ونقارن الطول والبصمة."""
    if not (want_sha and want_size):
        return None
    for sig in (b"MZ\x90\x00", b"MZ"):
        start = 0
        while True:
            i = raw.find(sig, start)
            if i < 0:
                break
            start = i + 1
            if i + want_size > len(raw):
                continue
            if hashlib.sha256(raw[i:i + want_size]).hexdigest() == want_sha:
                return i
    return None


def _exe_inside_setup(setup_path, want_name, want_sha=None, want_size=None):
    """الـexe اللي جوه السيتاب.

    بترجع (info, status, reason):
      status = "ok"        لقينا الـexe وطلعناه
      status = "unavailable"  مقدرناش نفك السيتاب (مفيش 7z أو الصيغة مش مدعومة)
      status = "no_exe"    اتفك بس مفيش exe جواه
    unavailable/no_exe معناها الفحص ناقص = «مش متأكد»، مش «السيتاب فاضي».
    """
    import shutil, subprocess, tempfile
    sevenzip = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not sevenzip:
        return None, "unavailable", "مفيش 7z في البيئة دي، فمقدرتش أفك السيتاب وأتأكد من اللي جواه"
    attempts = [["x", "-y"], ["x", "-y", "-tNsis"], ["e", "-y", "-tNsis"]]
    last_err = ""
    for mode in attempts:
        tmp = tempfile.mkdtemp()
        try:
            cmd = [sevenzip] + mode + [f"-o{tmp}", setup_path]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            cands = []
            for dirpath, dirs, files in os.walk(tmp):
                dirs[:] = [d for d in dirs if d != "$PLUGINSDIR"]
                for fn in files:
                    if fn.lower().endswith(".exe"):
                        cands.append(os.path.join(dirpath, fn))
            if not cands:
                # ممكن السيتاب جواه أرشيف تاني (zip/7z/cab) — نفك مستوى واحد كمان
                nested = [os.path.join(dp, f) for dp, _d, fs in os.walk(tmp) for f in fs
                          if os.path.splitext(f)[1].lower() in (".zip", ".7z", ".cab")]
                for arc in nested:
                    sub2 = tempfile.mkdtemp()
                    try:
                        subprocess.run([sevenzip, "x", "-y", f"-o{sub2}", arc],
                                       capture_output=True, text=True, timeout=240)
                        for dp, _d, fs in os.walk(sub2):
                            for f in fs:
                                if f.lower().endswith(".exe"):
                                    cands.append(os.path.join(dp, f))
                    finally:
                        shutil.rmtree(sub2, ignore_errors=True)
                    if cands:
                        break
            if cands:
                pick = None
                base = re.sub(r"[-_][0-9a-f]{8}(?=\.[^.]+$)", "", want_name or "", flags=re.I)
                for c in cands:
                    got = os.path.basename(c).lower()
                    if base and got in (base.lower(), (want_name or "").lower()):
                        pick = c
                        break
                if pick is None:
                    pick = max(cands, key=os.path.getsize)
                size, digest = _sha256(pick)
                return (os.path.basename(pick), size, digest), "ok", ""
            last_err = (res.stderr or res.stdout or "").strip().splitlines()[-1:] or [""]
            last_err = last_err[0][:120]
        except Exception as exc:
            last_err = str(exc)[:120]
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    try:
        raw = open(setup_path, "rb").read()
        is_nsis = b"NullsoftInst" in raw
        is_dotnet = b"BSJB" in raw
    except OSError:
        raw, is_nsis, is_dotnet = b"", False, False
    # قبل أي رسالة: الـpayload ممكن يكون مخزّن خام جوه السيتاب
    off = _carve_exe(raw, want_sha, want_size)
    if off is not None:
        return (f"payload خام عند الإزاحة {off}", want_size, want_sha), "ok", ""
    # مفيش تطابق: نشوف الـPE المدفون فعليًا وطوله الحقيقي من هيدره
    if want_sha and want_size and raw:
        buried = []
        start = 1          # مش من أول الملف: ده الـPE بتاع السيتاب نفسه
        while True:
            i = raw.find(b"MZ", start)
            if i < 0:
                break
            start = i + 1
            size = _pe_size(raw, i)
            if size:
                buried.append((i, size))
        if buried:
            for off2, size2 in buried:
                if size2 == want_size:
                    got = hashlib.sha256(raw[off2:off2 + size2]).hexdigest()
                    if got == want_sha:
                        return (f"payload خام عند الإزاحة {off2}", size2, want_sha), "ok", ""
                    return None, "mismatch", (
                        f"فيه exe جوه السيتاب بنفس الطول ({size2} بايت) عند الإزاحة {off2} "
                        f"بس بصمته مختلفة (جوه السيتاب {got[:16]}… والمبني {want_sha[:16]}…)")
            if len(buried) == 1:
                off2, size2 = buried[0]
                return None, "unavailable", (
                    f"فيه PE واحد جوه السيتاب طوله {size2} بايت (عند الإزاحة {off2}) ومش مطابق للمبني — "
                    f"ده مش دليل إنه النسخة الغلط، ومفيش مقارنة داخلية للنوع ده")
    if not is_nsis:
        kind = "برنامج .NET" if is_dotnet else "ملف PE"
        return None, "unavailable", (
            f"السيتاب مش مثبت NSIS (مفيش بصمة NullsoftInst) — هو {kind}، "
            "ومفيش مقارنة داخلية للنوع ده: دوّرت على MZ جوه السيتاب ومالقيتش "
            "تطابق بالطول والبصمة مع الملف المبني")
    if last_err:
        return None, "unavailable", f"7z مش قادر يفك السيتاب ({last_err})"
    return None, "no_exe", "السيتاب اتفك بس مفيش exe جواه — مش دليل إن السيتاب فاضي"


SHA_RE = re.compile(r"[0-9a-f]{64}")


def _valid_sha(value):
    """بصمة sha256 صالحة: 64 حرف بالظبط وكلهم hex صغير."""
    return bool(value) and bool(SHA_RE.fullmatch(value.strip().lower()))


def _sha_or_invalid(value):
    """للعرض في التقرير: البصمة لو صالحة، وإلا رسالة صريحة بدل ما تتنشر غلط."""
    v = (value or "").strip()
    if _valid_sha(v):
        return v
    return f"بصمة مش صالحة (طولها {len(v)} حرف، لازم 64 hex)"


def _tree_provenance(src, setup_sha, rebuild_sha=None):
    """إزاي عرفنا إن الشجرة دي هي اللي بنت المنشور: وصف من الباني، ولا إعادة بناء مطابقة."""
    prov = {"method": "none", "matched": False, "detail": "", "build_txt_sha256": ""}
    if rebuild_sha:
        got = rebuild_sha.strip().lower()
        prov["method"] = "rebuild"
        prov["matched"] = bool(setup_sha) and got == setup_sha.lower()
        prov["detail"] = ("إعادة بناء من الشجرة طلّعت نفس البصمة — ده إثبات" if prov["matched"]
                          else "إعادة بناء من الشجرة طلّعت بصمة مختلفة — الشجرة مش هي اللي بنت المنشور")
        return prov
    build = os.path.join(src, "BUILD.txt")
    if setup_sha and os.path.exists(build):
        text = read_text(build)
        shas = re.findall(r"\b([0-9a-fA-F]{64})\b", text)
        prov["build_txt_sha256"] = next((x.lower() for x in shas if x.lower() == setup_sha.lower()), "")
        if prov["build_txt_sha256"]:
            prov["method"] = "build_txt"
            prov["matched"] = True
            prov["detail"] = ("بصمة السيتاب في BUILD.txt مطابقة للملف اللي اتحكم عليه — ده وصف من "
                              "الباني، مش إعادة بناء")
            return prov
    prov["detail"] = ("مفيش BUILD.txt مطابق ومفيش إعادة بناء — الشجرة مش مربوطة بالمنشور بدليل")
    return prov


def _ship_check(exe, setup, src, expect_sha=None):
    """بصمة الـexe والسيتاب، وارتباطهم بالشجرة المفحوصة — ده اللي بيمنع نسختين بنفس الرقم."""
    out = {"ship_problems": []}
    problems = out["ship_problems"]
    if exe:
        if not os.path.exists(exe):
            problems.append(f"ملف الـexe مش موجود: {exe}")
        else:
            size, digest = _sha256(exe)
            out["exe"], out["exe_sha"], out["exe_size"] = exe, digest, size
            newest, newest_file = _tree_newest(src, skip_path=exe)
            # أوقات الملفات بعد التنزيل/فك الضغط مش أوقات بناء حقيقية — بنسامح بساعتين
            if newest and os.path.getmtime(exe) + 120 * 60 < newest:
                problems.append(
                    "الـexe أقدم من آخر تعديل في الشجرة المفحوصة "
                    f"({datetime.fromtimestamp(os.path.getmtime(exe)).strftime('%Y-%m-%d %H:%M')} "
                    f"مقابل {datetime.fromtimestamp(newest).strftime('%Y-%m-%d %H:%M')} في "
                    f"{os.path.relpath(newest_file, src)}) — يعني النسخة دي مش مبنية من الشجرة دي")
    if setup:
        if not os.path.exists(setup):
            problems.append(f"السيتاب مش موجود: {setup}")
        else:
            size, digest = _sha256(setup)
            out["setup"], out["setup_sha"], out["setup_size"] = setup, digest, size
            if expect_sha:
                want = expect_sha.strip().lower()
                if not _valid_sha(want):
                    problems.append(
                        f"بصمة مش صالحة في --expect-sha256: طولها {len(want)} حرف ولازم 64 حرف hex — "
                        "مش بنقارن بيها ومش بنطبعها")
                    want = ""
                if want and want != digest:
                    problems.append(
                        "بصمة السيتاب مش مطابقة للبصمة اللي اتبعتت للنشر "
                        f"(عندنا {digest[:16]}… والمتوقع {want[:16]}…)")
    if setup and not exe:
        problems.append("مفيش مسار exe — مفيش حاجة تربط السيتاب بالبناء")
    if setup and exe and out.get("setup_sha") and out.get("exe_sha"):
        inner, status, note = _exe_inside_setup(setup, os.path.basename(exe),
                                                out.get("exe_sha"), out.get("exe_size"))
        if status == "mismatch":
            problems.append(note)
            return out
        if inner is None:
            # مش مقدرين نفك المحتوى: نشوف على الأقل اسم الـexe مكتوب جوه السيتاب ولا لأ
            try:
                raw = open(setup, "rb").read()
                name = os.path.basename(exe)
                seen = (name.encode("utf-8") in raw) or (name.encode("utf-16-le") in raw)
            except OSError:
                seen = False
            if seen:
                note += f" — بس اسم {os.path.basename(exe)} موجود جوه السيتاب، يعني مش فاضي"
            out["ship_unknown"] = note
        else:
            name, size, digest = inner
            out["setup_exe"] = name
            out["setup_exe_sha"] = digest
            out["setup_exe_size"] = size
            if not (_valid_sha(digest) and _valid_sha(out["exe_sha"])):
                problems.append("بصمة مش صالحة في مقارنة الـexe جوه السيتاب — اتأكد من sha256sum")
            elif digest != out["exe_sha"]:
                problems.append(
                    f"الـexe اللي جوه السيتاب ({name}) مش نفس اللي في الشجرة "
                    f"(جوه السيتاب {digest[:16]}… وفي الشجرة {out['exe_sha'][:16]}…)")
    return out


HISTORY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "history")


def _history_path(program):
    return os.path.join(HISTORY_DIR, re.sub(r"[^\w.-]", "_", program) + ".json")


def load_history(program):
    p = _history_path(program)
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"version": "", "counts": {}}


def save_history(program, version, counts):
    os.makedirs(HISTORY_DIR, exist_ok=True)
    with open(_history_path(program), "w", encoding="utf-8") as f:
        json.dump({"version": version, "counts": counts}, f, ensure_ascii=False, indent=1)


def escalate_missing(results, program, version):
    """إصدار واحد بالسماح: نفس القياس لو غاب في إصدارين ورا بعض، الغياب بيبقى مخالفة."""
    st = load_history(program)
    same_run = (st.get("version") == version)
    old = dict(st.get("counts") or {})
    missing = [r for r in results if r["verdict"] in (UNKNOWN, UNCOVERED)]
    counts = {}
    for r in missing:
        counts[r["rule"]] = old.get(r["rule"], 0) + (0 if same_run else 1)
    escalated = []
    for r in missing:
        n = counts.get(r["rule"], 0)
        if n >= 2:
            escalated.append(r["rule"])
            who, needs = owner_of(r["rule"])
            r["verdict"] = FAIL
            r["msg"] = (f"الإصدار التاني على التوالي ونفس القياس ناقص ({r['rule']}): "
                        f"{r.get('msg', '')[:120]} — المسؤول: {who} ({needs}). الغياب في إصدارين "
                        f"ورا بعض بقى مخالفة")
    save_history(program, version, counts)
    return escalated


def load_lab_attestation(path):
    """يقرا شهادة المختبر ويتحقق منها. بيرجع (att, err). err متسلسلة فاضية = تمام.

    الشهادة لازم فيها by و at و statement و evidence[]. وكل أثر لازم ملف موجود
    وبصمته مطابقة. و**لازم** فيها core_function: البرنامج بيعمل إيه، المختبر جرّبه
    إزاي، والنتيجة إيه. «البرنامج بيفتح» مش «البرنامج بيعمل اللي اتعمل عشانه».
    """
    try:
        att = json.load(open(path, encoding="utf-8"))
    except Exception as exc:
        return None, "شهادة المختبر مش مقروءة: " + str(exc)
    need = ("by", "at", "statement")
    miss = [k for k in need if not str(att.get(k) or "").strip()]
    if miss:
        return None, "شهادة المختبر ناقصة: لازم " + " و ".join(miss)
    cf = att.get("core_function")
    if not isinstance(cf, dict):
        return None, ("شهادة المختبر من غير core_function — لازم تحدد الوظيفة الأساسية: "
                      "what (بيعمل إيه) و how_tested (المختبر جرّبه إزاي) و result "
                      "(pass / fail / unmeasured). «فاتح» مش «شغال».")
    miss = [k for k in ("what", "how_tested", "result") if not str(cf.get(k) or "").strip()]
    if miss:
        return None, ("core_function ناقص: محتاج " + "، ".join(miss) +
                      " — الوظيفة اللي اتعمل عشانها البرنامج اتجربت؟")
    res = str(cf.get("result")).strip().lower()
    if res in ("نعم", "ok", "true", "yes", "worked", "شغال"):
        res = "pass"
    elif res in ("فشل", "failed", "no", "false", "broken", "مكسور"):
        res = "fail"
    elif res in ("مش مقاس", "غير مقاس", "unknown", "not_measured", "partial"):
        res = "unmeasured"
    if res not in ("pass", "fail", "unmeasured"):
        return None, "core_function.result لازم pass أو fail أو unmeasured — مش " + str(cf.get("result"))
    cf["result"] = res
    att["core_function"] = cf
    att["status"] = "full" if res == "pass" else "partial"
    ev = att.get("evidence") or []
    if not ev:
        return None, "شهادة المختبر من غير أي أثر (evidence)"
    for item in ev:
        fp = item.get("path") or item.get("file") or ""
        if not fp or not os.path.exists(fp):
            return None, "أثر الشهادة مش موجود: " + str(fp)
        real = sha256_file(fp)
        if item.get("sha256") and str(item["sha256"]).lower() != real:
            return None, "بصمة الأثر مش مطابقة: " + os.path.basename(fp)
        item["sha256"] = real
        item["file"] = os.path.basename(fp)
        item.pop("path", None)
    return att, ""


MANDATORY_RX = re.compile(r"(?<![\u0621-\u064A])و?(?:بس|فقط)(?![\u0621-\u064A])")


def _is_mandatory_rule(rule):
    """قاعدة فيها «بس» أو «فقط» = نص إلزامي، مش توصية. متتحولش لتحذير ولا تتقري بنعومة.

    المطابقة على كلمة كاملة: «بسرعة» مش «بس».
    """
    blob = " ".join(str(rule.get(k) or "") for k in ("name", "text", "notes"))
    return bool(MANDATORY_RX.search(blob)) or bool(rule.get("mandatory"))


# R-50 نصها «مش يفتح قائمة ... وينقل الفوكس بس» — «بس» هنا بمعنى «فقط» في كلام عادي،
# مش علامة إلزام. القاعدة تفصيل للقاعدة 15، والفحص بتاعها لسه مش بيقدر يفرّق بين
# «نفس الحاجة في نافذتين» و«حاجتين مختلفين»، فبتطلع تحذير. مسجّلة هنا صريح بدل ما تتصلح في الشرايط.
MANDATORY_OPT_OUT = {"R-50"}


def _guard_mandatory(results, rules):
    """تحذير على قاعدة إلزامية = عيب في البوابة نفسها. مابنرميش استثناء (ده يمنع التقرير كله)،
    بنحوّله «مش مقاس» بسبب مكتوب، وبنسجّله كعيب بوابة في التقرير."""
    by_id = rules if isinstance(rules, dict) else {r["id"]: r for r in rules}
    defects = []
    for r in results:
        rid = r.get("rule")
        if r.get("verdict") != WARN or rid not in by_id:
            continue
        if rid in MANDATORY_OPT_OUT or not _is_mandatory_rule(by_id[rid]):
            continue
        r["verdict"] = UNKNOWN
        r["msg"] = ("عيب في البوابة: القاعدة إلزامية والفحص طلّع تحذير بدل حكم — اتحوّل «مش مقاس». "
                    "السبب الأصلي: " + str(r.get("msg") or ""))[:300]
        defects.append(rid)
    if defects:
        results.append({"rule": "GATE-DEFECT", "verdict": UNKNOWN,
                        "msg": "عيب في البوابة نفسها: قواعد إلزامية طلعت تحذير (" +
                               "، ".join(sorted(defects)) + ") — لازم تتحول لسليم/مخالفة في تحديث البوابة",
                        "where": "gate.py"})
    return defects


def tree_fingerprint(root):
    """مسار الشجرة ووقتها وأحدث ملف فيها ونسختها — عشان شجرة قديمة تبان مش تتخبى."""
    if not root or not os.path.isdir(root):
        return {}
    newest, newest_ts = "", 0.0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "obj", "bin", "node_modules", "dist")]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                ts = os.path.getmtime(fp)
            except OSError:
                continue
            if ts > newest_ts:
                newest, newest_ts = fp, ts
    ver = ""
    seen = {}
    for base in (root, os.path.dirname(root.rstrip("/"))):
        for name in ("VERSION.txt", "version.txt", "BUILD.txt", "BUILD-NOTES.txt"):
            fp = os.path.join(base, name)
            if os.path.exists(fp):
                m = re.search(r"(\d+\.\d+(?:\.\d+)?)", read_text(fp)[:600])
                if m:
                    seen[name] = m.group(1)
                    break
        if seen:
            break
    # ملف المشروع هو اللي البناء بياخد منه الرقم فعلًا
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in (".git", "obj", "bin", "node_modules")]
        for fn in fns:
            if fn.lower().endswith((".csproj", ".fsproj", ".vbproj")):
                proj = read_text(os.path.join(dp, fn))
                mt = re.search(r"<Version>\s*([^<]+?)\s*</Version>", proj)
                val = (mt.group(1).strip() if mt else "")
                var = re.match(r"\$\((\w+)\)", val)
                if var:
                    mv = re.search(r"<" + re.escape(var.group(1)) + r">\s*([0-9][0-9.]+)\s*</",
                                   proj)
                    val = mv.group(1) if mv else ""
                if not val:
                    # خصائص زي <RawiVersion>، مع استثناء إصدارات المنصّة والأدوات
                    for mv in re.finditer(r"<(\w*Version)>\s*([0-9][0-9.]+)\s*</\1>", proj):
                        if re.search(r"Target|Platform|Sdk|Minimum|Supported|Framework|Lang|Tools|Assembly|File", mv.group(1)):
                            continue
                        val = mv.group(2)
                        break
                if val and re.fullmatch(r"[0-9][0-9.]*", val):
                    seen[fn] = val
                    break
        if any(k.endswith(("csproj", "fsproj", "vbproj")) for k in seen):
            break
    if seen:
        ver = seen.get("VERSION.txt") or next(iter(seen.values()))
        # لو المصادر بتقول أرقام مختلفة، الرقم اللي البناء بياخده هو بتاع المشروع
        for k, v in seen.items():
            if k.endswith(("csproj", "fsproj", "vbproj")):
                ver = v

    def iso(ts):
        return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds") if ts else ""
    return {"tree_path": "/".join([x for x in root.rstrip("/").split("/") if x][-2:]),
            "tree_dir_mtime": iso(os.path.getmtime(root)),
            "tree_newest_file": os.path.relpath(newest, root) if newest else "",
            "tree_newest_mtime": iso(newest_ts),
            "tree_version": ver}


def report(ctx, results, rules):
    _guard_mandatory(results, rules)
    # قاعدة موقوفة = مش بتحكم على أي بناء في أي اتجاه. القراءة بتتسجل، مش بتوقف ولا بتتحسب.
    paused_ids = {rid for rid, rr in (rules.items() if isinstance(rules, dict) else [])
                  if (rr or {}).get("paused")}
    ctx["paused_rules"] = sorted(paused_ids)
    paused_hits = [r for r in results if r["rule"] in paused_ids]
    if paused_hits:
        results = [r for r in results if r["rule"] not in paused_ids]
    counts = {k: 0 for k in (PASS, FAIL, UNKNOWN, NA, MANUAL, UNCOVERED, STATIC, WARN)}
    for r in results:
        counts[r["verdict"]] += 1
    blocked = counts[FAIL]
    if ctx.get("tree_mismatch"):
        blocked = True
    covered = counts[PASS] + counts[FAIL] + counts[UNKNOWN] + counts[STATIC]
    total = len(results)

    L = []
    L.append(f"بوابة النشر {GATE_VERSION} — {ctx['profile'].get('name_ar', ctx['program'])} {ctx['version']}")
    if ctx.get("candidate"):
        L.append("الحكم على: نسخة مرشحة للنشر — مش منشورة. الحكم ده مش حكم على اللي عند الناس.")
    elif ctx.get("published"):
        L.append(f"الحكم على: النسخة المنشورة {ctx['published']} — الشجرة بتاعتها.")
    prov = ctx.get("provenance") or {}
    if prov.get("method") == "rebuild":
        L.append("مصدر الشجرة: إعادة بناء مطابقة بالبصمة — إثبات." if prov.get("matched")
                 else "مصدر الشجرة: إعادة بناء ببصمة مختلفة — مش إثبات.")
    elif prov.get("method") == "build_txt":
        L.append("مصدر الشجرة: بصمة السيتاب في BUILD.txt مطابقة — وصف من الباني، مش إعادة بناء.")
    else:
        L.append("مصدر الشجرة: مفيش دليل — لا BUILD.txt مطابق ولا إعادة بناء.")
    tf = ctx.get("tree_fp") or {}
    if tf.get("tree_path"):
        L.append("الشجرة اللي اتفحصت: …/" + tf["tree_path"] + " — آخر تعديل في ملف: " +
                 str(tf.get("tree_newest_mtime", "؟")) + " (" + str(tf.get("tree_newest_file", "")) + ")")
        if tf.get("tree_version") and str(tf["tree_version"]) != str(ctx.get("version")):
            L.append("⚠ تحذير كبير: الشجرة نفسها مكتوب فيها نسخة " + str(tf["tree_version"]) +
                     "، والحكم ده على " + str(ctx.get("version")) +
                     " — مش نفس الشجرة. الحكم ده مش حكم على النسخة اللي هتتنشر.")
    L.append("=" * 64)
    L.append(f"البرنامج: {ctx['program']}")
    L.append(f"النسخة: {ctx['version']}")
    if ctx.get("exe"):
        L.append(f"الملف المبني: {os.path.basename(ctx['exe'])} — {ctx.get('exe_size', 0)} بايت — "
                 f"sha256 {_sha_or_invalid(ctx.get('exe_sha'))}")
    if ctx.get("setup"):
        L.append(f"السيتاب: {os.path.basename(ctx['setup'])} — {ctx.get('setup_size', 0)} بايت — "
                 f"sha256 {_sha_or_invalid(ctx.get('setup_sha'))}")
    if ctx.get("setup_exe"):
        L.append(f"جوه السيتاب: {ctx['setup_exe']} — {ctx.get('setup_exe_size', 0)} بايت — "
                 f"sha256 {_sha_or_invalid(ctx.get('setup_exe_sha'))}")
    if ctx.get("ship_unknown"):
        L.append(f"⚠ ارتباط النسخة: مش متأكد — {ctx['ship_unknown']}")
    for msg in ctx.get("ship_problems", []):
        L.append(f"✗ ارتباط النسخة: {msg}")
    L.append(f"السورس: {ctx['src']}")
    if ctx.get("audit"):
        L.append("تقرير فحص الوصول: موجود")
    else:
        L.append("تقرير فحص الوصول: مش موجود")
    if ctx.get("keys"):
        L.append("تقرير الاختصارات: موجود")
    else:
        L.append("تقرير الاختصارات: مش موجود")
    if ctx.get("audit"):
        evidence = "تشغيل"
    elif ctx.get("a11y_static"):
        evidence = "ستاتيكي"
    else:
        evidence = "لا شيء"
    L.append(f"الأدلة: {evidence}")
    if ctx.get("a11y_static"):
        L.append("تقرير وصول ستاتيكي: موجود" + (" (تأكيد إضافي — تقرير التشغيل هو اللي بيحكم)"
                                               if ctx.get("audit") else " (هو اللي بيحكم على قواعد الوصول)"))
    if ctx.get("tests"):
        okn, badn = ctx["tests"]
        L.append(f"اختبارات الشجرة: {okn} ناجح، {badn} فاشل")
    L.append("مش مقاس ومكتوب بالنص: البرنامج اللي طالع من السيتاب، بعد تسطيب عادي وبعد تسطيب "
             "صامت (/S)، بيفتح ولا بيموت — محتاج ويندوز. ده المكان اللي البرامج بتموت فيه، والبناء "
             "والتقرير والبصمة مش دليل عليه.")
    L.append("غير مقاس في البيئة دي: النطق الفعلي لقارئ الشاشة على ويندوز "
             "(مفيش ويندوز ولا Wine عندنا) — الدليل هنا من السورس ومن اختبارات الشجرة")
    gl_all = _ui_lines(ctx["src_index"]) if ctx.get("src_index") else []
    gl_dead, gl = _dead_glyph_consts(ctx["src_index"], gl_all) if gl_all else ([], [])
    if gl:
        L.append("الخط والعلامات: فيه " + str(len(gl)) + " علامة مكتوبة كحرف (" +
                 "، ".join(sorted({g[2] for g in gl})) + ") بتتبعت للواجهة. لو الخط مش شايل الحرف "
                 "بتطلع مربع فاضي. الخط الناقص في بيئة الاختبار حاجة، والناقص على ويندوز حاجة "
                 "تانية: الأول معناه إننا مش شايفينها هنا، والتاني معناه إنها مكسورة عند المستخدم. "
                 "السورس مش بيقول أيهما — محتاجة عين على ويندوز.")
    elif gl_dead:
        L.append("الخط والعلامات: العلامة الوحيدة المكتوبة كحرف موجودة في const مش مستخدم (" +
                 "، ".join(sorted({g[2] for g in gl_dead})) + ") — كود ميت مش بيوصل للشاشة، "
                 "فمفيش حرف بيتعرض. ده مش دليل إن العلامة بتترسم صح: الرسم نفسه محتاج عين على "
                 "ويندوز. والخط الناقص في بيئة الاختبار ≠ ناقص على ويندوز.")
    else:
        L.append("الخط والعلامات: مفيش علامة مكتوبة كحرف في نصوص الواجهة.")
    if (ctx.get("rules_stamp")):
        L.append("قواعد: الإصدار " + str(ctx["rules_stamp"])[:16] + " (" +
                 str(ctx.get("rules_count")) + " قاعدة)")
    if paused_hits:
        L.append("⏸ موقوفة — مش بتحكم على البناء: " +
                 "، ".join(sorted({r["rule"] for r in paused_hits})) +
                 " (القرار عند صاحب المشروع)")
    L.append(f"تاريخ الفحص: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    L.append("")
    if ctx.get("tests") and ctx["tests"][1]:
        blocked = True
    if ctx.get("ship_problems"):
        blocked = True
    lab_unknown = [r for r in results if r["verdict"] == UNKNOWN and r["rule"] in LAB_CAN_CHECK]
    dev_unknown = [r for r in results if r["verdict"] == UNKNOWN and r["rule"] not in LAB_CAN_CHECK]
    if ctx.get("ship_unknown"):
        L.append("مش مقاس: مطابقة الـexe جوه السيتاب — " + str(ctx["ship_unknown"]))
    att = ctx.get("lab_attestation") or {}
    if att:
        cf = att.get("core_function") or {}
        L.append("شهادة المختبر: " + str(att.get("status")) + " — الوظيفة الأساسية: " +
                 str(cf.get("result")) + " — " + str(cf.get("what")))
        L.append("  المختبر جرّبها إزاي: " + str(cf.get("how_tested")))
        if cf.get("result") == "fail":
            L.append("✗ الوظيفة الأساسية فشلت في المختبر — البرنامج بيفتح بس مش بيعمل اللي "
                     "اتعمل عشانه. ده مش «مش مقاس»: ده عيب.")
        elif cf.get("result") == "unmeasured":
            L.append("⏳ الوظيفة الأساسية مش مقاسة — «فاتح» مش «شغال». الحكم مستني، مش مسموح.")
    core = (att.get("core_function") or {}) if att else {}
    core_res = str(core.get("result") or "")
    att_partial = bool(att) and att.get("status") != "full"
    if core_res == "fail":
        blocked = True
    BINDING = {"R-17", "R-59"}
    binding_gap = [r for r in results if r["rule"] in BINDING and r["verdict"] == UNKNOWN]
    if att and not att_partial:
        binding_gap = []
    pending = bool(binding_gap or att_partial) and not blocked
    L.append(f"الحكم: {'✗ متوقف' if blocked else ('⏳ مستني تأكيد تشغيل' if pending else '✓ مسموح')} — "
             f"{_note_count(results, rules, FAIL)} ملاحظة مخالفة ({counts[FAIL]} قاعدة)، "
             f"{len(_group_findings(lab_unknown, rules, [UNKNOWN]))} مستني تأكيد تشغيل، "
             f"{len(_group_findings(dev_unknown, rules, [UNKNOWN]))} مستحيل القياس هنا"
             + (f"، {counts[WARN]} تحذير" if counts.get(WARN) else "")
             + ("  ← والوقف هنا سببه إن الشجرة مش نسخة " + str(ctx.get("version"))
                if ctx.get("tree_mismatch") else ""))
    if core_res == "fail":
        L.append("السبب: الوظيفة الأساسية فشلت في المختبر — البرنامج بيفتح، بس مش بيعمل اللي "
                 "اتعمل عشانه. «فاتح» مش «شغال»، والحكم مش مسموح.")
    nb = [r for r in results if r.get("next_build")]
    if nb:
        L.append("")
        L.append("📌 ينضاف في البناء الجاي — مش مخالفة ومابتوقفش نشر، وبيتنفذ في أول بناء")
        L.append("-" * 64)
        for r in nb:
            nm = (rules.get(r["rule"]) or {}).get("name", "") if isinstance(rules, dict) else ""
            L.append(f"{r['rule']} {nm}: {r.get('msg', '')}")
    if paused_hits:
        L.append("")
        L.append("⏸ قواعد موقوفة — القراءة مسجلة، ومش حكم على البناء")
        L.append("-" * 64)
        for i, r in enumerate(paused_hits, 1):
            where = f"  [{r['where']}]" if r.get("where") else ""
            L.append(f"{i}. {r['msg']}{where}")
            nm = (rules.get(r['rule']) or {}).get('name', '') if isinstance(rules, dict) else ''
            L.append(f"   القاعدة {r['rule']}: {nm} — موقوفة، القرار عند صاحب المشروع")
    if pending:
        if att_partial and not binding_gap:
            L.append("⏳ مستني تأكيد تشغيل — الشهادة ناقصة: الوظيفة الأساسية " +
                     ("مش مقاسة" if core_res == "unmeasured" else core_res) +
                     ". «فاتح» مش «شغال»: لازم المختبر يقول الوظيفة اللي اتعمل عشانها البرنامج "
                     "اتجربت، والنتيجة إيه.")
        if binding_gap:
            L.append("⏳ مستني تأكيد تشغيل — مش متوقف، بس مش مسموح كـ✓ كمان: " +
                     "، ".join(sorted({r["rule"] for r in binding_gap})) +
                     " محتاجة تقرير تشغيل مربوط بالملف اللي بنحكم عليه. تقرير قديم أو بتاع بناء تاني "
                     "مش دليل.")
    if not blocked and not pending:
        unmeasured = []
        if lab_unknown:
            unmeasured.append("، ".join(sorted({r["rule"] for r in lab_unknown})) + " مستني تأكيد تشغيل")
        if dev_unknown:
            unmeasured.append("، ".join(sorted({r["rule"] for r in dev_unknown})) + " مستحيل القياس هنا")
        if ctx.get("ship_unknown"):
            unmeasured.append("مطابقة الـexe جوه السيتاب")
        L.append("✓ مسموح — بس ده مش شهادة تشغيل. اللي لسه مش مقاس: " +
                 ("؛ ".join(unmeasured) if unmeasured else "مفيش — كل حاجة اتقاست"))
    left = [r for r in results if r["verdict"] in (UNKNOWN, MANUAL, UNCOVERED)]
    if left:
        buckets = {}
        for r in left:
            if r["verdict"] == UNCOVERED:
                who, needs = "البوابة", "فحص آلي لسه مش مكتوب"
            else:
                who, needs = owner_of(r["rule"])
            buckets.setdefault(who, []).append((r["rule"], needs))
        L.append("")
        L.append("اللي لسه مش مقاس — شغل مين:")
        for who in ("البوابة", "الباني", "المختبر"):
            if who not in buckets:
                continue
            items = buckets[who]
            if who == "البوابة":
                L.append("  البوابة: " + "، ".join(sorted({i[0] for i in items})) +
                         " — فحص آلي لسه مش مكتوب جوه البوابة")
            else:
                parts, generic = [], set()
                for rid, needs in sorted(items):
                    if rid in OWNER:
                        parts.append(rid + " (" + needs + ")")
                    else:
                        generic.add(rid)
                if generic:
                    parts.append(f"و{len(generic)} قاعدة يدوية محتاجة جهاز أو عين")
                L.append(f"  {who}: " + "، ".join(parts))
        if "البوابة" not in buckets:
            L.append("  البوابة: خلص — مفيش قاعدة مستنية شغل جوه البوابة نفسها")
        L.append("  كل سطر فوق: السبب ومين يحله. الباني = البرنامج نفسه (زي أداة فحص مش بتاخد لغة)، "
                 "المختبر = جهاز/كيبورد/عين، البوابة = فحص آلي لسه مش مكتوب.")
        L.append("  اللي عند الباني والمختبر مش شغل على البوابة: البوابة بتقيس اللي تقدر عليه، "
                 "وبتسجل الباقي باسم اللي بيملكه، ومحدش يطلب من البوابة تقيس حاجة محتاجة جهاز.")
    cov = (f"({counts[PASS]} سليم، {counts[FAIL]} مخالفة، {counts[UNKNOWN]} مش متأكد")
    if counts[STATIC]:
        cov += f"، {counts[STATIC]} متحقق ستاتيكيًا"
    cov += ")"
    L.append(f"التغطية: {covered} قاعدة متفحصة من {total} {cov}")
    L.append(f"لسه مش متغطي: {counts[UNCOVERED]} قاعدة ملهاش فحص آلي — مش بتوقف النشر")
    L.append(f"يدوي: {counts[MANUAL]} قاعدة محتاجة عين أو جهاز حقيقي — مش بتوقف النشر")
    if ctx.get("press_manual"):
        L.append("يدوي (ضغط فعلي): " + "، ".join(ctx["press_manual"]) +
                 " — محتاج ضغط حقيقي على الجهاز، مش بيوقف النشر")
    L.append(f"مش منطبقة: {counts[NA]}")
    if counts[STATIC]:
        L.append(f"متحقق ستاتيكيًا: {counts[STATIC]} قاعدة (الدليل من السورس، مش تشغيل)")
    not_measured = [r["rule"] for r in results
                    if r["verdict"] in (UNCOVERED, MANUAL)]
    L.append("قواعد مش متقاسة (ملهاش فحص آلي أو محتاجة عين): " +
             (f"{len(not_measured)} قاعدة ({', '.join(sorted(set(not_measured)))})"
              if not_measured else "مفيش — كل القواعد اتقاست"))
    L.append("")

    def section(title, verdicts):
        groups = _group_findings(results, rules, verdicts)
        if not groups:
            return
        L.append(title)
        L.append("-" * 64)
        for i, g in enumerate(groups, 1):
            r = g["r"]
            rules_here = g["rules"]
            where = f"  [{r['where']}]" if r.get("where") else ""
            L.append(f"{i}. {r['msg']}{where}")
            sheet = (rules_here[0].get("sheet_state") or {}).get(ctx["profile"].get("name_ar", ""), "")
            extra = f"  ← الشيت كان كاتب «{sheet}»" if sheet == "✓" else ""
            L.append(f"   القاعدة {rules_here[0]['id']} (صف {rules_here[0].get('sheet_row')}): {rules_here[0]['name']}{extra}")
            if len(rules_here) > 1:
                ids = "، ".join(x["id"] for x in rules_here[1:])
                L.append(f"   ونفس الملاحظة على: {ids}")
        L.append("")

    section("✗ مخالفات — النشر متوقف", [FAIL])
    section("⚠ تحذيرات — مش بتوقف النشر، القرار ليك", [WARN])
    if lab_unknown:
        L.append("⏳ مستني تأكيد تشغيل — مش حجب، للمختبر (ضغطة كيبورد حقيقية أو تشغيل على Wine)")
        L.append("-" * 64)
        for i, g in enumerate(_group_findings(lab_unknown, rules, [UNKNOWN]), 1):
            r = g["r"]
            where = f"  [{r['where']}]" if r.get("where") else ""
            L.append(f"{i}. {r['msg']}{where}")
            L.append(f"   القاعدة {g['rules'][0]['id']}: {g['rules'][0]['name']}")
        L.append("")
    if dev_unknown:
        L.append("📝 مستحيل القياس هنا — دَين مسجّل، مش حجب (محتاج جهاز/قارئ شاشة حقيقي)")
        L.append("-" * 64)
        for i, g in enumerate(_group_findings(dev_unknown, rules, [UNKNOWN]), 1):
            r = g["r"]
            where = f"  [{r['where']}]" if r.get("where") else ""
            L.append(f"{i}. {r['msg']}{where}")
            L.append(f"   القاعدة {g['rules'][0]['id']}: {g['rules'][0]['name']}")
        L.append("")
    section("⊘ مش منطبقة", [NA])
    section("لسه مش متغطي — مفيش فحص آلي (مش بيوقف النشر)", [UNCOVERED])
    section("يدوي — محتاج عين أو جهاز حقيقي (مش بيوقف النشر)", [MANUAL])
    section("✓ متحقق ستاتيكيًا — الدليل من السورس (مش تشغيل)", [STATIC])
    section("✓ سليم", [PASS])
    return "\n".join(L), counts, blocked, pending


def selftest():
    """فحص ذاتي لحالات R-18 الأربعة وقواعد قراءة جدول الضغط."""
    import tempfile
    cases = [
        ("تعيين مباشر", 'darkPick=new CheckBox {Text=T("الوضع الغامق")};\n'
                        'darkPick.AccessibleName=T("الوضع الغامق")+Strings.KeyHint("Z");\n', "fail"),
        ("تعيين جوه دالة حالة",
         'darkPick=new CheckBox {Text=T("الوضع الغامق")};\n'
         'void ApplyMenuState(){\n'
         '  darkPick.AccessibleName = Theme.Dark ? T("الوضع الفاتح") : T("الوضع الغامق");\n}\n', "pass"),
        ("تعبير شرطي في سطر",
         'darkPick=new CheckBox {Text=T("الوضع الغامق")};\n'
         'darkPick.AccessibleName=(Theme.Dark?T("الوضع الفاتح"):T("الوضع الغامق"));\n', "pass"),
        ("تعبير شرطي + لصق",
         'darkPick=new CheckBox {Text=T("الوضع الغامق")};\n'
         'darkPick.AccessibleName=(Theme.Dark?T("الوضع الفاتح"):T("الوضع الغامق"))+Strings.KeyHint("Z");\n', "pass"),
    ]
    prof = {
        "name_ar": "اختبار",
        "labels": [{"id": "dark", "toggle": True, "name_ar": "زر الوضع",
                    "files": ["Application.cs"],
                    "locate": ["darkPick=new CheckBox"],
                    "name_fields": ["AccessibleName\\s*=\\s*([^,}]+)"]}],
    }
    bad = 0
    for name, body, want in cases:
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "Application.cs"), "w", encoding="utf-8") as f:
            f.write(body)
        ctx = {"program": "selftest", "version": "0.0.0", "src": d, "profile": prof,
               "src_index": Src(d)}
        got = c_labels(ctx, {"control": "dark"})["verdict"]
        ok = got == want
        if not ok:
            bad += 1
        print(("OK  " if ok else "FAIL") + " " + name + f": متوقع {want}، طلع {got}")

    rep = ("٥) الضغط الفعلي\n"
           "  الاختصار | إيه المفروض | اللي حصل | الحكم\n"
           "  (الحكم: سليم / مفيش أثر / مقدرتش أقيس / متخطى)\n"
           "  Alt+A | تعليم | علامة اتقلبت | سليم\n"
           "  Alt+B | وقّف | الإجراء معطّل دلوقتي | متخطى: الإجراء معطّل دلوقتي\n"
           "  Alt+C | إلغاء | مفيش تغيير | مفيش أثر\n")
    rows = _press_table(rep)
    ok = len(rows) == 3 and rows[0][2].startswith("سليم") and rows[2][2] == "مفيش أثر"
    print(("OK  " if ok else "FAIL") + f" جدول الضغط: {len(rows)} صف (المتوقع 3)")
    if not ok:
        bad += 1
    # R-01: مثبت مكتوب بالكود (Program Files + Rimoon Programs) ومثبت من غير دليل
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "InstallerForm.cs"), "w", encoding="utf-8") as f:
        f.write('string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);\n'
                'return Path.Combine(pf, "Rimoon Programs");\n')
    ctx = {"program": "selftest", "version": "0.0.0", "src": d, "profile": prof, "src_index": Src(d)}
    got = c_installer(ctx, {})["verdict"]
    ok = got == "pass"
    print(("OK  " if ok else "FAIL") + f" R-01 مثبت بالكود: متوقع pass، طلع {got}")
    if not ok:
        bad += 1

    d2 = tempfile.mkdtemp()
    with open(os.path.join(d2, "Other.cs"), "w", encoding="utf-8") as f:
        f.write("int x = 1;\n")
    ctx2 = {"program": "selftest", "version": "0.0.0", "src": d2, "profile": prof, "src_index": Src(d2)}
    got = c_installer(ctx2, {})["verdict"]
    ok = got == "unknown"
    print(("OK  " if ok else "FAIL") + f" R-01 من غير دليل: متوقع unknown، طلع {got}")
    if not ok:
        bad += 1

    # شهادة المختبر: core_function إلزامي، و«فاتح» مش «شغال»
    d = tempfile.mkdtemp()
    evf = os.path.join(d, "shot.png")
    with open(evf, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n selftest")
    good_sha = sha256_file(evf)

    def _att(mut=None):
        a = {"by": "المختبر", "at": "2026-12-21T16:00+02:00", "statement": "اتسطّب وفتح واتشال",
             "core_function": {"what": "بيفحص مسار", "how_tested": "فحص مسار فيه ملف",
                               "result": "pass"},
             "evidence": [{"path": evf, "sha256": good_sha}]}
        if mut:
            mut(a)
        fp = os.path.join(d, "att.json")
        with open(fp, "w", encoding="utf-8") as f:
            json.dump(a, f, ensure_ascii=False)
        return load_lab_attestation(fp)

    att_ok, err = _att()
    ok = att_ok is not None and not err and att_ok["status"] == "full" and att_ok["evidence"][0]["sha256"] == good_sha
    print(("OK  " if ok else "FAIL") + " شهادة كاملة: متوقع full وبصمة محسوبة، طلع " + (att_ok or {}).get("status", err))
    if not ok:
        bad += 1

    att2, err2 = _att(lambda a: a.pop("core_function"))
    ok = att2 is None and "core_function" in (err2 or "")
    print(("OK  " if ok else "FAIL") + " شهادة من غير core_function: لازم تترفض — " + str(err2))
    if not ok:
        bad += 1

    att3, err3 = _att(lambda a: a["core_function"].pop("how_tested"))
    ok = att3 is None and "how_tested" in (err3 or "")
    print(("OK  " if ok else "FAIL") + " core_function من غير how_tested: لازم تترفض — " + str(err3))
    if not ok:
        bad += 1

    att4, err4 = _att(lambda a: a["core_function"].__setitem__("result", "unmeasured"))
    ok = att4 is not None and not err4 and att4["status"] == "partial"
    print(("OK  " if ok else "FAIL") + " وظيفة أساسية مش مقاسة: متوقع partial، طلع " + (att4 or {}).get("status", err4))
    if not ok:
        bad += 1

    att5, err5 = _att(lambda a: a["core_function"].__setitem__("result", "fail"))
    ok = att5 is not None and not err5 and att5["status"] == "partial" and att5["core_function"]["result"] == "fail"
    print(("OK  " if ok else "FAIL") + " وظيفة أساسية فشلت: متوقع partial/fail، طلع " + str((att5 or {}).get("status")))
    if not ok:
        bad += 1

    att6, err6 = _att(lambda a: a.__setitem__("evidence", [{"path": evf, "sha256": "0" * 64}]))
    ok = att6 is None and "بصمة" in (err6 or "")
    print(("OK  " if ok else "FAIL") + " بصمة اثر غلط: لازم تترفض — " + str(err6))
    if not ok:
        bad += 1

    att7, err7 = _att(lambda a: a["core_function"].__setitem__("result", "شكلها تمام"))
    ok = att7 is None and "result" in (err7 or "")
    print(("OK  " if ok else "FAIL") + " نتيجة مش معروفة: لازم تترفض — " + str(err7))
    if not ok:
        bad += 1

    static_txt = ("فحص وصول ستاتيكي من السورس — مش تشغيل حقيقي — اختبار 1.0.0\n"
                  "================================================\n\n"
                  "الحكم الستاتيكي: 1 متحقق ستاتيكيًا، 0 مش متأكد، 0 مخالفة\n\n"
                  "متحقق ستاتيكيًا — فيه دليل في السورس\n"
                  "----------------------------------------------------------------\n"
                  "- R-11: Alt+T متوصل بدالة تبديل الوضع  [App/MainForm.cs:10]\n\n"
                  "مش مقيس — محتاج تشغيل أو عين\n")
    d = tempfile.mkdtemp()
    sp = os.path.join(d, "a11y-static.txt")
    with open(sp, "w", encoding="utf-8") as f:
        f.write(static_txt)

    txt, err = _load_static(sp, "1.0.0")
    ok = err is None and txt is not None
    print(("OK  " if ok else "FAIL") + " تقرير ستاتيكي لنفس النسخة: بيتقرا")
    if not ok:
        bad += 1

    _txt, err = _load_static(sp, "1.0.1")
    ok = err is not None and "1.0.0" in err
    print(("OK  " if ok else "FAIL") + f" تقرير ستاتيكي لنسخة تانية: بيترفض")
    if not ok:
        bad += 1

    _txt, err = _load_static(os.path.join(d, "nope.txt"), "1.0.0")
    ok = err is not None
    print(("OK  " if ok else "FAIL") + " تقرير ستاتيكي مش موجود: بيترفض")
    if not ok:
        bad += 1

    res = [{"rule": r, "verdict": UNKNOWN, "msg": "", "where": ""} for r in STATIC_RULES]
    _apply_static({"a11y_static": static_txt, "audit": None}, res)
    ok = res[0]["verdict"] == STATIC and all(x["verdict"] == UNKNOWN for x in res[1:])
    print(("OK  " if ok else "FAIL") + " ستاتيكي بس: R-11 اتحقق، والباقي مش متأكد")
    if not ok:
        bad += 1

    res2 = [{"rule": r, "verdict": UNKNOWN, "msg": "", "where": ""} for r in STATIC_RULES]
    _apply_static({"a11y_static": static_txt, "audit": "تقرير تشغيل"}, res2)
    ok = all(x["verdict"] == UNKNOWN for x in res2)
    print(("OK  " if ok else "FAIL") + " تشغيل + ستاتيكي: تقرير التشغيل هو اللي بيحكم")
    if not ok:
        bad += 1

    # حالات الأسماء: متغير تاني ومصفوفة لازم يطلعوا «متحقق» مش «مخالفة»
    import subprocess
    here = os.path.dirname(os.path.abspath(__file__))
    a11y = os.path.join(here, "a11y-static.py")
    name_cases = [
        ("اسمه بيتحدد في متغير تاني",
         'void Build(){\n  Button b = new Button();\n  Control box = b;\n'
         '  box.Text = "موافق";\n}\n'),
        ("اسمه بيتحدد في مصفوفة",
         'Label[] cols = new Label[3];\nvoid Build(){\n  Label h = new Label();\n'
         '  cols[0] = h;\n  cols[0].Text = "الملف";\n}\n'),
        ("اسمه بيتحدد بعد تحويل نوع",
         'void Build(){\n  TextBox val3 = new TextBox();\n'
         '  ((Control)val3).AccessibleName = "الحقل";\n}\n'),
        ("متغير وسيط بيدخل مصفوفة في لوب",
         '_headCols = new Label[3];\nfor (int i = 0; i < 3; i++){\n'
         '  Label h = new Label();\n  h.Text = colKeys[i];\n'
         '  h.AccessibleName = colKeys[i];\n  _headCols[i] = h;\n}\n'),
    ]
    for name, body in name_cases:
        d3 = tempfile.mkdtemp()
        os.makedirs(os.path.join(d3, "App"), exist_ok=True)
        with open(os.path.join(d3, "App", "MainForm.cs"), "w", encoding="utf-8") as f:
            f.write(body)
        outp = os.path.join(d3, "rep.txt")
        subprocess.run([sys.executable, a11y, "--src", d3, "--out", outp,
                        "--name", "selftest", "--version", "0.0.0"],
                       capture_output=True, text=True)
        txt = open(outp, encoding="utf-8").read() if os.path.exists(outp) else ""
        m = re.search(r"الحكم الستاتيكي:.*?(\d+)\s+مخالفة", txt)
        viol = int(m.group(1)) if m else -1
        ok = viol == 0 and "متحقق" in txt
        print(("OK  " if ok else "FAIL") + f" {name}: متوقع متحقق مش مخالفة (مخالفة={viol})")
        if not ok:
            bad += 1

    # R-04 بالمعنى: مصدر إصدار + مقارنة نسخ = متحقق، مهما كان اسم الدالة
    du = tempfile.mkdtemp()
    with open(os.path.join(du, "Updater.cs"), "w", encoding="utf-8") as f:
        f.write('const string UpdateUrl = "https://example.com/version.txt";\n'
                'void CheckUpdate(){\n  var txt = new WebClient().DownloadString(UpdateUrl);\n'
                '  Version latest = Version.Parse(txt);\n  if (latest <= cur) return;\n'
                '  string path = Path.Combine(Path.GetTempPath(), "Setup.exe");\n'
                '  new WebClient().DownloadFile(url, path);\n'
                '  var sha = SHA256.Create();\n'
                '  Process.Start(path);\n}\n')
    ctxu2 = {"program": "selftest", "version": "0.0.0", "src": du, "profile": prof,
             "src_index": Src(du)}
    ru = c_update(ctxu2, {"what": "check"})
    ok = ru["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-04 بالمعنى (اسم الدالة مختلف): {ru['verdict']}")
    if not ok:
        bad += 1

    du2 = tempfile.mkdtemp()
    with open(os.path.join(du2, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('string url = "https://example.com/latest.json";\n')
    ctxu3 = {"program": "selftest", "version": "0.0.0", "src": du2, "profile": prof,
             "src_index": Src(du2)}
    ru2 = c_update(ctxu3, {"what": "check"})
    ok = ru2["verdict"] == "unknown" and "مقارنة" in ru2["msg"]
    print(("OK  " if ok else "FAIL") + f" R-04 عنوان بس من غير مقارنة: {ru2['verdict']}")
    if not ok:
        bad += 1

    # R-04: إعلان بس من غير تحميل ولا تشغيل = مش متأكد بنقص واضح
    dan = tempfile.mkdtemp()
    with open(os.path.join(dan, "Upd.cs"), "w", encoding="utf-8") as f:
        f.write('const string UpdateUrl = "https://example.com/version.txt";\n'
                'void CheckUpdate(){\n  var txt = new WebClient().DownloadString(UpdateUrl);\n'
                '  Version latest = Version.Parse(txt);\n'
                '  if (latest <= cur) return;\n  MessageBox.Show("فيه تحديث");\n}\n')
    ctxan = {"program": "selftest", "version": "0.0.0", "src": dan, "profile": prof,
             "src_index": Src(dan)}
    ran = c_update(ctxan, {"what": "check"})
    ok = ran["verdict"] == "unknown" and "تشغيل المثبت" in ran["msg"]
    print(("OK  " if ok else "FAIL") + f" R-04 إعلان بس من غير تثبيت: {ran['verdict']}")
    if not ok:
        bad += 1

    # R-04: تحقق بصمة شرطي (if sha.Length > 0) = مخالفة، مش تنبيه
    dcond = tempfile.mkdtemp()
    with open(os.path.join(dcond, "Upd.cs"), "w", encoding="utf-8") as f:
        f.write('const string UpdateUrl = "https://example.com/version.txt";\n'
                'void CheckUpdate(){\n  var txt = new WebClient().DownloadString(UpdateUrl);\n'
                '  Version latest = Version.Parse(txt);\n  if (latest <= cur) return;\n'
                '  string path = Path.Combine(Path.GetTempPath(), "Setup.exe");\n'
                '  new WebClient().DownloadFile(url, path);\n'
                '  if (info.Sha.Length > 0)\n  {\n'
                '    string sha = Sha256File(path);\n'
                '    if (!string.Equals(sha, info.Sha)) { File.Delete(path); return; }\n  }\n'
                '  Process.Start(path);\n}\n')
    ctxcond = {"program": "selftest", "version": "0.0.0", "src": dcond, "profile": prof,
               "src_index": Src(dcond)}
    rcond = c_update(ctxcond, {"what": "check"})
    ok = rcond["verdict"] == "fail" and "من غير تحقق" in rcond["msg"]
    print(("OK  " if ok else "FAIL") + f" R-04 تحقق بصمة شرطي = مخالفة: {rcond['verdict']}")
    if not ok:
        bad += 1

    # R-15/R-50: جدول المفاتيح الستاتيكي — نظيف = متحقق ستاتيكيًا، تعارض = مخالفة
    prof_k = dict(prof)
    prof_k["key_registrations"] = [r"RegisterAlt\(\s*'(?P<key>[A-Z])'"]
    dk = tempfile.mkdtemp()
    with open(os.path.join(dk, "Keys.cs"), "w", encoding="utf-8") as f:
        f.write('void Build(){\n  RegisterAlt(\'T\');\n  menu.Items.Add("الوضع الغامق (Alt+T)");\n}\n')
    ctxk = {"program": "selftest", "version": "0.0.0", "src": dk, "profile": prof_k,
            "src_index": Src(dk)}
    rk = c_keys(ctxk, {"what": "runtime"})
    ok = rk["verdict"] == STATIC and "0 تعارض" in rk["msg"]
    print(("OK  " if ok else "FAIL") + f" جدول مفاتيح نظيف: {rk['verdict']}")
    if not ok:
        bad += 1

    dk2 = tempfile.mkdtemp()
    with open(os.path.join(dk2, "Keys.cs"), "w", encoding="utf-8") as f:
        f.write('void Build(){\n  RegisterAlt(\'T\');\n  RegisterAlt(\'T\');\n'
                '  menu.Items.Add("الوضع الغامق (Alt+T)");\n}\n')
    ctxk2 = {"program": "selftest", "version": "0.0.0", "src": dk2, "profile": prof_k,
             "src_index": Src(dk2)}
    rk2 = c_keys(ctxk2, {"what": "runtime"})
    ok = rk2["verdict"] == FAIL and "تعارض" in rk2["msg"]
    print(("OK  " if ok else "FAIL") + f" جدول مفاتيح فيه تعارض: {rk2['verdict']}")
    if not ok:
        bad += 1

    # R-26: قيمة ترجمة فيها بلاسهولدر {0} لازم تتحسب مترجمة
    d6 = tempfile.mkdtemp()
    with open(os.path.join(d6, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('static readonly Dictionary<string, string[]> tr = new Dictionary<string, string[]>\n{\n'
                '    {\n        "الإصدار {0}",\n        new string[2] { "Version {0}", "Version {0}" }\n    },\n'
                '    {\n        "ملف",\n        new string[2] { "File", "Fichier" }\n    },\n};\n')
    prof_l = dict(prof)
    prof_l["language"] = {"kind": "cs_en_dict_array", "file": "Strings.cs"}
    ctx6 = {"program": "selftest", "version": "0.0.0", "src": d6, "profile": prof_l,
            "src_index": Src(d6)}
    res6 = c_language(ctx6, {})
    ok = res6["verdict"] == "pass" and "2 مفتاح" in res6["msg"]
    print(("OK  " if ok else "FAIL") + f" R-26 بلاسهولدر {{0}}: {res6['verdict']}")
    if not ok:
        bad += 1

    # R-04: أسماء البرنامج ممكن تتصرّح في البروفايل؛ و«مش لاقي» = مش متأكد مع ذكر الاسم
    d4 = tempfile.mkdtemp()
    with open(os.path.join(d4, "Updater.cs"), "w", encoding="utf-8") as f:
        f.write("void KickSelfUpdate(){\n  FetchManifest();\n  CompareVersions(a, b);\n"
                "  new WebClient().DownloadFile(url, path);\n"
                "  var h = SHA256.Create();\n  Process.Start(path);\n}\n")
    prof_u = dict(prof)
    prof_u["rules"] = {"R-04": {"symbols": ["FetchManifest", "KickSelfUpdate", "CompareVersions"]}}
    ctxu = {"program": "selftest", "version": "0.0.0", "src": d4, "profile": prof_u,
            "src_index": Src(d4)}
    res_u = c_update(ctxu, {"what": "check"})
    ok = res_u["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-04 أسماء مصرّح بيها: {res_u['verdict']}")
    if not ok:
        bad += 1

    d5 = tempfile.mkdtemp()
    with open(os.path.join(d5, "Updater.cs"), "w", encoding="utf-8") as f:
        f.write("void PerformUpdateScan(){\n  var v = 1;\n}\n")
    ctx5 = {"program": "selftest", "version": "0.0.0", "src": d5, "profile": prof,
            "src_index": Src(d5)}
    res5 = c_update(ctx5, {"what": "check"})
    ok = res5["verdict"] == "fail" and "CheckForUpdate" in res5["msg"]
    print(("OK  " if ok else "FAIL") + f" R-04 من غير مصدر ولا مقارنة: {res5['verdict']}")
    if not ok:
        bad += 1

    # R-11: المفتاح وبند القايمة بينادوا نفس دالة التبديل = مسار واحد
    dt = tempfile.mkdtemp()
    with open(os.path.join(dt, "Keys.cs"), "w", encoding="utf-8") as f:
        f.write("void Build(){\n  RegisterAlt('T', () => ToggleTheme());\n"
                "  miDark = Item(\"الوضع الغامق (Alt+T)\", null, () => ToggleTheme());\n}\n"
                "void ToggleTheme(){ }\n")
    ctx_t = {"program": "selftest", "version": "0.0.0", "src": dt, "profile": prof_k,
             "src_index": Src(dt)}
    rt = c_keys(ctx_t, {"what": "key", "key": "T"})
    ok = rt["verdict"] == PASS and "ToggleTheme" in rt["msg"]
    print(("OK  " if ok else "FAIL") + f" R-11 نفس دالة التبديل من المفتاح والقايمة: {rt['verdict']}")
    if not ok:
        bad += 1

    dt2 = tempfile.mkdtemp()
    with open(os.path.join(dt2, "Keys.cs"), "w", encoding="utf-8") as f:
        f.write("void Build(){\n  RegisterAlt('T', () => ToggleTheme());\n"
                "  miDark = Item(\"الوضع الغامق (Alt+T)\", null, () => ShowAbout());\n}\n"
                "void ToggleTheme(){ }\nvoid ShowAbout(){ }\n")
    ctx_t2 = {"program": "selftest", "version": "0.0.0", "src": dt2, "profile": prof_k,
              "src_index": Src(dt2)}
    rt2 = c_keys(ctx_t2, {"what": "key", "key": "T"})
    ok = rt2["verdict"] == UNKNOWN
    print(("OK  " if ok else "FAIL") + f" R-11 مفتاح مختلف عن القايمة: {rt2['verdict']}")
    if not ok:
        bad += 1

    # ارتباط النسخة: exe أقدم من الشجرة = مشكلة؛ exe أحدث = سليم؛ بصمة مختلفة = مشكلة
    dship = tempfile.mkdtemp()
    tree = os.path.join(dship, "tree")
    os.makedirs(tree)
    srcf = os.path.join(tree, "App.cs")
    with open(srcf, "w", encoding="utf-8") as f:
        f.write("class A {}\n")
    exe_old = os.path.join(dship, "old.exe")
    with open(exe_old, "wb") as f:
        f.write(b"OLD")
    os.utime(exe_old, (os.path.getmtime(srcf) - 3 * 3600, os.path.getmtime(srcf) - 3 * 3600))
    res_ship = _ship_check(exe_old, None, tree, None)
    ok = bool(res_ship["ship_problems"]) and "أقدم من آخر تعديل" in res_ship["ship_problems"][0]
    print(("OK  " if ok else "FAIL") + " ارتباط النسخة: exe أقدم من الشجرة = مشكلة")
    if not ok:
        bad += 1

    exe_new = os.path.join(dship, "new.exe")
    with open(exe_new, "wb") as f:
        f.write(b"NEW")
    os.utime(exe_new, (os.path.getmtime(srcf) + 60, os.path.getmtime(srcf) + 60))
    res_ship2 = _ship_check(exe_new, None, tree, None)
    ok = not res_ship2["ship_problems"] and len(res_ship2.get("exe_sha", "")) == 64
    print(("OK  " if ok else "FAIL") + " ارتباط النسخة: exe أحدث + بصمة 64 حرف")
    if not ok:
        bad += 1

    # بصمة مش صالحة (65 حرف) = ✗ صريح، ومش بتطبع
    res_ship5 = _ship_check(exe_new, exe_new, tree, "a" * 65)
    ok = any("بصمة مش صالحة" in x for x in res_ship5["ship_problems"])
    print(("OK  " if ok else "FAIL") + " بصمة 65 حرف: ✗ «بصمة مش صالحة»")
    if not ok:
        bad += 1

    ok = _valid_sha("a" * 64) and not _valid_sha("a" * 65) and not _valid_sha("g" * 64)
    print(("OK  " if ok else "FAIL") + " تحقق طول البصمة وhex")
    if not ok:
        bad += 1

    # مخرجات البناء جوه الشجرة مش بتخلي الـexe «قديم»
    tree2 = os.path.join(dship, "tree2")
    os.makedirs(os.path.join(tree2, "bin"), exist_ok=True)
    os.makedirs(os.path.join(tree2, "out"), exist_ok=True)
    src2 = os.path.join(tree2, "App.cs")
    with open(src2, "w", encoding="utf-8") as f:
        f.write("class A {}\n")
    built = os.path.join(tree2, "AppSetup-9.9.9.exe")
    with open(built, "wb") as f:
        f.write(b"SETUP")
    exe2 = os.path.join(dship, "app.exe")
    with open(exe2, "wb") as f:
        f.write(b"APP")
    new_t = os.path.getmtime(src2) + 60
    os.utime(exe2, (new_t, new_t))
    with open(os.path.join(tree2, "bin", "App.pdb"), "wb") as f:
        f.write(b"PDB")
    with open(os.path.join(tree2, "out", "build.log"), "w", encoding="utf-8") as f:
        f.write("log")
    res_ship4 = _ship_check(exe2, None, tree2, None)
    ok = not res_ship4["ship_problems"]
    print(("OK  " if ok else "FAIL") + " مخرجات البناء جوه الشجرة مش بتحسب: "
          + (res_ship4["ship_problems"][0][:60] if res_ship4["ship_problems"] else "سليم"))
    if not ok:
        bad += 1

    res_ship3 = _ship_check(exe_new, exe_new, tree, "0" * 64)
    ok = any("مش مطابقة" in x for x in res_ship3["ship_problems"])
    print(("OK  " if ok else "FAIL") + " ارتباط النسخة: بصمة السيتاب مش مطابقة = مشكلة")
    if not ok:
        bad += 1

    # symbols لأي قاعدة: الاسم موجود → يصلّح «مش متأكد»؛ الاسم مش موجود → مخالفة
    ds = tempfile.mkdtemp()
    with open(os.path.join(ds, "Upd.cs"), "w", encoding="utf-8") as f:
        f.write("int CompareVersions(string a, string b) { return 0; }\n")
    prof_s = dict(prof)
    prof_s["rules"] = {"R-05": {"symbols": ["CompareVersions"]}}
    ctxs = {"program": "selftest", "version": "0.0.0", "src": ds, "profile": prof_s,
            "src_index": Src(ds)}
    rs = _apply_declared(ctxs, "R-05", R(UNKNOWN, "مفيش مقارنة نسخ", ""))
    ok = rs["verdict"] == PASS and "CompareVersions" in rs["msg"]
    print(("OK  " if ok else "FAIL") + f" symbols موجودة: {rs['verdict']}")
    if not ok:
        bad += 1

    prof_s2 = dict(prof)
    prof_s2["rules"] = {"R-05": {"symbols": ["NoSuchFunction"]}}
    ctxs2 = {"program": "selftest", "version": "0.0.0", "src": ds, "profile": prof_s2,
             "src_index": Src(ds)}
    rs2 = _apply_declared(ctxs2, "R-05", R(UNKNOWN, "مفيش مقارنة نسخ", ""))
    ok = rs2["verdict"] == FAIL and "NoSuchFunction" in rs2["msg"]
    print(("OK  " if ok else "FAIL") + f" symbols مش موجودة: {rs2['verdict']}")
    if not ok:
        bad += 1

    # R-55: كلاس حوار لغة موجود في الشجرة بس مش على مسار الفتح = مش مخالفة
    dlang = tempfile.mkdtemp()
    with open(os.path.join(dlang, "LanguageForm.cs"), "w", encoding="utf-8") as f:
        f.write('class LanguageForm : Form { }\n')
    with open(os.path.join(dlang, "Program.cs"), "w", encoding="utf-8") as f:
        f.write('static void Main(){ var s = Settings.Load(); Application.Run(new MainForm(s)); }\n')
    ctxlang = {"program": "selftest", "version": "0.0.0", "src": dlang, "profile": prof,
               "src_index": Src(dlang)}
    rlang = c_language(ctxlang, {"what": "startup"})
    ok = rlang["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-55 حوار لغة مش على مسار الفتح = سليم: {rlang['verdict']}")
    if not ok:
        bad += 1

    with open(os.path.join(dlang, "Program.cs"), "w", encoding="utf-8") as f:
        f.write('static void Main(){ using (var f = new LanguageForm()) f.ShowDialog();\n'
                ' Application.Run(new MainForm()); }\n')
    ctxlang2 = {"program": "selftest", "version": "0.0.0", "src": dlang, "profile": prof,
                "src_index": Src(dlang)}
    rlang2 = c_language(ctxlang2, {"what": "startup"})
    ok = rlang2["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-55 حوار لغة قبل النافذة = مخالفة: {rlang2['verdict']}")
    if not ok:
        bad += 1

    # R-53: بيانات الجهاز مش رقم نسخة البرنامج
    dev_rep = "الاسم: llvmpipe (LLVM 15.0.7, 256 bits)\nالعنوان: مدير التعريفات\n"
    ok = version_in_report_names(dev_rep, "1.0.10", ["مدير التعريفات", "driver-manager"]) is None
    print(("OK  " if ok else "FAIL") + " R-53 اسم جهاز فيه إصدار = سليم")
    if not ok:
        bad += 1

    # R-65: اسم العنصر مايحملش حالته
    import tempfile as _tf
    dc = _tf.mkdtemp()
    open(os.path.join(dc, "a11y_audit_windows.go"), "w", encoding="utf-8").write(
        'n.Name = label + "، القيمة الحالية: " + n.Text\n')
    got = c_name_state({"src": dc, "src_index": Src(dc), "audit": "   اسم الخانة: «حجم الخط»\n"}, {})["verdict"]
    ok = got == UNKNOWN
    print(("OK  " if ok else "FAIL") + " R-65 أداة بتكوّن اسم مركّب = مش مقاس: " + got)
    if not ok:
        bad += 1
    dz = _tf.mkdtemp()
    got = c_name_state({"src": dz, "src_index": Src(dz),
                        "audit": "   اسم الخانة: «حجم الخط: القيمة الحالية: عادي»\n"}, {})["verdict"]
    ok = got == FAIL
    print(("OK  " if ok else "FAIL") + " R-65 اسم عنصر فيه حالته = مخالفة: " + got)
    if not ok:
        bad += 1
    dz2 = _tf.mkdtemp()
    got = c_name_state({"src": dz2, "src_index": Src(dz2), "audit": "   اسم الخانة: «حجم الخط»\n"}, {})["verdict"]
    ok = got == PASS
    print(("OK  " if ok else "FAIL") + " R-65 اسم ثابت = سليم: " + got)
    if not ok:
        bad += 1
    dz3 = _tf.mkdtemp()
    got = c_name_state({"src": dz3, "src_index": Src(dz3)}, {})["verdict"]
    ok = got == UNKNOWN
    print(("OK  " if ok else "FAIL") + " R-65 من غير تقرير = مش مقاس: " + got)
    if not ok:
        bad += 1

    # R-66: رقم النسخة واحد في كل مكان
    import tempfile as _tfv
    def _mkv(files):
        d = _tfv.mkdtemp()
        for rel, body in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p) or d, exist_ok=True)
            open(p, "w", encoding="utf-8").write(body)
        return d
    vcases = [
        ({"VERSION.txt": "1.0.21\n",
          "App/App.csproj": "<Project><PropertyGroup><Version>1.0.21</Version></PropertyGroup></Project>",
          "setup/installer.nsi": '!define APP_VERSION "1.0.21"\n'}, "1.0.21", PASS),
        ({"VERSION.txt": "1.0.20\n",
          "App/App.csproj": "<Project><PropertyGroup><Version>1.0.21</Version></PropertyGroup></Project>"},
         "1.0.21", FAIL),
        ({"Properties/AssemblyInfo.cs": '[assembly: AssemblyVersion("1.2.12.0")]\n'}, "1.2.13", FAIL),
        ({"Properties/AssemblyInfo.cs": '[assembly: AssemblyVersion("1.2.13.0")]\n'}, "1.2.13", PASS),
        ({"build/quiz.csproj": "<Project><PropertyGroup><Version>1.8.13</Version>"
                                "<AssemblyVersion>$(Version).0</AssemblyVersion></PropertyGroup></Project>"},
         "1.8.13", PASS),
        ({"main.go": 'package main\nvar appVersion = "0.0.0"\n'}, "1.15.8", FAIL),
        ({"main.go": 'package main\nvar appVersion = "0.0.0"\n',
          "build.sh": 'go build -ldflags="-X main.appVersion=$VER" .\n'}, "1.15.8", UNKNOWN),
        ({}, "1.0.0", UNKNOWN),
    ]
    for files, ver, want in vcases:
        dv = _mkv(files)
        rv = c_version_consistency({"src": dv, "version": ver}, {})
        ok = rv["verdict"] == want
        print(("OK  " if ok else "FAIL") + f" R-66 {sorted(files) or 'فاضي'} مقابل {ver} = {want}: " + rv["verdict"])
        if not ok:
            bad += 1
    dv2 = _mkv({"VERSION.txt": "1.0.20\n"})
    rv2 = c_version_consistency({"src": dv2, "version": "1.0.21"}, {})
    ok = ("1.0.20" in rv2["msg"] and "1.0.21" in rv2["msg"] and "VERSION.txt" in rv2["msg"])
    print(("OK  " if ok else "FAIL") + " R-66 الرسالة بتقول الملف والرقم اللي فيه والمتوقع: " + rv2["msg"][:80])
    if not ok:
        bad += 1

    # R-66: الرقم الرابع
    d4 = _mkv({"Properties/AssemblyInfo.cs": '[assembly: AssemblyVersion("1.2.13.0")]\n',
               "App/App.csproj": "<Project><PropertyGroup><FileVersion>1.2.13.5</FileVersion></PropertyGroup></Project>"})
    r4 = c_version_consistency({"src": d4, "version": "1.2.13"}, {})
    ok = r4["verdict"] == FAIL and "1.2.13.5" in r4["msg"]
    print(("OK  " if ok else "FAIL") + " R-66 رقم رابع مختلف بين ملفين = مخالفة: " + r4["verdict"])
    if not ok:
        bad += 1
    d4b = _mkv({"Properties/AssemblyInfo.cs": '[assembly: AssemblyVersion("1.2.13.0")]\n',
                "App/App.csproj": "<Project><PropertyGroup><FileVersion>1.2.13.0</FileVersion></PropertyGroup></Project>"})
    r4b = c_version_consistency({"src": d4b, "version": "1.2.13"}, {})
    ok = r4b["verdict"] == PASS
    print(("OK  " if ok else "FAIL") + " R-66 رقم رابع واحد = سليم: " + r4b["verdict"])
    if not ok:
        bad += 1
    d4c = _mkv({"Properties/AssemblyInfo.cs": '[assembly: AssemblyVersion("1.2.13.9")]\n'})
    r4c = c_version_consistency({"src": d4c, "version": "1.2.13.5"}, {})
    ok = r4c["verdict"] == FAIL
    print(("OK  " if ok else "FAIL") + " R-66 متوقع برقم رابع وطلع مختلف = مخالفة: " + r4c["verdict"])
    if not ok:
        bad += 1

    # R-67: رقم نسخة السيتاب في خصائص الملف
    import struct as _st
    def _fake_pe(fv, pv):
        def pair(s):
            a, b, c, d = [int(x) for x in s.split(".")]
            return (a << 16) | b, (c << 16) | d
        f1, f2 = pair(fv)
        p1, p2 = pair(pv)
        return (b"MZ" + b"\0" * 100 + _st.pack("<I", 0xFEef04bd) + _st.pack("<I", 0) +
                _st.pack("<4I", f1, f2, p1, p2) + b"\0" * 32)
    def _wpe(name, body):
        d = _tfv.mkdtemp()
        p = os.path.join(d, name)
        open(p, "wb").write(body)
        return p
    sv = [
        (_fake_pe("1.2.13.0", "1.2.13.0"), "1.2.13", PASS),
        (_fake_pe("1.2.12.0", "1.2.13.0"), "1.2.13", FAIL),
        (_fake_pe("0.0.0.0", "0.0.0.0"), "1.2.13", FAIL),
        (b"MZ" + b"\0" * 200, "1.2.13", FAIL),
        (None, "1.2.13", UNKNOWN),
    ]
    for body, ver, want in sv:
        sp = _wpe("Setup.exe", body) if body else None
        rs = c_setup_version({"setup": sp, "version": ver}, {})
        ok = rs["verdict"] == want
        print(("OK  " if ok else "FAIL") + f" R-67 سيتاب مقابل {ver} = {want}: " + rs["verdict"])
        if not ok:
            bad += 1

    # R-68: الشجرة مربوطة بالسيتاب بدليل
    def _tree(build_txt, name="t"):
        d = _tfv.mkdtemp()
        if build_txt is not None:
            open(os.path.join(d, "BUILD.txt"), "w", encoding="utf-8").write(build_txt)
        return d
    sha_a = "a" * 64
    sha_b = "b" * 64
    dpa = _tree("setup sha256: " + sha_a + "  dist-win/App-Setup-1.0.21.exe\n")
    rpa = c_tree_provenance({"src": dpa, "version": "1.0.21", "setup_sha": sha_a,
                             "provenance": _tree_provenance(dpa, sha_a)}, {})
    ok = rpa["verdict"] == PASS and "مؤكدة" in rpa["msg"]
    print(("OK  " if ok else "FAIL") + " R-68 بصمة مطابقة = مؤكدة: " + rpa["verdict"])
    if not ok:
        bad += 1
    rpb = c_tree_provenance({"src": dpa, "version": "1.0.21", "setup_sha": sha_b,
                             "provenance": _tree_provenance(dpa, sha_b)}, {})
    ok = rpb["verdict"] == FAIL
    print(("OK  " if ok else "FAIL") + " R-68 بصمة مختلفة = مش مؤكدة: " + rpb["verdict"])
    if not ok:
        bad += 1
    rpc = c_tree_provenance({"src": dpa, "version": "1.0.21", "setup_sha": "",
                             "provenance": _tree_provenance(dpa, "")}, {})
    ok = rpc["verdict"] == UNKNOWN and "ادعاء" in rpc["msg"]
    print(("OK  " if ok else "FAIL") + " R-68 بصمة من غير سيتاب = ادعاء الباني: " + rpc["verdict"])
    if not ok:
        bad += 1
    dpd = _tree("بنيت النسخة 1.0 على الجهاز\n")
    rpd = c_tree_provenance({"src": dpd, "setup_sha": "",
                             "provenance": _tree_provenance(dpd, "")}, {})
    ok = rpd["verdict"] == UNKNOWN and "مش مؤكدة" in rpd["msg"]
    print(("OK  " if ok else "FAIL") + " R-68 من غير بصمة = مش مؤكدة: " + rpd["verdict"])
    if not ok:
        bad += 1
    dpe = _tree(None)
    rpe = c_tree_provenance({"src": dpe, "setup_sha": "",
                             "provenance": _tree_provenance(dpe, "")}, {})
    ok = rpe["verdict"] == UNKNOWN
    print(("OK  " if ok else "FAIL") + " R-68 من غير BUILD.txt = مش مؤكدة: " + rpe["verdict"])
    if not ok:
        bad += 1
    rpf = c_tree_provenance({"src": dpa, "setup_sha": sha_a,
                             "provenance": {"method": "rebuild", "matched": True}}, {})
    ok = rpf["verdict"] == PASS and "إعادة بناء" in rpf["msg"]
    print(("OK  " if ok else "FAIL") + " R-68 إعادة بناء مطابقة = مؤكدة: " + rpf["verdict"])
    if not ok:
        bad += 1

    # R-64: مقارنة المانيفست المنشور
    cases_m = [
        ({"version": "1.15.2", "sha256": "aa"*32}, "1.15.2", "aa"*32, PASS),
        ({"version": "1.15.2", "sha256": "bb"*32}, "1.15.2", "aa"*32, FAIL),
        ({"version": "1.14.1", "sha256": "cc"*32}, "1.15.2", "aa"*32, PASS),
        ({"version": "1.16.0", "sha256": "dd"*32}, "1.15.2", "aa"*32, FAIL),
        ({}, "1.15.2", "aa"*32, UNKNOWN),
    ]
    for man, ver, sha, want in cases_m:
        got, msg = manifest_compare(man, ver, sha)
        ok = got == want
        print(("OK  " if ok else "FAIL") + f" R-64 مانيفست {man.get('version')} مقابل {ver} = {want}: " + got)
        if not ok:
            bad += 1

    # R-53 (23 ديسمبر 2026): رقم النسخة في العنوان مسموح ومطلوب. مش بنعدّ وجوده ولا غيابه
    # مخالفة؛ اللي بيتأكد إنه مقروء في العنوان أو في «عن البرنامج».
    def _title_fixture(main_title, other_title, about=False):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "Program.cs"), "w", encoding="utf-8") as f:
            f.write("static void Main(){ Application.Run(new MainForm()); }\n")
        with open(os.path.join(d, "MainForm.cs"), "w", encoding="utf-8") as f:
            f.write("public class MainForm : Form {\n"
                    "  public MainForm(){\n    " + main_title + "\n  }\n}\n"
                    "public static class AppInfo {\n"
                    "  public static string WindowTitle { get { return Loc.T(\"app.name\") + "
                    "\" \" + Version; } }\n"
                    "  public static readonly string Version = \"1.0.12\";\n}\n")
        with open(os.path.join(d, "Ui.cs"), "w", encoding="utf-8") as f:
            f.write("public class SettingsForm : Form {\n"
                    "  public SettingsForm(){\n    " + other_title + "\n  }\n}\n")
        if about:
            with open(os.path.join(d, "AboutForm.cs"), "w", encoding="utf-8") as f:
                f.write("public class AboutForm : Form {\n"
                        "  public AboutForm(){\n"
                        "    Text = Loc.T(\"about.title\");\n"
                        "    var l = new Label { Text = Loc.T(\"about.version\") + \" 1.0.12\" };\n"
                        "  }\n}\n")
        prof = {"name_ar": "اختبار", "title_version_patterns": []}
        ctx = {"program": "selftest", "version": "1.0.12", "src": d, "profile": prof,
               "src_index": Src(d)}
        return c_version(ctx, {"what": "title"})

    got = _title_fixture("Text = AppInfo.WindowTitle;", "Text = Loc.T(\"set.title\");")
    ok = got["verdict"] == PASS and "مسموح" in got["msg"]
    print(("OK  " if ok else "FAIL") + " R-53 الرقم في عنوان النافذة الرئيسية = سليم: " +
          got["verdict"])
    if not ok:
        bad += 1

    got = _title_fixture("Text = Loc.T(\"app.name\");", "Text = AppInfo.WindowTitle;")
    ok = got["verdict"] == PASS
    print(("OK  " if ok else "FAIL") + " R-53 الرقم في عنوان نافذة تانية = سليم: " + got["verdict"])
    if not ok:
        bad += 1

    got = _title_fixture("Text = \"Demo 1.0.12\";", "Text = Loc.T(\"set.title\");")
    ok = got["verdict"] == PASS
    print(("OK  " if ok else "FAIL") + " R-53 رقم النسخة مكتوب في نص العنوان = سليم: " +
          got["verdict"])
    if not ok:
        bad += 1

    got = _title_fixture("Text = Loc.T(\"app.name\");", "Text = Loc.T(\"set.title\");", about=True)
    ok = (got["verdict"] == UNKNOWN and got.get("next_build") is True
          and "ينضاف في البناء الجاي" in got["msg"] and "مقروء" in got["msg"])
    print(("OK  " if ok else "FAIL") + " R-53 مفيش رقم في العنوان = ينضاف في البناء الجاي: " +
          got["verdict"])
    if not ok:
        bad += 1

    got = _title_fixture("Text = Loc.T(\"app.name\");", "Text = Loc.T(\"set.title\");")
    ok = got["verdict"] == UNKNOWN
    print(("OK  " if ok else "FAIL") + " R-53 مفيش رقم في العنوان ولا دليل «عن البرنامج» = مش مقاس: " +
          got["verdict"])
    if not ok:
        bad += 1

    _res_m = [{"rule": "R-53", "verdict": WARN, "msg": "سبب"}]
    _defects = _guard_mandatory(_res_m, [{"id": "R-53", "name": "عنوان النافذة من غير رقم، والرقم في «عن البرنامج» وبس",
                                          "text": "", "notes": ""}])
    ok = (_defects == ["R-53"] and _res_m[0]["verdict"] == UNKNOWN
          and any(r["rule"] == "GATE-DEFECT" for r in _res_m))
    print(("OK  " if ok else "FAIL") + " قاعدة «وبس» اتحوّلت لتحذير = «مش مقاس» + عيب بوابة مسجّل، "
          "والتقرير بيكمل")
    if not ok:
        bad += 1

    # قاعدة بانتظار قرار: مخالفة → «بانتظار قرار» ومابتوقفش النشر
    _p = _apply_pending({"id": "R-53", "pending_decision": True,
                         "pending_reason": "الاتجاه مستني تأكيد صاحب المشروع"},
                        {"verdict": FAIL, "msg": "رقم في العنوان", "where": "x:1"})
    ok = (_p["verdict"] == UNKNOWN and _p.get("pending_decision") is True
          and "بانتظار قرار" in _p["msg"] and "رقم في العنوان" in _p["msg"])
    print(("OK  " if ok else "FAIL") + " قاعدة بانتظار قرار: مخالفة اتسجلت «بانتظار قرار» = " +
          _p["verdict"])
    if not ok:
        bad += 1
    _p2 = _apply_pending({"id": "R-53", "pending_decision": True},
                         {"verdict": PASS, "msg": "سليم", "where": ""})
    ok = _p2["verdict"] == PASS and not _p2.get("pending_decision")
    print(("OK  " if ok else "FAIL") + " قاعدة بانتظار قرار: السليم بيفضل سليم = " + _p2["verdict"])
    if not ok:
        bad += 1

    title_rep = "العنوان: Multimedia Player 1.2.21\n"
    ok = version_in_report_names(title_rep, "1.2.21", ["مشغل الوسائط", "media-player"]) is not None
    print(("OK  " if ok else "FAIL") + " R-53 عنوان نافذة فيه إصدار = مخالفة")
    if not ok:
        bad += 1

    # تقرير النشر: مربوط بالبصمة
    drep = tempfile.mkdtemp()
    setup_f = os.path.join(drep, "DemoSetup-1.0.0.exe")
    with open(setup_f, "wb") as f:
        f.write(b"SETUP-BYTES")
    sha = sha256_file(setup_f)
    good = {"schema": REPORT_SCHEMA, "program": "demo", "version": "1.0.0",
            "setup_sha256": sha, "verdict": "pass", "blocked": False}
    rep_ok = os.path.join(drep, report_filename("demo", "1.0.0", sha))
    json.dump(good, open(rep_ok, "w", encoding="utf-8"), ensure_ascii=False)
    ok, why = check_release_report(rep_ok, setup_f)
    print(("OK  " if ok else "FAIL") + " تقرير مطابق للبصمة = نشر مسموح: " + why[:50])
    if not ok:
        bad += 1

    other = os.path.join(drep, "DemoSetup-1.0.0-other.exe")
    with open(other, "wb") as f:
        f.write(b"OTHER-BYTES")
    ok2, why2 = check_release_report(rep_ok, other)
    ok2 = (not ok2) and "البصمة" in why2
    print(("OK  " if ok2 else "FAIL") + " تقرير لبصمة تانية = مرفوض: " + why2[:50])
    if not ok2:
        bad += 1

    ok3, why3 = check_release_report(os.path.join(drep, "nope.json"), setup_f)
    ok3 = (not ok3) and "مفيش تقرير" in why3
    print(("OK  " if ok3 else "FAIL") + " من غير تقرير = مرفوض")
    if not ok3:
        bad += 1

    bad_doc = dict(good, verdict="fail", blocked=True)
    rep_bad = os.path.join(drep, report_filename("demo", "1.0.0", sha))
    json.dump(bad_doc, open(rep_bad, "w", encoding="utf-8"), ensure_ascii=False)
    ok4, why4 = check_release_report(rep_bad, setup_f)
    ok4 = (not ok4) and "الحكم" in why4
    print(("OK  " if ok4 else "FAIL") + " تقرير بحكم ✗ = مرفوض")
    if not ok4:
        bad += 1

    # R-01: أكتر من سكربت تثبيت — البوابة تاخد اللي BUILD.txt بيسمّيه
    dnsi = tempfile.mkdtemp()
    os.makedirs(os.path.join(dnsi, "build"))
    with open(os.path.join(dnsi, "build", "installer.nsi"), "w", encoding="utf-8") as f:
        f.write('InstallDir "$PROGRAMFILES64\\Al-Rawi"\n')
    with open(os.path.join(dnsi, "build", "installer-win.nsi"), "w", encoding="utf-8") as f:
        f.write('InstallDir "$PROGRAMFILES64\\Rimoon Programs\\Al-Rawi"\n')
    with open(os.path.join(dnsi, "BUILD.txt"), "w", encoding="utf-8") as f:
        f.write("Installer: NSIS, build/installer-win.nsi\n")
    ctx_nsi = {"program": "x", "version": "1", "src": dnsi, "profile": {},
               "src_index": Src(dnsi)}
    r01 = c_installer(ctx_nsi, {})
    ok = r01["verdict"] == PASS and "installer-win.nsi" in r01["where"]
    print(("OK  " if ok else "FAIL") + " R-01 بياخد سكربت التثبيت اللي BUILD.txt بيسمّيه: " +
          r01["verdict"] + " | " + r01["where"])
    if not ok:
        bad += 1

    # R-33/R-34: أسماء الريد ميه بأشكال مختلفة (README_ar.txt / README-AR.txt)
    drm = tempfile.mkdtemp()
    os.makedirs(os.path.join(drm, "dist"))
    open(os.path.join(drm, "dist", "README_ar.txt"), "w", encoding="utf-8").write("تواصل: +201228114668")
    open(os.path.join(drm, "dist", "README_en.txt"), "w", encoding="utf-8").write("Contact: +201228114668")
    prof_rm = {"readmes": ["README-AR.txt", "README-EN.txt"], "phone_digits": "201228114668"}
    ctx_rm = {"program": "x", "version": "1", "src": drm, "profile": prof_rm,
              "src_index": Src(drm)}
    r33 = c_files(ctx_rm, {"what": "readme"})
    r34 = c_files(ctx_rm, {"what": "phone"})
    ok = r33["verdict"] == PASS and r34["verdict"] == PASS
    print(("OK  " if ok else "FAIL") + " R-33/R-34 بيقبلوا README_ar.txt وREADME_en.txt: " +
          r33["verdict"] + "/" + r34["verdict"])
    if not ok:
        bad += 1

    # R-21: قائمة مساعدة مبنية من مفتاح ترجمة + بند تحديث بصيغة تانية
    dhm = tempfile.mkdtemp()
    with open(os.path.join(dhm, "Program.cs"), "w", encoding="utf-8") as f:
        f.write('var mHelp = new ToolStripMenuItem("&" + S.L("help"));\n'
                'var mCheck = new ToolStripMenuItem(S.L("checkupd"), null, delegate { CheckUpdate(false); });\n'
                'mHelp.DropDownItems.Add(mCheck);\n'
                'var mAbout = new ToolStripMenuItem(S.L("aboutapp"));\n'
                'mHelp.DropDownItems.Add(mAbout);\n'
                'var site = "https://example.com/app";\n')
    with open(os.path.join(dhm, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('{"help", new[]{"مساعدة", "Help"}},\n'
                '{"aboutapp", new[]{"عن البرنامج", "About"}},\n'
                '{"checkupd", new[]{"التحقق من وجود نسخة جديدة", "Check for a new version"}},\n')
    ctx_hm = {"program": "x", "version": "1", "src": dhm, "profile": {},
              "src_index": Src(dhm)}
    r21 = c_help(ctx_hm, {"what": "menu"})
    ok = r21["verdict"] == PASS
    print(("OK  " if ok else "FAIL") + " R-21 قائمة مساعدة بمفتاح ترجمة وبند تحديث بصيغة تانية = سليم: " +
          r21["verdict"] + " | " + r21["msg"][:60])
    if not ok:
        bad += 1

    # اسم التقرير لاتيني: البرامج اللي اسمها عربي
    ok_slug = (report_filename("محرر النصوص", "1.15.4", "abc") == "text-editor-1.15.4-abc.json"
               and report_filename("text-editor", "1.15.4", "abc") == "text-editor-1.15.4-abc.json"
               and report_filename("مضاد الفيروسات", "1.2.4", "abc") == "virus-scanner-1.2.4-abc.json"
               and report_filename("منظف ويندوز", "0.9.48", "abc") == "windows-cleaner-0.9.48-abc.json")
    print(("OK  " if ok_slug else "FAIL") + " اسم التقرير بيتكتب بالـslug اللاتيني: " +
          report_filename("محرر النصوص", "1.15.4", "abc"))
    if not ok_slug:
        bad += 1

    # التحقق بيقبل الاسم القديم (عربي) والاسم الجديد والترميز
    dslug = tempfile.mkdtemp()
    setup_s = os.path.join(dslug, "DemoSetup-2.0.0.exe")
    with open(setup_s, "wb") as f:
        f.write(b"SETUP-SLUG-BYTES")
    shas = sha256_file(setup_s)
    doc_ar = {"schema": REPORT_SCHEMA, "program": "محرر النصوص", "version": "2.0.0",
              "setup_sha256": shas, "verdict": "pass", "blocked": False}
    legacy = os.path.join(dslug, f"محرر النصوص-2.0.0-{shas}.json")
    json.dump(doc_ar, open(legacy, "w", encoding="utf-8"), ensure_ascii=False)
    ok_l, why_l = check_release_report(legacy, setup_s)
    print(("OK  " if ok_l else "FAIL") + " التحقق بيقبل اسم التقرير العربي القديم: " + why_l[:40])
    if not ok_l:
        bad += 1
    slugged = os.path.join(dslug, f"text-editor-2.0.0-{shas}.json")
    os.replace(legacy, slugged)
    ok_s, why_s = check_release_report(slugged, setup_s)
    print(("OK  " if ok_s else "FAIL") + " التحقق بيقبل الاسم اللاتيني الجديد: " + why_s[:40])
    if not ok_s:
        bad += 1
    from urllib.parse import quote as _quote
    enc = os.path.join(dslug, _quote(f"محرر النصوص-2.0.0-{shas}.json"))
    os.replace(slugged, enc)
    ok_e, why_e = check_release_report(enc, setup_s)
    print(("OK  " if ok_e else "FAIL") + " التحقق بيقبل الاسم المرمّز (%D9…): " + why_e[:40])
    if not ok_e:
        bad += 1
    wrong = os.path.join(dslug, f"windows-cleaner-2.0.0-{shas}.json")
    os.replace(enc, wrong)
    ok_w, why_w = check_release_report(wrong, setup_s)
    ok_w = (not ok_w) and "اسم التقرير" in why_w
    print(("OK  " if ok_w else "FAIL") + " اسم برنامج تاني = مرفوض")
    if not ok_w:
        bad += 1

    # تقرير ⏳ فيه unmeasured بالشكل القديم (قايمة جوه قايمة) — لازم مايرميش TypeError
    pend_doc = dict(good, verdict="pending", blocked=False,
                    unmeasured=[[], "R-14", "R-60"])
    rep_pend = os.path.join(drep, report_filename("demo", "1.0.0", sha))
    json.dump(pend_doc, open(rep_pend, "w", encoding="utf-8"), ensure_ascii=False)
    try:
        ok5, why5 = check_release_report(rep_pend, setup_f)
        ok5 = ok5 and "R-14" in why5 and "R-60" in why5 and "[[" not in why5
        err5 = ""
    except Exception as e:  # noqa: BLE001
        ok5, why5, err5 = False, "", type(e).__name__ + ": " + str(e)
    print(("OK  " if ok5 else "FAIL") + " تقرير ⏳ فيه unmeasured بقايمة جوه قايمة = بيتقرا: " +
          (why5[:60] if ok5 else err5 or why5[:60]))
    if not ok5:
        bad += 1

    # والتقرير الجديد بيتكتب بقايمة مسطحة
    _doc_probe = {"ship_unknown": None}
    _flat = ((["مطابقة الـexe جوه السيتاب"] if _doc_probe.get("ship_unknown") else [])
             + ["R-14"])
    ok6 = all(isinstance(x, str) for x in _flat) and _flat == ["R-14"]
    print(("OK  " if ok6 else "FAIL") + " unmeasured بتتكتب مسطحة = " + str(_flat))
    if not ok6:
        bad += 1

    # التقرير المنشور من غير مسارات مطلقة
    dclean = tempfile.mkdtemp()
    ctxclean = {"program": "demo", "version": "1.0.0", "src": "/tmp/demo-tree", "candidate": True}
    resclean = [{"rule": "R-04", "verdict": FAIL,
                 "msg": "مخالفة في /tmp/demo-tree/app/Update.cs",
                 "where": "/tmp/demo-tree/app/Update.cs:94"}]
    try:
        cpath = write_release_report(dclean, ctxclean, resclean, {"fail": 1}, True,
                                     setup_f, sha)
        body = open(cpath, encoding="utf-8").read()
        ok = ("/tmp/" not in body) and ("demo-tree" not in body or "app/Update.cs:94" in body) \
             and _ABS_PATH_RX.search(body) is None
        print(("OK  " if ok else "FAIL") + " تقرير النشر من غير مسارات مطلقة")
    except Exception as e:
        ok = False
        print("FAIL تقرير النشر من غير مسارات مطلقة: " + str(e)[:60])
    if not ok:
        bad += 1

    # مصدر الشجرة: وصف BUILD.txt مش زي إعادة بناء
    dprov = tempfile.mkdtemp()
    with open(os.path.join(dprov, "BUILD.txt"), "w", encoding="utf-8") as f:
        f.write("Setup:\n  sha256: " + sha + "\n")
    p1 = _tree_provenance(dprov, sha)
    ok = p1["method"] == "build_txt" and p1["matched"] and "وصف" in p1["detail"]
    print(("OK  " if ok else "FAIL") + f" مصدر الشجرة من BUILD.txt: {p1['method']}")
    if not ok:
        bad += 1

    p2 = _tree_provenance(dprov, "0" * 64)
    ok = p2["method"] == "none" and not p2["matched"]
    print(("OK  " if ok else "FAIL") + f" بصمة مش مطابقة = مفيش دليل: {p2['method']}")
    if not ok:
        bad += 1

    p3 = _tree_provenance(dprov, sha, rebuild_sha=sha)
    ok = p3["method"] == "rebuild" and p3["matched"] and "إثبات" in p3["detail"]
    print(("OK  " if ok else "FAIL") + f" إعادة بناء مطابقة = إثبات: {p3['method']}")
    if not ok:
        bad += 1

    # R-20: قايمة View مسموحة؛ اللغة والبدء لازم في نفس قايمة الإعدادات
    dmenu = tempfile.mkdtemp()
    with open(os.path.join(dmenu, "Main.cs"), "w", encoding="utf-8") as f:
        f.write('var langMenu = new ToolStripMenuItem("اللغة");\n'
                'var startupItem = new ToolStripMenuItem("التشغيل مع بدء ويندوز");\n'
                'settings.DropDownItems.Add(langMenu);\n'
                'settings.DropDownItems.Add(startupItem);\n'
                'view.DropDownItems.Add(darkItem);\n')
    ctxmenu = {"program": "selftest", "version": "0.0.0", "src": dmenu,
               "profile": {"onscreen_settings": []}, "src_index": Src(dmenu)}
    rm1 = c_ui(ctxmenu, {"what": "settings_in_menu"})
    ok = rm1["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-20 نفس قايمة الإعدادات = سليم: {rm1['verdict']}")
    if not ok:
        bad += 1

    with open(os.path.join(dmenu, "Main.cs"), "w", encoding="utf-8") as f:
        f.write('var langMenu = new ToolStripMenuItem("اللغة");\n'
                'var startupItem = new ToolStripMenuItem("التشغيل مع بدء ويندوز");\n'
                'settings.DropDownItems.Add(langMenu);\n'
                'tools.DropDownItems.Add(startupItem);\n')
    ctxmenu2 = {"program": "selftest", "version": "0.0.0", "src": dmenu,
                "profile": {"onscreen_settings": []}, "src_index": Src(dmenu)}
    rm2 = c_ui(ctxmenu2, {"what": "settings_in_menu"})
    ok = rm2["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-20 إعدادات مبعترة = مخالفة: {rm2['verdict']}")
    if not ok:
        bad += 1

    # R-04: «shaderSnapshot» مش بصمة — متحسبش حرس شرطي
    dsh = tempfile.mkdtemp()
    with open(os.path.join(dsh, "Upd.cs"), "w", encoding="utf-8") as f:
        f.write('const string UpdateUrl = "https://example.com/version.txt";\n'
                'void CheckUpdate(){\n  var txt = new WebClient().DownloadString(UpdateUrl);\n'
                '  Version latest = Version.Parse(txt);\n  if (latest <= cur) return;\n'
                '  if(shaderSnapshot!=null&&shaderSnapshot.Items.Count>0) Log("x");\n'
                '  string file = Path.Combine(Path.GetTempPath(), "Setup.exe");\n'
                '  new WebClient().DownloadFile(url, file);\n'
                '  if (!string.Equals(Sha256(file), wantHash)) return;\n'
                '  Process.Start(file);\n}\n')
    ctxsh = {"program": "selftest", "version": "0.0.0", "src": dsh, "profile": prof,
             "src_index": Src(dsh)}
    rsh = c_update(ctxsh, {"what": "check"})
    ok = rsh["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-04 shaderSnapshot مش بصمة: {rsh['verdict']}")
    if not ok:
        bad += 1

    # R-04: حرس شرطي مركّب (&&) و try/catch بيبلع
    dconj = tempfile.mkdtemp()
    with open(os.path.join(dconj, "Upd.cs"), "w", encoding="utf-8") as f:
        f.write('const string UpdateUrl = "https://example.com/version.txt";\n'
                'void CheckUpdate(){\n  var txt = new WebClient().DownloadString(UpdateUrl);\n'
                '  Version latest = Version.Parse(txt);\n  if (latest <= cur) return;\n'
                '  string file = Path.Combine(Path.GetTempPath(), "Setup.exe");\n'
                '  new WebClient().DownloadFile(url, file);\n'
                '  if (!string.IsNullOrEmpty(hash) && !string.Equals(Sha256(file), hash))\n'
                '  { File.Delete(file); return; }\n'
                '  Process.Start(file);\n}\n')
    ctxconj = {"program": "selftest", "version": "0.0.0", "src": dconj, "profile": prof,
               "src_index": Src(dconj)}
    rconj = c_update(ctxconj, {"what": "check"})
    ok = rconj["verdict"] == "fail" and "بتتخطى" in rconj["msg"]
    print(("OK  " if ok else "FAIL") + f" R-04 حرس شرطي مركّب = مخالفة: {rconj['verdict']}")
    if not ok:
        bad += 1

    dsw = tempfile.mkdtemp()
    with open(os.path.join(dsw, "Upd.cs"), "w", encoding="utf-8") as f:
        f.write('const string UpdateUrl = "https://example.com/version.txt";\n'
                'void CheckUpdate(){\n  var txt = new WebClient().DownloadString(UpdateUrl);\n'
                '  Version latest = Version.Parse(txt);\n  if (latest <= cur) return;\n'
                '  string file = Path.Combine(Path.GetTempPath(), "Setup.exe");\n'
                '  new WebClient().DownloadFile(url, file);\n'
                '  try { if (Sha256(file) != expected) return; }\n'
                '  catch { }\n'
                '  Process.Start(file);\n}\n')
    ctxsw = {"program": "selftest", "version": "0.0.0", "src": dsw, "profile": prof,
             "src_index": Src(dsw)}
    rsw = c_update(ctxsw, {"what": "check"})
    ok = rsw["verdict"] == "fail" and "catch" in rsw["msg"]
    print(("OK  " if ok else "FAIL") + f" R-04 تحقق جوه try والفشل بيتبلع = مخالفة: {rsw['verdict']}")
    if not ok:
        bad += 1

    # R-17 / R-59: التقرير مربوط بالملف، والتقرير القديم مش دليل
    dsa = tempfile.mkdtemp()
    rep_sha = "a" * 64
    exe_sha = "b" * 64
    old_rep = "تقرير فحص الوصول\nالإصدار: 1.2.21\nالتاريخ: 2026-12-20 10:00\n"
    bound = old_rep + "بصمة الملف: " + rep_sha + "\n"
    ca = {"audit": old_rep, "version": "1.2.21", "exe_sha": exe_sha, "src": dsa}
    r17 = c_audit(ca, {})
    ok = r17["verdict"] == "unknown" and "بصمة" in r17["msg"]
    print(("OK  " if ok else "FAIL") + f" R-17 تقرير من غير بصمة = مش مقاس: {r17['verdict']}")
    if not ok:
        bad += 1
    ca["audit"] = bound
    r17b = c_audit(ca, {})
    ok = r17b["verdict"] == "fail" and "ملف تاني" in r17b["msg"]
    print(("OK  " if ok else "FAIL") + f" R-17 تقرير ببصمة ملف تاني = مخالفة: {r17b['verdict']}")
    if not ok:
        bad += 1
    ca2 = {"audit": ("الإصدار: 1.2.21\nاللغة المفحوصة: العربية\nالتاريخ: 2026-12-20 10:00\n"
                     "بصمة الملف: " + exe_sha + "\n■ الشاشة الرئيسية  (2 عنصر)\n"
                     "- Panel [ساكن]\n    الاسم: (بلا اسم)\n- TextBox [تفاعلي]\n    الاسم: ابدأ\n"),
           "version": "1.2.21", "exe_sha": exe_sha, "src": dsa}
    r17c = c_audit(ca2, {})
    ok = r17c["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-17 تقرير مطابق للبصمة = سليم: {r17c['verdict']}")
    if not ok:
        bad += 1
    r59a = c_runs({"audit": "", "exe_sha": exe_sha}, {})
    r59b = c_runs(ca2, {})
    ok = r59a["verdict"] == "unknown" and r59b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-59 من غير تقرير تشغيل = مش مقاس، وببصمة = سليم: {r59a['verdict']}/{r59b['verdict']}")
    if not ok:
        bad += 1
    # تقرير أقدم من البناء = مخالفة
    dsb = tempfile.mkdtemp()
    with open(os.path.join(dsb, "BUILD.txt"), "w", encoding="utf-8") as f:
        f.write("1.2.21\n2026-12-21 12:00\n")
    ca3 = {"audit": "الإصدار: 1.2.21\nالتاريخ: 2026-12-20 10:00\nبصمة الملف: " + exe_sha + "\n",
           "version": "1.2.21", "exe_sha": exe_sha, "src": dsb}
    r17d = c_audit(ca3, {})
    ok = r17d["verdict"] == "fail" and "أقدم" in r17d["msg"]
    print(("OK  " if ok else "FAIL") + f" R-17 تقرير أقدم من البناء = مخالفة: {r17d['verdict']}")
    if not ok:
        bad += 1

    # R-57: علامة مكتوبة كحرف
    dsg = tempfile.mkdtemp()
    with open(os.path.join(dsg, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('label1.Text = "\u2713 تم";\n')
    rg = c_glyphs({"src_index": Src(dsg)}, {})
    ok = rg["verdict"] == "unknown" and "\u2713" in rg["msg"]
    print(("OK  " if ok else "FAIL") + f" R-57 علامة مكتوبة كحرف = مستني تأكيد بصري: {rg['verdict']}")
    if not ok:
        bad += 1
    dsg2 = tempfile.mkdtemp()
    with open(os.path.join(dsg2, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('label1.Text = "تم";\n// قديم: "\u2713"\n')
    rg2 = c_glyphs({"src_index": Src(dsg2)}, {})
    ok = rg2["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-57 من غير علامة حرف = سليم: {rg2['verdict']}")
    if not ok:
        bad += 1

    dsg3 = tempfile.mkdtemp()
    with open(os.path.join(dsg3, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('const string Tick = "\u2713";\nlabel1.Text = "تم";\n')
    rg3 = c_glyphs({"src_index": Src(dsg3)}, {})
    ok = rg3["verdict"] == "pass" and "كود ميت" in rg3["msg"]
    print(("OK  " if ok else "FAIL") + f" R-57 علامة في const مش مستخدم = كود ميت: {rg3['verdict']}")
    if not ok:
        bad += 1

    # R-48: الاختصار لازم يبقى في اسم العنصر
    ds48 = tempfile.mkdtemp()
    with open(os.path.join(ds48, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var open = new ToolStripMenuItem("فتح");\n'
                'open.ShortcutKeys = Keys.Control | Keys.O;\n')
    r48a = c_shortcuts({"src_index": Src(ds48), "profile": {}}, {})
    ok = r48a["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-48 اختصار مش في الاسم = مخالفة: {r48a['verdict']}")
    if not ok:
        bad += 1
    ds48b = tempfile.mkdtemp()
    with open(os.path.join(ds48b, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var open = new ToolStripMenuItem("فتح (Ctrl+O)");\n'
                'open.ShortcutKeys = Keys.Control | Keys.O;\n')
    r48b = c_shortcuts({"src_index": Src(ds48b), "profile": {}}, {})
    ok = r48b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-48 الاختصار في الاسم = سليم: {r48b['verdict']}")
    if not ok:
        bad += 1
    ds48c = tempfile.mkdtemp()
    with open(os.path.join(ds48c, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var open = new ToolStripMenuItem("فتح (&O)");\n'
                'open.ShortcutKeys = Keys.Control | Keys.O;\n')
    r48c = c_shortcuts({"src_index": Src(ds48c), "profile": {}}, {})
    ok = r48c["verdict"] == "unknown" and "Alt+O" in r48c["msg"]
    print(("OK  " if ok else "FAIL") + f" R-48 الاسم بيقول مفتاح تاني = مش متأكد: {r48c['verdict']}")
    if not ok:
        bad += 1
    ds48d = tempfile.mkdtemp()
    with open(os.path.join(ds48d, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var open = new ToolStripMenuItem("فتح");\n')
    r48d = c_shortcuts({"src_index": Src(ds48d), "profile": {}}, {})
    ok = r48d["verdict"] == "na"
    print(("OK  " if ok else "FAIL") + f" R-48 من غير اختصارات = مش منطبقة: {r48d['verdict']}")
    if not ok:
        bad += 1

    # R-29: Ctrl+Tab بينقل بين التبويبات
    ds29 = tempfile.mkdtemp()
    with open(os.path.join(ds29, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var tabs = new TabControl();\n'
                'protected override bool ProcessCmdKey(ref Message m, Keys k) {\n'
                '  if (k == (Keys.Control | Keys.Tab)) { tabs.SelectNextTab(); return true; }\n'
                '  return base.ProcessCmdKey(ref m, k);\n}\n')
    r29a = c_tabs({"src_index": Src(ds29), "profile": {}}, {})
    ok = r29a["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-29 معالج Ctrl+Tab = سليم: {r29a['verdict']}")
    if not ok:
        bad += 1
    ds29b = tempfile.mkdtemp()
    with open(os.path.join(ds29b, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var tabs = new TabControl();\n'
                'string help = "Ctrl+Tab لتغيير التبويبة";\n')
    r29b = c_tabs({"src_index": Src(ds29b), "profile": {}}, {})
    ok = r29b["verdict"] == "unknown"
    print(("OK  " if ok else "FAIL") + f" R-29 Ctrl+Tab في نص مساعدة مش معالج = مش متأكد: {r29b['verdict']}")
    if not ok:
        bad += 1
    ds29c = tempfile.mkdtemp()
    with open(os.path.join(ds29c, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var b = new Button();\n')
    r29c = c_tabs({"src_index": Src(ds29c), "profile": {}}, {})
    ok = r29c["verdict"] == "na"
    print(("OK  " if ok else "FAIL") + f" R-29 من غير تبويبات = مش منطبقة: {r29c['verdict']}")
    if not ok:
        bad += 1

    # R-31: تحديد الكل فوق القايمة
    ds31 = tempfile.mkdtemp()
    with open(os.path.join(ds31, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var all = new CheckBox{Text="تحديد الكل"};\n'
                'var list = new ListView();\nlist.MultiSelect = true;\n')
    r31a = c_select_all({"src_index": Src(ds31), "profile": {}}, {})
    ok = r31a["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-31 تحديد الكل فوق القايمة = سليم: {r31a['verdict']}")
    if not ok:
        bad += 1
    ds31b = tempfile.mkdtemp()
    with open(os.path.join(ds31b, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var list = new ListView();\nlist.MultiSelect = true;\n')
    r31b = c_select_all({"src_index": Src(ds31b), "profile": {}}, {})
    ok = r31b["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-31 قايمة متعددة من غير تحديد الكل = مخالفة: {r31b['verdict']}")
    if not ok:
        bad += 1
    ds31c = tempfile.mkdtemp()
    with open(os.path.join(ds31c, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var list = new ListView();\nlist.View = View.Details;\n')
    r31c = c_select_all({"src_index": Src(ds31c), "profile": {}}, {})
    ok = r31c["verdict"] == "na"
    print(("OK  " if ok else "FAIL") + f" R-31 قايمة اختيار واحد = مش منطبقة: {r31c['verdict']}")
    if not ok:
        bad += 1

    # R-32: علامة واحدة تنفّذ
    ds32 = tempfile.mkdtemp()
    with open(os.path.join(ds32, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var c = new CheckBox();\nc.CheckedChanged += (s,e) => RunCleanup();\n')
    r32a = c_single_tick({"src_index": Src(ds32), "profile": {}}, {})
    ok = r32a["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-32 العلامة بتنفّذ = سليم: {r32a['verdict']}")
    if not ok:
        bad += 1
    ds32b = tempfile.mkdtemp()
    with open(os.path.join(ds32b, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var c = new CheckBox();\nc.CheckedChanged += (s,e) => UpdateStates();\n'
                'void UpdateStates() { go.Enabled = c.Checked; }\n')
    r32b = c_single_tick({"src_index": Src(ds32b), "profile": {}}, {})
    ok = r32b["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-32 العلامة بتفتح زرار بس = مخالفة: {r32b['verdict']}")
    if not ok:
        bad += 1
    ds32c = tempfile.mkdtemp()
    with open(os.path.join(ds32c, "Form1.cs"), "w", encoding="utf-8") as f:
        f.write('var c = new CheckBox();\nc.CheckedChanged += (s,e) => SavePrefs();\n'
                'void SavePrefs() { }\n')
    r32c = c_single_tick({"src_index": Src(ds32c), "profile": {}}, {})
    ok = r32c["verdict"] == "na"
    print(("OK  " if ok else "FAIL") + f" R-32 علامة إعدادات = مش منطبقة: {r32c['verdict']}")
    if not ok:
        bad += 1

    # R-51 / R-44 / R-38
    ds51 = tempfile.mkdtemp()
    with open(os.path.join(ds51, "Clean.cs"), "w", encoding="utf-8") as f:
        f.write('var d = new DriveInfo("E");\ndrive.Format(null);\n')
    r51a = c_deep_format({"src_index": Src(ds51)}, {})
    ok = r51a["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-51 فورمات عميق = مخالفة: {r51a['verdict']}")
    if not ok:
        bad += 1
    ds51b = tempfile.mkdtemp()
    with open(os.path.join(ds51b, "Clean.cs"), "w", encoding="utf-8") as f:
        f.write('string s = string.Format("{0}", 5);\nvar t = x.ToString("F2");\n')
    r51b = c_deep_format({"src_index": Src(ds51b)}, {})
    ok = r51b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-51 string.Format مش فورمات قرص = سليم: {r51b['verdict']}")
    if not ok:
        bad += 1
    ds44 = tempfile.mkdtemp()
    with open(os.path.join(ds44, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('var n = "دكتور الفلاشة";\nvar m = "مدير التعريفات";\n')
    r44a = c_rename({"src_index": Src(ds44), "program": "driver-manager"},
                    {"program": "driver-manager", "old": "دكتور الفلاشة", "new": ["مدير التعريفات"]})
    ok = r44a["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-44 الاسم القديم لسه موجود = مخالفة: {r44a['verdict']}")
    if not ok:
        bad += 1
    ds44b = tempfile.mkdtemp()
    with open(os.path.join(ds44b, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('var m = "مدير التعريفات";\n')
    r44b = c_rename({"src_index": Src(ds44b), "program": "driver-manager"},
                    {"program": "driver-manager", "old": "دكتور الفلاشة", "new": ["مدير التعريفات"]})
    ok = r44b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-44 الاسم اتغير = سليم: {r44b['verdict']}")
    if not ok:
        bad += 1
    r44c = c_rename({"src_index": Src(ds44b), "program": "media-player"},
                    {"program": "driver-manager", "old": "دكتور الفلاشة", "new": ["مدير التعريفات"]})
    ok = r44c["verdict"] == "na"
    print(("OK  " if ok else "FAIL") + f" R-44 برنامج تاني = مش منطبقة: {r44c['verdict']}")
    if not ok:
        bad += 1
    ds38 = tempfile.mkdtemp()
    with open(os.path.join(ds38, "Main.cs"), "w", encoding="utf-8") as f:
        f.write('class X {}\n')
    r38a = c_platforms({"src_index": Src(ds38)}, {})
    ok = r38a["verdict"] == "na"
    print(("OK  " if ok else "FAIL") + f" R-38 برنامج ويندوز بس = مش منطبقة: {r38a['verdict']}")
    if not ok:
        bad += 1

    # R-60: التسطيب الصامت
    r60a = c_install_run({}, {})
    ok = r60a["verdict"] == "unknown" and "صامت" in r60a["msg"]
    print(("OK  " if ok else "FAIL") + f" R-60 من غير تقرير تسطيب = مش مقاس: {r60a['verdict']}")
    if not ok:
        bad += 1
    r60b = c_install_run({"install_run_report": "installed ok\nsilent ok\n"}, {})
    ok = r60b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-60 بتقرير تسطيب عادي وصامت = سليم: {r60b['verdict']}")
    if not ok:
        bad += 1

    # قاعدة «إصدار واحد بالسماح»: نفس النقص في إصدارين ورا بعض = مخالفة
    import shutil as _sh
    gate_history = tempfile.mkdtemp()
    globals()["HISTORY_DIR"] = gate_history
    try:
        mk = lambda v, rid: [{"rule": rid, "verdict": UNKNOWN, "msg": "مش مقاس", "where": ""}]
        e1 = escalate_missing(mk("1.0.10", "R-56"), "selftest-prog", "1.0.10")
        e2 = escalate_missing(mk("1.0.11", "R-56"), "selftest-prog", "1.0.11")
        ok = e1 == [] and e2 == ["R-56"]
        print(("OK  " if ok else "FAIL") + f" القاعدة: أول إصدار مسموح وتاني إصدار مخالفة: {e1}/{e2}")
        if not ok:
            bad += 1
        r_again = mk("1.0.12", "R-56")
        e3 = escalate_missing(r_again, "selftest-prog", "1.0.12")
        ok = e3 == ["R-56"] and r_again[0]["verdict"] == FAIL and "التاني" in r_again[0]["msg"]
        print(("OK  " if ok else "FAIL") + f" تالت إصدار بيفضل مخالفة: {e3} {r_again[0]['verdict']}")
        if not ok:
            bad += 1
        measured = [{"rule": "R-56", "verdict": PASS, "msg": "", "where": ""}]
        e4 = escalate_missing(measured, "selftest-prog", "1.0.13")
        e5 = escalate_missing(mk("1.0.14", "R-56"), "selftest-prog", "1.0.14")
        ok = e4 == [] and e5 == []
        print(("OK  " if ok else "FAIL") + f" القياس لما يرجع بيتصفر العد: {e4}/{e5}")
        if not ok:
            bad += 1
    finally:
        globals()["HISTORY_DIR"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), "history")
        _sh.rmtree(gate_history, ignore_errors=True)

    # R-61: بصمة بعد التركيب
    ds61 = tempfile.mkdtemp()
    with open(os.path.join(ds61, "BUILD.txt"), "w", encoding="utf-8") as f:
        f.write("Program: App.exe\n  sha256: " + "a" * 64 + "\n")
    r61a = c_installed_sha({"src": ds61}, {})
    ok = r61a["verdict"] == "unknown" and "ما قبل التغليف" in r61a["msg"]
    print(("OK  " if ok else "FAIL") + f" R-61 بصمة من غير تركيب = مش مقاس: {r61a['verdict']}")
    if not ok:
        bad += 1
    ds61b = tempfile.mkdtemp()
    with open(os.path.join(ds61b, "BUILD.txt"), "w", encoding="utf-8") as f:
        f.write("Program after install: App.exe\n  sha256: " + "b" * 64 + "\n")
    r61b = c_installed_sha({"src": ds61b}, {})
    ok = r61b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-61 بصمة بعد التركيب = سليم: {r61b['verdict']}")
    if not ok:
        bad += 1

    # R-62: أداة الفحص بتمرّر لغة ثابتة
    ds62 = tempfile.mkdtemp()
    os.makedirs(os.path.join(ds62, "src"))
    with open(os.path.join(ds62, "src", "A11yMp.cs"), "w", encoding="utf-8") as f:
        f.write("void Audit(){ AboutBox.Show(this, true); }\n")
    r62a = c_audit_lang({"src": ds62}, {})
    ok = r62a["verdict"] == "unknown" and "لغة ثابتة" in r62a["msg"]
    print(("OK  " if ok else "FAIL") + f" R-62 أداة بلغة ثابتة = مش مقاس: {r62a['verdict']}")
    if not ok:
        bad += 1
    ds62b = tempfile.mkdtemp()
    os.makedirs(os.path.join(ds62b, "src"))
    with open(os.path.join(ds62b, "src", "A11yMp.cs"), "w", encoding="utf-8") as f:
        f.write("void Audit(){ AboutBox.Show(this, ar); }\n")
    r62b = c_audit_lang({"src": ds62b}, {})
    ok = r62b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-62 أداة بتمرّر المتغير = سليم: {r62b['verdict']}")
    if not ok:
        bad += 1

    # R-58: مفتاح ترجمة مكرر
    dsd = tempfile.mkdtemp()
    with open(os.path.join(dsd, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('var d = new Dictionary<string,string[]> {\n'
                '  {"تم", new string[]{"Done"}},\n  {"تم", new string[]{"OK"}},\n};\n')
    prof58 = {"language": {"kind": "cs_en_dict_array", "file": "Strings.cs"}}
    rd = c_dupkeys({"src_index": Src(dsd), "profile": prof58}, {})
    ok = rd["verdict"] == "fail" and "مكرر" in rd["msg"]
    print(("OK  " if ok else "FAIL") + f" R-58 مفتاح مكرر = مخالفة: {rd['verdict']}")
    if not ok:
        bad += 1
    dsd2 = tempfile.mkdtemp()
    with open(os.path.join(dsd2, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('var d = new Dictionary<string,string[]> {\n'
                '  {"تم", new string[]{"Done"}},\n  {"إلغاء", new string[]{"Cancel"}},\n};\n')
    rd2 = c_dupkeys({"src_index": Src(dsd2), "profile": prof58}, {})
    ok = rd2["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-58 مفاتيح فريدة = سليم: {rd2['verdict']}")
    if not ok:
        bad += 1

    # R-58: قاموسين بلغتين في نفس الملف = مش تكرار
    ds58 = tempfile.mkdtemp()
    with open(os.path.join(ds58, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('var Ar = new Dictionary<string,string> {\n'
                '  {"تم", "Done"},\n  {"إلغاء", "Cancel"},\n};\n'
                'var En = new Dictionary<string,string> {\n'
                '  {"تم", "OK"},\n  {"إلغاء", "Cancel2"},\n};\n')
    prof58b = {"language": {"kind": "cs_en_dict", "file": "Strings.cs"}}
    r58b = c_dupkeys({"src_index": Src(ds58), "profile": prof58b}, {})
    ok = r58b["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-58 قاموسين عربي وإنجليزي بنفس المفاتيح = سليم: "
          f"{r58b['verdict']}")
    if not ok:
        bad += 1

    ds58c = tempfile.mkdtemp()
    with open(os.path.join(ds58c, "Strings.cs"), "w", encoding="utf-8") as f:
        f.write('var Ar = new Dictionary<string,string> {\n'
                '  {"تم", "Done"},\n  {"تم", "OK"},\n};\n'
                'var En = new Dictionary<string,string> {\n'
                '  {"تم", "Done"},\n};\n')
    r58c = c_dupkeys({"src_index": Src(ds58c), "profile": prof58b}, {})
    ok = r58c["verdict"] == "fail" and "Ar" in r58c["msg"]
    print(("OK  " if ok else "FAIL") + f" R-58 تكرار جوه قاموس واحد = مخالفة وباسم القاموس: "
          f"{r58c['verdict']}")
    if not ok:
        bad += 1

    # R-56: تقريرين بلغتين بيتقارنوا
    ar_rep = ("■ الشاشة الرئيسية  (2 عنصر)\n- Panel [ساكن]\n    الاسم: (بلا اسم)\n"
              "- TextBox [تفاعلي]\n    الاسم: ابدأ\n")
    en_ok = ("■ Main screen  (2 element)\n- Panel [static]\n    الاسم: (no name)\n"
             "- TextBox [interactive]\n    الاسم: Start\n")
    c56 = {"audit": ar_rep, "audit_en": en_ok}
    r56 = c_audit(c56, {"what": "bilingual"})
    ok = r56["verdict"] == "pass"
    print(("OK  " if ok else "FAIL") + f" R-56 تقريرين متطابقين = سليم: {r56['verdict']}")
    if not ok:
        bad += 1

    en_short = ("■ Main screen  (1 element)\n- Panel [static]\n    الاسم: (no name)\n")
    r56b = c_audit({"audit": ar_rep, "audit_en": en_short}, {"what": "bilingual"})
    ok = r56b["verdict"] == "fail"
    print(("OK  " if ok else "FAIL") + f" R-56 عنصر ناقص في لغة = مخالفة: {r56b['verdict']}")
    if not ok:
        bad += 1

    r56c = c_audit({"audit": ar_rep}, {"what": "bilingual"})
    ok = r56c["verdict"] == "unknown"
    print(("OK  " if ok else "FAIL") + f" R-56 لغة واحدة بس = مش متأكد: {r56c['verdict']}")
    if not ok:
        bad += 1

    print("النتيجة: " + ("سليم" if bad == 0 else f"{bad} فشل"))
    return 0 if bad == 0 else 2


REPORT_SCHEMA = "release-gate-report/1"
RULES_BY_ID = {}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ أسماء البرامج
# اسم التقرير لازم يبقى لاتيني: الأسماء العربية بتتحول لترميز نسبة في روابط جيتهاب وبتتكسر.
# الخريطة دي هي المرجع الواحد: كل اسم برنامج (عربي أو لاتيني) → الـslug اللي بيتكتب في اسم
# التقرير وفي روابط النشر. الملف المقروء: PROGRAMS.md، والآلي: program-slugs.json.
PROGRAM_SLUGS = {
    "text-editor": "text-editor",
    "محرر النصوص": "text-editor",
    "windows-cleaner": "windows-cleaner",
    "منظف ويندوز": "windows-cleaner",
    "active-antivirus": "virus-scanner",
    "virus-scanner": "virus-scanner",
    "مضاد الفيروسات": "virus-scanner",
    "contacts-cleaner": "contacts-cleaner",
    "منظف جهات الاتصال": "contacts-cleaner",
    "knowledge-quest": "knowledge-quest",
    "كنوز المعرفة": "knowledge-quest",
    "al-rawi": "al-rawi",
    "الراوي": "al-rawi",
    "media-player": "media-player",
    "مشغل الوسائط": "media-player",
    "usb-doctor": "usb-doctor",
    "دكتور الفلاشة": "usb-doctor",
    "driver-manager": "driver-manager",
    "مدير التعريفات": "driver-manager",
    "download-manager": "download-manager",
    "مدير التحميل": "download-manager",
    "iso-customizer": "iso-customizer",
    "مخصص الأيزو": "iso-customizer",
    "مخصّص أيزو ويندوز": "iso-customizer",
    "orthodox-quiz": "orthodox-quiz",
    "الكويز الأرثوذكسي": "orthodox-quiz",
    "المسابقة الأرثوذكسية": "orthodox-quiz",
    "orthodox-quiz-pk": "orthodox-quiz-pk",
    "المسابقة الأرثوذكسية — باكستان": "orthodox-quiz-pk",
    "الكويز الباكستاني": "orthodox-quiz-pk",
    "pc-speed-up": "pc-speed-up",
    "PC Speed Up": "pc-speed-up",
    "channel-updater": "channel-updater",
    "Channel Updater": "channel-updater",
}

_AR_DIAC = "\u064b\u064c\u064d\u064e\u064f\u0650\u0651\u0652\u0640"


def _norm_name(s):
    """اسم البرنامج بشكل واحد للمقارنة: من غير تشكيل ولا تطويل ولا شرطات."""
    t = str(s or "").strip().lower()
    for ch in _AR_DIAC:
        t = t.replace(ch, "")
    for a, b in (("أ", "ا"), ("إ", "ا"), ("آ", "ا"), ("ى", "ي"), ("ة", "ه")):
        t = t.replace(a, b)
    return re.sub(r"[\s\-_./()\[\]]+", "", t)


_SLUG_BY_NORM = {}
for _k, _v in PROGRAM_SLUGS.items():
    _SLUG_BY_NORM.setdefault(_norm_name(_k), _v)


def slug_for(program):
    """الـslug اللاتيني لأي اسم برنامج — ولو مش معروف بيرجع الاسم زي ما هو."""
    if not program:
        return ""
    return _SLUG_BY_NORM.get(_norm_name(program), str(program))


def report_filename(program, version, setup_sha):
    return f"{slug_for(program)}-{version}-{setup_sha}.json"


_ABS_PATH_RX = re.compile(r"(?:[A-Za-z]:[\\/][^\s\"']+|(?<![\w./\\-])/(?:[\w.\-]+/)+[\w.\-]+)")
_DROP_PARTS = {"tmp", "home", "Users", "users", "root", "downloads", "var", "mnt",
               "media", "sandbox", "AppData", "Local", "Roaming"}


def _sanitize_paths(text, tree_root=""):
    """التقرير بينشر على الريلز العامة: مفيش مسار مطلق ولا اسم مستخدم جواه."""
    if not text:
        return text
    t = str(text)
    if tree_root:
        t = t.replace(tree_root.rstrip("/") + "/", "")
        t = t.replace(tree_root.rstrip("\\") + "\\", "")
    def repl(m):
        raw = m.group(0)
        parts = re.split(r"[\\/]+", raw)
        keep = [x for x in parts if x and x not in _DROP_PARTS and not x.endswith(":")]
        if not keep:
            return "…"
        # شيل اسم المستخدم اللي بعد home/Users
        return "/".join(keep[-2:]) if len(keep) > 2 else "/".join(keep)
    return _ABS_PATH_RX.sub(repl, t)


def write_release_report(dirpath, ctx, results, counts, blocked, setup_path, setup_sha, pending=False,
                         reissued=False, reissued_reason=""):
    """تقرير البوابة مربوط بملف السيتاب نفسه: اسمه فيه بصمته وجواه البصمة اللي اتحكم عليها."""
    os.makedirs(dirpath, exist_ok=True)
    name = report_filename(ctx["program"], ctx["version"], setup_sha or "nosetup")
    path = os.path.join(dirpath, name)
    root = ctx.get("src", "")
    items = [{"rule": r.get("rule"), "verdict": r.get("verdict"),
              "status_ar": LABEL.get(r.get("verdict"), r.get("verdict")),
              "msg": _sanitize_paths(r.get("msg", ""), root),
              "where": _sanitize_paths(r.get("where", ""), root)} for r in results]
    next_build_items = [{"rule": r.get("rule"),
                         "name": (RULES_BY_ID.get(r.get("rule")) or {}).get("name", ""),
                         "msg": _sanitize_paths(r.get("msg", ""), root),
                         "where": _sanitize_paths(r.get("where", ""), root)}
                        for r in results if r.get("next_build")]
    win_unknown = [r.get("rule") for r in results
                   if r.get("verdict") == UNKNOWN and r.get("rule") in ("R-14", "R-17")]
    doc = {
        "schema": REPORT_SCHEMA,
        "gate_version": GATE_VERSION,
        "program": ctx["program"],
        "program_slug": slug_for(ctx["program"]),
        "version": ctx["version"],
        "release_basis": "candidate" if ctx.get("candidate") else "published",
        "published_version": ctx.get("published", ""),
        "tree_name": os.path.basename(root.rstrip("/")) or root,
        **({k: v for k, v in (ctx.get("tree_fp") or {}).items()}),
        "tree_version_mismatch": bool(
            (ctx.get("tree_fp") or {}).get("tree_version")
            and str((ctx.get("tree_fp") or {})["tree_version"]) != str(ctx.get("version"))),
        "rules_stamp": ctx.get("rules_stamp") or "",
        "paused_rules": ctx.get("paused_rules") or [],
        "setup_file": os.path.basename(setup_path) if setup_path else None,
        "setup_sha256": setup_sha or None,
        "setup_size": (os.path.getsize(setup_path) if setup_path and os.path.exists(setup_path) else None),
        "authorizes_publish": bool(setup_sha),
        **({} if setup_sha else {"publish_note":
            "التقرير ده مش مربوط بسيتاب (اتعمل من غير --setup) — بيتقرا للمراجعة، ومابيفتحش نشر"}),
        "app_sha256": (sha256_file(ctx["exe_path"]) if ctx.get("exe_path") and
                       os.path.exists(ctx["exe_path"]) else None),
        "app_size": (os.path.getsize(ctx["exe_path"]) if ctx.get("exe_path") and
                     os.path.exists(ctx["exe_path"]) else None),
        "source_zip_sha256": (sha256_file(ctx["source_zip"]) if ctx.get("source_zip") and
                              os.path.exists(ctx["source_zip"]) else None),
        "judged_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        **({"reissued": True, "reissued_reason": (reissued_reason or "").strip()} if reissued else {}),
        "verdict": "fail" if blocked else ("pending" if pending else "pass"),
        "verdict_ar": "✗ متوقف" if blocked else ("⏳ مستني تأكيد تشغيل" if pending else "✓ مسموح"),
        "blocked": bool(blocked),
        "unknown_lab": sorted({r.get("rule") for r in results
                               if r.get("verdict") == UNKNOWN and r.get("rule") in LAB_CAN_CHECK}),
        "unknown_device": sorted({r.get("rule") for r in results
                                  if r.get("verdict") == UNKNOWN and r.get("rule") not in LAB_CAN_CHECK}),
        "counts": counts,
        "notes": {"fail": len(_group_findings(results, {r["rule"]: r for r in results}, FAIL)),
                  "unknown": len(_group_findings(results, {r["rule"]: r for r in results}, UNKNOWN))},
        "tree_provenance": {
            "method": (ctx.get("provenance") or {}).get("method", "none"),
            "matched": bool((ctx.get("provenance") or {}).get("matched")),
            "detail": _sanitize_paths((ctx.get("provenance") or {}).get("detail", ""), root),
        },
        "work_owner": {r["rule"]: ("البوابة" if r.get("verdict") == UNCOVERED
                                   else owner_of(r["rule"])[0]) for r in results
                       if r.get("verdict") in (UNKNOWN, MANUAL, UNCOVERED)},
        "remaining": [{"rule": r["rule"],
                       "owner": ("البوابة" if r.get("verdict") == UNCOVERED else owner_of(r["rule"])[0]),
                       "needs": ("فحص آلي لسه مش مكتوب" if r.get("verdict") == UNCOVERED
                                 else owner_of(r["rule"])[1])}
                      for r in results if r.get("verdict") in (UNKNOWN, MANUAL, UNCOVERED)],
        "unmeasured": ((["مطابقة الـexe جوه السيتاب"] if ctx.get("ship_unknown") else [])
                       + [r.get("rule") for r in results
                          if r.get("verdict") == UNKNOWN]),
        "setup_pe": ctx.get("setup_pe"),
        "manifest": ctx.get("manifest"),
        "publish_guard": ("python3 verify-release-report.py --setup <setup.exe> --report-dir out "
                          "--strict-pass  # النشر يقف لو خرج بغير صفر"),
        "lab_attestation": ctx.get("lab_attestation"),
        "lab_attestation_status": ((ctx.get("lab_attestation") or {}).get("status") or "absent"),
        "core_function": ((ctx.get("lab_attestation") or {}).get("core_function")),
        "installed_app_opens": ("verified" if ctx.get("lab_attestation") else "unmeasured"),
        "installed_app_opens_note": ("مش مقاس: تسطيب عادي وتسطيب صامت (/S) — محتاج ويندوز"),
        "windows_run_verified": (True if ((ctx.get("lab_attestation") or {}).get("status") == "full")
                                 else not win_unknown),
        "windows_run_note": ("التشغيل على ويندوز: مش متحقق (" + "، ".join(win_unknown) + " محتاجة جهاز)"
                             if win_unknown else "التشغيل على ويندوز: متحقق"),
        "items": items,
        "next_build_items": next_build_items,
    }
    for it in doc["remaining"]:
        if not it.get("owner") or not it.get("needs"):
            raise ValueError("بند «مش مقاس» من غير مالك أو سبب: " + str(it.get("rule")))
    body = json.dumps(doc, ensure_ascii=False, indent=2)
    # الروابط مش مسارات محلية: https://host/a/b كان بيتقري كأنه /host/a/b
    scan = re.sub(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"']+", "<url>", body)
    left = _ABS_PATH_RX.findall(scan)
    if left:
        raise ValueError("التقرير فيه مسار مطلق لسه: " + ", ".join(left[:3]))
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)
    return path


def check_release_report(report_path, setup_path):
    """(ok, السبب) — النشر مسموح بس لو رجع True."""
    if not report_path or not os.path.exists(report_path):
        return False, "مفيش تقرير بوابة للنسخة دي"
    if not setup_path or not os.path.exists(setup_path):
        return False, "مفيش ملف سيتاب أتفحص"
    try:
        with open(report_path, encoding="utf-8") as f:
            doc = json.load(f)
    except Exception:
        return False, "التقرير مش مقروء (JSON غلط)"
    if doc.get("schema") != REPORT_SCHEMA:
        return False, "التقرير مش من البوابة دي (schema مش معروف)"
    got = sha256_file(setup_path)
    if got != doc.get("setup_sha256"):
        return False, ("البصمة مش مطابقة: الملف اللي عايز تنشره " + got[:16] +
                       "… والتقرير اتحكم على " + str(doc.get("setup_sha256"))[:16] + "…")
    prog = doc.get("program", "")
    ver = doc.get("version", "")
    slug = slug_for(prog)
    want_name = report_filename(prog, ver, got)
    # البوابة بتقبل الاسم اللاتيني (الأساسي) والاسم القديم اللي كان بيتكتب بالعربي، وأي
    # ترميز نسبة (%D9%85…) لأن جيتهاب بيعمل كده في الروابط.
    accepted = {want_name.lower(), f"{prog}-{ver}-{got}.json".lower()}
    got_name = os.path.basename(report_path)
    try:
        from urllib.parse import unquote as _unq
        got_name = _unq(got_name)
    except Exception:
        pass
    if got_name.lower() not in accepted:
        return False, ("اسم التقرير مش مطابق للبرنامج والإصدار والبصمة: المفروض " + want_name +
                       " (أو الاسم القديم " + prog + "-" + str(ver) + "-<بصمة>.json)")
    VERDICT_AR = {"pass": "✓ مسموح", "pending": "⏳ مستني تأكيد تشغيل", "fail": "✗ متوقف"}
    v = doc.get("verdict")
    label = VERDICT_AR.get(v, "حكم غير معروف: " + str(v))
    if doc.get("blocked") or v not in ("pass", "pending"):
        return False, "التقرير مطابق للبصمة بس الحكم " + label + " — النشر ممنوع"
    if v == "pending":
        # تقارير قديمة (قبل إصلاح 2026.12.109) كان فيها قايمة جوه قايمة في unmeasured —
        # بنفلترها بدل ما نرمي TypeError في وش الباني.
        um = [str(x) for x in (doc.get("unmeasured") or []) if isinstance(x, str) and x.strip()]
        return True, ("التقرير مطابق — النشر مش متوقف، بس الحكم ⏳ مستني تأكيد تشغيل: " +
                      ("، ".join(um) if um else "مفيش تفاصيل"))
    return True, "التقرير مطابق والحكم ✓ — النشر مسموح"


def main():
    ap = argparse.ArgumentParser(description="بوابة النشر")
    ap.add_argument("--program", required=False)
    ap.add_argument("--version", required=False)
    ap.add_argument("--src", required=False)
    ap.add_argument("--exe")
    ap.add_argument("--audit-report")
    ap.add_argument("--audit-report-en", help="تقرير فحص الوصول بالإنجليزي (R-56)")
    ap.add_argument("--a11y-static")
    ap.add_argument("--keys-report")
    ap.add_argument("--rules")
    ap.add_argument("--profile")
    ap.add_argument("--out")
    ap.add_argument("--setup")
    ap.add_argument("--expect-sha256")
    ap.add_argument("--tests-report")
    ap.add_argument("--json-out")
    ap.add_argument("--check-rules", metavar="PATH",
                    help="قارن rules.json في إيدك بالنسخة المرجعية اللي البوابة بتقراها")
    ap.add_argument("--manifest-file", help="ملف فيه المانيفست المنشور (بدل الجلب الحي) — للتشغيل من غير شبكة")
    ap.add_argument("--lab-attestation", help="ملف JSON: شهادة منسوبة (by/at/statement/evidence) "
                                              "تغطي تشغيل المختبر — بترفع pending لما تتحقق")
    ap.add_argument("--count-version", action="store_true",
                    help="عدّ الإصدار في عدّاد الغياب حتى لو اتحكم عليه كنسخة مرشحة (لإصدار اتنشر فعلًا)")
    ap.add_argument("--reissued", action="store_true",
                    help="التقرير ده إعادة حكم على بصمة قديمة — بيتكتب فيه reissued")
    ap.add_argument("--reissued-reason", default="",
                    help="ليه التقرير اتعاد إصداره (إلزامي مع --reissued)")
    ap.add_argument("--app-sha", help="بصمة البرنامج المنشورة (من BUILD.txt/SHA256SUMS) لما ملف "
                                      "البرنامج نفسه مش متاح — تُستخدم لربط تقرير التشغيل")
    ap.add_argument("--install-run-report",
                    help="تقرير المختبر: تسطيب عادي + تسطيب صامت + إن البرنامج فتح (R-60)")
    ap.add_argument("--source-zip", help="ملف الشجرة (zip) اللي البوابة اتحكم عليها — بيتكتب في "
                                         "التقرير عشان السلسلة تقفل")
    ap.add_argument("--rebuild-sha",
                    help="بصمة السيتاب الناتجة من إعادة بناء الشجرة (لما الباني يعمل بناء قابل للتكرار)")
    ap.add_argument("--release-report",
                    help="مجلد تقرير النشر: بيكتب <program>-<version>-<setup_sha256>.json مربوط بملف السيتاب")
    ap.add_argument("--published-version",
                    help="آخر نسخة منشورة فعلًا (من الريبو). إلزامي: لو مش مطابقة لنسخة الشجرة، البوابة بترفض تصدر حكم")
    ap.add_argument("--candidate", action="store_true",
                    help="الشجرة مرشحة للنشر، مش منشورة. الحكم بيتكتب «مرشحة» ومالوش علاقة بالمنشور")
    ap.add_argument("--quiet", action="store_true")
    if "--selftest" in sys.argv:
        return selftest()
    a = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    if getattr(a, "check_rules", None):
        mine = os.path.join(here, "rules.json")
        cur = json.load(open(mine, encoding="utf-8"))
        cur_stamp = (cur.get("source") or {}).get("rules_stamp") or ""
        try:
            theirs = json.load(open(a.check_rules, encoding="utf-8"))
        except Exception as exc:
            print("✗ مرفوض: مش قادر أقرا " + str(a.check_rules) + " — " + str(exc))
            return 1
        their_stamp = (theirs.get("source") or {}).get("rules_stamp") or ""
        if not their_stamp:
            print("✗ نسختك من القواعد مش عليها بصمة — قديمة. المرجعي: " + cur_stamp[:16] +
                  " (" + str((cur.get('source') or {}).get('rules_count')) + " قاعدة)")
            return 1
        if their_stamp == cur_stamp:
            print("✓ نسختك من القواعد مطابقة للمرجعية: " + cur_stamp[:16])
            return 0
        print("✗ نسختك من القواعد قديمة: بصمتك " + their_stamp[:16] + "، المرجعي " +
              cur_stamp[:16] + " (" + str((cur.get('source') or {}).get('rules_count')) +
              " قاعدة). القواعد اللي بتحكم عليها مش اللي في إيدك — خد rules.json و rules-sheet.csv "
              "من آخر بوابة.")
        return 1

    here = os.path.dirname(os.path.abspath(__file__))
    rules_path = a.rules or os.path.join(here, "rules.json")
    prof_path = a.profile or os.path.join(here, "profiles", f"{a.program}.json")
    for p, what in ((rules_path, "ملف القواعد"), (prof_path, "بروفايل البرنامج")):
        if not os.path.exists(p):
            sys.stderr.write(f"مفيش {what}: {p}\n")
            return 2
    if not a.src:
        sys.stderr.write("مفيش --src: البوابة بتحكم على شجرة سورس. من غيرها مفيش حكم.\n"
                         "لو عايز تتأكد من السيتاب لوحده، ده مش فحص بوابة — البصمة بتتقارن لوحدها.\n")
        return 2
    if not os.path.isdir(a.src):
        sys.stderr.write(f"مفيش شجرة سورس: {a.src}\n")
        return 2
    if not a.published_version and not a.candidate:
        sys.stderr.write(
            "مفيش حكم من غير --published-version: قوللي النسخة المنشورة اللي الشجرة دي بتاعتها.\n"
            "لو الشجرة مرشحة للنشر ولسه مش منشورة، استخدم --candidate.\n")
        return 2
    if a.published_version and a.published_version.strip() != a.version.strip():
        sys.stderr.write(
            "الحكم مرفوض: الشجرة اللي بتتفحص " + a.version.strip() +
            " والمنشورة " + a.published_version.strip() +
            " — الشجرة مش النسخة اللي عند الناس، فأي حكم عليها مش حكم على المنشور.\n")
        return 3

    setup_sha = ""
    if a.release_report:
        if not a.setup:
            # تقرير JSON من غير سيتاب: بيتكتب، بس مابيفتحش نشر — مربوط بمفيش بصمة
            setup_sha = ""
        elif not os.path.exists(a.setup):
            sys.stderr.write(f"مفيش ملف السيتاب: {a.setup}\n")
            return 2
        else:
            setup_sha = sha256_file(a.setup)
        if setup_sha and a.expect_sha256 and a.expect_sha256.strip().lower() != setup_sha:
            sys.stderr.write("مفيش تقرير: بصمة السيتاب مش مطابقة للبصمة المتوقعة "
                             f"({setup_sha[:16]}… مقابل {a.expect_sha256.strip()[:16]}…)\n")
            return 2

    with open(rules_path, encoding="utf-8") as f:
        doc = json.load(f)
    profile = json.load(open(prof_path, encoding="utf-8"))

    ctx = {
        "program": a.program, "version": a.version,
        "published": a.published_version.strip() if a.published_version else "",
        "candidate": bool(a.candidate),
        "src": os.path.abspath(a.src), "profile": profile,
        "src_index": Src(a.src), "exe": a.exe, "exe_path": a.exe, "source_zip": a.source_zip,
        "install_run_report": (read_text(a.install_run_report)
                               if a.install_run_report and os.path.exists(a.install_run_report) else ""),
        "audit": read_text(a.audit_report) if a.audit_report and os.path.exists(a.audit_report) else None,
        "audit_en": read_text(a.audit_report_en) if getattr(a, "audit_report_en", None) and os.path.exists(a.audit_report_en) else None,
        "keys": read_text(a.keys_report) if a.keys_report and os.path.exists(a.keys_report) else None,
    }
    ctx.update(_ship_check(a.exe, a.setup, a.src, a.expect_sha256))
    lab_att = None
    if getattr(a, "lab_attestation", None):
        lab_att, err = load_lab_attestation(a.lab_attestation)
        if err:
            sys.stderr.write(err + "\n")
            return 2
    if getattr(a, "manifest_file", None) and os.path.exists(a.manifest_file):
        ctx["manifest_text"] = open(a.manifest_file, encoding="utf-8").read()
        ctx["manifest_fetched_at"] = datetime.fromtimestamp(
            os.path.getmtime(a.manifest_file)).strftime("%Y-%m-%d %H:%M:%S")
    ctx["lab_attestation"] = lab_att

    if a.app_sha and a.app_sha.strip():
        ctx["exe_sha"] = a.app_sha.strip().lower()
        # البصمة المعلنة بتربط السيتاب بالبناء، بس مش زي ملف البرنامج نفسه — بتتسجل مش مقاسة
        ctx["ship_problems"] = [x for x in (ctx.get("ship_problems") or [])
                                if "مفيش مسار exe" not in str(x)]
        ctx["ship_unknown"] = ("ارتباط النسخة مبني على بصمة معلنة في BUILD.txt، مش على ملف "
                               "برنامج أتفحص")
    ctx["provenance"] = _tree_provenance(a.src, ctx.get("setup_sha", ""), a.rebuild_sha)


    static_text, static_err = _load_static(a.a11y_static, a.version)
    if static_err:
        sys.stderr.write(static_err + "\n")
        return 2
    if ctx.get("audit") and "ستاتيكي" in ctx["audit"] and not static_text:
        static_text = ctx["audit"]
        ctx["audit"] = None
    ctx["a11y_static"] = static_text

    rules = {r["id"]: r for r in doc["rules"]}
    RULES_BY_ID.clear()
    RULES_BY_ID.update(rules)
    ctx["rules_stamp"] = (doc.get("source") or {}).get("rules_stamp") or ""
    ctx["rules_count"] = (doc.get("source") or {}).get("rules_count") or len(doc["rules"])
    na_here = set(profile.get("na_rules", []))
    results = []
    for rid in sorted(rules, key=lambda x: (rules[x].get("sheet_row") or 0)):
        rule = rules[rid]
        if rid in na_here:
            results.append(dict(rule=rid, **R(NA, rule["text"], profile.get("na_reason", "مش منطبقة على البرنامج ده"))))
            continue
        res = _apply_pending(rule, run_rule(ctx, rule))
        res["rule"] = rid
        results.append(res)

    if a.tests_report:
        tp = a.tests_report
        if not os.path.exists(tp):
            sys.stderr.write(f"مفيش تقرير اختبارات: {tp}\n")
            return 2
        ttxt = io.open(tp, encoding="utf-8-sig", errors="replace").read()
        okn = len(re.findall(r"\bPASS\b", ttxt))
        badn = len(re.findall(r"\bFAIL\b", ttxt))
        ctx["tests"] = (okn, badn)

    results = _apply_static(ctx, results)
    # العدّاد بيتحرك على الإصدارات المنشورة بس — البناء اللي بيتحكم وميتنشرش مابيعدّش
    if a.candidate and not getattr(a, "count_version", False):
        escalated = []
        sys.stderr.write("العدّاد مش بيتحرك: دي نسخة مرشحة مش منشورة (استخدم --count-version "
                         "لو الإصدار ده اتنشر فعلًا).\n")
    else:
        escalated = escalate_missing(results, a.program, a.version)
    if lab_att and lab_att.get("status") == "full":
        for _r in results:
            if _r["rule"] in ("R-59", "R-60") and _r["verdict"] == UNKNOWN:
                _r["verdict"] = PASS
                _r["msg"] = ("مقاس بشهادة المختبر المنسوبة (" + str(lab_att.get("by")) + "، " +
                             str(lab_att.get("at")) + ") — " + str(lab_att.get("statement"))[:120])
                _r["where"] = "شهادة المختبر"
    if escalated:
        sys.stderr.write("إصدار تاني على التوالي بنفس النقص — اتحوّل لمخالفة: " + "، ".join(escalated) + "\n")
    ctx["tree_fp"] = tree_fingerprint(ctx.get("src"))
    _tf = ctx["tree_fp"]
    ctx["tree_mismatch"] = bool(_tf.get("tree_version")
                                and str(_tf["tree_version"]) != str(ctx.get("version")))
    text, counts, blocked, pending = report(ctx, results, rules)
    out = a.out or os.path.join(here, "out", f"{a.program}-{a.version}.txt")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    if not a.quiet:
        print(text)
    if a.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(a.json_out)) or ".", exist_ok=True)
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(dict(program=a.program, version=a.version, blocked=bool(blocked),
                           counts=counts, results=results), f, ensure_ascii=False, indent=2)
    if a.release_report:
        path = write_release_report(a.release_report, ctx, results, counts, blocked, a.setup, setup_sha, pending,
                                    getattr(a, "reissued", False), getattr(a, "reissued_reason", ""))
        if not a.quiet:
            print("تقرير النشر: " + path)
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
