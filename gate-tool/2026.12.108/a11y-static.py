#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""فحص وصول ستاتيكي من السورس — مش تشغيل حقيقي.

Python 3 قياسي بس، مفيش أي مكتبة خارجية.

    python3 a11y-static.py --src <شجرة> [--out a11y-static.txt] [--name اسم]

بيطلع تقرير فيه: متحقق ستاتيكيًا / مش متأكد / مخالفة، وكل دليل مكتوب ملف:سطر.
الكلمة «سليم» مش بتتكتب في التقرير ده خالص: الستاتيكي بيثبت الربط والنية بس.
"""

import argparse
import json
import os
import re
import sys

# ------------------------------------------------------------------ قراءة

SKIP_DIRS = {".git", "bin", "obj", "node_modules", "packages", "vendor", "__pycache__", ".vs",
             "tools", "scripts", "tests", "test", "samples", "docs", "build"}
SRC_EXT = {".cs", ".go", ".py", ".nsi", ".nsh", ".xaml", ".resx"}


def read_text(path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return ""
    for enc in ("utf-8-sig", "utf-8", "cp1256", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def walk(root):
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in SRC_EXT:
                continue
            if re.search(r"(^|_)test", fn, re.I) and ext in (".cs", ".go", ".py"):
                continue
            p = os.path.join(dirpath, fn)
            files[p] = read_text(p)
    return files


def rel(root, p):
    return os.path.relpath(p, root).replace("\\", "/")


class Src:
    def __init__(self, root):
        self.root = root
        self.files = walk(root)

    def by_ext(self, *exts):
        for p, t in self.files.items():
            if os.path.splitext(p)[1].lower() in exts:
                yield p, t

    def grep(self, pattern, files=None, flags=0):
        rx = re.compile(pattern, flags)
        out = []
        for p, t in (files if files is not None else self.files.items()):
            for i, line in enumerate(t.splitlines(), 1):
                if rx.search(line):
                    out.append((p, i, line.strip()))
        return out


# ------------------------------------------------------------------ الأدلة

class Evidence:
    def __init__(self):
        self.items = []

    def add(self, rule, verdict, msg, where=""):
        self.items.append({"rule": rule, "verdict": verdict, "msg": msg, "where": where})

    def count(self, verdict):
        return sum(1 for x in self.items if x["verdict"] == verdict)


STATIC_OK = "متحقق ستاتيكيًا"
UNSURE = "مش متأكد"
VIOLATION = "مخالفة"


# ------------------------------------------------------------------ كشف النوع

def detect_kind(src):
    n_cs = sum(1 for _ in src.by_ext(".cs"))
    n_go = sum(1 for _ in src.by_ext(".go"))
    n_py = sum(1 for _ in src.by_ext(".py"))
    n_nsi = sum(1 for _ in src.by_ext(".nsi", ".nsh"))
    counts = {"C#/WinForms": n_cs, "Go": n_go, "Python": n_py, "NSIS": n_nsi}
    present = [k for k, v in counts.items() if v]
    if not present:
        return [], counts
    primary = max(present, key=lambda k: counts[k])
    extras = [k for k in present if k != primary]
    return [primary] + extras, counts


# ------------------------------------------------------------------ R-17: أسماء العناصر

CS_CTOR = r"new\s+(Button|Label|CheckBox|RadioButton|TextBox|ComboBox|ListBox|ListView|TreeView|ToolStripMenuItem|ToolStripButton|MenuItem|GroupBox|LinkLabel|NumericUpDown|ProgressBar)\b"
GO_CTOR = r"\b(?:menuItem|menuPopup|a\.label|a\.check|a\.button|a\.field|CreateWindowExW?)\s*\("
PY_CTOR = r"\b(?:tk\.|ttk\.)?(Button|Label|Entry|Checkbutton|Radiobutton|Listbox|Text|Menu)\s*\("
NAME_SRC = r"(?:\bText\s*=|\bAccessibleName|\bAccessibleDescription|\bCaption\s*=|SetWindowText|setText\(|a\.T\(|a\.F\(|\"[\u0600-\u06FF])"


def _strip_casts(t):
    """يشيل التحويلات والأقواس حوالين الاسم: ((Control)val3).AccessibleName → val3.AccessibleName"""
    t = re.sub(r"\(\s*\(\s*\w+\s*\)\s*(?:\(\s*\w+\s*\)\s*)*(?:\w+\.)?(\w+)\s*\)", r"\1", t)
    t = re.sub(r"\(\s*(\w+(?:\.\w+)?)\s+as\s+[\w.<>]+\s*\)", r"\1", t)
    t = re.sub(r"\(\s*\w+\s*\)\s*(?=[A-Za-z_]\w*\s*\.)", "", t)
    return t


def check_names(src, ev, kind):
    found = 0
    factories = 0
    unnamed = []
    unsure_names = []
    excluded = []
    for p, text in src.files.items():
        ext = os.path.splitext(p)[1].lower()
        if re.search(r"(^|/)(setup|installer|uninst)", p.replace("\\", "/"), re.I):
            continue      # واجهة المثبت سطح تاني، ليه قواعده (R-02/R-03/R-25)
        if ext == ".cs":
            rx = re.compile(CS_CTOR)
        elif ext == ".go":
            rx = re.compile(GO_CTOR)
        elif ext == ".py":
            rx = re.compile(PY_CTOR)
        else:
            continue
        text = _strip_casts(text)
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if not rx.search(line):
                continue
            if re.search(r"new\s+\w+\s*\[", line):
                continue      # new Label[3] مصفوفة مش عنصر
            if line.strip().startswith("//") or line.strip().startswith("#"):
                continue
            if re.match(r"\s*func\b", line) or re.search(r"\b(?:uintptr|string|int|bool|float64)\b", line):
                continue      # تعريف دالة مش نداء
            if re.match(r"\s*return\s+new\s+", line):
                factories += 1
                continue
            # عنصر بيتعمل جوه دالة وبترجّعه للنداء اللي بعدها = مصنع
            out_param = -1
            for k in range(i, max(-1, i - 40), -1):
                sig = lines[k]
                if re.search(r"\bout\s+(?:Button|Label|TextBox|CheckBox|Control|Panel|ToolStripMenuItem)\b", sig) \
                   and re.search(r"\w+\s*\(", sig):
                    out_param = k
                    break
            if out_param >= 0:
                factories += 1
                continue
            mv0 = re.search(r"(\w+)\s*=\s*new\s+\w+", line)
            if mv0 and re.search(rf"\breturn\s+{re.escape(mv0.group(1))}\s*;",
                                 "\n".join(lines[i:min(len(lines), i + 40)])):
                factories += 1
                continue
            # نطاق الاسم = الجملة نفسها (لحد الفاصلة المنقوطة)، مش أسطر حوالينها
            stmt = [line]
            j = i
            while not stmt[-1].rstrip().endswith(";") and j + 1 < len(lines) and len(stmt) < 10:
                j += 1
                stmt.append(lines[j])
            window = "\n".join(stmt)
            found += 1
            var_name = ""
            mv = re.search(r"(\w+)\s*=\s*new\s+\w+", line)
            if mv:
                var_name = mv.group(1)
            snippet = line.strip()[:80]
            if re.search(NAME_SRC, window):
                continue
            if re.search(r"(?:menuItem|a\.label|a\.check|a\.button|a\.field|Button|Label|Checkbutton)\([^)]*,", line):
                continue
            mc = re.search(r"new\s+(\w+)\s*\(\s*([^)\s][^)]*)\)", line)
            if mc:
                ctor_type, ctor_arg = mc.group(1), mc.group(2).strip()
                if ctor_arg.startswith('"') or ctor_type in ("ToolStripMenuItem", "MenuItem"):
                    continue
                if not (var_name and re.search(
                        rf"\b{re.escape(var_name)}\s*\.\s*(?:Text|AccessibleName)\s*=", text)):
                    unsure_names.append((p, i + 1, f"وسيط مش واضح: {snippet}"))
                    continue
            m = re.search(r"(\w+)\s*=\s*new\s+\w+", line)
            if m:
                var = re.escape(m.group(1))
                if re.search(rf"\b{var}\s*\.\s*(?:Text|AccessibleName|AccessibleDescription)\s*=", text) or \
                   re.search(rf"(?:SetBtn|SetLabel|NameIt|SetName|A11y)\w*\s*\(\s*{var}\b", text):
                    continue
                alias = re.search(rf"\b(\w+)\s*=\s*{var}\s*;", text)
                if alias and re.search(rf"\b{re.escape(alias.group(1))}\s*\.\s*(?:Text|AccessibleName|AccessibleDescription)\s*=", text):
                    continue
                arr = re.search(rf"(\w+)\s*\[[^\]]*\]\s*=\s*{var}\s*;", text)
                if arr and re.search(rf"\b{re.escape(arr.group(1))}\s*\[[^\]]*\]\s*\.\s*(?:Text|AccessibleName)\s*=", text):
                    continue
            if re.search(r"Visible\s*=\s*false", line) and not (
                    var_name and re.search(rf"\b{re.escape(var_name)}\s*\.\s*Visible\s*=\s*true", text)):
                excluded.append((p, i + 1, var_name or snippet, "مخفي دايمًا (Visible=false)"))
                continue
            if re.search(r"(?:audit|selftest|self-test|bench|probe)", os.path.basename(p), re.I):
                excluded.append((p, i + 1, var_name or snippet, "أداة داخلية مش في شجرة الواجهة"))
                continue
            label = (var_name + " — " if var_name else "") + snippet
            if var_name and len(var_name) >= 3:
                named_anywhere = False
                for _p2, text2 in src.files.items():
                    text2 = _strip_casts(text2)
                    v = re.escape(var_name)
                    if re.search(rf"\b{v}\s*\.\s*(?:Text|AccessibleName|AccessibleDescription)\s*=", text2):
                        named_anywhere = True
                        break
                    al = re.search(rf"\b(\w+)\s*=\s*{v}\s*;", text2)
                    if al and re.search(rf"\b{re.escape(al.group(1))}\s*\.\s*(?:Text|AccessibleName)\s*=", text2):
                        named_anywhere = True
                        break
                    ar2 = re.search(rf"(\w+)\s*\[[^\]]*\]\s*=\s*{v}\s*;", text2)
                    if ar2 and re.search(rf"\b{re.escape(ar2.group(1))}\s*\[[^\]]*\]\s*\.\s*(?:Text|AccessibleName)\s*=", text2):
                        named_anywhere = True
                        break
                if named_anywhere:
                    continue
                unnamed.append((p, i + 1, label))
            elif re.search(r"new\s+\w+\s*\(\s*\)\s*;?\s*$", line):
                unnamed.append((p, i + 1, label))
            else:
                unsure_names.append((p, i + 1, label))
    if found == 0:
        ev.add("R-17", UNSURE, "مفيش عناصر واجهة اتعرّفت في السورس — مش قادر أفحص الأسماء", "")
        return
    if unnamed:
        p, ln, txt = unnamed[0]
        ev.add("R-17", VIOLATION,
               f"{len(unnamed)} عنصر من {found} من غير اسم في أي مكان في الشجرة، أولها «{txt}» — قارئ الشاشة بينطق «زر» وبس",
               f"{rel(src.root, p)}:{ln}")
        for p2, ln2, txt2 in unnamed[1:6]:
            ev.add("R-17", VIOLATION, f"عنصر من غير اسم: «{txt2}»", f"{rel(src.root, p2)}:{ln2}")
    if unsure_names:
        p, ln, txt = unsure_names[0]
        ev.add("R-17", UNSURE,
               f"{len(unsure_names)} عنصر مش متأكد من اسمه (مفيش دليل قاطع)، أولها «{txt}»",
               f"{rel(src.root, p)}:{ln}")
    if excluded:
        p, ln, txt, why = excluded[0]
        ev.add("R-17", "مستبعد",
               f"{len(excluded)} عنصر مستبعد من فحص الأسماء ({why}) — أولها «{txt}»",
               f"{rel(src.root, p)}:{ln}")
    if not unnamed:
        p, ln = "", ""
        extra = f"، و{factories} عنصر بيتعمل في مصنع والاسم بيتحدد عند النداء" if factories else ""
        ev.add("R-17", STATIC_OK, f"كل العناصر اللي اتعرّفت ليها مصدر اسم ({found} عنصر){extra}", "")


def check_announce(src, ev):
    hits = src.grep(r"(?:Announce|NotifyWinEvent|AccessibilityNotifyClients|LiveLabel|LiveRegion|statusLine|Speak\(|\.Say\()")
    if hits:
        p, ln, _ = hits[0]
        ev.add("R-17", STATIC_OK, f"في دالة إعلان بتتنادى عند التغيير ({len(hits)} موضع)", f"{rel(src.root, p)}:{ln}")
    else:
        ev.add("R-17", UNSURE, "مفيش دالة إعلان (Announce/NotifyWinEvent/UIA) — مش قادر أتأكد إن الحالة بتتقال", "")


# ------------------------------------------------------------------ R-11 / R-14

THEME_TOGGLE = r"(?:Dark\s*=\s*!|Theme\.Toggle|toggleDark\(|ToggleTheme|DarkMode\s*=\s*!)"
LANG_TOGGLE = r"(?:switchLang\(|SwitchLanguage\(|SetLanguage\(|ApplyLang\(|ChangeLanguage|ToggleLanguage|Lang\s*=\s*1\s*-\s*)"
IN_PLACE_FORBIDDEN = r"(?:Application\.Restart|Environment\.Exit|this\.Close\(\)|a\.hwnd.*wmClose|Form\.Close)"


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
                letters[m.group(1).upper()] = f"{rel(src.root, path)}:{ln}"
    return letters


def _toggle_shortcuts(src, profile):
    """الاختصارات المعلنة جنب اسم عنصر التبديل. الحرف حر: المطلوب إنه معلن ومش متعارض مع قائمة."""
    words = []
    for c in (profile.get("labels") or []):
        if c.get("toggle"):
            words.extend(c.get("pair") or [])
    code_shape = re.compile(r"(?:Item\s*\(|ToolStripMenuItem|AccessibleName\s*=|\bText\s*=|KeyHint\s*\(|SetToggle\()")
    ident = re.compile(r"(?i)\b(?!SetToggle\b)\w*(?:toggle|theme|dark|light|large|smaller|zoom|font)\w*\b")
    found = {}
    for path, ln, line in src.grep(r"(?:Alt\+[A-Za-z]|KeyHint\s*\(|ShortcutKeys\s*=|SetToggle\()"):
        if len(line) > 400:
            continue
        if not code_shape.search(line) and not re.search(r'"[^"]*\(Alt\+[A-Za-z]\)', line):
            continue
        tied = any(w in line for w in words) or bool(ident.search(line))
        if not tied:
            continue
        letters = [m.group(1).upper() for m in re.finditer(r"Alt\+([A-Za-z])", line)]
        letters += [m.group(1).upper() for m in re.finditer(r'KeyHint\(\s*"([A-Za-z])"', line)]
        for ch in letters:
            found.setdefault(ch, f"{rel(src.root, path)}:{ln}")
    return found


def check_toggle(src, ev, rule, toggle_rx, what, profile=None, profile_key=None):
    """R-11: التبديل ليه اختصار معلن جنب اسمه، ومش واخد حرف قائمة رئيسية. الحرف نفسه حر."""
    profile = profile or {}
    handler = src.grep(toggle_rx)
    if not handler:
        ev.add(rule, UNSURE, f"مفيش دالة {what} في السورس — مش قادر أتأكد من المفتاح", "")
        return

    if profile_key:
        # البروفايل حدد مفتاح التبديل: نستخدمه هو
        decl = src.grep(rf"(?:Alt\+{profile_key}\b|'{profile_key}'|Keys\.{profile_key}\b"
                        rf"|KeyHint\(\s*\"{profile_key}\"\s*\))")
        if not decl:
            ev.add(rule, UNSURE, f"البروفايل بيقول إن مفتاح {what} هو Alt+{profile_key}، ومش لاقيه معلن في السورس",
                   "")
            return
        p, ln, _ = decl[0]
        ev.add(rule, STATIC_OK, f"Alt+{profile_key} (من البروفايل) معلن ومتوصل بدالة {what}",
               f"{rel(src.root, p)}:{ln}")
        return

    found = _toggle_shortcuts(src, profile)
    if not found:
        p, ln, _ = handler[0]
        ev.add(rule, UNSURE,
               "مفيش اختصار معلن جنب اسم عنصر التبديل — دوّرت على (Alt+X) وKeyHint وSetToggle جنب الاسم. "
               f"الحرف مش شرط، بس لازم يبقى معلن",
               f"{rel(src.root, p)}:{ln}")
        return
    top = _top_menu_letters(src)
    clashes = {ch: loc for ch, loc in found.items() if ch in top}
    if clashes:
        ch = sorted(clashes)[0]
        ev.add(rule, VIOLATION,
               f"اختصار التبديل Alt+{ch} متعارض مع حرف قائمة رئيسية ({top[ch]}) — القايمة بتختفي من تحت إيده",
               clashes[ch])
        return
    bits = "، ".join(f"Alt+{ch}" for ch in sorted(found))
    p, ln, _ = handler[0]
    ev.add(rule, STATIC_OK,
           f"عنصر التبديل ليه اختصار معلن جنب اسمه ({bits})، ومفيش حرف منهم متعارض مع قائمة رئيسية، "
           f"ومتوصل بدالة {what}",
           f"{rel(src.root, p)}:{ln}")


def check_lang_in_place(src, ev, rule):
    handler = src.grep(LANG_TOGGLE)
    if not handler:
        ev.add(rule, UNSURE, "مفيش دالة تبديل لغة في السورس", "")
        return
    p, ln, _ = handler[0]
    text = src.files[p]
    lines = text.splitlines()
    window = "\n".join(lines[max(0, ln - 5):min(len(lines), ln + 40)])
    bad = re.search(IN_PLACE_FORBIDDEN, window)
    if bad:
        ev.add(rule, VIOLATION, f"تبديل اللغة بيعمل إغلاق/إعادة تشغيل ({bad.group(0)}) بدل التبديل في مكانه",
               f"{rel(src.root, p)}:{ln}")
    else:
        ev.add(rule, STATIC_OK, "تبديل اللغة بيحصل في نفس النافذة (مفيش Close/Restart في المسار)",
               f"{rel(src.root, p)}:{ln}")


# ------------------------------------------------------------------ R-15 / R-50

DECL_SHORTCUT = [
    r"ShortcutKeys\s*=\s*Keys\.([A-Za-z0-9\s|.]+)",
    r"\\t(Alt\+[A-Z]|Ctrl\+[A-Z]|Ctrl\+Shift\+[A-Z]|F\d{1,2})\b",
    r"\((Alt\+[A-Z]|Ctrl\+[A-Z]|F\d{1,2})\)",
]
HANDLER = [
    (r"case\s+Keys\.([A-Z])\b", "cs"),
    (r"case\s+'([A-Z])':", "go"),
    (r"RegisterAlt\(\s*'([A-Z])'", "cs"),
    (r"==\s*Keys\.([A-Z])\b", "cs"),
]


def norm_key(raw):
    raw = raw.strip()
    parts = [x.strip() for x in re.split(r"\|", raw) if x.strip()]
    letters = [p.replace("Keys.", "") for p in parts]
    letters = [l for l in letters if l not in ("Alt", "Control", "Shift", "None")]
    if not letters:
        return ""
    last = letters[-1]
    if len(last) == 1:
        return "Alt+" + last if "Alt" in parts else last
    return last


def check_shortcuts(src, ev):
    declared = {}
    for pat in DECL_SHORTCUT:
        for p, ln, line in src.grep(pat):
            for m in re.finditer(pat, line):
                key = norm_key(m.group(1))
                if key:
                    declared.setdefault(key, []).append((p, ln))
    handlers = {}
    for pat, kind in HANDLER:
        for p, ln, line in src.grep(pat):
            for m in re.finditer(pat, line):
                k = m.group(1)
                if kind == "go" or "Alt" in pat or "RegisterAlt" in pat:
                    key = "Alt+" + k
                else:
                    key = k
                handlers.setdefault(key, []).append((p, ln))

    if not declared and not handlers:
        ev.add("R-15", UNSURE, "مفيش اختصارات معلنة ولا معالجة في السورس", "")
        ev.add("R-50", UNSURE, "مفيش اختصارات معلنة ولا معالجة في السورس", "")
        return

    both, only_decl, only_handler = [], [], []
    for key, sites in sorted(declared.items()):
        if key in handlers:
            both.append(key)
        else:
            only_decl.append(key)
    for key in sorted(handlers):
        if key not in declared:
            only_handler.append(key)

    # تنفيذ مزدوج: معالج بيباصي للـbase ومعاه إعلان
    fallthrough = []
    for key in both:
        for p, ln in handlers[key]:
            text = src.files[p]
            lines = text.splitlines()
            window = "\n".join(lines[max(0, ln - 40):min(len(lines), ln + 40)])
            if re.search(r"return\s+base\.ProcessCmdKey|base\.ProcessCmdKey\(", window) and \
               not re.search(r"return\s+true", window):
                fallthrough.append((key, p, ln))
                break

    for rule in ("R-15", "R-50"):
        if fallthrough:
            key, p, ln = fallthrough[0]
            ev.add(rule, VIOLATION,
                   f"{len(fallthrough)} مفتاح ليه معالج بيباصي للـbase ومعاه إعلان (خطر تنفيذ مزدوج)، أولها {key}",
                   f"{rel(src.root, p)}:{ln}")
        elif both:
            ev.add(rule, STATIC_OK,
                   f"{len(both)} مفتاح معلن ومعالج — المعالج بياخد المفتاح (مسار واحد)، و{len(only_decl)} معلن بس",
                   f"{rel(src.root, declared[both[0]][0][0])}:{declared[both[0]][0][1]}")
        elif only_decl:
            p, ln = declared[only_decl[0]][0]
            ev.add(rule, STATIC_OK,
                   f"{len(only_decl)} مفتاح معلن بـShortcutKeys من غير معالج مخصص (الفريمورك بيوزّعه)",
                   f"{rel(src.root, p)}:{ln}")
        else:
            p, ln = handlers[only_handler[0]][0]
            ev.add(rule, UNSURE,
                   f"{len(only_handler)} مفتاح ليه معالج ومش معلن على أي عنصر (اختصار مخفي)",
                   f"{rel(src.root, p)}:{ln}")


# ------------------------------------------------------------------ التقرير

NOT_MEASURABLE = [
    ("R-09", "الوضع الغامق بيغطي كل الشاشات", "ألوان على الشاشة"),
    ("R-10", "الغامق بيغطي القوايم والفواصل", "ألوان على الشاشة"),
    ("R-12", "خط كبير عريض واضح", "وضوح بصري"),
    ("R-16", "الاختصارات بأي لغة كيبورد", "سلوك لوحة المفاتيح وقت التشغيل"),
    ("R-52", "العربي بيتترسم صح (RTL)", "رسم الشاشة"),
    ("R-02", "ملف تثبيت واحد", "واجهة المثبت"),
    ("R-03", "التثبيت يخلص بنظافة", "واجهة المثبت"),
    ("R-25", "إزالة التثبيت", "تثبيت حقيقي"),
    ("R-24", "أيقونة مميزة", "شكل"),
    ("R-47", "SmartScreen", "شهادة/توقيع"),
]


def detect_langs(src):
    """اللغات اللي في نصوص الواجهة: ar لو فيه عربي، en لو فيه إنجليزي."""
    ar = en = False
    for _p, text in src.files.items():
        if not ar and re.search(r"[\u0600-\u06FF]", text):
            ar = True
        if not en and re.search(r"\"[A-Za-z][A-Za-z ,.'\-]{4,}\"", text):
            en = True
        if ar and en:
            break
    langs = ",".join(x for x, ok in (("ar", ar), ("en", en)) if ok)
    return langs or "مش عارف"


def report(src, kinds, counts, ev, name, version, langs):
    ok = ev.count(STATIC_OK)
    unsure = ev.count(UNSURE)
    bad = ev.count(VIOLATION)
    L = []
    L.append(f"فحص وصول ستاتيكي من السورس — مش تشغيل حقيقي — {name} {version}".strip())
    L.append("=" * 64)
    L.append("التقرير ده اتولد من قراءة الكود، مش من تشغيل البرنامج. أي حكم فيه")
    L.append("بيثبت الربط والنية في السورس، ومش بيثبت إن قارئ الشاشة بينطق أو إن")
    L.append("الضغطة بتوصل. ممنوع يتقال «اتظبط» على أساسه.")
    L.append("")
    L.append(f"النوع: {'، '.join(kinds)}")
    L.append(f"اللغة المفحوصة: {langs}")
    L.append(f"الشجرة: {src.root}")
    L.append(f"ملفات المصدر المقروءة: {len(src.files)}")
    L.append(f"الأدلة: {len(ev.items)}")
    L.append("")
    L.append(f"الحكم الستاتيكي: {ok} متحقق ستاتيكيًا، {unsure} مش متأكد، {bad} مخالفة")
    L.append(f"مش مقيس — محتاج تشغيل أو عين: {len(NOT_MEASURABLE)} قاعدة "
             f"({', '.join(r for r, _, _ in NOT_MEASURABLE)})")
    L.append("")
    groups = [("مخالفة — فيها دليل على مشكلة", VIOLATION),
              ("مش متأكد — مفيش دليل كافي", UNSURE),
              ("متحقق ستاتيكيًا — فيه دليل في السورس", STATIC_OK),
              ("مستبعد — مش بيتعرض للمستخدم (مش مخالفة)", "مستبعد")]
    for title, verdict in groups:
        rows = [x for x in ev.items if x["verdict"] == verdict]
        if not rows:
            continue
        L.append(title)
        L.append("-" * 64)
        for x in rows:
            where = f"  [{x['where']}]" if x["where"] else ""
            L.append(f"- {x['rule']}: {x['msg']}{where}")
        L.append("")
    L.append("مش مقيس — محتاج تشغيل أو عين")
    L.append("-" * 64)
    for rule, what, why in NOT_MEASURABLE:
        L.append(f"- {rule}: {what} — {why}")
    L.append("")
    return "\n".join(L), bad, unsure


def selftest():
    """فحص ذاتي لحالات الأسماء: متغير تاني، مصفوفة، بلا اسم خالص، وحالة غامضة."""
    import tempfile
    cases = [
        ("اسمه بيتحدد في متغير تاني",
         'void Build(){\n  Button b = new Button();\n  Control box = b;\n  box.Text = "موافق";\n}\n',
         "named"),
        ("اسمه بيتحدد في مصفوفة",
         'Label[] cols = new Label[3];\nvoid Build(){\n  Label h = new Label();\n  cols[0] = h;\n  cols[0].Text = "الملف";\n}\n',
         "named"),
        ("اسمه بيتحدد بعد تحويل صريح",
         'void Build(){\n  TextBox val3 = new TextBox();\n'
         '  ((Control)val3).AccessibleName = "الحقل";\n}\n',
         "named"),
        ("متغير وسيط بيدخل مصفوفة في لوب",
         '_headCols = new Label[3];\n'
         'for (int i = 0; i < 3; i++){\n'
         '  Label h = new Label();\n'
         '  h.Text = colKeys[i];\n'
         '  h.AccessibleName = colKeys[i];\n'
         '  _headCols[i] = h;\n}\n',
         "named"),
        ("اسمه بيتحدد بعد تحويل as",
         'void Build(){\n  TextBox val3 = new TextBox();\n'
         '  (val3 as Control).AccessibleName = "الحقل";\n}\n',
         "named"),
        ("اسمه بيتحدد على خاصية من this",
         'void Build(){\n  TextBox val3 = new TextBox();\n'
         '  ((Control)this.val3).AccessibleName = "الحقل";\n}\n',
         "named"),
        ("عنصر من غير اسم في أي مكان",
         'void Build(){\n  Button btnOk = new Button();\n}\n',
         "violation"),
        ("حالة غامضة (وسيط من غير نص واضح)",
         'void Build(){\n  Button btnX = new Button(mode);\n}\n',
         "unsure"),
    ]
    bad = 0
    print("فحص ذاتي لفحص الوصول الستاتيكي")
    print("=" * 40)
    for name, body, want in cases:
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "App"), exist_ok=True)
        with open(os.path.join(d, "App", "MainForm.cs"), "w", encoding="utf-8") as f:
            f.write(body)
        src = Src(d)
        ev = Evidence()
        check_names(src, ev, ["C#/WinForms"])
        got = "named"
        if ev.count(VIOLATION):
            got = "violation"
        elif any(x["rule"] == "R-17" and x["verdict"] == UNSURE for x in ev.items):
            got = "unsure"
        ok = got == want
        if not ok:
            bad += 1
        print(("OK  " if ok else "FAIL") + f" {name}: متوقع {want}، طلع {got}")
    # R-11: الحرف حر — المطلوب إنه معلن جنب الاسم ومش متعارض مع قائمة
    toggle_cases = [
        ("اختصار التبديل Alt+M مش Alt+T",
         'var miDark = Item("الوضع الغامق (Alt+M)", null);\nvoid ToggleTheme(){ }\n', "static"),
        ("اختصار التبديل واخد حرف قائمة",
         'var m = new MenuStrip();\nvar tools = Item("الأدوات (&M)", null);\nm.Items.Add(tools);\n'
         'var miDark = Item("الوضع الغامق (Alt+M)", null);\nvoid ToggleTheme(){ }\n', "violation"),
    ]
    for name, body, want in toggle_cases:
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "App"), exist_ok=True)
        with open(os.path.join(d, "App", "MainForm.cs"), "w", encoding="utf-8") as f:
            f.write(body)
        src = Src(d)
        ev = Evidence()
        check_toggle(src, ev, "R-11", THEME_TOGGLE, "تبديل الوضع الغامق", profile={}, profile_key=None)
        got = "violation" if ev.count(VIOLATION) else ("static" if ev.count(STATIC_OK) else "unsure")
        ok = got == want
        if not ok:
            bad += 1
        print(("OK  " if ok else "FAIL") + f" {name}: متوقع {want}، طلع {got}")

    # البروفايل بيحدد المفتاح: الستاتيكي يستخدمه
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "App"), exist_ok=True)
    with open(os.path.join(d, "App", "MainForm.cs"), "w", encoding="utf-8") as f:
        f.write('void Build(){\n  Alt(Keys.M, () => ToggleTheme());\n}\nvoid ToggleTheme(){ }\n')
    src = Src(d)
    ev = Evidence()
    check_toggle(src, ev, "R-11", THEME_TOGGLE, "تبديل الوضع الغامق", profile={}, profile_key="M")
    ok = ev.count(STATIC_OK) == 1
    if not ok:
        bad += 1
    print(("OK  " if ok else "FAIL") + " مفتاح التبديل من البروفايل: بيتحقق")

    print("النتيجة: " + ("سليم" if bad == 0 else f"{bad} فشل"))
    return 0 if bad == 0 else 2


def main():
    ap = argparse.ArgumentParser(description="فحص وصول ستاتيكي من السورس")
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", default="a11y-static.txt")
    ap.add_argument("--name", default="")
    ap.add_argument("--version", default="")
    ap.add_argument("--profile", default="", help="بروفايل البرنامج (اختياري): منه مفتاح التبديل وأسماء الحالتين")
    if "--selftest" in sys.argv:
        return selftest()
    a = ap.parse_args()

    if not os.path.isdir(a.src):
        sys.stderr.write("مفيش شجرة سورس: " + a.src + "\n")
        return 3
    src = Src(a.src)
    profile, profile_key = {}, ""
    prof_path = a.profile
    if not prof_path:
        for cand in (f"profiles/{a.name}.json",):
            if a.name and os.path.exists(cand):
                prof_path = cand
                break
    if prof_path and os.path.exists(prof_path):
        try:
            profile = json.load(open(prof_path, encoding="utf-8"))
        except Exception as exc:
            sys.stderr.write(f"البروفايل مش مقروء: {prof_path} ({exc})\n")
            profile = {}
        profile_key = (profile.get("toggle_key") or "").upper()
        if not profile_key:
            for c in (profile.get("labels") or []):
                if c.get("toggle") and c.get("shortcut"):
                    profile_key = str(c["shortcut"]).upper()
                    break
    kinds, counts = detect_kind(src)
    if not kinds:
        sys.stderr.write("النوع ده مش مدعوم: مفيش .cs ولا .go ولا .py ولا .nsi في الشجرة\n")
        return 3

    ev = Evidence()
    if "C#/WinForms" in kinds or "Go" in kinds or "Python" in kinds:
        check_names(src, ev, kinds)
        check_announce(src, ev)
        check_toggle(src, ev, "R-11", THEME_TOGGLE, "تبديل الوضع الغامق",
                     profile=profile, profile_key=profile_key)
        check_lang_in_place(src, ev, "R-14")
        check_shortcuts(src, ev)
    if kinds == ["NSIS"]:
        ev.add("R-02", UNSURE, "الشجرة مثبت NSIS بس — الفحص الستاتيكي للواجهة محتاج سورس البرنامج", "")

    langs = detect_langs(src)
    text, bad, unsure = report(src, kinds, counts, ev, a.name, a.version, langs)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    print(text)
    return 2 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
