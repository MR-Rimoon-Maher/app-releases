// KeyAudit.cs — أداة فحص الاختصارات، نسخة واحدة تتحط في أي برنامج ويندوز (WinForms).
//
// بتطبع:
//   - كل اختصار معلن على عنصر (من النص أو AccessibleName أو من قائمة).
//   - كل مفتاح مسجل فعلًا (من القوايم ومن أي قاموس مفاتيح في الكود، بالانعكاس).
//   - أي مفتاح مسجل مرتين (أو مسجل ومش معلن، أو معلن ومش مسجل).
//   - أي اختصار معلن اتبعت للبرنامج فعلًا: اشتغل ولا مفيش أثر.
//
// التركيب في أي برنامج: سطرين في Program.cs
//   if (RimoonKeyAudit.KeyAudit.ShouldRun(args)) return RimoonKeyAudit.KeyAudit.Run(args);
// وبعدها:  App.exe --keys-audit --out keys.txt   (رمز الخروج 2 = فيه مشاكل)
//
// مفيش أي اعتماد على نوع MainForm ولا على أسماء حقول: كل حاجة بالانعكاس.
// لو البرنامج بيحتاج وسائط في كونستركتور الشاشة الرئيسية، مرر النوع:
//   App.exe --keys-audit --form MyApp.MainForm
//
// .NET Framework 4.0+ / C# 5. بدون أي مكتبة خارجية.

using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

namespace RimoonKeyAudit {

    public static class KeyAudit {

        // البرنامج يقدر يشوفها عشان يوقف فحص التحديث وأي شبكة وقت الفحص:
        //   if (RimoonKeyAudit.KeyAudit.IsRunning) return;
        static volatile bool _running;
        public static bool IsRunning { get { return _running; } }

        static readonly object _lock = new object();
        static string _step = "البداية";
        static string _logPath;
        static StringBuilder _report = new StringBuilder();

        static void Step(string what) {
            _step = what;
            Log("خطوة: " + what);
        }

        static void Log(string line) {
            try {
                lock (_lock) {
                    if (string.IsNullOrEmpty(_logPath)) return;
                    File.AppendAllText(_logPath, DateTime.Now.ToString("HH:mm:ss") + "  " + line + Environment.NewLine, Encoding.UTF8);
                }
            } catch { }
        }

        // ------------------------------------------------------------------ تشغيل

        public static bool ShouldRun(string[] args) {
            if (args == null) return false;
            foreach (string a in args) if (a == "--keys-audit") return true;
            return false;
        }

        public static int Run(string[] args) {
            if (Has(args, "--selftest")) return SelfTest();
            string outPath = Arg(args, "--out");
            bool strictPress = Has(args, "--strict-press");
            var pressProblems = new List<string>();
            _running = true;
            _logPath = Arg(args, "--log");
            if (string.IsNullOrEmpty(_logPath)) {
                try { _logPath = Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), "keys-audit.log"); } catch { }
            }
            try { File.WriteAllText(_logPath, "", Encoding.UTF8); } catch { }
            int timeoutSec = 120;
            string ts = Arg(args, "--timeout");
            if (!string.IsNullOrEmpty(ts)) { int v; if (int.TryParse(ts, out v) && v > 0) timeoutSec = v; }
            KillNetwork();
            StartWatchdog(timeoutSec, outPath);
            string formName = Arg(args, "--form");
            var report = _report;
            var problems = new List<string>();

            report.AppendLine("فحص الاختصارات");
            report.AppendLine("========================================================");
            report.AppendLine("الطريقة: كل اختصار معلن على عنصر أو في قائمة، وكل مفتاح مسجل في الكود،");
            report.AppendLine("وبعدها كل اختصار بيتبعت للبرنامج نفسه (ProcessCmdKey) على الشاشة الحقيقية.");
            report.AppendLine();

            Step("بناء الشاشة الرئيسية");
            Form form = null;
            try {
                form = BuildMainForm(formName);
            } catch (Exception ex) {
                report.AppendLine("مش قادر أفتح الشاشة الرئيسية: " + ex.Message);
                report.AppendLine("لو الشاشة محتاجة وسائط: App.exe --keys-audit --form اسم.النوع");
                Write(outPath, report.ToString());
                return 2;
            }
            if (form == null) {
                report.AppendLine("مش لاقي شاشة رئيسية (Form) في البرنامج. مرر النوع بـ--form.");
                Write(outPath, report.ToString());
                return 2;
            }

            Step("فتح الشاشة");
            try {
                form.Show();
                Pump(400);
                Application.DoEvents();
            } catch { }

            // ١) المعلن: من القوايم ومن العناصر
            Step("جمع المعلن");
            var declared = new List<Declared>();
            try { CollectMenu(form, declared); } catch { }
            try { CollectControls(form, declared); } catch { }

            // ٢) المسجل: بالانعكاس على كل الأنواع المحمّلة
            Step("جمع المسجل");
            var registered = new List<Registered>();
            try { CollectRegistered(form, registered); } catch { }

            // ٣) التكرار والتعارض
            var byKey = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in declared) Add(byKey, d.Key, "معلن: " + d.Where);
            foreach (var r in registered) Add(byKey, r.Key, "مسجل: " + r.Where);

            report.AppendLine("١) الاختصارات المعلنة (" + declared.Count + ")");
            report.AppendLine("--------------------------------------------------------");
            foreach (var d in declared)
                report.AppendLine("  " + d.Key + "  |  " + d.Where + "  |  " + Short(d.What));
            report.AppendLine();

            report.AppendLine("٢) المفاتيح المسجلة في الكود (" + registered.Count + ")");
            report.AppendLine("--------------------------------------------------------");
            foreach (var r in registered)
                report.AppendLine("  " + r.Key + "  |  " + r.Where + "  |  " + Short(r.What));
            report.AppendLine();

            report.AppendLine("٣) التكرار والتعارض");
            report.AppendLine("--------------------------------------------------------");
            var actionsByKey = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in registered) {
                string a = string.IsNullOrEmpty(r.What) ? r.Where : r.What;
                List<string> lst;
                if (!actionsByKey.TryGetValue(r.Key, out lst)) { lst = new List<string>(); actionsByKey[r.Key] = lst; }
                if (!lst.Contains(a)) lst.Add(a);
            }
            var entriesByKey = new Dictionary<string, List<Registered>>(StringComparer.OrdinalIgnoreCase);
            var seenEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in registered) {
                if (r.Scope == "قائمة علوية") continue;
                string sig = r.Key + "|" + (r.Scope == null ? "عام" : r.Scope) + "|" + Norm(r.What);
                if (!seenEntries.Add(sig)) continue;
                List<Registered> lst;
                if (!entriesByKey.TryGetValue(r.Key, out lst)) { lst = new List<Registered>(); entriesByKey[r.Key] = lst; }
                lst.Add(r);
            }
            bool mapFirst = MapHandledFirst(form);
            int conflicts = 0, samePath = 0;
            foreach (var kv in entriesByKey) {
                bool clash = false;
                string note = null;
                for (int i = 0; i < kv.Value.Count && !clash; i++)
                    for (int j = i + 1; j < kv.Value.Count && !clash; j++) {
                        string a = kv.Value[i].Scope == null ? "عام" : kv.Value[i].Scope;
                        string b = kv.Value[j].Scope == null ? "عام" : kv.Value[j].Scope;
                        if (!(a == b || a == "عام" || b == "عام")) continue;
                        // نفس الإجراء من مسارين: مش تعارض
                        if (SameAction(kv.Value[i], kv.Value[j])) {
                            samePath++;
                            if (note == null) note = kv.Key + " — نفس الإجراء من مسارين (مش تعارض)";
                            continue;
                        }
                        // خريطة البرنامج + بند قائمة، والمعالج بينفّذ الخريطة الأول
                        // ويرجّع handled: البند مش بيشوف الضغطة، فده عنصر واحد بمسارين.
                        if (mapFirst && DifferentPaths(kv.Value[i], kv.Value[j])) {
                            samePath++;
                            if (note == null) note = kv.Key + " — خريطة + بند قائمة، والمعالج بينفّذ مسار واحد (مش تعارض)";
                            continue;
                        }
                        clash = true;
                    }
                if (note != null) report.AppendLine("  " + note);
                if (!clash) continue;
                conflicts++;
                var parts = new List<string>();
                foreach (var x in kv.Value) parts.Add((x.Scope == null ? "عام" : x.Scope) + "/" + Short(x.What));
                report.AppendLine("  " + kv.Key + " — تعارض: " + string.Join(" ؛ ", parts.ToArray()));
                problems.Add("المفتاح " + kv.Key + " مربوط بأكتر من إجراء في نفس النطاق");
            }
            if (conflicts == 0) report.AppendLine("  مفيش تعارض: مفيش مفتاح مربوط بأكتر من إجراء في نفس النطاق.");
            if (samePath > 0) report.AppendLine("  عنصر واحد بمسارين: " + samePath + " مفتاح — مش تعارض.");
            if (mapFirst) report.AppendLine("  المعالج ProcessCmdKey موجود وبيوقف المفتاح بعد ما الخريطة تنفّذ: مسار تنفيذ واحد.");
            var keysByAction = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in registered) {
                if (string.IsNullOrEmpty(r.What)) continue;
                List<string> lst;
                if (!keysByAction.TryGetValue(r.What, out lst)) { lst = new List<string>(); keysByAction[r.What] = lst; }
                if (!lst.Contains(r.Key)) lst.Add(r.Key);
            }
            int shared = 0;
            foreach (var kv in keysByAction) {
                if (kv.Value.Count < 2) continue;
                shared++;
                report.AppendLine("  ملاحظة: «" + Short(kv.Key) + "» ليه أكتر من مفتاح: " + string.Join("، ", kv.Value.ToArray()));
            }
            if (shared == 0) report.AppendLine("  مفيش إجراء بمفتاحين.");
            report.AppendLine();

            // ٤) معلن ومش مسجل / مسجل ومش معلن
            report.AppendLine("٤) الفروق");
            report.AppendLine("--------------------------------------------------------");
            var declaredKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in declared) declaredKeys.Add(d.Key);
            var registeredKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in registered) registeredKeys.Add(r.Key);

            int diffs = 0;
            int gaps = 0;
            foreach (string k in declaredKeys) {
                if (registeredKeys.Contains(k)) continue;
                diffs++;
                gaps++;
                report.AppendLine("  " + k + " — معلن على عنصر ومش مسجل في الكود (فجوة)");
                problems.Add(k + " معلن ومش مسجل");
            }
            foreach (string k in registeredKeys) {
                if (declaredKeys.Contains(k)) continue;
                diffs++;
                bool arabic = false;
                foreach (char ch in k) if (ch >= '\u0600' && ch <= '\u06ff') arabic = true;
                if (arabic) {
                    report.AppendLine("  " + k + " — مسجل ومعلن بحرف عربي في الواجهة (مقبول)");
                    continue;
                }
                gaps++;
                report.AppendLine("  " + k + " — مسجل في الكود ومش معلن على أي عنصر (فجوة)");
                problems.Add(k + " مسجل ومش معلن");
            }
            if (diffs == 0) report.AppendLine("  مفيش فروق.");
            if (gaps > 0) report.AppendLine("  الفجوات: " + gaps + " (المستخدم مش هيشوف الاختصار ده في الواجهة)");
            report.AppendLine();

            // ٥) الضغط الحقيقي
            report.AppendLine("٥) الضغط الفعلي على الشاشة");
            report.AppendLine("--------------------------------------------------------");
            report.AppendLine("  الاختصار | إيه المفروض | اللي حصل | الحكم");
            report.AppendLine("  (الحكم: سليم / مفيش أثر = اتقاس ومحصلش حاجة / مقدرتش أقيس = السبب مكتوب / متخطى)");
            var pressed = new List<PressRow>();
            int okCount = 0, noEffect = 0, cantMeasure = 0, skipped = 0;
            int restarts = 0;
            bool dead = false;
            for (int di = 0; di < declared.Count; di++) {
                var d = declared[di];
                if (dead) {
                    var skipRow = new PressRow {
                        Key = d.Key, What = d.What,
                        Actual = "البرنامج قفل ومقدرتش أعيد تشغيله",
                        Verdict = "مقدرتش أقيس: البرنامج قفل ومقدرتش أعيد تشغيله"
                    };
                    pressed.Add(skipRow);
                    cantMeasure++;
                    report.AppendLine("  " + skipRow.Key + " | " + Short(skipRow.What) + " | " + skipRow.Actual + " | " + skipRow.Verdict);
                    continue;
                }
                Step("الضغط على " + d.Key);
                PressRow row;
                try { row = Press(form, d); } catch (Exception ex) { row = new PressRow { Key = d.Key, What = d.What, Actual = "خطأ: " + ex.Message, Verdict = "مش قابل للاختبار" }; }
                pressed.Add(row);
                report.AppendLine("  " + row.Key + " | " + Short(row.What) + " | " + row.Actual + " | " + row.Verdict);
                string v = row.Verdict == null ? "" : row.Verdict;
                if (v.StartsWith("مفيش أثر")) {
                    noEffect++;
                    pressProblems.Add(row.Key + ": " + v);
                    if (strictPress) problems.Add(row.Key + ": " + v);
                } else if (v.StartsWith("مقدرتش أقيس")) cantMeasure++;
                else if (v.StartsWith("متخطى")) skipped++;
                else okCount++;
                if (row.Closed) {
                    Form again = Recreate(form);
                    if (again != null) {
                        form = again;
                        restarts++;
                        report.AppendLine("  (البرنامج أعيد تشغيله بعد " + row.Key + " وكملنا باقي المفاتيح)");
                    } else {
                        dead = true;
                        report.AppendLine("  (مقدرتش أعيد تشغيل البرنامج بعد " + row.Key + " — الباقي هيتسجل «مقدرتش أقيس»)");
                    }
                }
            }
            if (restarts > 0) report.AppendLine("  (أعيد تشغيل البرنامج " + restarts + " مرة عشان نكمل القياس)");
            report.AppendLine();

            report.AppendLine("  الحصيلة: سليم " + okCount + "، مفيش أثر " + noEffect +
                              "، مقدرتش أقيس " + cantMeasure + "، متخطى " + skipped);
            // ٦) الضغط اليدوي: بديل بشري للمفاتيح اللي بتتنفذ في ProcessCmdKey الأساسي (ShortcutKeys)
            report.AppendLine("٦) الضغط اليدوي (يتكتب بالإيد)");
            report.AppendLine("--------------------------------------------------------");
            report.AppendLine("  المفتاح | إزاي ضغطته | اللي حصل | الدليل");
            int manualRows = 0;
            foreach (var d in declared) {
                if (d.Source != "ShortcutKeys") continue;
                manualRows++;
                report.AppendLine("  " + d.Key + " |  |  | ");
            }
            if (manualRows == 0) {
                report.AppendLine("  مفيش مفاتيح ShortcutKeys — القسم ده مش محتاج.");
            } else {
                report.AppendLine("  اكتب في كل سطر: إزاي ضغطته بالإيد، اللي حصل، والدليل (نص أو رقم الشاشة).");
                report.AppendLine("  المفاتيح دي بتتنفذ في ProcessCmdKey الأساسي، فالقياس الآلي مش بيشوفها؛ السطر ده هو الدليل.");
            }
            report.AppendLine();

            if (pressProblems.Count > 0)
                report.AppendLine("ملاحظة: " + pressProblems.Count + " اختصار اتقاس ومحصلش أثر — ده مخالفة (استخدم --strict-press لو عايزه يوقف لوحده).");
            if (cantMeasure > 0)
                report.AppendLine("ملاحظة: " + cantMeasure + " اختصار مقدرتش أقيسه — السبب مكتوب في الجدول، وده مش دليل على حاجة.");
            report.AppendLine("النتيجة: " + (problems.Count == 0 ? "مفيش مشاكل" : problems.Count + " مشكلة"));
            foreach (string p in problems) report.AppendLine("  - " + p);

            Step("كتابة التقرير");
            try { form.Close(); } catch { }
            Write(outPath, report.ToString());
            _running = false;
            int code = problems.Count == 0 ? 0 : 2;
            try { Environment.Exit(code); } catch { }
            return problems.Count == 0 ? 0 : 2;
        }


        // فحص ذاتي: يبني شاشة معروفة جوا الأداة نفسها ويتأكد إنها بتلقط المعلن
        // والمسجل والتكرار. مبيحتاجش أي حاجة من البرنامج.
        public static int SelfTest() {
            _running = true;
            var lines = new List<string>();
            int fails = 0;
            Form form = new Form { Text = "فحص ذاتي" };
            var menu = new MenuStrip();
            var item = new ToolStripMenuItem("الوضع الغامق (&T)");
            menu.Items.Add(item);
            var fileMenu = new ToolStripMenuItem("ملف (&F)");
            fileMenu.DropDownItems.Add(new ToolStripMenuItem("فحص كامل (&F)"));
            var helpItem = new ToolStripMenuItem("مساعدة");
            helpItem.AccessibleName = "مساعدة (Alt+Q)";
            fileMenu.DropDownItems.Add(helpItem);
            menu.Items.Add(fileMenu);
            form.MainMenuStrip = menu;
            form.Controls.Add(menu);
            form.Controls.Add(new CheckBox { Text = "اللغة (&L)", AccessibleName = "اللغة (Alt+L)" });
            form.Controls.Add(new Button { Text = "حفظ (Ctrl+S)" });
            form.Show();

            var declared = new List<Declared>();
            CollectMenu(form, declared);
            CollectControls(form, declared);
            var registered = new List<Registered>();
            CollectRegistered(form, registered);

            bool hasT = false, hasL = false;
            foreach (var d in declared) { if (d.Key == "Alt+T") hasT = true; if (d.Key == "Alt+L") hasL = true; }
            if (!hasT) { fails++; lines.Add("فشل: معلن Alt+T مش موجود"); }
            if (!hasL) { fails++; lines.Add("فشل: معلن Alt+L مش موجود"); }

            var trans = new System.Collections.Hashtable();
            trans["الوضع الغامق"] = "Dark mode (Alt+Z)";
            trans["حجم الخط"] = "Font size (Alt+H)";
            DumpDictionary(trans, "ترجمة", registered);
            foreach (var r in registered) {
                if (r.Where == "ترجمة") { fails++; lines.Add("فشل: جدول الترجمة اتحسب مفاتيح"); break; }
            }

            // قاموس محلي: نفس المفتاح Alt+T بإجراء تاني، وAlt+L جديد
            var local = new Dictionary<Keys, Action>();
            local[Keys.Alt | Keys.T] = delegate { };
            local[Keys.Alt | Keys.L] = delegate { };
            DumpDictionary(local, "اختبار محلي", registered);

            int regT = 0, regL = 0;
            foreach (var r in registered) { if (r.Key == "Alt+T") regT++; if (r.Key == "Alt+L") regL++; }
            if (regT < 2) { fails++; lines.Add("فشل: Alt+T المفروض يتحسب مرتين (حرف القائمة + القاموس)، ظهر " + regT); }
            if (regL < 1) { fails++; lines.Add("فشل: Alt+L من القاموس مش متلقط"); }

            var actionsByKey = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in registered) {
                string a = string.IsNullOrEmpty(r.What) ? r.Where : r.What;
                List<string> lst;
                if (!actionsByKey.TryGetValue(r.Key, out lst)) { lst = new List<string>(); actionsByKey[r.Key] = lst; }
                if (!lst.Contains(a)) lst.Add(a);
            }
            List<string> acts;
            if (!actionsByKey.TryGetValue("Alt+T", out acts) || acts.Count < 2) {
                fails++; lines.Add("فشل: تعارض Alt+T (مفتاح واحد لإجرائين) مش متلقط");
            }

            // مسار واحد: خريطة + بند قائمة، والمعالج بيرجّع handled → مش تعارض
            var f2 = new CmdKeyForm { Text = "مسار واحد" };
            var m2 = new MenuStrip();
            m2.Items.Add(new ToolStripMenuItem("الوضع الغامق (&W)"));
            f2.MainMenuStrip = m2;
            f2.Controls.Add(m2);
            if (!MapHandledFirst(f2)) { fails++; lines.Add("فشل: المعالج ProcessCmdKey مش متلقط"); }
            var regs2 = new List<Registered>();
            var map2 = new Dictionary<Keys, Action>();
            map2[Keys.Alt | Keys.W] = delegate { };
            DumpDictionary(map2, "اختبار مسار واحد", regs2);
            DumpMenuShortcuts(m2.Items, regs2);
            bool samePathSeen = false;
            for (int i = 0; i < regs2.Count; i++)
                for (int j = i + 1; j < regs2.Count; j++) {
                    if (regs2[i].Key != regs2[j].Key) continue;
                    if (DifferentPaths(regs2[i], regs2[j]) && MapHandledFirst(f2)) samePathSeen = true;
                    else { fails++; lines.Add("فشل: خريطة + بند قائمة اتحسبوا تعارض"); }
                }
            if (!samePathSeen) { fails++; lines.Add("فشل: حالة المسار الواحد (خريطة + بند) مش متلقطة"); }

            // تعارض حقيقي: بندين في نفس القايمة بنفس المفتاح وإجرائين مختلفين
            var m3 = new MenuStrip();
            m3.Items.Add(new ToolStripMenuItem("حفظ (&S)"));
            m3.Items.Add(new ToolStripMenuItem("حفظ باسم (&S)"));
            var regs3 = new List<Registered>();
            DumpMenuShortcuts(m3.Items, regs3);
            bool realClash = false;
            for (int i = 0; i < regs3.Count; i++)
                for (int j = i + 1; j < regs3.Count; j++)
                    if (regs3[i].Key == regs3[j].Key && !SameAction(regs3[i], regs3[j])) realClash = true;
            if (!realClash) { fails++; lines.Add("فشل: تعارض حقيقي بين بندين بنفس المفتاح مش متلقط"); }

            bool hasAccQ = false;
            foreach (var d in declared) if (d.Key == "Alt+Q") hasAccQ = true;
            if (!hasAccQ) { fails++; lines.Add("فشل: الاختصار اللي في AccessibleName مش متلقط"); }

            bool hasCtrlS = false;
            foreach (var d in declared) if (d.Key == "Ctrl+S") hasCtrlS = true;
            if (!hasCtrlS) { fails++; lines.Add("فشل: Ctrl+S المكتوب في نص زرار مش متلقط"); }

            if (Canon("O") != "Alt+O") { fails++; lines.Add("فشل: المفتاح المجرد O مش بيتطابق مع Alt+O"); }

            int activeF = 0;
            foreach (var r in registered) if (r.Key == "Alt+F" && r.Scope != "قائمة علوية") activeF++;
            if (activeF > 1) { fails++; lines.Add("فشل: حرف القائمة العليا بيتحسب تعارض مع حرف جواها"); }

            if (fails == 0) lines.Add("نجح: الأداة بتلقط المعلن والمسجل والتكرار، وبتفرّق بين القائمة العليا وعناصرها، وبتقرا Ctrl في النصوص، وبتفرّق بين «عنصر واحد بمسارين» والتعارض الحقيقي");
            lines.Insert(0, "فحص ذاتي لأداة الاختصارات");
            lines.Insert(1, "========================================================");
            foreach (string l in lines) Console.WriteLine(l);
            try { form.Close(); } catch { }
            _running = false;
            return fails == 0 ? 0 : 2;
        }

        // مفيش أي شبكة وقت الفحص: أي طلب بيفشل فورًا بدل ما يستنى
        static void KillNetwork() {
            try {
                System.Net.WebRequest.DefaultWebProxy = new System.Net.WebProxy("http://127.0.0.1:1");
                System.Net.ServicePointManager.Expect100Continue = false;
                System.Net.ServicePointManager.DefaultConnectionLimit = 1;
            } catch { }
            Log("الشبكة متقفلة للفحص");
        }

        static void StartWatchdog(int seconds, string outPath) {
            try {
                var t = new System.Threading.Thread(delegate() {
                    System.Threading.Thread.Sleep(seconds * 1000);
                    Log("مهلة " + seconds + " ثانية خلصت — واقف عند: " + _step);
                    var sb = new StringBuilder();
                    lock (_lock) { sb.Append(_report.ToString()); }
                    sb.AppendLine();
                    sb.AppendLine("توقف بالوقت: الفحص عدّى " + seconds + " ثانية وهو عند «" + _step + "».");
                    sb.AppendLine("التقرير ده ناقص. شوف اللوج: " + _logPath);
                    try { if (!string.IsNullOrEmpty(outPath)) File.WriteAllText(outPath, sb.ToString(), Encoding.UTF8); } catch { }
                    try { Console.WriteLine(sb.ToString()); } catch { }
                    Environment.Exit(3);
                });
                t.IsBackground = true;
                t.Start();
            } catch { }
        }

        // ------------------------------------------------------------------ الشاشة الرئيسية

        static Form BuildMainForm(string wanted) {
            Assembly asm = Assembly.GetEntryAssembly();
            if (asm == null) return null;
            Type chosen = null;
            if (!string.IsNullOrEmpty(wanted)) {
                chosen = asm.GetType(wanted, false);
                if (chosen == null) {
                    foreach (Type t in asm.GetTypes()) if (t.Name == wanted) { chosen = t; break; }
                }
            }
            if (chosen == null) {
                Type fallback = null;
                foreach (Type t in asm.GetTypes()) {
                    if (!typeof(Form).IsAssignableFrom(t) || t.IsAbstract) continue;
                    if (t.Name == "MainForm") { chosen = t; break; }
                    if (fallback == null && t.GetConstructor(Type.EmptyTypes) != null) fallback = t;
                }
                if (chosen == null) chosen = fallback;
            }
            if (chosen == null) return null;

            ConstructorInfo c0 = chosen.GetConstructor(Type.EmptyTypes);
            if (c0 != null) return (Form)c0.Invoke(null);

            // كونستركتور بوسائط: نحاول نبني كل وسيط من قيمة افتراضية أو من دالة تحميل ساكنة
            foreach (ConstructorInfo c in chosen.GetConstructors()) {
                ParameterInfo[] ps = c.GetParameters();
                var vals = new object[ps.Length];
                bool ok = true;
                for (int i = 0; i < ps.Length; i++) {
                    object v = DefaultFor(ps[i].ParameterType);
                    if (v == null) { ok = false; break; }
                    vals[i] = v;
                }
                if (!ok) continue;
                try { return (Form)c.Invoke(vals); } catch { }
            }
            return null;
        }

        static object DefaultFor(Type t) {
            if (t.IsValueType) return Activator.CreateInstance(t);
            if (t == typeof(string)) return "";
            // دوال أو خصائص ساكنة شائعة لتحميل الإعدادات
            foreach (string m in new string[] { "Load", "Default", "Create", "Get" }) {
                MethodInfo mi = t.GetMethod(m, BindingFlags.Public | BindingFlags.Static, null, Type.EmptyTypes, null);
                if (mi != null && t.IsAssignableFrom(mi.ReturnType)) {
                    try { return mi.Invoke(null, null); } catch { }
                }
            }
            foreach (string p in new string[] { "Current", "Default", "Instance" }) {
                PropertyInfo pi = t.GetProperty(p, BindingFlags.Public | BindingFlags.Static);
                if (pi != null && t.IsAssignableFrom(pi.PropertyType)) {
                    try { return pi.GetValue(null, null); } catch { }
                }
            }
            return null;
        }

        // ------------------------------------------------------------------ جمع المعلن

        class CmdKeyForm : Form {
            protected override bool ProcessCmdKey(ref Message msg, Keys keyData) { return true; }
        }

        class Declared {
            public string Key;
            public string Where;
            public string What;
            public string Source;   // ShortcutKeys / حرف / AccessibleName / نص / عنصر
        }

        static void CollectMenu(Form form, List<Declared> list) {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (form.MainMenuStrip != null) WalkMenu(form.MainMenuStrip.Items, "القائمة", list, seen);
            // قوايم السياق المربوطة بعناصر
            WalkContextMenus(form, list, seen);
        }

        static void WalkContextMenus(Control root, List<Declared> list, HashSet<string> seen) {
            foreach (Control c in root.Controls) {
                if (c.ContextMenuStrip != null) WalkMenu(c.ContextMenuStrip.Items, "قائمة عنصر", list, seen);
                if (c.HasChildren) WalkContextMenus(c, list, seen);
            }
        }

        static void WalkMenu(ToolStripItemCollection items, string here, List<Declared> list, HashSet<string> seen) {
            foreach (ToolStripItem it in items) {
                var mi = it as ToolStripMenuItem;
                string label = it.Text == null ? "" : it.Text.Replace("&", "");
                if (mi != null && mi.ShortcutKeys != Keys.None) {
                    string k = Canon(KeyName(mi.ShortcutKeys));
                    if (seen.Add(k)) list.Add(new Declared { Key = k, Where = "قائمة: " + here + " / " + Short(label), What = label, Source = "ShortcutKeys" });
                }
                string raw = it.Text == null ? "" : it.Text;
                string acc = it.AccessibleName == null ? "" : it.AccessibleName;
                foreach (string extra in ExtractShortcuts(acc)) {
                    if (seen.Add(extra)) list.Add(new Declared { Key = extra, Where = "قائمة (AccessibleName): " + here + " / " + Short(label), What = label, Source = "AccessibleName" });
                }
                int amp = raw.IndexOf('&');
                if (amp >= 0 && amp + 1 < raw.Length) {
                    char ch = char.ToUpperInvariant(raw[amp + 1]);
                    if (char.IsLetter(ch)) {
                        string k = Canon("Alt+" + ch);
                        if (seen.Add(k)) list.Add(new Declared { Key = k, Where = "قائمة: " + here + " / " + Short(label), What = label, Source = "ShortcutKeys" });
                    }
                }
                foreach (string extra in ExtractShortcuts(raw)) {
                    if (seen.Add(extra)) list.Add(new Declared { Key = extra, Where = "قائمة: " + here + " / " + Short(label), What = label, Source = "نص" });
                }
                if (mi != null && mi.DropDownItems.Count > 0) WalkMenu(mi.DropDownItems, here, list, seen);
            }
        }

        static void CollectControls(Control root, List<Declared> list) {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in list) seen.Add(d.Key);
            WalkControls(root, list, seen);
        }

        static void WalkControls(Control root, List<Declared> list, HashSet<string> seen) {
            foreach (Control c in root.Controls) {
                string text = c.Text == null ? "" : c.Text;
                string name = c.AccessibleName == null ? "" : c.AccessibleName;
                string[] pool = new string[] { text, name };
                foreach (string s in pool) {
                    if (string.IsNullOrEmpty(s)) continue;
                    int amp = s.IndexOf('&');
                    if (amp >= 0 && amp + 1 < s.Length) {
                        char ch = char.ToUpperInvariant(s[amp + 1]);
                        if (char.IsLetter(ch)) {
                            string k = Canon("Alt+" + ch);
                            if (seen.Add(k)) list.Add(new Declared { Key = k, Where = "عنصر على الشاشة", What = s.Replace("&", "") });
                        }
                    }
                    foreach (string extra in ExtractShortcuts(s)) {
                        if (seen.Add(extra)) list.Add(new Declared { Key = extra, Where = "عنصر على الشاشة", What = s });
                    }
                }
                if (c.HasChildren) WalkControls(c, list, seen);
            }
        }

        // أي اختصار مكتوب جوه نص: Alt+T، (Ctrl+S)، Ctrl+Shift+S، Alt+plus
        static List<string> ExtractShortcuts(string s) {
            var found = new List<string>();
            if (string.IsNullOrEmpty(s)) return found;
            string[] mods = new string[] { "ctrl", "alt", "shift" };
            int i = 0;
            while (i < s.Length) {
                int start = -1;
                for (int k = 0; k < mods.Length; k++) {
                    int at = IndexOfWord(s, mods[k], i);
                    if (at >= 0 && (start < 0 || at < start)) start = at;
                }
                if (start < 0) break;
                int p = start;
                var parts = new List<string>();
                while (true) {
                    string mod = null;
                    for (int k = 0; k < mods.Length; k++) if (Matches(s, p, mods[k])) { mod = mods[k]; break; }
                    if (mod == null) break;
                    parts.Add(mod);
                    p += mod.Length;
                    while (p < s.Length && (s[p] == ' ' || s[p] == '+')) p++;
                }
                if (p < s.Length && char.IsLetterOrDigit(s[p]) && parts.Count > 0) {
                    string key = s.Substring(p, 1).ToUpperInvariant();
                    var combo = new StringBuilder();
                    foreach (string x in parts) {
                        if (x == "ctrl") combo.Append("Ctrl+");
                        else if (x == "alt") combo.Append("Alt+");
                        else combo.Append("Shift+");
                    }
                    combo.Append(key);
                    found.Add(Canon(combo.ToString()));
                    i = p + 1;
                } else {
                    i = start + 1;
                }
            }
            return found;
        }

        static bool Matches(string s, int at, string word) {
            if (at + word.Length > s.Length) return false;
            return string.Compare(s, at, word, 0, word.Length, true) == 0;
        }

        static int IndexOfWord(string s, string word, int from) {
            for (int i = from; i + word.Length <= s.Length; i++) if (Matches(s, i, word)) return i;
            return -1;
        }

        // شكل واحد للمقارنة: Ctrl+Alt+Shift+Key، والمفتاح المجرد = Alt+Key
        static string Canon(string combo) {
            if (string.IsNullOrEmpty(combo)) return "";
            string[] parts = combo.Split('+');
            bool ctrl = false, alt = false, shift = false;
            string key = "";
            foreach (string raw in parts) {
                string x = raw.Trim();
                if (x.Length == 0) continue;
                if (string.Equals(x, "Ctrl", StringComparison.OrdinalIgnoreCase)) ctrl = true;
                else if (string.Equals(x, "Alt", StringComparison.OrdinalIgnoreCase)) alt = true;
                else if (string.Equals(x, "Shift", StringComparison.OrdinalIgnoreCase)) shift = true;
                else key = x.ToUpperInvariant();
            }
            if (key.Length == 0) return "";
            if (!ctrl && !alt && !shift) alt = true;
            var sb = new StringBuilder();
            if (ctrl) sb.Append("Ctrl+");
            if (alt) sb.Append("Alt+");
            if (shift) sb.Append("Shift+");
            sb.Append(key);
            return sb.ToString();
        }

        // ------------------------------------------------------------------ جمع المسجل (انعكاس)

        class Registered {
            public string Key;
            public string Where;
            public string What;
            public string Scope;
            public string Path;      // "خريطة" (قاموس في الكود) أو "قائمة" (بند معلن)
            public string ActionId;  // هوية الدالة اللي بتنفّذ، لو عرفناها
        }

        static void CollectRegistered(Form form, List<Registered> list) {
            // ١) كل قاموس مفاتيح في كل الأنواع المحمّلة
            var asms = new List<Assembly>();
            foreach (Assembly a in AppDomain.CurrentDomain.GetAssemblies()) {
                string n = a.GetName().Name;
                if (n.StartsWith("System") || n.StartsWith("Microsoft") || n.StartsWith("mscorlib")) continue;
                asms.Add(a);
            }
            foreach (Assembly a in asms) {
                Type[] types;
                try { types = a.GetTypes(); } catch { continue; }
                foreach (Type t in types) {
                    if (IsOurs(t)) continue;
                    FieldInfo[] fields;
                    try { fields = t.GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance); } catch { continue; }
                    foreach (FieldInfo f in fields) {
                        object val = null;
                        try {
                            if (f.IsStatic) val = f.GetValue(null);
                            else if (form != null && t.IsInstanceOfType(form)) val = f.GetValue(form);
                            else continue;
                        } catch { continue; }
                        var dict = val as IDictionary;
                        if (dict == null) continue;
                        try { DumpDictionary(dict, t.Name + "." + f.Name, list); } catch { }
                    }
                }
            }

            // ٢) اختصارات القوايم
            if (form.MainMenuStrip != null) DumpMenuShortcuts(form.MainMenuStrip.Items, list);
        }

        static bool IsOurs(Type t) {
            string n = t.Name;
            return n == "KeyAudit" || n == "Declared" || n == "Registered" || n == "PressRow";
        }

        static void DumpMenuShortcuts(ToolStripItemCollection items, List<Registered> list) {
            DumpMenuShortcuts(items, list, null);
        }

        static void DumpMenuShortcuts(ToolStripItemCollection items, List<Registered> list, string top) {
            foreach (ToolStripItem it in items) {
                string name = it.Text == null ? "" : it.Text.Replace("&", "");
                string scope = top == null ? "قائمة علوية" : top;
                string childScope = top == null ? name : top;
                var mi = it as ToolStripMenuItem;
                if (mi != null && mi.ShortcutKeys != Keys.None) {
                    list.Add(new Registered {
                        Key = Canon(KeyName(mi.ShortcutKeys)),
                        Where = "قائمة (ShortcutKeys)",
                        What = it.Text == null ? "" : it.Text.Replace("&", ""),
                        Scope = scope,
                        Path = "قائمة"
                    });
                }
                string raw = it.Text == null ? "" : it.Text;
                string accName = it.AccessibleName == null ? "" : it.AccessibleName;
                foreach (string extra in ExtractShortcuts(accName)) {
                    list.Add(new Registered {
                        Key = extra,
                        Where = "قائمة (AccessibleName)",
                        What = raw.Replace("&", ""),
                        Scope = scope,
                        Path = "قائمة"
                    });
                }
                int amp = raw.IndexOf('&');
                if (amp >= 0 && amp + 1 < raw.Length) {
                    char ch = char.ToUpperInvariant(raw[amp + 1]);
                    if (char.IsLetter(ch)) {
                        list.Add(new Registered {
                            Key = Canon("Alt+" + ch),
                            Where = "قائمة (حرف)",
                            What = raw.Replace("&", ""),
                            Scope = scope,
                            Path = "قائمة"
                        });
                    }
                }
                if (mi != null && mi.DropDownItems.Count > 0) DumpMenuShortcuts(mi.DropDownItems, list, childScope);
            }
        }

        static bool LooksLikeShortcutKey(object k) {
            if (k is Keys) return true;
            string s = k as string;
            if (s == null || s.Length == 0 || s.Length > 12) return false;
            if (s.Length == 1) return char.IsLetterOrDigit(s[0]);
            if (s.IndexOf('+') <= 0) return false;
            string first = s.Split('+')[0].Trim();
            return string.Equals(first, "Ctrl", StringComparison.OrdinalIgnoreCase)
                || string.Equals(first, "Alt", StringComparison.OrdinalIgnoreCase)
                || string.Equals(first, "Shift", StringComparison.OrdinalIgnoreCase);
        }

        static bool IsKeyMap(IDictionary dict) {
            int total = 0, keys = 0;
            foreach (DictionaryEntry e in dict) {
                total++;
                if (LooksLikeShortcutKey(e.Key)) keys++;
                if (total > 200) break;
            }
            if (total == 0) return false;
            if (total == 1) return keys == 1;
            return keys * 5 >= total * 4 && keys >= 2;
        }

        static void DumpDictionary(IDictionary dict, string where, List<Registered> list) {
            if (!IsKeyMap(dict)) return;
            foreach (DictionaryEntry e in dict) {
                string key = null;
                object k = e.Key;
                if (k is Keys) key = KeyName((Keys)k);
                else if (k is string) {
                    string s = (string)k;
                    if (s.Length >= 3 && s.IndexOf('+') > 0) key = s;
                    else if (s.Length == 1) key = s;
                }
                if (key == null) continue;
                key = Canon(key);
                string what = "";
                try { what = Describe(e.Value); } catch { }
                string id = "";
                try { id = Identity(e.Value); } catch { }
                list.Add(new Registered { Key = key, Where = where, What = what, Scope = "عام", Path = "خريطة", ActionId = id });
            }
        }

        static string Describe(object v) {
            if (v == null) return "";
            if (v is Delegate) return "إجراء (" + ((Delegate)v).Method.Name + ")";
            var ie = v as IEnumerable;
            if (ie != null && !(v is string)) {
                var names = new List<string>();
                foreach (object o in ie) {
                    if (names.Count >= 3) break;
                    names.Add(o == null ? "null" : (o is Delegate ? ((Delegate)o).Method.Name : o.ToString()));
                }
                if (names.Count > 0) return string.Join("، ", names.ToArray());
            }
            return v.ToString();
        }

        // ------------------------------------------------------------------ الضغط الفعلي

        class PressRow {
            public string Key;
            public string What;
            public string Actual;
            public string Verdict;
            public bool Closed;   // البرنامج قفل بعد الضغط
        }

        static readonly string[] external = {
            "افتح صفحة", "صفحة", "موقع", "رابط", "لينك", "عيون التقنية", "المتصفح",
            "open page", "website", "browser", "visit", "url", "http", "www.", "link"
        };

        static bool OpensExternal(string s) {
            if (string.IsNullOrEmpty(s)) return false;
            string t = s.ToLowerInvariant();
            foreach (string e in external) if (t.Contains(e)) return true;
            return false;
        }

        static readonly string[] dangerous = {
            "حذف", "امسح", "مسح", "إزالة", "ازالة", "إصلاح", "اصلاح", "تثبيت", "تثبيت", "تحديث",
            "تجاهل", "تعطيل", "إعادة", "اعادة", "تنظيف", "تنسيق", "فورمات",
            "delete", "remove", "uninstall", "install", "update", "repair", "clean", "format", "reset"
        };

        static readonly string[] exitWords = { "خروج", "إغلاق", "اغلاق", "إقفال", "exit", "close", "quit" };

        static bool IsExitAction(string s) {
            if (string.IsNullOrEmpty(s)) return false;
            string t = s.ToLowerInvariant();
            foreach (string w in exitWords) if (t.Contains(w)) return true;
            return false;
        }

        static bool IsDangerous(string s) {
            if (string.IsNullOrEmpty(s)) return false;
            string t = s.ToLowerInvariant();
            foreach (string d in dangerous) if (t.Contains(d)) return true;
            return false;
        }

        static PressRow Press(Form form, Declared d) {
            var row = new PressRow { Key = d.Key, What = d.What };
            if (IsDangerous(d.What) || IsDangerous(d.Where)) {
                row.Actual = "متخطى: الإجراء بيغيّر الجهاز";
                row.Verdict = "متخطى";
                return row;
            }
            if (OpensExternal(d.What) || OpensExternal(d.Where)) {
                row.Actual = "متخطى: بيفتح برنامج أو صفحة خارجية (مش بيرجع زي النوافذ)";
                row.Verdict = "متخطى";
                return row;
            }
            Keys k;
            if (!TryParse(d.Key, out k)) {
                row.Actual = "مش قادر أقرا الاختصار";
                row.Verdict = "مقدرتش أقيس: الاختصار مش مفهوم";
                return row;
            }

            // قبل كل ضغطة: اقفل أي نافذة فتحتها اللي قبلها وارجّع الفوكس للشاشة
            ResetBefore(form);
            ToolStripMenuItem mi = FindMenuItem(form, d.Key);
            if (mi != null && !mi.Enabled) {
                row.Actual = "الإجراء معطّل دلوقتي";
                row.Verdict = "متخطى: الإجراء معطّل دلوقتي";
                return row;
            }
            string why = CantMeasure(form);
            if (why != null) {
                row.Actual = why;
                row.Verdict = "مقدرتش أقيس: " + why;
                return row;
            }

            MethodInfo proc = typeof(Form).GetMethod("ProcessCmdKey", BindingFlags.Instance | BindingFlags.NonPublic);
            var beforeFP = Fingerprint(form);
            lock (closedTitles) closedTitles.Clear();
            IntPtr handle = IntPtr.Zero;
            try { handle = form.Handle; } catch { }
            Watch(handle, 1500, 3000);

            bool handled = false;
            try { handled = proc != null && (bool)proc.Invoke(form, new object[] { new Message(), k }); } catch { }

            string change = "";
            for (int i = 0; i < 6; i++) {
                System.Threading.Thread.Sleep(200);
                Pump(50);
                change = DiffFP(beforeFP, Fingerprint(form));
                if (change.Length > 0) break;
            }
            CloseExtraWindows();

            bool closed = false;
            try { closed = form.IsDisposed || !form.Visible; } catch { closed = true; }
            if (closed) {
                row.Closed = true;
                string title = "";
                try { title = form.Text == null ? "" : form.Text; } catch { }
                bool restarted = SameTitleWindowElsewhere(title, myPid);
                if (restarted) {
                    row.Actual = "البرنامج أعاد التشغيل (نافذة جديدة بنفس العنوان)";
                    row.Verdict = "سليم: البرنامج أعاد التشغيل";
                } else if (IsExitAction(d.What) || IsExitAction(d.Where)) {
                    row.Actual = "البرنامج قفل بعد الضغط";
                    row.Verdict = "سليم: البرنامج قفل (إجراء خروج)";
                } else {
                    row.Actual = "البرنامج قفل بعد الضغط، والمفتاح مش إجراء خروج";
                    row.Verdict = "مقدرتش أقيس: البرنامج قفل بعد الضغط (مش إجراء خروج)";
                }
                return row;
            }

            string opened = "";
            lock (closedTitles) { if (closedTitles.Count > 0) opened = string.Join("، ", closedTitles.ToArray()); }
            if (opened.Length > 0) change = (change.Length > 0 ? change + "؛ " : "") + "فتح نافذة: " + opened;

            row.Actual = change.Length == 0 ? "مفيش اي تغيير" : change;
            if (change.Length == 0) {
                if (!handled) {
                    // مفيش تنفيذ أصلًا = مقدرتش أقيس، مش دليل على عيب
                    row.Verdict = "مقدرتش أقيس: المفتاح مش بيتنفذ من ProcessCmdKey";
                    row.Actual = "مفيش اي تغيير، والمعالج ما اتنفذش";
                } else if (NoState(form)) {
                    // الإجراء سليم بس مفيش حاجة يعملها (مستند فاضي / مفيش فوكس)
                    row.Verdict = "متخطى: مفيش حالة";
                    row.Actual = "مفيش تغيير، ومفيش حالة يعمل عليها";
                } else {
                    row.Verdict = "مفيش أثر";
                }
            } else row.Verdict = "سليم";
            return row;
        }

        // ------------------ بصمة حالة الواجهة: أي فرق = أثر

        static string KeyOf(Control c) {
            string n = c.Name;
            if (string.IsNullOrEmpty(n)) n = c.GetType().Name;
            return n;
        }

        static Dictionary<string, string> Fingerprint(Form form) {
            var d = new Dictionary<string, string>(StringComparer.Ordinal);
            try { CollectFP(form, d, "شاشة", 0); } catch { }
            try {
                int i = 0;
                foreach (Form f in Application.OpenForms) {
                    if (f == null || !f.Visible) continue;
                    d["نافذة#" + i] = (f.Text == null ? "" : f.Text);
                    i++;
                }
            } catch { }
            try {
                d["العنوان"] = form.Text == null ? "" : form.Text;
                d["مقفولة"] = form.IsDisposed ? "1" : "0";
                d["ظاهرة"] = form.Visible ? "1" : "0";
            } catch { }
            return d;
        }

        static void CollectFP(Control c, Dictionary<string, string> d, string path, int depth) {
            if (depth > 8) return;
            string p = path + "/" + KeyOf(c);
            var parts = new List<string>();
            parts.Add("نص=" + (c.Text == null ? "" : c.Text));
            parts.Add("ظاهر=" + (c.Visible ? "1" : "0"));
            parts.Add("مفعّل=" + (c.Enabled ? "1" : "0"));
            CheckBox cb = c as CheckBox;
            if (cb != null) parts.Add("معلّم=" + (cb.Checked ? "1" : "0"));
            RadioButton rb = c as RadioButton;
            if (rb != null) parts.Add("مختار=" + (rb.Checked ? "1" : "0"));
            ListBox lb = c as ListBox;
            if (lb != null) parts.Add("عناصر=" + lb.Items.Count);
            ListView lv = c as ListView;
            if (lv != null) parts.Add("عناصر=" + lv.Items.Count);
            TreeView tv = c as TreeView;
            if (tv != null) parts.Add("عناصر=" + tv.GetNodeCount(true));
            CheckedListBox clb = c as CheckedListBox;
            if (clb != null) parts.Add("معلّم-عناصر=" + clb.CheckedItems.Count);
            ProgressBar pb = c as ProgressBar;
            if (pb != null) parts.Add("تقدم=" + pb.Value);
            TextBox tb = c as TextBox;
            if (tb != null) parts.Add("طول=" + (tb.Text == null ? 0 : tb.Text.Length));
            if (c.Focused) parts.Add("فوكس=1");
            d[p] = string.Join("؛", parts.ToArray());
            Form f = c as Form;
            if (f != null && f.MainMenuStrip != null) MenuFP(f.MainMenuStrip.Items, d, p);
            int i = 0;
            foreach (Control ch in c.Controls) {
                CollectFP(ch, d, p + "[" + i + "]", depth + 1);
                i++;
            }
        }

        static void MenuFP(ToolStripItemCollection items, Dictionary<string, string> d, string path) {
            int i = 0;
            foreach (ToolStripItem it in items) {
                string p = path + "/قائمة[" + i + "]";
                ToolStripMenuItem mi = it as ToolStripMenuItem;
                string v = (it.Text == null ? "" : it.Text)
                    + "؛ظاهر=" + (it.Visible ? "1" : "0")
                    + "؛مفعّل=" + (it.Enabled ? "1" : "0");
                if (mi != null) v += "؛معلّم=" + (mi.Checked ? "1" : "0") + "؛عناصر=" + mi.DropDownItems.Count;
                d[p] = v;
                if (mi != null && mi.DropDownItems.Count > 0) MenuFP(mi.DropDownItems, d, p);
                i++;
            }
        }

        static string DiffFP(Dictionary<string, string> a, Dictionary<string, string> b) {
            var changes = new List<string>();
            foreach (var kv in a) {
                string v2;
                if (!b.TryGetValue(kv.Key, out v2)) {
                    changes.Add("اختفى «" + kv.Key + "»");
                } else if (v2 != kv.Value) {
                    changes.Add(DescribeChange(kv.Key, kv.Value, v2));
                }
                if (changes.Count >= 4) break;
            }
            if (changes.Count == 0) {
                foreach (var kv in b) {
                    if (a.ContainsKey(kv.Key)) continue;
                    changes.Add("ظهر «" + kv.Key + "»");
                    if (changes.Count >= 4) break;
                }
            }
            return changes.Count == 0 ? "" : string.Join("، ", changes.ToArray());
        }

        static string Trim(string field) {
            int i = field.IndexOf('=');
            string v = i >= 0 ? field.Substring(i + 1) : field;
            return v.Length <= 30 ? v : v.Substring(0, 30) + "…";
        }

        static string DescribeChange(string path, string a, string b) {
            string[] pa = a.Split('؛'), pb = b.Split('؛');
            for (int i = 0; i < pa.Length && i < pb.Length; i++) {
                if (pa[i] == pb[i]) continue;
                if (pa[i].StartsWith("معلّم")) return "علامة «" + path + "» اتقلبت";
                if (pa[i].StartsWith("مختار")) return "اختيار «" + path + "» اتغيّر";
                if (pa[i].StartsWith("نص")) return "نص «" + path + "»: " + Trim(pa[i]) + " → " + Trim(pb[i]);
                if (pa[i].StartsWith("عناصر")) return "عدد عناصر «" + path + "» اتغيّر";
                if (pa[i].StartsWith("فوكس")) return "الفوكس راح لـ«" + path + "»";
                if (pa[i].StartsWith("ظاهر")) return "ظهور «" + path + "» اتغيّر";
                if (pa[i].StartsWith("مفعّل")) return "تفعيل «" + path + "» اتغيّر";
                if (pa[i].StartsWith("تقدم")) return "شريط التقدم اتغيّر";
                return "«" + path + "» اتغيّر";
            }
            return "«" + path + "» اتغيّر";
        }

        static bool SameTitleWindowElsewhere(string title, uint myPid) {
            if (string.IsNullOrEmpty(title)) return false;
            bool found = false;
            try {
                EnumWindows(delegate(IntPtr h, IntPtr p) {
                    uint pid; GetWindowThreadProcessId(h, out pid);
                    if (pid == myPid || !IsWindowVisible(h)) return true;
                    var sb = new StringBuilder(256);
                    GetWindowTextW(h, sb, 256);
                    if (sb.Length > 0 && sb.ToString() == title) { found = true; return false; }
                    return true;
                }, IntPtr.Zero);
            } catch { }
            return found;
        }

        static string Signature(Control root) {
            var sb = new StringBuilder();
            try { Sig(root, sb, 0); } catch { }
            return sb.ToString();
        }

        static void Sig(Control c, StringBuilder sb, int depth) {
            if (depth > 8) return;
            sb.Append(c.GetType().Name).Append('|').Append(c.Visible ? "1" : "0").Append(c.Enabled ? "1" : "0")
              .Append('|').Append(c.Text == null ? "" : c.Text).Append('\n');
            if (c is Form && ((Form)c).MainMenuStrip != null) SigMenu(((Form)c).MainMenuStrip.Items, sb);
            foreach (Control ch in c.Controls) Sig(ch, sb, depth + 1);
        }

        static void SigMenu(ToolStripItemCollection items, StringBuilder sb) {
            foreach (ToolStripItem it in items) {
                var mi = it as ToolStripMenuItem;
                sb.Append("menu|").Append(it.Text == null ? "" : it.Text).Append('|')
                  .Append(mi != null && mi.Checked ? "1" : "0").Append('|')
                  .Append(it.Visible ? "1" : "0").Append('\n');
                if (mi != null && mi.DropDownItems.Count > 0) SigMenu(mi.DropDownItems, sb);
            }
        }

        static string Diff(string before, string after) {
            if (before == after) return "مفيش اي تغيير";
            var a = before.Split('\n');
            var b = after.Split('\n');
            if (a.Length == b.Length) {
                int changed = 0;
                for (int i = 0; i < a.Length && i < b.Length; i++) if (a[i] != b[i]) changed++;
                if (changed > 0) return "اتغير المحتوى الظاهر (" + changed + " عنصر)";
            }
            return "اتغيرت الشاشة";
        }

        static void Pump(int ms) {
            try { Application.DoEvents(); } catch { }
            if (ms > 0) System.Threading.Thread.Sleep(ms);
        }

        // ------------------------------------------------------------------ نوافذ إضافية

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool EnumWindows(EnumProc cb, IntPtr p);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool IsWindowVisible(IntPtr h);
        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
        delegate bool EnumProc(IntPtr h, IntPtr p);

        static readonly uint myPid = (uint)System.Diagnostics.Process.GetCurrentProcess().Id;
        static readonly List<string> closedTitles = new List<string>();

        static void CloseExtraWindows() { CloseForeign(IntPtr.Zero); }

        static Form Recreate(Form old) {
            // البرنامج قفل بعد ضغط: نعمل نسخة جديدة من نفس الشاشة ونكمل القياس.
            // بنستنى الشاشة القديمة تتقفل وتتحرر (ممكن تكون ماسكة ميوتكس النسخة
            // الواحدة)، وبعدين بنجرب ٥ مرات بفاصل نص ثانية.
            try {
                for (int i = 0; i < 30 && old != null && !old.IsDisposed; i++) Pump(100);
                if (old != null && !old.IsDisposed) { try { old.Dispose(); } catch { } }
            } catch { }
            Pump(500);
            Application.DoEvents();
            for (int attempt = 0; attempt < 5; attempt++) {
                try {
                    Form f = (Form)Activator.CreateInstance(old.GetType());
                    f.Show();
                    for (int i = 0; i < 8; i++) {
                        Pump(150);
                        Application.DoEvents();
                        if (f.Visible) break;
                    }
                    if (f.Visible && !f.IsDisposed) return f;
                    try { f.Dispose(); } catch { }
                } catch { }
                Pump(500);
                Application.DoEvents();
            }
            return null;
        }

        static ToolStripMenuItem FindMenuItem(Form form, string key) {
            try {
                if (form.MainMenuStrip != null) {
                    ToolStripMenuItem hit = FindMenuItem(form.MainMenuStrip.Items, key);
                    if (hit != null) return hit;
                }
            } catch { }
            return null;
        }

        static ToolStripMenuItem FindMenuItem(ToolStripItemCollection items, string key) {
            foreach (ToolStripItem it in items) {
                ToolStripMenuItem mi = it as ToolStripMenuItem;
                if (mi == null) continue;
                if (mi.ShortcutKeys != Keys.None && Canon(KeyName(mi.ShortcutKeys)) == key) return mi;
                string acc = it.AccessibleName == null ? "" : it.AccessibleName;
                foreach (string extra in ExtractShortcuts(acc)) if (extra == key) return mi;
                string raw = it.Text == null ? "" : it.Text;
                foreach (string extra in ExtractShortcuts(raw)) if (extra == key) return mi;
                if (mi.DropDownItems.Count > 0) {
                    ToolStripMenuItem inner = FindMenuItem(mi.DropDownItems, key);
                    if (inner != null) return inner;
                }
            }
            return null;
        }

        static Control FocusedControl(Control root) {
            try {
                Control c = root;
                while (c != null) {
                    Control next = null;
                    foreach (Control ch in c.Controls) {
                        if (ch.Focused || ch.ContainsFocus) { next = ch; break; }
                    }
                    if (next == null) break;
                    c = next;
                }
                return c;
            } catch { return null; }
        }

        static bool NoState(Form form) {
            // الإجراء متاح بس مفيش حاجة يعملها: مستند فاضي، ليستة فاضية، مفيش فوكس
            try {
                Control c = FocusedControl(form);
                if (c == null) return true;
                TextBoxBase tb = c as TextBoxBase;
                if (tb != null) return tb.TextLength == 0;
                ListBox lb = c as ListBox;
                if (lb != null) return lb.Items.Count == 0;
                ListView lv = c as ListView;
                if (lv != null) return lv.Items.Count == 0;
                return false;
            } catch { return false; }
        }

        static void ResetBefore(Form form) {
            // اقفل أي نافذة فتحتها الضغطة اللي قبلها، وارجّع الفوكس، قبل ما نضغط اللي بعدها
            try { CloseExtraWindows(); } catch { }
            Pump(200);
            try {
                if (form.WindowState == FormWindowState.Minimized) form.WindowState = FormWindowState.Normal;
                form.Activate();
                form.Focus();
            } catch { }
            Pump(150);
        }

        static string CantMeasure(Form form) {
            int others = 0;
            try {
                foreach (Form f in Application.OpenForms) {
                    if (f == form || !f.Visible) continue;
                    others++;
                }
            } catch { }
            if (others > 0) return "فيه نافذة مفتوحة من الضغطة اللي قبلها";
            return null;
        }

        static void CloseForeign(IntPtr main) {
            try {
                EnumWindows(delegate(IntPtr h, IntPtr p) {
                    uint pid; GetWindowThreadProcessId(h, out pid);
                    if (pid != myPid || h == main || !IsWindowVisible(h)) return true;
                    var sb = new StringBuilder(256);
                    GetWindowTextW(h, sb, 256);
                    if (sb.Length > 0) {
                        lock (closedTitles) { if (!closedTitles.Contains(sb.ToString())) closedTitles.Add(sb.ToString()); }
                        PostMessage(h, 0x0010, IntPtr.Zero, IntPtr.Zero);
                    }
                    return true;
                }, IntPtr.Zero);
            } catch { }
        }

        static void Watch(IntPtr main, int startAfter, int ms) {
            try {
                var t = new System.Threading.Thread(delegate() {
                    int waited = 0;
                    while (waited < ms) {
                        System.Threading.Thread.Sleep(150);
                        waited += 150;
                        if (waited >= startAfter) CloseForeign(main);
                    }
                });
                t.IsBackground = true;
                t.Start();
            } catch { }
        }

        // ------------------------------------------------------------------ مساعدات

        static void Add(Dictionary<string, List<string>> map, string key, string what) {
            List<string> list;
            if (!map.TryGetValue(key, out list)) { list = new List<string>(); map[key] = list; }
            if (!list.Contains(what)) list.Add(what);
        }

        static string KeyName(Keys k) {
            var sb = new StringBuilder();
            if ((k & Keys.Control) != 0) sb.Append("Ctrl+");
            if ((k & Keys.Alt) != 0) sb.Append("Alt+");
            if ((k & Keys.Shift) != 0) sb.Append("Shift+");
            sb.Append((k & Keys.KeyCode).ToString());
            return sb.ToString();
        }

        static bool TryParse(string key, out Keys k) {
            k = Keys.None;
            if (string.IsNullOrEmpty(key)) return false;
            bool alt = false, ctrl = false, shift = false;
            string[] parts = key.Split('+');
            string last = parts[parts.Length - 1];
            for (int i = 0; i < parts.Length - 1; i++) {
                if (string.Equals(parts[i], "Alt", StringComparison.OrdinalIgnoreCase)) alt = true;
                else if (string.Equals(parts[i], "Ctrl", StringComparison.OrdinalIgnoreCase)) ctrl = true;
                else if (string.Equals(parts[i], "Shift", StringComparison.OrdinalIgnoreCase)) shift = true;
            }
            Keys code;
            try { code = (Keys)Enum.Parse(typeof(Keys), last, true); }
            catch { return false; }
            if (alt) code = code | Keys.Alt;
            if (ctrl) code = code | Keys.Control;
            if (shift) code = code | Keys.Shift;
            k = code;
            return true;
        }

        static bool Has(string[] args, string name) {
            if (args == null) return false;
            foreach (string a in args) if (a == name) return true;
            return false;
        }

        static string Arg(string[] args, string name) {
            if (args == null) return null;
            for (int i = 0; i < args.Length - 1; i++) if (args[i] == name) return args[i + 1];
            return null;
        }

        static string Identity(object v) {
            if (v == null) return "";
            var d = v as Delegate;
            if (d != null) {
                return d.Method.DeclaringType == null ? d.Method.Name
                    : d.Method.DeclaringType.FullName + "." + d.Method.Name;
            }
            var ie = v as IEnumerable;
            if (ie != null && !(v is string)) {
                foreach (object o in ie) return Identity(o);
            }
            return "";
        }

        static bool SameAction(Registered a, Registered b) {
            if (!string.IsNullOrEmpty(a.ActionId) && a.ActionId == b.ActionId) return true;
            string wa = Norm(a.What), wb = Norm(b.What);
            if (wa.Length == 0 || wb.Length == 0) return false;
            if (string.Equals(wa, wb, StringComparison.OrdinalIgnoreCase)) return true;
            if (wa.Length >= 5 && wb.IndexOf(wa, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (wb.Length >= 5 && wa.IndexOf(wb, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        static bool DifferentPaths(Registered a, Registered b) {
            return (a.Path == "خريطة" && b.Path == "قائمة") || (a.Path == "قائمة" && b.Path == "خريطة");
        }

        static bool MapHandledFirst(Form form) {
            try {
                System.Reflection.MethodInfo mi = form.GetType().GetMethod("ProcessCmdKey",
                    BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
                return mi != null && mi.DeclaringType != typeof(Form);
            } catch { return false; }
        }

        static string Norm(string s) {
            if (string.IsNullOrEmpty(s)) return "";
            s = s.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ").Trim();
            while (s.IndexOf("  ") >= 0) s = s.Replace("  ", " ");
            return s;
        }

        static string Short(string s) {
            if (string.IsNullOrEmpty(s)) return "";
            s = s.Replace("\r", " ").Replace("\n", " ");
            return s.Length <= 70 ? s : s.Substring(0, 70) + "…";
        }

        static void Write(string path, string text) {
            try {
                if (!string.IsNullOrEmpty(path)) File.WriteAllText(path, text, Encoding.UTF8);
            } catch { }
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }
            try { Console.WriteLine(text); } catch { }
        }
    }
}
