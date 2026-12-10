using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace WindowsUtil
{
    internal sealed class Dashboard : Form
    {
        private static readonly Color Ink = Color.FromArgb(22, 34, 52), Muted = Color.FromArgb(74, 89, 109), Soft = Color.FromArgb(241, 245, 250), Edge = Color.FromArgb(221, 229, 239), Accent = Color.FromArgb(25, 83, 171), Teal = Color.FromArgb(16, 122, 106), Purple = Color.FromArgb(110, 71, 181);
        private static readonly Color Rail = Color.FromArgb(19, 32, 51);
        private static readonly float DpiScale = DisplayScale();
        private readonly Panel page = new Panel { Dock = DockStyle.Fill, BackColor = Soft, Padding = new Padding(Px(24), Px(16), Px(24), Px(12)) };
        private readonly Label title = new Label(), subtitle = new Label(), status = new Label();
        private readonly Dictionary<string, Button> navigation = new Dictionary<string, Button>();
        private readonly ContextMenuStrip toolsMenu = new ContextMenuStrip();
        private readonly ContextMenuStrip saveMenu = new ContextMenuStrip();
        private readonly List<Metric> history = new List<Metric>(), capture = new List<Metric>();
        private readonly Timer timer = new Timer { Interval = 1250 };
        private readonly Stopwatch captureClock = new Stopwatch(), taskClock = new Stopwatch();
        private readonly Meter meter = new Meter();
        private const string PerformancePage = "Performance comparison";
        private readonly string[] names = { "Overview", "Diagnostics", "Network & Wi-Fi", "Reports", "Tools" };
        private string active = "Overview", capturing;
        private bool busy;
        private Assessment assessment;
        private NetworkResult network, netBefore, netAfter;
        private Benchmark before, after;
        private int? taskTime;
        private Guid? selectedAdapter;
        private ToolRelease[] releases;
        private Label cpuLabel, memoryLabel, diskLabel, calibrationLabel;
        private MetricChart chart;

        public Dashboard()
        {
            Text = "WindowsUtil";
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.None;
            Rectangle workArea = Screen.PrimaryScreen.WorkingArea;
            MinimumSize = new Size(Math.Min(Px(820), workArea.Width), Math.Min(Px(590), workArea.Height));
            Size = new Size(Math.Min(Px(1150), workArea.Width), Math.Min(Px(810), workArea.Height));
            Font = new Font("Segoe UI", 10);
            ForeColor = Ink;
            BackColor = Soft;
            toolsMenu.Font = saveMenu.Font = Font;
            foreach (string name in new[] { "Outlook & Office", PerformancePage, "Startup", "Security", "Utilities" })
            {
                string destination = name;
                AddMenuItem(toolsMenu, name, delegate { Navigate(destination); });
            }
            AddMenuItem(saveMenu, "Customer report (.html)", delegate { Export("html", false); });
            AddMenuItem(saveMenu, "Report (.md)", delegate { Export("md", false); });
            AddMenuItem(saveMenu, "Detailed report (.md)", delegate { Export("md", true); });
            AddMenuItem(saveMenu, "Structured report (.json)", delegate { Export("json", true); });

            var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Margin = Padding.Empty };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, Px(191)));
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            Controls.Add(root);
            root.Controls.Add(BuildRail(), 0, 0);
            var main = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, Margin = Padding.Empty };
            main.RowStyles.Add(new RowStyle(SizeType.Absolute, Px(91)));
            main.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            main.RowStyles.Add(new RowStyle(SizeType.Absolute, Px(34)));
            root.Controls.Add(main, 1, 0);

            var header = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, BackColor = Color.White, Padding = new Padding(Px(24), Px(13), Px(24), Px(10)), Margin = Padding.Empty };
            header.RowStyles.Add(new RowStyle(SizeType.Absolute, Px(40)));
            header.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            title.Dock = DockStyle.Fill;
            title.UseMnemonic = false;
            title.Font = new Font("Segoe UI", 21, FontStyle.Bold);
            title.TextAlign = ContentAlignment.MiddleLeft;
            subtitle.Dock = DockStyle.Fill;
            subtitle.ForeColor = Muted;
            subtitle.TextAlign = ContentAlignment.MiddleLeft;
            subtitle.AutoEllipsis = true;
            header.Controls.Add(title, 0, 0);
            header.Controls.Add(subtitle, 0, 1);
            main.Controls.Add(header, 0, 0);
            main.Controls.Add(page, 0, 1);
            status.Dock = DockStyle.Fill;
            status.BackColor = Color.White;
            status.ForeColor = Muted;
            status.TextAlign = ContentAlignment.MiddleLeft;
            status.AutoEllipsis = true;
            status.Padding = new Padding(Px(24), Px(0), Px(12), Px(0));
            status.Margin = Padding.Empty;
            status.Text = "Ready  ·  Diagnostics run on this PC";
            main.Controls.Add(status, 0, 2);
            timer.Tick += delegate { Tick(); };
            FormClosed += delegate { timer.Dispose(); meter.Dispose(); toolsMenu.Dispose(); saveMenu.Dispose(); };
            Navigate("Overview");
            timer.Start();
        }

        private static float DisplayScale()
        {
            using (Graphics graphics = Graphics.FromHwnd(IntPtr.Zero))
                return Math.Max(1, graphics.DpiX / 96f);
        }

        private static int Px(int units) { return (int)Math.Round(units * DpiScale); }

        private Control BuildRail()
        {
            var rail = new Panel { Dock = DockStyle.Fill, BackColor = Rail, Margin = Padding.Empty, Padding = new Padding(Px(12), Px(0), Px(12), Px(0)) };
            var brand = new Label { Text = "WindowsUtil", Font = new Font("Segoe UI", 15, FontStyle.Bold), ForeColor = Color.White, Height = Px(79), Dock = DockStyle.Top, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(Px(9), Px(0), Px(0), Px(0)) };
            var footer = new Label { Text = "Powered by CureTech", ForeColor = Color.FromArgb(161, 179, 205), Dock = DockStyle.Bottom, Height = Px(39), TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 8) };
            var links = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, BackColor = Rail };
            foreach (string name in names)
            {
                string item = name;
                var button = new Button { Text = name, Width = Px(159), Height = Px(39), Margin = new Padding(Px(2), Px(0), Px(2), Px(3)), FlatStyle = FlatStyle.Flat, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(Px(10), Px(0), Px(0), Px(0)), Font = new Font("Segoe UI", 10), ForeColor = Color.White, BackColor = Rail, Cursor = Cursors.Hand };
                button.UseMnemonic = false;
                button.FlatAppearance.BorderSize = 0;
                button.FlatAppearance.MouseOverBackColor = Color.FromArgb(39, 58, 81);
                if (item == "Tools")
                {
                    button.Text = "Tools   ▾";
                    button.AccessibleName = "Tools menu";
                    button.Click += delegate { toolsMenu.Show(button, new Point(0, button.Height)); };
                }
                else button.Click += delegate { Navigate(item); };
                navigation.Add(name, button);
                links.Controls.Add(button);
            }
            rail.Controls.Add(links);
            rail.Controls.Add(footer);
            rail.Controls.Add(brand);
            return rail;
        }

        private void Navigate(string destination)
        {
            active = destination;
            string selected = navigation.ContainsKey(active) ? active : "Tools";
            foreach (var item in navigation) item.Value.BackColor = item.Key == selected ? Color.FromArgb(43, 73, 112) : Rail;
            foreach (ToolStripMenuItem item in toolsMenu.Items) item.Checked = item.Name == active;
            title.Text = active == "Overview" ? "System overview" : active;
            page.SuspendLayout();
            while (page.Controls.Count > 0) page.Controls[0].Dispose();
            chart = null;
            switch (active)
            {
                case "Overview": Overview(); break;
                case "Diagnostics": DiagnosticPage(); break;
                case PerformancePage: ComparePerformance(); break;
                case "Startup": Startup(); break;
                case "Outlook & Office": Office(); break;
                case "Security": Security(); break;
                case "Network & Wi-Fi": NetworkPage(); break;
                case "Utilities": UtilityPage(); break;
                case "Reports": ReportPage(); break;
            }
            page.ResumeLayout(true);
        }

        private static void AddMenuItem(ContextMenuStrip menu, string caption, Action handler)
        {
            var item = new ToolStripMenuItem(caption.Replace("&", "&&")) { Name = caption };
            item.Click += delegate { handler(); };
            menu.Items.Add(item);
        }

        private static Button Button(string caption, Action handler, bool primary)
        {
            var button = new Button { Text = caption, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, MinimumSize = new Size(Px(100), Px(33)), Padding = new Padding(Px(10), Px(1), Px(10), Px(1)), FlatStyle = FlatStyle.Flat, ForeColor = primary ? Color.White : Ink, BackColor = primary ? Accent : Color.White, Margin = new Padding(Px(0), Px(0), Px(8), Px(6)), Cursor = Cursors.Hand };
            button.UseMnemonic = false;
            button.FlatAppearance.BorderColor = primary ? Accent : Edge;
            button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(33, 98, 192) : Color.FromArgb(246, 249, 253);
            if (primary)
                button.EnabledChanged += delegate
                {
                    button.BackColor = button.Enabled ? Accent : Color.White;
                    button.FlatAppearance.BorderColor = button.Enabled ? Accent : Edge;
                };
            if (handler != null) button.Click += delegate { handler(); };
            return button;
        }

        private static FlowLayoutPanel Toolbar(params Control[] controls)
        {
            var bar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, FlowDirection = FlowDirection.LeftToRight, Margin = new Padding(Px(0), Px(0), Px(0), Px(7)) };
            bar.Controls.AddRange(controls);
            return bar;
        }

        private static Label Note(string value)
        {
            return new Label { Text = value, AutoSize = true, ForeColor = Muted, Margin = new Padding(Px(0), Px(2), Px(0), Px(8)) };
        }

        private static TableLayoutPanel Grid(int rows, int columns)
        {
            var grid = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = rows, ColumnCount = columns, Margin = Padding.Empty };
            for (int i = 0; i < columns; i++) grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / columns));
            return grid;
        }

        private static TableLayoutPanel Card(string caption, Control content)
        {
            var card = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, BackColor = Color.White, Padding = new Padding(Px(14), Px(10), Px(14), Px(9)), Margin = new Padding(Px(0), Px(0), Px(9), Px(9)), CellBorderStyle = TableLayoutPanelCellBorderStyle.None };
            var heading = new Label { Text = caption, UseMnemonic = false, Dock = DockStyle.Fill, Font = new Font("Segoe UI", 10, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft, ForeColor = Ink };
            card.RowStyles.Add(new RowStyle(SizeType.Absolute, Px(27)));
            card.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            card.Controls.Add(heading, 0, 0);
            content.Dock = DockStyle.Fill;
            card.Controls.Add(content, 0, 1);
            return card;
        }

        private static TextBox TextPane(string text)
        {
            return new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, WordWrap = true, BorderStyle = BorderStyle.None, Text = text, BackColor = Color.White, ForeColor = Ink, Font = new Font("Segoe UI", 10), Dock = DockStyle.Fill };
        }

        private void Overview()
        {
            subtitle.Text = "Live performance, system inventory and the next diagnostic steps";
            var grid = Grid(4, 1);
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, Px(95)));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 55));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 45));
            grid.Controls.Add(Toolbar(Button("Run diagnostics", RunDiagnostics, true)), 0, 0);

            var cards = Grid(1, 3);
            cpuLabel = Value(); memoryLabel = Value(); diskLabel = Value();
            cards.Controls.Add(Card("Processor", cpuLabel), 0, 0);
            cards.Controls.Add(Card("Memory", memoryLabel), 1, 0);
            cards.Controls.Add(Card("Disk active time", diskLabel), 2, 0);
            grid.Controls.Add(cards, 0, 1);
            chart = new MetricChart(history);
            grid.Controls.Add(Card("Recent activity", chart), 0, 2);

            var summary = Grid(1, 2);
            string inventory = assessment == null ? "Run diagnostics to check fixed-drive capacity and health, hardware, and startup applications." : SummaryInventory();
            string findings = assessment == null ? "Findings appear after the diagnostic scan." : SummarizeFindings(assessment.Findings, 3);
            summary.Controls.Add(Card("System, storage & startup", TextPane(inventory)), 0, 0);
            summary.Controls.Add(Card("Priority findings", TextPane(findings)), 1, 0);
            grid.Controls.Add(summary, 0, 3);
            page.Controls.Add(grid);
            if (history.Count > 0) ShowMetric(history[history.Count - 1]);
        }

        private string SummaryInventory()
        {
            var lines = new List<string>();
            foreach (Section section in assessment.Sections)
            {
                if (section.Name.IndexOf("system", StringComparison.OrdinalIgnoreCase) >= 0 || section.Name.IndexOf("hardware", StringComparison.OrdinalIgnoreCase) >= 0 || section.Name.IndexOf("storage", StringComparison.OrdinalIgnoreCase) >= 0 || section.Name.IndexOf("startup", StringComparison.OrdinalIgnoreCase) >= 0)
                    lines.Add(section.Name + "  ·  " + String.Join("  ·  ", section.Lines.Take(2)));
            }
            return lines.Count == 0 ? "See Diagnostics for the collected inventory." : String.Join(Environment.NewLine, lines);
        }

        private static Label Value()
        {
            return new Label { Dock = DockStyle.Fill, Text = "Unavailable", Font = new Font("Segoe UI", 15, FontStyle.Bold), ForeColor = Ink, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
        }

        private void Tick()
        {
            if (active != "Overview" && capturing == null) return;
            Metric latest = meter.Read();
            history.Add(latest);
            if (history.Count > 48) history.RemoveAt(0);
            ShowMetric(latest);
            if (capturing == null) return;
            capture.Add(latest);
            if (capture.Count < 10)
            {
                status.Text = "Recording " + capturing + " the change  ·  " + capture.Count + " of 10 readings";
                return;
            }
            Benchmark measured = Benchmark.Capture(capture, taskTime);
            if (capturing == "before") { before = measured; after = null; } else after = measured;
            status.Text = "Saved the " + capturing + " measurement  ·  " + captureClock.Elapsed.TotalSeconds.ToString("0", CultureInfo.InvariantCulture) + " seconds";
            capturing = null;
            captureClock.Reset();
            taskTime = null;
            if (active == PerformancePage || active == "Reports") Navigate(active);
        }

        private void ShowMetric(Metric latest)
        {
            if (chart == null || chart.IsDisposed) return;
            cpuLabel.Text = Percent(latest.Cpu);
            memoryLabel.Text = latest.Memory.HasValue ? Percent(latest.Memory) + "   ·   " + latest.RamUsed.ToString("0.0") + " / " + latest.RamTotal.ToString("0.0") + " GiB" : "Unavailable";
            diskLabel.Text = Percent(latest.Disk);
            chart.Invalidate();
        }

        private static string Percent(double? value) { return value.HasValue ? value.Value.ToString("0") + "%" : "Unavailable"; }

        private void StartCapture(bool initial)
        {
            if (capturing != null || busy) { Status("Wait for the current operation to finish."); return; }
            if (!initial && before == null) { Status("Record a before measurement first."); return; }
            if (taskClock.IsRunning) { Status("Stop the task timer first."); return; }
            capturing = initial ? "before" : "after";
            capture.Clear();
            meter.Read();
            captureClock.Restart();
            Status("Recording " + capturing + " the change. Do the task you want to measure now.");
            if (active == PerformancePage) Navigate(active);
        }

        private void DiagnosticPage()
        {
            subtitle.Text = "Read-only checks for hardware, Windows, apps and reliability";
            var grid = Grid(3, 1);
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 34));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 66));
            grid.Controls.Add(Toolbar(Button("Run diagnostics", RunDiagnostics, true), Button("Verify Windows files", delegate { AdminAction("Verify Windows system files", "Runs System File Checker in verify-only mode. It requires administrator approval and may take several minutes.", "sfc-verify", null); }, false)), 0, 0);
            grid.Controls.Add(Card("Findings and next steps", TextPane(assessment == null ? "Run the scan to collect findings." : SummarizeFindings(assessment.Findings, 15))), 0, 1);
            grid.Controls.Add(Card("Diagnostic evidence", TextPane(assessment == null ? "Hardware, storage, startup, services, drivers, event groups, Outlook and security will be checked." : Sections(null))), 0, 2);
            page.Controls.Add(grid);
        }

        private string Sections(params string[] namesToMatch)
        {
            if (assessment == null) return "Run diagnostics to collect this information.";
            var selected = assessment.Sections.Where(section => namesToMatch == null || namesToMatch.Any(name => section.Name.IndexOf(name, StringComparison.OrdinalIgnoreCase) >= 0)).ToList();
            return selected.Count == 0 ? "No matching diagnostic section is available." : String.Join(Environment.NewLine + Environment.NewLine, selected.Select(x => x.Name + Environment.NewLine + String.Join(Environment.NewLine, x.Lines)));
        }

        private static string SummarizeFindings(IEnumerable<Finding> items, int maximum)
        {
            var lines = items.Take(maximum).Select(x => x.Severity + "  ·  " + x.Fact + (String.IsNullOrWhiteSpace(x.SuspectedCause) ? "" : "\r\nPossible cause: " + x.SuspectedCause) + (String.IsNullOrWhiteSpace(x.Action) ? "" : "\r\nNext: " + x.Action)).ToArray();
            return lines.Length == 0 ? "No priority finding in the completed checks. Review unavailable checks in the diagnostic evidence." : String.Join("\r\n\r\n", lines);
        }

        private void RunDiagnostics()
        {
            Run("Reading Windows diagnostics…", DiagnosticSession.Read, result =>
            {
                assessment = result;
                Navigate(active);
                Status("Diagnostics complete  ·  " + result.Sections.Count + " sections  ·  " + result.Findings.Count + " findings");
            });
        }

        private void ComparePerformance()
        {
            subtitle.Text = "See how the same task performs before and after a change";
            var grid = Grid(3, 1);
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 66));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 34));
            calibrationLabel = Note(taskClock.IsRunning ? "Task timer running" : taskTime.HasValue ? "Task time: " + taskTime + " s" : "");
            var recordBefore = Button("Record before change", delegate { StartCapture(true); }, before == null);
            var recordAfter = Button("Record after change", delegate { StartCapture(false); }, before != null);
            var taskTimer = Button(taskClock.IsRunning ? "Stop task timer" : "Start task timer", ToggleTaskTimer, false);
            recordBefore.Enabled = capturing == null && !taskClock.IsRunning;
            recordAfter.Enabled = recordBefore.Enabled && before != null;
            taskTimer.Enabled = capturing == null;
            grid.Controls.Add(Toolbar(recordBefore, recordAfter, taskTimer, calibrationLabel), 0, 0);
            string comparison = (before == null ? "Before: pending" : BenchText("Before", before)) + "\r\n" + (after == null ? "After: pending" : BenchText("After", after)) +
                "\r\n\r\n1. Click Record before change, then do the slow task, such as opening Outlook." +
                "\r\n2. Make one change. Click Record after change and repeat the same task." +
                "\r\n\r\nEach recording measures CPU, memory and disk use for about 12 seconds. For a task that takes longer, the optional task timer saves its duration with your next recording.";
            grid.Controls.Add(Card("Before and after measurements", TextPane(comparison)), 0, 1);
            var repair = Grid(2, 1);
            repair.RowStyles.Add(new RowStyle(SizeType.AutoSize)); repair.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            repair.Controls.Add(Toolbar(Button("Repair Windows system files", delegate { AdminAction("Repair Windows system files", "Runs sfc /scannow with UAC. Windows may replace corrupt protected system files. Individual file replacements have no built-in undo. Run verification first and use this only if the evidence supports it.", "sfc-repair", null); }, false), Button("Open resource monitor", delegate { Launch(Path.Combine(Environment.SystemDirectory, "resmon.exe"), ""); }, false)), 0, 0);
            repair.Controls.Add(TextPane("Use Resource Monitor to identify the process behind high CPU, memory or disk use. Use Windows-file repair when System File Checker reports integrity problems."), 0, 1);
            grid.Controls.Add(Card("Targeted actions", repair), 0, 2);
            page.Controls.Add(grid);
        }

        private void ToggleTaskTimer()
        {
            if (capturing != null) { Status("Finish recording performance before timing a task."); return; }
            if (taskClock.IsRunning) { taskClock.Stop(); taskTime = (int)Math.Round(taskClock.Elapsed.TotalSeconds); }
            else { taskTime = null; taskClock.Restart(); }
            Navigate(active);
        }

        private static string BenchText(string name, Benchmark sample)
        {
            return name + "   CPU " + Percent(sample.Cpu) + "   RAM " + Percent(sample.Memory) + "   Disk " + Percent(sample.Disk) + (sample.TaskSeconds.HasValue ? "   Task " + sample.TaskSeconds + " s" : "");
        }

        private void Startup()
        {
            subtitle.Text = "Review sign-in load before making changes";
            SimplePage(Toolbar(Button("Refresh inventory", RunDiagnostics, true), Button("Open Windows Startup Apps", delegate { Guided("Open Startup Apps", "Windows Settings lets you turn supported startup apps off and back on individually. Review the role of each item with the customer before changing it.", "startup-settings", "ms-settings:startupapps", ""); }, false)), "Startup applications", Sections("startup"));
        }

        private void Office()
        {
            subtitle.Text = "Isolate slow classic Outlook startup, add-ins and local data-file issues";
            var bar = Toolbar(Button("Open classic Outlook in safe mode", delegate { OfficeAction(false); }, true), Button("Open Office repair settings", delegate { Guided("Open Office repair settings", "Save work and close Office first. Select Microsoft 365 or Office, choose Modify, and start with Quick Repair where offered. Online Repair needs internet and may reinstall Office. Windows asks again before repair begins.", "office-repair-settings", Path.Combine(Environment.SystemDirectory, "control.exe"), "appwiz.cpl"); }, false), Button("Open Inbox Repair Tool", delegate { OfficeAction(true); }, false));
            string guidance = "1. Time the slow action in classic Outlook. Use Tools > Performance comparison if you want resource measurements.\r\n2. Close Outlook normally and repeat the action in safe mode. If faster, review COM add-ins one at a time in File > Options > Add-ins. Re-enable each add-in if the test does not help.\r\n3. Check low disk space, recent Office crashes, indexing or sync activity before choosing Office Quick Repair. Use Inbox Repair for suspected PST corruption and make a backup first.\r\n\r\n";
            SimplePage(bar, "Outlook and Office evidence", guidance + Sections("outlook", "office", "crash"));
        }

        private void OfficeAction(bool inboxRepair)
        {
            if (Actions.OutlookRunning()) { Warn("Close classic Outlook normally, then try again."); return; }
            string path = Actions.FindOffice(inboxRepair ? "SCANPST.EXE" : "OUTLOOK.EXE");
            if (path == null) { Warn(inboxRepair ? "The Microsoft Inbox Repair Tool was not found in the Office installation." : "Classic Outlook was not found in the Office installation. New Outlook does not use this safe-mode switch."); return; }
            if (inboxRepair)
                Guided("Open Inbox Repair Tool", "Use this only when a local Outlook data file is suspected to be corrupt. Make a separate backup first and retain the backup option in the Microsoft tool. You choose the file and confirm any repair in that tool.", "outlook-inbox-repair", path, "");
            else
                Guided("Open classic Outlook in safe mode", "Starts one session in classic Outlook safe mode. Close it and reopen Outlook normally when testing is complete.", "outlook-safe-mode", path, "/safe");
        }

        private void Security()
        {
            subtitle.Text = "Review the protection state reported by Windows";
            SimplePage(Toolbar(Button("Refresh inventory", RunDiagnostics, true), Button("Open Windows Security", delegate { Launch("windowsdefender:", ""); }, false)), "Security posture", Sections("security", "defender", "firewall"));
        }

        private void SimplePage(Control toolbar, string caption, string text)
        {
            var grid = Grid(2, 1);
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            grid.Controls.Add(toolbar, 0, 0);
            grid.Controls.Add(Card(caption, TextPane(text)), 0, 1);
            page.Controls.Add(grid);
        }

        private void NetworkPage()
        {
            subtitle.Text = "Measure the wireless link, local gateway and internet path separately";
            var adapters = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = Px(243), DropDownWidth = Px(335), Margin = new Padding(Px(0), Px(2), Px(9), Px(6)) };
            if (network != null)
            {
                foreach (Adapter adapter in network.Adapters) adapters.Items.Add(adapter);
                for (int i = 0; i < adapters.Items.Count; i++) if (((Adapter)adapters.Items[i]).Id == (selectedAdapter ?? network.Active)) { adapters.SelectedIndex = i; break; }
            }
            if (adapters.SelectedIndex < 0 && adapters.Items.Count > 0) adapters.SelectedIndex = 0;
            if (adapters.SelectedItem != null) selectedAdapter = ((Adapter)adapters.SelectedItem).Id;
            adapters.Enabled = adapters.Items.Count > 0;
            adapters.SelectedIndexChanged += delegate { if (adapters.SelectedItem != null) { selectedAdapter = ((Adapter)adapters.SelectedItem).Id; Status("Adapter selected. Run LAN checks to refresh its evidence."); } };
            var grid = Grid(4, 1);
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 66));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 34));
            grid.Controls.Add(Toolbar(adapters, Button("Run LAN checks", delegate { RunNetwork(false, false); }, true), Button("Test DNS & internet", delegate { RunNetwork(true, false); }, false), Button("Test internet speed", delegate { RunNetwork(true, true); }, false)), 0, 0);
            grid.Controls.Add(Toolbar(Button("Scan nearby channels", delegate { RunNetwork(false, false, true); }, false), Button("Save before", delegate { SaveNetwork(true); }, false), Button("Save after", delegate { SaveNetwork(false); }, false), Button("Compare", CompareNetwork, false), Button("Network repair options", NetworkRepairs, false)), 0, 1);
            string body = network == null ? "Run LAN checks to inspect Wi-Fi adapters, the connected link, nearby channel counts and the gateway. If Windows asks for location access, you can decline and still use the other checks.\r\n\r\nFor a Panda USB adapter, connect it and select it after Windows recognizes its driver. A wired or VPN route can affect internet results." : String.Join("\r\n", network.Lines);
            grid.Controls.Add(Card("Adapter, radio and probe measurements", TextPane(body)), 0, 2);
            string changes = (netBefore == null ? "Before: pending" : "Before: " + netBefore.Scope + " saved") + "   ·   " + (netAfter == null ? "After: pending" : "After: " + netAfter.Scope + " saved");
            grid.Controls.Add(Card("Findings and saved benchmarks", TextPane(changes + "\r\n\r\n" + (network == null ? "Repeat a probe with the same adapter and test scope to compare before and after." : SummarizeFindings(network.Findings, 8)))), 0, 3);
            page.Controls.Add(grid);
        }

        private void RunNetwork(bool internet, bool speed, bool refreshNearby = false)
        {
            if (busy || capturing != null) { Status("Wait for the current operation to finish."); return; }
            if (internet && !Confirm(speed ? "Run internet speed test" : "Run internet and DNS probes", speed ? "Sends synthetic test traffic to Cloudflare and queries configured DNS. The speed test uses about 10 MiB download and 2 MiB upload. Cloudflare can see the connection's public IP. Diagnostic reports are kept local." : "Pings a public address and queries configured DNS for example.com. Resolvers and network providers can see this traffic. Diagnostic reports are kept local.")) return;
            Guid? selected = selectedAdapter;
            Run(internet ? "Measuring the network and internet path…" : "Reading adapters and measuring the local gateway…", () => Network.Scan(selected, internet, speed, refreshNearby), result =>
            {
                network = result;
                selectedAdapter = result.Active;
                Navigate(active);
                Status("Network checks complete");
            });
        }

        private void SaveNetwork(bool initial)
        {
            if (network == null || selectedAdapter != network.Active) { Status("Run checks for the selected adapter first."); return; }
            if (!initial && (netBefore == null || Object.ReferenceEquals(netBefore, network) || netBefore.Active != network.Active)) { Status("Save a before benchmark and run fresh checks on the same adapter first."); return; }
            if (!initial && netBefore.Scope != network.Scope) { Status("Repeat the same test type before saving the after benchmark."); return; }
            if (initial) { netBefore = network; netAfter = null; } else netAfter = network;
            Navigate(active);
            Status(initial ? "Network before benchmark saved." : "Network after benchmark saved.");
        }

        private void CompareNetwork()
        {
            if (netBefore == null) { Status("Save a network before benchmark first."); return; }
            using (var dialog = new Form { Text = "Network comparison · " + netBefore.Scope, StartPosition = FormStartPosition.CenterParent, Size = new Size(Px(900), Px(480)), Font = Font, Padding = new Padding(Px(12)), ForeColor = Ink, BackColor = Soft, ShowInTaskbar = false })
            {
                var row = Grid(1, 2);
                row.Controls.Add(Card("Before", TextPane(String.Join("\r\n", netBefore.Lines))), 0, 0);
                row.Controls.Add(Card("After", TextPane(netAfter == null ? "Repeat the same test with the same adapter, then save the after benchmark." : String.Join("\r\n", netAfter.Lines))), 1, 0);
                dialog.Controls.Add(row);
                dialog.ShowDialog(this);
            }
        }

        private void NetworkRepairs()
        {
            Guid? target = selectedAdapter;
            using (var dialog = new Form { Text = "Network repair options", Owner = this, StartPosition = FormStartPosition.CenterParent, Size = new Size(Px(570), Px(395)), MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false, Font = Font, ForeColor = Ink, BackColor = Soft })
            {
                var list = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(Px(15)), AutoScroll = true };
                list.Controls.Add(Note("Select an action that addresses an observed problem."));
                Action<string, string, string, Guid?> add = (caption, detail, key, id) =>
                {
                    var button = Button(caption, delegate { dialog.Close(); AdminAction(caption, detail, key, id); }, false);
                    button.Enabled = key == "flush-dns" || id.HasValue;
                    list.Controls.Add(button);
                };
                add("Flush Windows DNS cache", "Useful when name resolution stays stale after a DNS change. Cached records are cleared and repopulate with normal use. This does not change DNS servers.", "flush-dns", null);
                add("Renew selected adapter’s DHCP lease", "Requests a new lease for this adapter. It can briefly interrupt the connection or change its assigned address. Use for DHCP or address problems.", "renew-adapter", target);
                add("Restart selected adapter", "Briefly interrupts connectivity on the selected adapter. Use for a stuck adapter. Avoid running this through a remote session that uses that link.", "restart-adapter", target);
                add("Disable selective suspend on selected adapter", "Use as a trial when disconnects follow idle or sleep. Works where the Windows driver exposes selective suspend, may use more battery, and can briefly disconnect the adapter. The original setting is saved for restore.", "disable-suspend", target);
                add("Restore selected adapter’s power setting", "Restores the selective-suspend setting saved by WindowsUtil for this adapter. May briefly disconnect it.", "restore-suspend", target);
                var check = Button("Read selected adapter’s power setting", delegate
                {
                    dialog.Close();
                    Run("Reading adapter power management…", () => Network.PowerState(target.Value), result => { MessageBox.Show(this, result, Text, MessageBoxButtons.OK, MessageBoxIcon.Information); Status("Adapter power check finished."); });
                }, false);
                check.Enabled = target.HasValue;
                list.Controls.Add(check);
                list.Controls.Add(Button("Open Device Manager", delegate { dialog.Close(); Launch(Path.Combine(Environment.SystemDirectory, "devmgmt.msc"), ""); }, false));
                dialog.Controls.Add(list);
                dialog.ShowDialog(this);
            }
        }

        private void UtilityPage()
        {
            subtitle.Text = "Portable tools, installed versions and verified updates";
            if (releases == null) releases = Utilities.Installed();
            var table = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, HideSelection = false, MultiSelect = false, BorderStyle = BorderStyle.None, HeaderStyle = ColumnHeaderStyle.Nonclickable };
            table.Columns.Add("Utility", Px(177)); table.Columns.Add("Installed", Px(84)); table.Columns.Add("Available", Px(92)); table.Columns.Add("Details", Px(390));
            foreach (ToolRelease release in releases)
            {
                var item = new ListViewItem(new[] { release.Name, release.Installed, release.Available, release.Notes }) { Tag = release };
                table.Items.Add(item);
            }
            Func<ToolRelease> selected = () => table.SelectedItems.Count == 1 ? table.SelectedItems[0].Tag as ToolRelease : null;
            var grid = Grid(3, 1);
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize)); grid.RowStyles.Add(new RowStyle(SizeType.AutoSize)); grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            grid.Controls.Add(Toolbar(Button("Check official sources", delegate { Run("Checking official utility sources…", Utilities.Check, result => { releases = result; Navigate(active); Status("Official-source check complete."); }); }, true), Button("Open selected utility", delegate { ToolRelease item = selected(); if (item == null) { Status("Select a utility first."); return; } try { Utilities.Open(item); } catch (Exception ex) { Warn(ex.Message); } }, false), Button("Update selected", delegate { ToolRelease item = selected(); if (item == null) Status("Select a utility first."); else UpdateTools(new[] { item }); }, false), Button("Update all utilities", delegate { UpdateTools(releases); }, false)), 0, 0);
            grid.Controls.Add(Toolbar(Button("Install WindowsUtil update from file", UpdateCore, false), Note("WindowsUtil " + Assembly.GetExecutingAssembly().GetName().Version.ToString(3))), 0, 1);
            grid.Controls.Add(Card("Tool library", table), 0, 2);
            page.Controls.Add(grid);
        }

        private void UpdateTools(ToolRelease[] targets)
        {
            if (busy || capturing != null) { Status("Wait for the current operation to finish."); return; }
            if (!Confirm("Update portable utilities", "Downloads selected packages from official sources, verifies them and updates the copies in the WindowsUtil Tools folder. Close portable utilities first. Review and accept any vendor license before using its tools.")) return;
            Run("Downloading and verifying selected utilities…", () => Utilities.Update(targets), result =>
            {
                releases = Utilities.Installed();
                Navigate(active);
                MessageBox.Show(this, result, Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                Status("Utility update attempt finished.");
            });
        }

        private void UpdateCore()
        {
            if (busy || capturing != null) { Status("Wait for the current operation to finish."); return; }
            using (var file = new OpenFileDialog { Title = "Choose a trusted newer WindowsUtil executable", Filter = "WindowsUtil executable (*.exe)|*.exe", CheckFileExists = true })
            {
                if (file.ShowDialog(this) != DialogResult.OK) return;
                string expected;
                using (var prompt = new Form { Text = "Verify WindowsUtil update", StartPosition = FormStartPosition.CenterParent, Size = new Size(Px(570), Px(166)), FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false, Font = Font, Padding = new Padding(Px(13)) })
                {
                    var input = new TextBox { Dock = DockStyle.Top, MaxLength = 64 };
                    var label = Note("Paste the SHA-256 supplied separately by the release publisher."); label.Dock = DockStyle.Top;
                    var ok = Button("Verify and update", delegate { }, true); ok.DialogResult = DialogResult.OK; ok.Dock = DockStyle.Bottom;
                    prompt.Controls.Add(ok); prompt.Controls.Add(input); prompt.Controls.Add(label); prompt.AcceptButton = ok;
                    if (prompt.ShowDialog(this) != DialogResult.OK) return;
                    expected = input.Text.Trim();
                }
                try
                {
                    Version next = CoreUpdate.Validate(file.FileName, expected);
                    if (!Confirm("Apply WindowsUtil update", "Updates WindowsUtil to " + next + ", retains the previous launcher and closes the app. Save any diagnostic reports first.")) return;
                    CoreUpdate.Stage(file.FileName, expected);
                    Close();
                }
                catch (Exception ex) { Warn(ex.Message); }
            }
        }

        private void ReportPage()
        {
            subtitle.Text = "Review, copy or save your diagnostic report";
            var copy = Button("Copy report", CopyReport, true);
            var save = Button("Save report   ▾", null, false);
            save.AccessibleName = "Save report format";
            save.Click += delegate { saveMenu.Show(save, new Point(0, save.Height)); };
            copy.Enabled = save.Enabled = HasEvidence;
            SimplePage(Toolbar(copy, save), "Report preview", HasEvidence ? Reports.Markdown(assessment, network, before, after, netBefore, netAfter, false) : "Run diagnostics, check the network or record performance to create a report. WindowsUtil removes customer identifiers by default.");
        }

        private bool HasEvidence { get { return assessment != null || network != null || before != null || after != null; } }

        private void CopyReport()
        {
            if (!HasEvidence) { Status("Collect diagnostic evidence before copying a report."); return; }
            try
            {
                var data = new DataObject();
                data.SetText(Reports.Markdown(assessment, network, before, after, netBefore, netAfter, false), TextDataFormat.UnicodeText);
                using (var excludeFromHistoryAndSync = new MemoryStream(new byte[] { 1 }))
                {
                    data.SetData("ExcludeClipboardContentFromMonitorProcessing", false, excludeFromHistoryAndSync);
                    Clipboard.SetDataObject(data, true, 4, 60);
                }
                Status("Report copied to the clipboard.");
            }
            catch (Exception ex) { Warn("Could not copy the report. " + ex.Message); }
        }

        private void Export(string extension, bool detailed)
        {
            if (!HasEvidence) { Status("Collect diagnostic evidence before exporting a report."); return; }
            using (var picker = new SaveFileDialog { Filter = extension.ToUpperInvariant() + " report (*." + extension + ")|*." + extension, DefaultExt = extension, AddExtension = true, InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), FileName = "WindowsUtil-" + (detailed && extension == "md" ? "Detailed-" : "") + DateTime.Now.ToString("yyyyMMdd-HHmm", CultureInfo.InvariantCulture) + "." + extension, OverwritePrompt = true })
            {
                if (picker.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    string text;
                    if (extension == "html") text = Reports.Html(assessment, network, before, after, netBefore, netAfter);
                    else if (extension == "json") text = Reports.Json(assessment, network, before, after, netBefore, netAfter);
                    else text = Reports.Markdown(assessment, network, before, after, netBefore, netAfter, detailed);
                    File.WriteAllText(picker.FileName, text, new UTF8Encoding(false));
                    Status("Report saved to the selected location.");
                }
                catch (Exception ex) { Warn("Could not save the report. " + ex.Message); }
            }
        }

        private void AdminAction(string caption, string explanation, string id, Guid? target)
        {
            if (busy || capturing != null) { Status("Wait for the current operation to finish."); return; }
            if (!Confirm(caption, explanation)) return;
            Run("Waiting for Windows to complete the requested action…", () => Actions.Admin(id, target), result => Status(result));
        }

        private void Guided(string caption, string explanation, string id, string file, string arguments)
        {
            if (!Confirm(caption, explanation)) return;
            try { Actions.Log(id, "confirmed"); Actions.Open(file, arguments); Actions.Log(id, "opened; changes take place separately in Windows or Office"); Status(caption + " requested."); }
            catch (Exception ex) { Warn(ex.Message); }
        }

        private void Launch(string file, string arguments)
        {
            try { Actions.Open(file, arguments); }
            catch (Exception ex) { Warn(ex.Message); }
        }

        private void Run<T>(string label, Func<T> operation, Action<T> success)
        {
            if (busy || capturing != null) { Status("Wait for the current operation to finish."); return; }
            busy = true;
            UseWaitCursor = true;
            Status(label);
            Task.Factory.StartNew(operation).ContinueWith(task =>
            {
                busy = false;
                UseWaitCursor = false;
                if (IsDisposed) return;
                if (task.IsFaulted) { Warn(task.Exception.GetBaseException().Message); Status("Action did not finish."); }
                else
                {
                    try { success(task.Result); }
                    catch (Exception ex) { Warn(ex.Message); Status("Could not display the result."); }
                }
            }, TaskScheduler.FromCurrentSynchronizationContext());
        }

        private void Status(string message) { status.Text = message; }
        private bool Confirm(string caption, string text) { return MessageBox.Show(this, text, caption, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes; }
        private void Warn(string text) { MessageBox.Show(this, text, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning); }

        private sealed class MetricChart : Control
        {
            private readonly List<Metric> values;
            private readonly Color[] colors = { Accent, Teal, Purple };
            private readonly string[] labels = { "CPU", "RAM", "Disk" };

            public MetricChart(List<Metric> values)
            {
                this.values = values;
                DoubleBuffered = true;
                ResizeRedraw = true;
                BackColor = Color.White;
                AccessibleName = "Line chart of processor, memory and disk activity";
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                base.OnPaint(e);
                if (Width < Px(100) || Height < Px(48)) return;
                var g = e.Graphics;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                Rectangle plot = Rectangle.FromLTRB(Px(40), Px(8), Width - Px(10), Height - Px(28));
                using (var rule = new Pen(Edge))
                using (var text = new SolidBrush(Muted))
                {
                    for (int i = 0; i <= 2; i++)
                    {
                        float y = plot.Top + i * plot.Height / 2f;
                        g.DrawLine(rule, plot.Left, y, plot.Right, y);
                        if (plot.Height > Px(43) || i != 1) g.DrawString((100 - i * 50) + "%", Font, text, 0, y - Px(7));
                    }
                    for (int lane = 0; lane < colors.Length; lane++)
                    {
                        int series = lane;
                        using (var pen = new Pen(colors[lane], Px(2)))
                        {
                            int legend = Px(43 + lane * 70);
                            g.DrawLine(pen, legend, Height - Px(13), legend + Px(13), Height - Px(13));
                            g.DrawString(labels[lane], Font, text, legend + Px(17), Height - Px(21));
                            PointF? prev = null;
                            for (int i = 0; i < values.Count; i++)
                            {
                                double? v = series == 0 ? values[i].Cpu : series == 1 ? values[i].Memory : values[i].Disk;
                                if (!v.HasValue) { prev = null; continue; }
                                float x = plot.Left + (47 - values.Count + 1 + i) * plot.Width / 47f;
                                var point = new PointF(x, plot.Bottom - (float)(v.Value / 100) * plot.Height);
                                if (prev.HasValue) g.DrawLine(pen, prev.Value, point);
                                prev = point;
                            }
                        }
                    }
                }
            }
        }
    }
}
