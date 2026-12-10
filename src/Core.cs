using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("WindowsUtil")]
[assembly: AssemblyProduct("WindowsUtil")]
[assembly: AssemblyCompany("CureTech")]
[assembly: AssemblyVersion("1.0.1.0")]
[assembly: AssemblyFileVersion("1.0.1.0")]
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace WindowsUtil
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length == 3 && args[0] == "--repair") return Actions.Worker(args[1], args[2]);
            if (args.Length == 5 && args[0] == "--finish-core-update") return CoreUpdate.Finish(args[1], args[2], args[3], args[4]);
            if (args.Length == 2 && args[0] == "--self-test") return SmokeTest.Run(args[1]);
            Application.Run(new Dashboard());
            return 0;
        }
    }

    public sealed class Benchmark
    {
        public double? Cpu, Memory, Disk;
        public int Samples;
        public DateTime Captured;
        public int? TaskSeconds;

        internal static Benchmark Capture(List<Metric> items, int? seconds)
        {
            return new Benchmark { Cpu = Average(items, x => x.Cpu), Memory = Average(items, x => x.Memory), Disk = Average(items, x => x.Disk), Samples = items.Count, Captured = DateTime.Now, TaskSeconds = seconds };
        }

        private static double? Average(List<Metric> items, Func<Metric, double?> select)
        {
            double sum = 0;
            int count = 0;
            foreach (Metric metric in items)
            {
                double? value = select(metric);
                if (value.HasValue) { sum += value.Value; count++; }
            }
            return count == 0 ? (double?)null : Math.Round(sum / count, 1);
        }
    }

    internal sealed class Metric
    {
        public double? Cpu, Memory, Disk;
        public double RamUsed, RamTotal;
    }

    internal sealed class Meter : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryStatus
        {
            public uint Size, Load;
            public ulong Total, Available, Page, FreePage, Virtual, FreeVirtual, Extended;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct CounterValue
        {
            [FieldOffset(0)] public uint Status;
            [FieldOffset(8)] public double Value;
        }

        [DllImport("kernel32.dll")] private static extern bool GetSystemTimes(out ulong idle, out ulong kernel, out ulong user);
        [DllImport("kernel32.dll")] private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhOpenQuery(string source, IntPtr data, out IntPtr query);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhAddEnglishCounter(IntPtr query, string path, IntPtr data, out IntPtr counter);
        [DllImport("pdh.dll")] private static extern uint PdhCollectQueryData(IntPtr query);
        [DllImport("pdh.dll")] private static extern uint PdhGetFormattedCounterValue(IntPtr counter, uint format, IntPtr type, out CounterValue value);
        [DllImport("pdh.dll")] private static extern uint PdhCloseQuery(IntPtr query);

        private IntPtr query, disk;
        private ulong lastIdle, lastTotal;
        private bool hasDiskSample;

        public Meter()
        {
            if (PdhOpenQuery(null, IntPtr.Zero, out query) == 0)
                PdhAddEnglishCounter(query, @"\PhysicalDisk(_Total)\% Idle Time", IntPtr.Zero, out disk);
        }

        public Metric Read()
        {
            var metric = new Metric();
            ulong idle, kernel, user;
            if (GetSystemTimes(out idle, out kernel, out user))
            {
                ulong total = kernel + user;
                if (total > lastTotal && lastTotal > 0 && idle >= lastIdle)
                    metric.Cpu = Percent(100.0 * (1.0 - (double)(idle - lastIdle) / (total - lastTotal)));
                lastTotal = total;
                lastIdle = idle;
            }
            var ram = new MemoryStatus { Size = (uint)Marshal.SizeOf(typeof(MemoryStatus)) };
            if (GlobalMemoryStatusEx(ref ram) && ram.Total > 0)
            {
                metric.RamTotal = ram.Total / 1073741824.0;
                metric.RamUsed = (ram.Total - ram.Available) / 1073741824.0;
                metric.Memory = Percent(100.0 * metric.RamUsed / metric.RamTotal);
            }
            if (disk != IntPtr.Zero && PdhCollectQueryData(query) == 0)
            {
                CounterValue value;
                if (hasDiskSample && PdhGetFormattedCounterValue(disk, 0x200, IntPtr.Zero, out value) == 0 && value.Status <= 1)
                    metric.Disk = Percent(100 - value.Value);
                hasDiskSample = true;
            }
            return metric;
        }

        private static double Percent(double value) { return Math.Max(0.0, Math.Min(100.0, value)); }
        public void Dispose() { if (query != IntPtr.Zero) PdhCloseQuery(query); }
    }

    internal static class DiagnosticSession
    {
        public static Assessment Read()
        {
            using (var meter = new Meter())
            {
                meter.Read();
                var duration = Stopwatch.StartNew();
                Assessment assessment = Diagnostics.Run();
                if (duration.ElapsedMilliseconds < 1000)
                    System.Threading.Thread.Sleep((int)(1000 - duration.ElapsedMilliseconds));
                Metric sample = meter.Read();
                var section = new Section("Performance snapshot");
                section.Lines.Add("Observed during the " + duration.Elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " s diagnostic scan. Use a workload capture to compare task performance.");
                AddMeasurement(section, "Processor utilization", sample.Cpu);
                AddMeasurement(section, "Physical memory usage", sample.Memory);
                AddMeasurement(section, "Disk active time (all fixed and attached drives)", sample.Disk);
                assessment.Sections.Insert(1, section);
                return assessment;
            }
        }

        private static void AddMeasurement(Section section, string label, double? percent)
        {
            if (!percent.HasValue) section.Missing(label, "Windows counter unavailable");
            else section.Lines.Add(label + ": " + percent.Value.ToString("0.0", CultureInfo.InvariantCulture) + "%.");
        }
    }

    internal static class Actions
    {
        public static string BasePath { get { return AppDomain.CurrentDomain.BaseDirectory; } }
        public static string LocalPath { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CureTech", "WindowsUtil"); } }
        public static string LogPath { get { return Path.Combine(LocalPath, "actions.log"); } }

        public static void Log(string action, string status)
        {
            Directory.CreateDirectory(LocalPath);
            File.AppendAllText(LogPath, DateTimeOffset.Now.ToString("o", CultureInfo.InvariantCulture) + "\t" + action + "\t" + status + Environment.NewLine, new UTF8Encoding(false));
        }

        public static void Open(string file, string arguments)
        {
            Process.Start(new ProcessStartInfo(file, arguments) { UseShellExecute = true, WorkingDirectory = Environment.SystemDirectory });
        }

        public static string Admin(string action, Guid? adapter)
        {
            Log(action, "confirmed");
            try
            {
                using (var process = Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--repair " + action + " " + (adapter.HasValue ? adapter.Value.ToString("D") : "none")) { UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.SystemDirectory }))
                {
                    process.WaitForExit();
                    Log(action, process.ExitCode == 0 ? "finished" : "failed (" + process.ExitCode + ")");
                    return process.ExitCode == 0 ? "Action finished. Review the result and run the relevant checks again." : "Action did not complete successfully. Review the result displayed by WindowsUtil.";
                }
            }
            catch
            {
                Log(action, "launch cancelled or failed");
                throw;
            }
        }

        internal static int Worker(string action, string target)
        {
            try
            {
                string result;
                Guid adapter;
                switch (action)
                {
                    case "sfc-verify": result = RunSfc("/verifyonly"); break;
                    case "sfc-repair": result = RunSfc("/scannow"); break;
                    case "flush-dns": result = Network.FlushDns(); break;
                    case "renew-adapter":
                    case "restart-adapter":
                    case "disable-suspend":
                    case "restore-suspend":
                        if (!Guid.TryParseExact(target, "D", out adapter)) throw new InvalidOperationException("No valid adapter was selected.");
                        if (action == "renew-adapter") result = Network.Renew(adapter);
                        else if (action == "restart-adapter") result = Network.Restart(adapter);
                        else result = Network.ChangePower(adapter, action == "restore-suspend");
                        break;
                    default: return 2;
                }
                MessageBox.Show(result, "WindowsUtil · Action result", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "WindowsUtil · Action could not finish", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
        }

        private static string RunSfc(string argument)
        {
            using (var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sfc.exe"), argument) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, StandardOutputEncoding = Encoding.Unicode, WorkingDirectory = Environment.SystemDirectory }))
            {
                string output = process.StandardOutput.ReadToEnd().Replace("\0", "");
                process.WaitForExit();
                string[] lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                var summary = new List<string>();
                foreach (string line in lines)
                {
                    if (!Regex.IsMatch(line, @"^\s*[^\d\s]*\s*\d+\s*%") && !Regex.IsMatch(line, @"\d+\s*%")) summary.Add(line.Trim());
                }
                string text = String.Join(Environment.NewLine, summary.GetRange(Math.Max(0, summary.Count - 4), Math.Min(4, summary.Count)));
                if (text.Length > 900) text = text.Substring(text.Length - 900);
                if (process.ExitCode != 0) throw new InvalidOperationException("System File Checker returned " + process.ExitCode + ".\n\n" + text);
                return "System File Checker finished.\n\n" + (text.Trim().Length > 0 ? text : "See the Windows CBS log for the result.");
            }
        }

        public static string FindOffice(string name)
        {
            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                try
                {
                    using (RegistryKey local = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    using (RegistryKey key = local.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\OUTLOOK.EXE"))
                    {
                        var outlook = key == null ? null : key.GetValue(null) as string;
                        if (!String.IsNullOrWhiteSpace(outlook) && Path.IsPathRooted(outlook.Trim('"')))
                        {
                            string candidate = Path.Combine(Path.GetDirectoryName(outlook.Trim('"')), name);
                            if (TrustedOffice(candidate)) return candidate;
                        }
                    }
                }
                catch (ArgumentException) { }
                catch (UnauthorizedAccessException) { }
            }
            foreach (Environment.SpecialFolder folder in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
            {
                string root = Environment.GetFolderPath(folder);
                if (String.IsNullOrWhiteSpace(root)) continue;
                foreach (string relative in new[] { @"Microsoft Office\root\Office16", @"Microsoft Office\Office16", @"Microsoft Office\Office15" })
                {
                    string candidate = Path.Combine(root, relative, name);
                    if (TrustedOffice(candidate)) return candidate;
                }
            }
            return null;
        }

        private static bool TrustedOffice(string path)
        {
            foreach (Environment.SpecialFolder folder in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
            {
                string root = Environment.GetFolderPath(folder);
                if (root.Length > 0 && Path.GetFullPath(path).StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase) && File.Exists(path)) return true;
            }
            return false;
        }

        public static bool OutlookRunning()
        {
            Process[] processes = Process.GetProcessesByName("OUTLOOK");
            foreach (Process process in processes) process.Dispose();
            return processes.Length > 0;
        }
    }

    internal static class CoreUpdate
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileEx(string existing, string replacement, int flags);

        public static string Hash(string file)
        {
            using (var sha = SHA256.Create())
            using (var stream = File.OpenRead(file))
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
        }

        public static Version Validate(string file, string expected)
        {
            if (!Regex.IsMatch(expected ?? "", "^[a-fA-F0-9]{64}$") || !Hash(file).Equals(expected, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The executable does not match the supplied SHA-256.");
            var identity = AssemblyName.GetAssemblyName(file);
            if (identity.Name != "WindowsUtil" || identity.Version <= Assembly.GetExecutingAssembly().GetName().Version)
                throw new InvalidDataException("Select an authenticated WindowsUtil build newer than the running version.");
            return identity.Version;
        }

        public static void Stage(string file, string expected)
        {
            Validate(file, expected);
            string root = Actions.BasePath;
            string id = Guid.NewGuid().ToString("N");
            string staged = Path.Combine(root, ".WindowsUtil-incoming-" + id + ".exe");
            string helper = Path.Combine(Path.GetTempPath(), "WindowsUtil-update-" + id + ".exe");
            File.Copy(file, staged, false);
            try
            {
                Validate(staged, expected);
                File.Copy(Application.ExecutablePath, helper, false);
                string arguments = "--finish-core-update " + Process.GetCurrentProcess().Id + " \"" + Application.ExecutablePath + "\" " + expected + " " + id;
                Process.Start(new ProcessStartInfo(helper, arguments) { UseShellExecute = false, WorkingDirectory = Environment.SystemDirectory });
            }
            catch
            {
                File.Delete(staged);
                if (File.Exists(helper)) File.Delete(helper);
                throw;
            }
        }

        internal static int Finish(string pidText, string executable, string expected, string id)
        {
            string staged = null;
            try
            {
                int pid;
                Guid token;
                if (!Guid.TryParseExact(id, "N", out token) || !Int32.TryParse(pidText, out pid) || !Path.GetFileName(executable).Equals("WindowsUtil.exe", StringComparison.OrdinalIgnoreCase)) return 2;
                string dir = Path.GetDirectoryName(executable);
                staged = Path.Combine(dir, ".WindowsUtil-incoming-" + token.ToString("N") + ".exe");
                try { using (var owner = Process.GetProcessById(pid)) if (!owner.WaitForExit(20000)) return 1; }
                catch (ArgumentException) { }
                Validate(staged, expected);
                Replace(executable, staged);
                MessageBox.Show("WindowsUtil is updated. Reopen WindowsUtil.exe from the USB. The previous executable has been retained.", "WindowsUtil");
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show("The update could not finish. " + ex.Message, "WindowsUtil", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
            finally
            {
                if (staged != null)
                    try { File.Delete(staged); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
            }
        }

        internal static void Replace(string executable, string staged)
        {
            string previous = Path.Combine(Path.GetDirectoryName(executable), "WindowsUtil.previous.exe");
            File.Copy(executable, previous, true);
            if (!MoveFileEx(staged, executable, 1 | 8)) throw new System.ComponentModel.Win32Exception();
        }
    }
}
