using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace WindowsUtil
{
    internal sealed class Assessment
    {
        public DateTime Captured = DateTime.UtcNow;
        public List<Section> Sections = new List<Section>();
        public List<Finding> Findings = new List<Finding>();
    }

    internal sealed class Section
    {
        public string Name;
        public string Status = "completed";
        public List<string> Lines = new List<string>();

        public Section() { }
        public Section(string name) { Name = name; }

        public void Missing(string check, string reason)
        {
            Status = "partial";
            Lines.Add(check + " unavailable: " + reason);
        }
    }

    internal sealed class Finding
    {
        public string Severity, Fact, SuspectedCause, Action;

        public Finding() { }
        public Finding(string severity, string fact, string suspectedCause, string action)
        {
            Severity = severity;
            Fact = fact;
            SuspectedCause = suspectedCause;
            Action = action;
        }
    }

    internal static class Diagnostics
    {
        private const string Cim = @"root\CIMV2";
        private const string Storage = @"root\Microsoft\Windows\Storage";
        private const int Days = 7;
        private const int EventLimit = 240;
        private static readonly string[] ImportantServices = {
            "ClickToRunSvc", "WSearch", "SysMain", "Dhcp", "Dnscache", "WlanSvc", "NlaSvc", "BFE", "mpssvc", "WinDefend", "wuauserv"
        };
        private static readonly Dictionary<string, string> KnownApps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
            { "outlook", "Classic Outlook" }, { "olk", "New Outlook" }, { "winword", "Microsoft Word" },
            { "excel", "Microsoft Excel" }, { "powerpnt", "Microsoft PowerPoint" }, { "msedge", "Microsoft Edge" },
            { "msedgewebview2", "Microsoft Edge WebView2" }, { "onedrive", "Microsoft OneDrive" },
            { "teams", "Microsoft Teams" }, { "ms-teams", "Microsoft Teams" }, { "chrome", "Google Chrome" },
            { "firefox", "Mozilla Firefox" }, { "dropbox", "Dropbox" }, { "spotify", "Spotify" },
            { "explorer", "Windows Explorer" }, { "securityhealthsystray", "Windows Security notification" },
            { "ctfmon", "Windows Text Input" }, { "dwm", "Desktop Window Manager" }, { "startmenuexperiencehost", "Windows Start menu" },
            { "searchhost", "Windows Search" }, { "searchapp", "Windows Search" }, { "logioptionsplus_agent", "Logitech Options+" },
            { "hpsupportsolutionsframeworkservice", "HP Support Solutions" }, { "igfxtray", "Intel graphics notification" },
            { "rtkauduservice64", "Realtek audio service" }, { "discord", "Discord" }, { "zoom", "Zoom" }
        };
        private static readonly HashSet<string> KnownModules = new HashSet<string>(new[] {
            "ntdll.dll", "kernelbase.dll", "kernel32.dll", "ucrtbase.dll", "msvcrt.dll", "vcruntime140.dll", "outlook.exe", "olmapi32.dll", "mso.dll", "wwlib.dll"
        }, StringComparer.OrdinalIgnoreCase);
        private static readonly HashSet<string> KnownVendors = new HashSet<string>(new[] {
            "Microsoft", "Microsoft Corporation", "Intel", "Intel Corporation", "AMD", "Advanced Micro Devices, Inc.", "NVIDIA", "NVIDIA Corporation",
            "Realtek", "Realtek Semiconductor Corp.", "Qualcomm", "Qualcomm Technologies, Inc.", "Broadcom", "MediaTek", "MediaTek, Inc.",
            "HP", "HP Inc.", "Hewlett-Packard", "Dell Inc.", "Dell", "LENOVO", "ASUS", "ASUSTeK COMPUTER INC.", "Acer", "Acer Incorporated",
            "Samsung", "Samsung Electronics", "Gigabyte Technology Co., Ltd.", "Micro-Star International Co., Ltd.", "Panda Wireless"
        }, StringComparer.OrdinalIgnoreCase);

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        public static Assessment Run()
        {
            var result = new Assessment();
            var aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Check(result, "System", section => SystemInfo(section));
            Check(result, "Storage and hardware health", section => StorageInfo(section, result));
            Check(result, "Startup programs", section => Startup(section, aliases));
            Check(result, "Services", section => Services(section));
            Check(result, "Drivers", section => Drivers(section, result));
            Check(result, "Outlook / Office", section => Outlook(section, result));
            Check(result, "Application crashes and hangs", section => AppEvents(section, result, aliases));
            Check(result, "Windows system events", section => SystemEvents(section, result));
            Check(result, "Security", section => SecurityStatus(section, result));
            return result;
        }

        private static void Check(Assessment assessment, string name, Action<Section> action)
        {
            var section = new Section(name);
            assessment.Sections.Add(section);
            Subcheck(section, name, () => action(section));
            if (section.Lines.Count == 0)
            {
                section.Status = "unavailable";
                section.Lines.Add("No results returned.");
            }
            else if (section.Lines.All(line => line.Contains(" unavailable: ")))
            {
                section.Status = "unavailable";
            }
        }

        private static void Subcheck(Section section, string check, Action action)
        {
            try { action(); }
            catch (Exception error)
            {
                section.Missing(check, Failure(error));
            }
        }

        private static string Failure(Exception error)
        {
            if (error is UnauthorizedAccessException || error is SecurityException ||
                (error is ManagementException && ((ManagementException)error).ErrorCode == ManagementStatus.AccessDenied))
                return "access denied by Windows";
            if (error is TimeoutException || (error is ManagementException && ((ManagementException)error).ErrorCode == ManagementStatus.Timedout))
                return "the provider timed out";
            if (error is EventLogNotFoundException) return "event channel is missing or disabled";
            if (error is EventLogException) return "Windows could not read the event channel";
            if (error is ManagementException || error is COMException) return "Windows provider did not return the requested information";
            if (error is Win32Exception || error is IOException) return "Windows could not read the source";
            return "the check failed (" + error.GetType().Name + ")";
        }

        private static int Query(string scope, string query, int maxRows, Action<ManagementObject> consume)
        {
            var options = new EnumerationOptions { ReturnImmediately = true, Rewindable = false, Timeout = TimeSpan.FromSeconds(4) };
            using (var search = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query), options))
            using (var rows = search.Get())
            {
                int count = 0;
                foreach (ManagementObject row in rows)
                {
                    using (row) { consume(row); }
                    if (++count == maxRows) break;
                }
                return count;
            }
        }

        private static string Text(ManagementBaseObject item, string key) { return Convert.ToString(item[key], CultureInfo.InvariantCulture); }
        private static string Number(double value) { return value.ToString("0.#", CultureInfo.InvariantCulture); }
        private static double GiB(long bytes) { return bytes / 1073741824.0; }

        private static string Vendor(string name)
        {
            return KnownVendors.Contains(name) ? name : "vendor withheld";
        }

        private static string SafeHardware(string value)
        {
            if (String.IsNullOrWhiteSpace(value)) return "unknown";
            value = value.Trim();
            if (value.Length > 95 || !Regex.IsMatch(value, @"^[\p{L}\p{N} ()\-.,+®™@_/]+$") ||
                LikeIdentifier(value, Environment.UserName) || LikeIdentifier(value, Environment.MachineName) ||
                Regex.IsMatch(value, @"(?i)\b(?:serial|s/n|asset\s*tag|service\s*tag)\b|\b[a-z0-9]{12,}\b"))
                return "model withheld";
            return value;
        }

        private static bool LikeIdentifier(string value, string identifier)
        {
            return !String.IsNullOrEmpty(identifier) && identifier.Length >= 3 && value.IndexOf(identifier, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static void SystemInfo(Section section)
        {
            section.Lines.Add("Uptime " + Number(GetTickCount64() / 3600000.0) + " hours; " + Environment.ProcessorCount + " logical processors.");
            Subcheck(section, "Windows build", () => {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    if (key == null) { section.Missing("Windows build", "version registry key missing"); return; }
                    string build = Convert.ToString(key.GetValue("CurrentBuildNumber"), CultureInfo.InvariantCulture);
                    if (!Regex.IsMatch(build, @"^\d{4,6}$")) { section.Missing("Windows build", "build number missing"); return; }
                    var version = Convert.ToString(key.GetValue("DisplayVersion"), CultureInfo.InvariantCulture);
                    var ubr = Convert.ToString(key.GetValue("UBR"), CultureInfo.InvariantCulture);
                    section.Lines.Add((Int32.Parse(build, CultureInfo.InvariantCulture) >= 22000 ? "Windows 11" : "Windows 10") +
                        (Regex.IsMatch(version, @"^\d{2}H[12]$") ? " " + version : "") + " build " + build +
                        (Regex.IsMatch(ubr, @"^\d{1,6}$") ? "." + ubr : "") + (Environment.Is64BitOperatingSystem ? " (64-bit)." : " (32-bit)."));
                }
            });
            Subcheck(section, "Computer hardware", () => {
                if (Query(Cim, "SELECT Manufacturer,Model,TotalPhysicalMemory FROM Win32_ComputerSystem", 1, row => {
                    section.Lines.Add("Hardware: " + Vendor(Text(row, "Manufacturer")) + " / " + SafeHardware(Text(row, "Model")) +
                        "; installed RAM " + Number(GiB(Convert.ToInt64(row["TotalPhysicalMemory"], CultureInfo.InvariantCulture))) + " GiB.");
                }) == 0) section.Missing("Computer hardware", "no inventory returned");
            });
            Subcheck(section, "Processor inventory", () => {
                if (Query(Cim, "SELECT Name,NumberOfCores FROM Win32_Processor", 4, row => {
                    section.Lines.Add("Processor: " + SafeHardware(Text(row, "Name")) + "; " + Text(row, "NumberOfCores") + " physical cores.");
                }) == 0) section.Missing("Processor inventory", "no inventory returned");
            });
        }

        private static void StorageInfo(Section section, Assessment result)
        {
            Subcheck(section, "Volume capacity", () => {
                int count = 0;
                foreach (var drive in DriveInfo.GetDrives().Where(item => item.DriveType == DriveType.Fixed))
                {
                    if (!drive.IsReady || drive.TotalSize <= 0) continue;
                    count++;
                    double free = 100.0 * drive.TotalFreeSpace / drive.TotalSize;
                    string measurement = "Volume " + drive.Name.Substring(0, 2) + " has " + Number(GiB(drive.TotalFreeSpace)) + " of " +
                        Number(GiB(drive.TotalSize)) + " GiB free (" + Number(free) + "%).";
                    section.Lines.Add(measurement);
                    if (free < 10 || drive.TotalFreeSpace < 10L * 1073741824)
                        result.Findings.Add(new Finding("High", measurement, "Limited free space may interfere with Windows and Outlook temporary writes.", "Review storage with the customer and verify free space again after an approved cleanup."));
                }
                if (count == 0) section.Missing("Volume capacity", "no ready fixed volumes returned");
            });
            Subcheck(section, "Physical disk health", () => {
                int disk = 0;
                int count = Query(Storage, "SELECT BusType,HealthStatus,MediaType,Size FROM MSFT_PhysicalDisk", 32, row => {
                    // The toolkit's own USB disk must not create a customer-pc health finding.
                    if (Text(row, "BusType") == "7") return;
                    string state;
                    switch (Text(row, "HealthStatus"))
                    {
                        case "0": state = "Healthy"; break;
                        case "1": state = "Warning"; break;
                        case "2": state = "Unhealthy"; break;
                        default: state = "Unknown"; break;
                    }
                    string media = Text(row, "MediaType") == "4" ? "SSD" : Text(row, "MediaType") == "3" ? "HDD" : "media type unknown";
                    string bus = Text(row, "BusType") == "17" ? "NVMe, " : "";
                    string line = "Physical disk " + (++disk) + " (" + bus + media + ", " + Number(GiB(Convert.ToInt64(row["Size"], CultureInfo.InvariantCulture))) + " GiB): " + state + " per Windows storage provider.";
                    section.Lines.Add(line);
                    if (state == "Warning" || state == "Unhealthy")
                        result.Findings.Add(new Finding("High", line, "A device or connection fault is possible.", "Back up important files before writes or repairs. Review the drive's SMART data using CrystalDiskInfo."));
                    if (state == "Unknown") section.Missing("Physical disk " + disk + " health", "controller did not expose a health state");
                });
                if (count == 0 || disk == 0) section.Missing("Physical disk health", "no non-USB disk health states returned");
                else section.Lines.Add("Provider status is a high-level indicator. Use CrystalDiskInfo for individual SMART attributes when available.");
            });
            Subcheck(section, "Battery charge", () => {
                if (Query(Cim, "SELECT EstimatedChargeRemaining FROM Win32_Battery", 8, battery => {
                    string charge = Text(battery, "EstimatedChargeRemaining");
                    int value;
                    if (Int32.TryParse(charge, out value) && value >= 0 && value <= 100)
                        section.Lines.Add("Battery: " + value + "% remaining charge.");
                    else section.Missing("Battery charge", "battery provider did not report a percentage");
                }) == 0) section.Lines.Add("Battery: no Windows battery device reported.");
            });
            Subcheck(section, "Battery capacity", () => {
                var designs = new List<long>();
                var current = new List<long>();
                Query(@"root\WMI", "SELECT DesignedCapacity FROM BatteryStaticData", 8, row => designs.Add(Convert.ToInt64(row["DesignedCapacity"], CultureInfo.InvariantCulture)));
                Query(@"root\WMI", "SELECT FullChargedCapacity FROM BatteryFullChargedCapacity", 8, row => current.Add(Convert.ToInt64(row["FullChargedCapacity"], CultureInfo.InvariantCulture)));
                if (designs.Count == 0 && current.Count == 0) return;
                if (designs.Count == 1 && current.Count == 1 && designs[0] > 0 && designs[0] < 1000000 && current[0] > 0 && current[0] < 1000000)
                    section.Lines.Add("Battery full-charge capacity is " + Number(100.0 * current[0] / designs[0]) + "% of design capacity per firmware.");
                else section.Missing("Battery capacity", "Windows did not expose one unambiguous capacity pair");
            });
        }

        private static string ProgramKey(string value)
        {
            if (String.IsNullOrWhiteSpace(value)) return "";
            value = value.Trim();
            var match = Regex.Match(value, @"(?i)^\s*""?([^""\r\n]*?\.(?:exe|com|cmd|bat))(?=[""\s]|$)");
            if (match.Success) value = match.Groups[1].Value;
            else if (value.IndexOfAny(new[] { ' ', '\t', '"' }) >= 0) return "";
            int slash = Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/'));
            if (slash >= 0) value = value.Substring(slash + 1);
            int extension = value.LastIndexOf('.');
            return extension > 0 ? value.Substring(0, extension) : value;
        }

        private static string AppAlias(string source, Dictionary<string, string> aliases)
        {
            string key = ProgramKey(source);
            string alias;
            if (KnownApps.TryGetValue(key, out alias)) return alias;
            if (key.Length == 0) return "Unidentified application";
            if (!aliases.TryGetValue(key, out alias))
                aliases.Add(key, alias = "Private application " + (aliases.Count + 1));
            return alias;
        }

        private static void Startup(Section section, Dictionary<string, string> aliases)
        {
            var entries = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            const int cap = 160;
            int scanned = Query(Cim, "SELECT Name,Command FROM Win32_StartupCommand", cap, row => {
                string command = Text(row, "Command");
                string alias = AppAlias(String.IsNullOrWhiteSpace(command) ? Text(row, "Name") : command, aliases);
                int prior;
                entries.TryGetValue(alias, out prior);
                entries[alias] = prior + 1;
            });
            section.Lines.Add(scanned + " startup registration(s), " + entries.Count + " grouped application(s) in Windows startup inventory.");
            foreach (var entry in entries.OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase))
                section.Lines.Add(entry.Key + (entry.Value > 1 ? " ×" + entry.Value : ""));
            section.Lines.Add("Inventory does not verify startup impact or enabled state. Review Startup Apps for those details.");
            if (scanned == cap) section.Missing("Complete startup inventory", "collection stopped at " + cap + " records");
        }

        private static void Services(Section section)
        {
            const int cap = 650;
            int running = 0, stopped = 0, automaticNotRunning = 0;
            var selected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int scanned = Query(Cim, "SELECT Name,State,StartMode FROM Win32_Service", cap, row => {
                var name = Text(row, "Name");
                var state = Text(row, "State");
                var start = Text(row, "StartMode");
                if (state == "Running") running++;
                if (state == "Stopped") stopped++;
                if (state != "Running" && start == "Auto") automaticNotRunning++;
                if (ImportantServices.Contains(name, StringComparer.OrdinalIgnoreCase))
                    selected[name] = BoundedStatus(state) + "; start mode " + BoundedStatus(start);
            });
            section.Lines.Add(scanned + " service(s) inventoried; " + running + " running, " + stopped + " stopped, " +
                automaticNotRunning + " automatic-start services currently idle or stopped.");
            foreach (string name in ImportantServices)
            {
                string status;
                if (selected.TryGetValue(name, out status)) section.Lines.Add(name + ": " + status + ".");
            }
            section.Lines.Add("An idle or stopped service can be expected when Windows uses trigger-start or another provider.");
            if (scanned == 0) section.Missing("Service inventory", "no services returned");
            if (scanned == cap) section.Missing("Complete service inventory", "collection stopped at " + cap + " records");
        }

        private static string BoundedStatus(string value)
        {
            switch (value)
            {
                case "Running": case "Stopped": case "Start Pending": case "Stop Pending": case "Continue Pending":
                case "Pause Pending": case "Paused": case "Boot": case "System": case "Auto": case "Manual": case "Disabled":
                    return value;
                default: return "unknown";
            }
        }

        private static string DeviceClass(string value)
        {
            switch (value.ToUpperInvariant())
            {
                case "NET": return "Network";
                case "DISKDRIVE": return "Storage disk";
                case "DISPLAY": return "Display";
                case "HDC": case "SCSIADAPTER": return "Storage controller";
                case "USB": case "USBDEVICE": return "USB";
                case "MEDIA": return "Audio / media";
                case "BLUETOOTH": return "Bluetooth";
                case "SYSTEM": return "System device";
                default: return "Other device";
            }
        }

        private static void Drivers(Section section, Assessment result)
        {
            Subcheck(section, "Device Manager problem codes", () => {
                var problems = new Dictionary<string, int>(StringComparer.Ordinal);
                const int cap = 150;
                int count = Query(Cim, "SELECT PNPClass,ConfigManagerErrorCode FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0 AND Present = TRUE", cap, row => {
                    string code = Text(row, "ConfigManagerErrorCode");
                    var group = DeviceClass(Text(row, "PNPClass")) + " / code " + code;
                    int prior;
                    problems.TryGetValue(group, out prior);
                    problems[group] = prior + 1;
                });
                section.Lines.Add(count + " present device(s) with a nonzero Device Manager status code.");
                foreach (var pair in problems.OrderBy(item => item.Key, StringComparer.Ordinal))
                {
                    string line = pair.Key + " (" + pair.Value + " device(s)).";
                    section.Lines.Add(line);
                    if (!pair.Key.EndsWith(" / code 22", StringComparison.Ordinal))
                        result.Findings.Add(new Finding("Review", line, "A device configuration, driver, or hardware issue is possible.", "Find the affected device in Device Manager and inspect the exact status before installing or rolling back a driver."));
                }
                if (count == cap) section.Missing("Complete device status inventory", "collection stopped at " + cap + " records");
            });
            Subcheck(section, "Driver versions", () => {
                var entries = new Dictionary<string, int>(StringComparer.Ordinal);
                const int cap = 120;
                int count = Query(Cim, "SELECT DeviceClass,DriverVersion,DriverProviderName,IsSigned FROM Win32_PnPSignedDriver WHERE DeviceClass = 'NET' OR DeviceClass = 'DISPLAY' OR DeviceClass = 'DISKDRIVE' OR DeviceClass = 'SCSIADAPTER'", cap, row => {
                    string version = Text(row, "DriverVersion");
                    string line = DeviceClass(Text(row, "DeviceClass")) + ": " + Vendor(Text(row, "DriverProviderName")) +
                        " / " + (Regex.IsMatch(version, @"^\d{1,6}(?:\.\d{1,6}){1,5}$") ? version : "version unavailable") +
                        " / " + (row["IsSigned"] == null ? "signature unknown" : (bool)row["IsSigned"] ? "signed per Windows" : "unsigned per Windows");
                    int prior;
                    entries.TryGetValue(line, out prior);
                    entries[line] = prior + 1;
                });
                if (count == 0) section.Missing("Driver versions", "no network, display, or storage driver registrations returned");
                else
                {
                    section.Lines.Add(count + " driver registrations in selected hardware classes.");
                    foreach (var item in entries.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                        section.Lines.Add(item.Key + (item.Value > 1 ? " ×" + item.Value : ""));
                }
                if (count == cap) section.Missing("Complete driver inventory", "collection stopped at " + cap + " records");
            });
        }

        private static IEnumerable<RegistryView> Views()
        {
            if (Environment.Is64BitOperatingSystem) yield return RegistryView.Registry64;
            yield return RegistryView.Registry32;
        }

        private static void Outlook(Section section, Assessment result)
        {
            Subcheck(section, "Office installation", () => {
                bool outlookRegistered = false;
                var builds = new HashSet<string>(StringComparer.Ordinal);
                foreach (RegistryView view in Views())
                using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (var cu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view))
                using (var app = lm.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\OUTLOOK.EXE"))
                using (var appUser = cu.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\OUTLOOK.EXE"))
                using (var office = lm.OpenSubKey(@"SOFTWARE\Microsoft\Office\ClickToRun\Configuration"))
                {
                    outlookRegistered |= app != null || appUser != null;
                    if (office == null) continue;
                    string version = Convert.ToString(office.GetValue("VersionToReport"), CultureInfo.InvariantCulture);
                    string architecture = Convert.ToString(office.GetValue("Platform"), CultureInfo.InvariantCulture);
                    if (Regex.IsMatch(version, @"^\d{1,6}(?:\.\d{1,6}){1,5}$"))
                        builds.Add(version + (architecture == "x64" || architecture == "x86" || architecture == "arm64" ? " (" + architecture + ")" : ""));
                }
                section.Lines.Add("Classic Outlook App Paths registration: " + (outlookRegistered ? "present." : "absent."));
                foreach (string build in builds.OrderBy(value => value, StringComparer.Ordinal)) section.Lines.Add("Office Click-to-Run build " + build + ".");
                if (builds.Count == 0) section.Lines.Add("No Office Click-to-Run build reported. A different Office installation format may be present.");
                using (var packages = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
                {
                    if (packages == null) section.Missing("New Outlook registration", "package inventory not accessible for this user");
                    else section.Lines.Add("New Outlook package for the current user: " + (packages.GetSubKeyNames().Any(n => n.StartsWith("Microsoft.OutlookForWindows_", StringComparison.OrdinalIgnoreCase)) ? "registered." : "not observed."));
                }
            });
            Subcheck(section, "Classic Outlook add-ins", () => {
                var registered = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
                foreach (var view in Views())
                using (var root = RegistryKey.OpenBaseKey(hive, view))
                using (var addins = root.OpenSubKey(@"SOFTWARE\Microsoft\Office\Outlook\Addins"))
                {
                    if (addins == null) continue;
                    foreach (var addin in addins.GetSubKeyNames().Take(160))
                    using (var key = addins.OpenSubKey(addin))
                    {
                        if (key == null) continue;
                        var behavior = key.GetValue("LoadBehavior");
                        bool prior;
                        registered.TryGetValue(addin, out prior);
                        registered[addin] = prior || (behavior is int && (((int)behavior) & 2) != 0);
                    }
                }
                section.Lines.Add(registered.Count + " unique Classic Outlook COM add-in registration(s); " + registered.Count(pair => pair.Value) +
                    " configured for startup loading in at least one registry view. Runtime loading was not measured.");
            });
            Subcheck(section, "Outlook data file sizes", () => {
                var counts = new Dictionary<string, List<long>>(StringComparer.OrdinalIgnoreCase) { { ".ost", new List<long>() }, { ".pst", new List<long>() } };
                var folders = new[] { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Outlook"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Outlook Files") };
                foreach (var folder in folders.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (!LocalFolder(folder)) continue;
                    foreach (var file in new DirectoryInfo(folder).EnumerateFiles().Take(200))
                    {
                        List<long> sizes;
                        if (counts.TryGetValue(file.Extension, out sizes) && (file.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Offline)) == 0)
                            sizes.Add(file.Length);
                    }
                }
                foreach (var pair in counts.OrderBy(value => value.Key, StringComparer.Ordinal))
                {
                    if (pair.Value.Count == 0) continue;
                    double maximum = GiB(pair.Value.Max());
                    string evidence = pair.Key.ToUpperInvariant().Substring(1) + " data stores in default local folders: " + pair.Value.Count + " (largest " + Number(maximum) + " GiB).";
                    section.Lines.Add(evidence);
                    if (maximum >= 10)
                        result.Findings.Add(new Finding("Review", evidence, "A large local Outlook store can contribute to pauses with some workloads.", "Use the same Outlook task for before/after timing. Check synchronization and storage behavior before changing cache settings."));
                }
                if (counts.All(pair => pair.Value.Count == 0)) section.Lines.Add("No local PST/OST size observations in the default folders. Custom and redirected folders were skipped.");
            });
        }

        private static bool LocalFolder(string path)
        {
            if (!Path.IsPathRooted(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || new DriveInfo(Path.GetPathRoot(path)).DriveType != DriveType.Fixed)
                return false;
            var folder = new DirectoryInfo(path);
            // Check each ancestor, beginning at the root, before touching its descendants.
            var ancestors = new Stack<DirectoryInfo>();
            for (; folder != null; folder = folder.Parent) ancestors.Push(folder);
            while (ancestors.Count > 0)
            {
                var current = ancestors.Pop();
                if (!current.Exists || (current.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0) return false;
            }
            return true;
        }

        private sealed class EventGroup
        {
            public string Provider, Subject, Module, ExceptionCode;
            public int Id, Count;
            public DateTime? Last;

            public string Describe()
            {
                return Provider + " #" + Id + (String.IsNullOrEmpty(Subject) ? "" : ", " + Subject) +
                    (String.IsNullOrEmpty(Module) ? "" : ", module " + Module) +
                    (String.IsNullOrEmpty(ExceptionCode) ? "" : ", exception " + ExceptionCode) + " ×" + Count +
                    (Last.HasValue ? " (last " + Last.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " UTC)." : ".");
            }
        }

        private static int ReadEvents(string channel, string match, Action<EventRecord> consume)
        {
            var filter = "*[System[TimeCreated[timediff(@SystemTime) <= " + (Days * 86400000) + "] and (" + match + ")]]";
            using (var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName, filter) { ReverseDirection = true }))
            {
                int read = 0;
                while (read < EventLimit)
                {
                    using (var record = reader.ReadEvent(TimeSpan.FromSeconds(2)))
                    {
                        if (record == null) break;
                        consume(record);
                        read++;
                    }
                }
                return read;
            }
        }

        private static void Accumulate(IDictionary<string, EventGroup> groups, EventRecord record, string provider, string subject, string module, string exceptionCode)
        {
            string key = String.Join("|", provider, record.Id.ToString(CultureInfo.InvariantCulture), subject, module, exceptionCode);
            EventGroup group;
            if (!groups.TryGetValue(key, out group))
            {
                group = new EventGroup { Provider = provider, Id = record.Id, Subject = subject, Module = module, ExceptionCode = exceptionCode,
                    Last = record.TimeCreated.HasValue ? record.TimeCreated.Value.ToUniversalTime() : (DateTime?)null };
                groups.Add(key, group);
            }
            group.Count++;
        }

        private static Dictionary<string, string> EventApplicationFields(EventRecord record)
        {
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var document = new XmlDocument { XmlResolver = null };
            document.LoadXml(record.ToXml());
            var nodes = document.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']");
            foreach (XmlElement node in nodes)
            {
                string name = node.GetAttribute("Name");
                if (name == "AppName" || name == "ApplicationName" || name == "ModuleName" || name == "ExceptionCode")
                    fields[name] = node.InnerText;
            }
            // Some Application Hang versions leave fields unnamed; the first field is the app.
            if (record.Id == 1002 && !fields.ContainsKey("AppName") && nodes.Count > 0)
            {
                var first = (XmlElement)nodes.Item(0);
                if (first.GetAttribute("Name").Length == 0 && Regex.IsMatch(first.InnerText, @"(?i)\.exe$")) fields["AppName"] = first.InnerText;
            }
            return fields;
        }

        private static void AppEvents(Section section, Assessment assessment, Dictionary<string, string> aliases)
        {
            var groups = new Dictionary<string, EventGroup>(StringComparer.OrdinalIgnoreCase);
            int skipped = 0;
            int observed = ReadEvents("Application", "(Provider[@Name='Application Error'] and EventID=1000) or " +
                "(Provider[@Name='Application Hang'] and EventID=1002) or (Provider[@Name='Outlook'] and (Level=1 or Level=2 or Level=3))", record => {
                    if (String.Equals(record.ProviderName, "Outlook", StringComparison.OrdinalIgnoreCase))
                    {
                        Accumulate(groups, record, "Outlook event", "Classic Outlook", "", "");
                        return;
                    }
                    Dictionary<string, string> fields;
                    try { fields = EventApplicationFields(record); }
                    catch (XmlException) { fields = new Dictionary<string, string>(); skipped++; }
                    string app, module, exceptionCode;
                    if (!fields.TryGetValue("AppName", out app)) fields.TryGetValue("ApplicationName", out app);
                    fields.TryGetValue("ModuleName", out module);
                    fields.TryGetValue("ExceptionCode", out exceptionCode);
                    Accumulate(groups, record, record.Id == 1000 ? "Application crash" : "Application hang", AppAlias(app, aliases),
                        KnownModules.Contains(module) ? module.ToLowerInvariant() : String.IsNullOrEmpty(module) ? "" : "withheld",
                        exceptionCode != null && Regex.IsMatch(exceptionCode, @"^(?:0[xX])?[0-9a-fA-F]{8}$") ? exceptionCode.ToLowerInvariant() : "");
                });
            var outlook = groups.Values.Where(row => row.Subject == "Classic Outlook" || row.Subject == "New Outlook").ToList();
            int crashes = outlook.Where(row => row.Id == 1000 || row.Id == 1002).Sum(row => row.Count);
            section.Lines.Add(observed + " matching application records in the last " + Days + " days, combined into " + groups.Count + " groups (" + crashes + " Outlook crash/hang records).");
            foreach (var row in groups.Values.OrderByDescending(value => value.Subject == "Classic Outlook" || value.Subject == "New Outlook")
                .ThenByDescending(value => value.Count).ThenByDescending(value => value.Last).Take(35))
                section.Lines.Add(row.Describe());
            if (crashes > 0)
            {
                string newest = outlook.Where(row => row.Id == 1000 || row.Id == 1002).OrderByDescending(row => row.Last).First().Describe();
                assessment.Findings.Add(new Finding(crashes > 1 ? "High" : "Review", crashes + " Outlook crash/hang records in the sampled period. " + newest,
                    "These records establish instability. Add-ins, synchronization, a local store, or an Office issue may contribute.",
                    "Identify the affected Outlook variant. For Classic Outlook, compare the same task in safe mode and normal mode."));
            }
            else if (outlook.Count > 0)
                assessment.Findings.Add(new Finding("Review", outlook.Sum(row => row.Count) + " warning or error records from the Outlook event provider.",
                    "The event IDs alone do not establish the cause of a slowdown.", "Correlate the events with the reported task and reproduce it before making changes."));
            if (groups.Count > 35) section.Missing("Additional crash groups", "displayed the first 35 groups by Outlook relevance and count");
            if (skipped > 0) section.Missing("Application event fields", skipped + " record(s) could be counted but not decoded");
            if (observed == EventLimit) section.Missing("Complete application event window", "reached the newest " + EventLimit + " matching records");
        }

        private static string SystemProvider(string name, Dictionary<string, string> aliases)
        {
            switch ((name ?? "").ToLowerInvariant())
            {
                case "disk": return "Disk";
                case "ntfs": case "microsoft-windows-ntfs": return "NTFS";
                case "stornvme": return "NVMe storage";
                case "storahci": return "AHCI storage";
                case "storport": case "microsoft-windows-storport": return "Storport";
                case "iastorac": case "iastoravc": case "iastorvd": return "Intel storage";
                case "microsoft-windows-whea-logger": return "Hardware error (WHEA)";
                case "microsoft-windows-kernel-power": return "Kernel Power";
                case "microsoft-windows-kernel-pnp": return "Kernel Plug and Play";
                case "service control manager": return "Service Control Manager";
                case "microsoft-windows-dns-client": return "DNS Client";
                case "microsoft-windows-dhcp-client": return "DHCP Client";
                case "microsoft-windows-windowsupdateclient": return "Windows Update";
                case "microsoft-windows-wer-systemerrorreporting": return "System error reporting";
                case "display": return "Display";
                case "eventlog": return "Event Log";
                default:
                    name = name ?? "";
                    string alias;
                    if (!aliases.TryGetValue(name, out alias)) aliases.Add(name, alias = "Other event provider " + (aliases.Count + 1));
                    return alias;
            }
        }

        private static bool StorageEvent(EventGroup group)
        {
            return (group.Id == 7 || group.Id == 11 || group.Id == 51 || group.Id == 55 || group.Id == 129 || group.Id == 153 || group.Id == 157) &&
                (group.Provider == "Disk" || group.Provider == "NVMe storage" || group.Provider == "AHCI storage" || group.Provider == "NTFS" ||
                group.Provider == "Intel storage" || group.Provider == "Storport");
        }

        private static void SystemEvents(Section section, Assessment assessment)
        {
            var groups = new Dictionary<string, EventGroup>(StringComparer.OrdinalIgnoreCase);
            var aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int observed = ReadEvents("System", "Level=1 or Level=2 or (Level=3 and (EventID=17 or EventID=51 or EventID=1014 or EventID=129 or EventID=153))", record =>
                Accumulate(groups, record, SystemProvider(record.ProviderName, aliases), "", "", ""));
            var ordered = groups.Values.OrderByDescending(row => StorageEvent(row) || row.Provider == "Hardware error (WHEA)").ThenByDescending(row => row.Count).ThenByDescending(row => row.Last).ToList();
            section.Lines.Add(observed + " system critical/error and selected warning records over " + Days + " days, combined into " + groups.Count + " groups.");
            foreach (var row in ordered.Take(35)) section.Lines.Add(row.Describe());
            var storage = ordered.Where(StorageEvent).ToList();
            if (storage.Count > 0)
                assessment.Findings.Add(new Finding("High", storage.Sum(row => row.Count) + " selected storage or file-system warnings/errors. " + storage[0].Describe(),
                    "A disk, controller, bus, or file-system problem may be involved.", "Verify backing storage health and confirm the customer has a current backup before repairs."));
            var whea = ordered.Where(row => row.Provider == "Hardware error (WHEA)" && (row.Id == 18 || row.Id == 19 || row.Id == 17)).ToList();
            if (whea.Count > 0)
                assessment.Findings.Add(new Finding(whea.Any(row => row.Id == 18) ? "High" : "Review", "Windows logged hardware errors. " + whea[0].Describe(),
                    "Hardware, system firmware, or device communication can contribute to these records.", "Correlate with the customer's symptoms, then review vendor diagnostics for the affected hardware."));
            var power = ordered.FirstOrDefault(row => row.Provider == "Kernel Power" && row.Id == 41);
            if (power != null)
                assessment.Findings.Add(new Finding("Review", "Windows recorded an unclean restart. " + power.Describe(),
                    null, "Ask about recent freezes, unexpected shutdowns, and power interruptions. Correlate with hardware and crash observations."));
            if (groups.Count > 35) section.Missing("Additional system event groups", "displayed the first 35 groups by relevance and count");
            if (observed == EventLimit) section.Missing("Complete system event window", "reached the newest " + EventLimit + " matching records");
        }

        private static void SecurityStatus(Section section, Assessment result)
        {
            Subcheck(section, "Endpoint protection", () => {
                int products = -1;
                Subcheck(section, "Windows Security Center antivirus registration", () => {
                    products = Query(@"root\SecurityCenter2", "SELECT productState FROM AntiVirusProduct", 25, row => { });
                    section.Lines.Add(products + " antivirus product registration(s) in Windows Security Center. Registration does not prove active protection.");
                    if (products == 0)
                        result.Findings.Add(new Finding("High", "Windows Security Center returned zero antivirus registrations.", null,
                            "Verify the actual active antivirus provider in Windows Security before performing service work."));
                });
                if (Query(@"root\Microsoft\Windows\Defender", "SELECT AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge FROM MSFT_MpComputerStatus", 1, row => {
                    string enabled = BooleanStatus(row["AntivirusEnabled"]);
                    string realtime = BooleanStatus(row["RealTimeProtectionEnabled"]);
                    var rawAge = row["AntivirusSignatureAge"];
                    long age = rawAge == null ? -1 : Convert.ToInt64(rawAge, CultureInfo.InvariantCulture);
                    string details = "Microsoft Defender antivirus " + enabled + "; real-time protection " + realtime +
                        "; Defender signature age " + (age >= 0 && age < 65535 ? age + " day(s)." : "unavailable.");
                    section.Lines.Add(details);
                    if (enabled == "enabled" && realtime == "enabled" && age >= 7 && age < 65535)
                        result.Findings.Add(new Finding("Review", details, "Defender signatures may be out of date.", "Check protection updates in Windows Security."));
                    else if (enabled == "disabled" || realtime == "disabled")
                        result.Findings.Add(new Finding("Review", details, "Defender may be in passive mode while another product protects the PC.",
                            "Check the active antivirus provider in Windows Security. Keep existing protections enabled."));
                }) == 0) section.Missing("Microsoft Defender status", "no status returned");
            });
            Subcheck(section, "Windows Firewall", () => {
                object policy = null;
                try
                {
                    Type type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true);
                    policy = Activator.CreateInstance(type);
                    int active = Convert.ToInt32(type.InvokeMember("CurrentProfileTypes", BindingFlags.GetProperty, null, policy, null), CultureInfo.InvariantCulture);
                    var names = new[] { "Domain", "Private", "Public" };
                    for (int i = 0; i < names.Length; i++)
                    {
                        int flag = 1 << i;
                        bool enabled = Convert.ToBoolean(type.InvokeMember("FirewallEnabled", BindingFlags.GetProperty, null, policy, new object[] { flag }), CultureInfo.InvariantCulture);
                        var evidence = names[i] + " Windows Firewall profile " + (enabled ? "enabled" : "disabled") + ((active & flag) != 0 ? " (active)." : ".");
                        section.Lines.Add(evidence);
                        if (!enabled && (active & flag) != 0)
                            result.Findings.Add(new Finding("High", evidence, "Another security product or policy might be in use.", "Verify active firewall protection and policy in Windows Security."));
                    }
                }
                finally { if (policy != null) Marshal.ReleaseComObject(policy); }
            });
            Subcheck(section, "Secure Boot", () => {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State"))
                {
                    object enabled = key == null ? null : key.GetValue("UEFISecureBootEnabled");
                    if (enabled is int && ((int)enabled == 0 || (int)enabled == 1)) section.Lines.Add("UEFI Secure Boot: " + ((int)enabled == 1 ? "enabled." : "disabled."));
                    else section.Missing("Secure Boot", "firmware state unavailable from Windows");
                }
            });
        }

        private static string BooleanStatus(object flag)
        {
            return flag is bool ? (bool)flag ? "enabled" : "disabled" : "unknown";
        }
    }
}
