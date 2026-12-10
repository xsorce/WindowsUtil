using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WindowsUtil
{
    internal static class SmokeTest
    {
        public static int Run(string folder)
        {
            Directory.CreateDirectory(folder);
            var steps = new List<string>();
            try
            {
                var stopwatch = Stopwatch.StartNew();
                Metric sample;
                using (var meter = new Meter()) { meter.Read(); Thread.Sleep(1250); sample = meter.Read(); }
                Require(sample.Cpu.HasValue && sample.Memory.HasValue, "Live processor or memory sample unavailable");
                var baseline = Benchmark.Capture(new List<Metric> { sample }, 23);
                var comparison = Benchmark.Capture(new List<Metric> { sample }, 17);
                steps.Add("Native live counters: CPU/RAM available; disk " + (sample.Disk.HasValue ? "available" : "unavailable"));

                Assessment result = DiagnosticSession.Read();
                Require(result.Sections.Count >= 7 && result.Sections.Any(section => section.Lines.Count > 0), "Diagnostics did not return expected sections");
                steps.Add("Diagnostics: " + result.Sections.Count + " sections; " + result.Findings.Count + " priority findings; " + result.Sections.Count(section => section.Status != "completed") + " partial or unavailable");
                if (result.Sections.Any(section => section.Status != "completed")) steps.Add("Partial/unavailable sections: " + String.Join(", ", result.Sections.Where(section => section.Status != "completed").Select(section => section.Name)));

                NetworkResult scan = Network.Scan(null, false, false);
                Require(scan.Lines.Length > 0 && scan.Adapters != null, "Offline network diagnostics did not return evidence");
                steps.Add("Local network diagnostics: " + scan.Adapters.Length + " selectable adapters, " + scan.Lines.Length + " evidence lines");

                string compact = Reports.Markdown(result, scan, baseline, comparison, scan, scan, false);
                string detailed = Reports.Markdown(result, scan, baseline, comparison, scan, scan, true);
                string json = Reports.Json(result, scan, baseline, comparison, scan, scan);
                string html = Reports.Html(result, scan, baseline, comparison, scan, scan);
                Require(compact.Length > 50 && detailed.Length >= compact.Length, "Markdown export failed");
                Require(compact.Split('\n')[0].TrimEnd('\r') == "# WindowsUtil report", "Compact Markdown report heading changed unexpectedly");
                Require(new JavaScriptSerializer().DeserializeObject(json) is IDictionary, "JSON is not a parseable object");
                Require(html.IndexOf("</html>", StringComparison.OrdinalIgnoreCase) >= 0 && html.IndexOf("<script", StringComparison.OrdinalIgnoreCase) < 0, "HTML export was incomplete or contains a script");
                Require(!AnyReportContainsPrivateData(new[] { compact, detailed, json, html }, scan), "A report contains a local account name, hostname or network interface GUID");
                steps.Add("Validated compact Markdown (" + Encoding.UTF8.GetByteCount(compact) + " bytes), detailed Markdown, JSON and self-contained HTML");

                string emptyReport = Reports.Markdown(null, null, baseline, comparison, null, null, false);
                Require(emptyReport.Length > 30, "Benchmark-only report failed");
                Require(Utilities.Installed().Length >= 5, "Portable utility catalog unavailable");
                steps.Add("Benchmark-only reporting and portable catalog available");
                TestUpdateSwap(folder);
                steps.Add("Updater file swap retained the previous fixture and installed the new contents");
                steps.Add("Finished in " + stopwatch.Elapsed.TotalSeconds.ToString("0.0") + " s. No repairs or internet probes run.");
                File.WriteAllLines(Path.Combine(folder, "smoke.txt"), steps);
                return 0;
            }
            catch (Exception ex)
            {
                steps.Add(ex.ToString());
                File.WriteAllLines(Path.Combine(folder, "smoke.txt"), steps);
                return 1;
            }
        }

        private static void TestUpdateSwap(string folder)
        {
            string directory = Path.Combine(folder, "swap-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            string installed = Path.Combine(directory, "WindowsUtil.exe");
            string staged = Path.Combine(directory, "replacement.exe");
            string previous = Path.Combine(directory, "WindowsUtil.previous.exe");
            File.WriteAllText(installed, "previous fixture");
            File.WriteAllText(staged, "replacement fixture");
            try
            {
                CoreUpdate.Replace(installed, staged);
                Require(File.ReadAllText(installed) == "replacement fixture" && File.ReadAllText(previous) == "previous fixture" && !File.Exists(staged), "Updater did not retain and replace the expected fixture files");
            }
            finally
            {
                File.Delete(installed);
                File.Delete(staged);
                File.Delete(previous);
                Directory.Delete(directory);
            }
        }

        private static bool AnyReportContainsPrivateData(string[] reports, NetworkResult network)
        {
            var sensitive = new List<string> { Environment.MachineName, Environment.UserName };
            sensitive.AddRange(network.Adapters.Select(adapter => adapter.Id.ToString("D")));
            return reports.Any(report => sensitive.Any(value => value.Length >= 5 && report.IndexOf(value, StringComparison.OrdinalIgnoreCase) >= 0));
        }

        private static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }
    }
}
