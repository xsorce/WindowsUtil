using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace WindowsUtil
{
    internal static class Reports
    {
        private const string Privacy = "Privacy filter active. User and computer names, addresses, file paths, and raw event messages are omitted. Unknown applications are grouped by session-only labels.";
        private static readonly Regex EMail = new Regex(@"(?i)[\w.!#$%&'*+/=?^_`{|}~-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,}", RegexOptions.Compiled);
        private static readonly Regex Paths = new Regex(@"(?i)(?<![\p{L}\p{N}])(?:[a-z]:[\\/]|\\\\)[^<>;\r\n]*|\bhttps?://[^\s<>]+", RegexOptions.Compiled);
        private static readonly Regex PrivateLabels = new Regex(@"(?i)^\s*(?:SSID|BSSID|MAC(?: address)?|IPv[46](?: address)?|(?:Computer|Host|User|Account)\s*name|Email(?: address)?|Serial(?: number)?|Profile name)\s*[:=].*$", RegexOptions.Compiled);
        private static readonly Regex Mac = new Regex(@"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])", RegexOptions.Compiled);
        private static readonly Regex Guid = new Regex(@"(?i)\{?\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b\}?", RegexOptions.Compiled);
        private static readonly Regex Sid = new Regex(@"(?i)\bS-1-(?:[0-9]+-){2,}[0-9]+\b", RegexOptions.Compiled);
        private static readonly Regex Ipv4 = new Regex(@"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])", RegexOptions.Compiled);
        private static readonly Regex Ipv6 = new Regex(@"(?i)(?<![0-9a-z:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:%[0-9]+)?(?![0-9a-z:])", RegexOptions.Compiled);
        private static readonly Regex Controls = new Regex(@"[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+", RegexOptions.Compiled);

        private sealed class ReportData
        {
            public DateTime Generated = DateTime.UtcNow;
            public string Captured;
            public List<Section> Sections = new List<Section>();
            public List<Finding> Findings = new List<Finding>();
            public Benchmark Before, After;
            public List<string> NetworkBefore, NetworkAfter;
        }

        private static string Scrub(string value, bool network = false)
        {
            if (String.IsNullOrWhiteSpace(value)) return null;
            value = Controls.Replace(value, " ").Trim();
            if (PrivateLabels.IsMatch(value)) return "Private diagnostic value withheld.";
            value = EMail.Replace(value, "[email]");
            value = Paths.Replace(value, "[path]");
            value = Mac.Replace(value, "[hardware address]");
            value = Guid.Replace(value, "[identifier]");
            value = Sid.Replace(value, "[account identifier]");
            // Only network evidence uses address syntax as an identifier. Driver and Office versions can also contain four dotted components.
            if (network)
            {
                bool driverVersion = value.StartsWith("Wi-Fi driver:", StringComparison.Ordinal) && value.Contains("; version ");
                value = Ipv4.Replace(value, match => {
                    IPAddress parsed;
                    return !driverVersion && match.Value != "1.1.1.1" && IPAddress.TryParse(match.Value, out parsed) ? "[IP address]" : match.Value;
                });
                value = Ipv6.Replace(value, match => {
                    IPAddress parsed;
                    return IPAddress.TryParse(match.Value, out parsed) ? "[IP address]" : match.Value;
                });
            }
            value = RemoveName(value, Environment.UserName);
            value = RemoveName(value, Environment.MachineName);
            return value.Length <= 350 ? value : value.Substring(0, 347) + "...";
        }

        private static string RemoveName(string value, string name)
        {
            if (String.IsNullOrEmpty(name) || name.Length < 3) return value;
            return Regex.Replace(value, @"(?i)(?<![\p{L}\p{N}])" + Regex.Escape(name) + @"(?![\p{L}\p{N}])", "[redacted]");
        }

        private static string Date(DateTime value)
        {
            if (value == DateTime.MinValue) return null;
            return value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        }

        private static List<string> NetworkLines(NetworkResult result)
        {
            return result == null || result.Lines == null ? null : result.Lines.Select(line => Scrub(line, true)).Where(line => line != null).Distinct().ToList();
        }

        private static List<Finding> RedactedFindings(IEnumerable<Finding> rows, bool network)
        {
            if (rows == null) return new List<Finding>();
            return rows.Where(row => row != null && !String.IsNullOrWhiteSpace(row.Fact)).Select(row => new Finding(
                String.Equals(row.Severity, "High", StringComparison.OrdinalIgnoreCase) || String.Equals(row.Severity, "Critical", StringComparison.OrdinalIgnoreCase) ? "High" :
                String.Equals(row.Severity, "Info", StringComparison.OrdinalIgnoreCase) ? "Info" : "Review",
                Scrub(row.Fact, network), Scrub(row.SuspectedCause, network), Scrub(row.Action, network))).ToList();
        }

        private static ReportData Create(Assessment assessment, NetworkResult network, Benchmark before, Benchmark after, NetworkResult networkBefore, NetworkResult networkAfter)
        {
            var data = new ReportData { Before = before, After = after, NetworkBefore = NetworkLines(networkBefore), NetworkAfter = NetworkLines(networkAfter) };
            if (assessment != null)
            {
                data.Captured = Date(assessment.Captured);
                foreach (var original in assessment.Sections)
                {
                    var section = new Section(Scrub(original.Name)) { Status = original.Status ?? "completed" };
                    section.Lines = original.Lines.Select(line => Scrub(line)).Where(line => line != null).Distinct().ToList();
                    data.Sections.Add(section);
                }
                data.Findings.AddRange(RedactedFindings(assessment.Findings, false));
            }
            else
            {
                var section = new Section("System diagnostics") { Status = "not_run" };
                section.Lines.Add("System scan has not been run.");
                data.Sections.Add(section);
            }
            var networkSection = new Section("Network and Wi-Fi");
            var measured = NetworkLines(network);
            if (measured != null && measured.Count > 0)
            {
                networkSection.Lines = measured;
                if (measured.Any(Limitation))
                    networkSection.Status = "partial";
                data.Findings.AddRange(RedactedFindings(network.Findings, true));
            }
            else
            {
                networkSection.Status = "not_run";
                networkSection.Lines.Add("Network diagnostics have not been run.");
            }
            data.Sections.Add(networkSection);
            PerformanceFindings(data.Findings, after ?? before, after != null ? "After" : "Before");
            data.Findings = data.Findings.GroupBy(row => row.Fact, StringComparer.OrdinalIgnoreCase).Select(group => group.OrderBy(SeverityOrder).First())
                .OrderBy(SeverityOrder).ToList();
            return data;
        }

        private static void PerformanceFindings(List<Finding> findings, Benchmark sample, string phase)
        {
            if (sample == null || sample.Samples < 3) return;
            string window = phase + " sample, " + sample.Samples + " readings: ";
            if (sample.Cpu >= 85)
                findings.Add(new Finding("Review", window + "average CPU utilization was " + Percent(sample.Cpu) + ".",
                    "CPU demand may contribute to pauses if they occurred during the sample.", "Check which processes are using CPU while reproducing the slow task."));
            if (sample.Memory >= 90)
                findings.Add(new Finding("Review", window + "average physical memory usage was " + Percent(sample.Memory) + ".",
                    "Memory pressure may contribute to delays; these samples do not show paging activity.", "Review memory and hard faults in Resource Monitor under the same workload."));
            if (sample.Disk >= 85)
                findings.Add(new Finding("Review", window + "average disk activity was " + Percent(sample.Disk) + ".",
                    "Storage queues or concurrent writes may contribute to pauses. High activity by itself does not establish a hardware fault.", "Inspect per-process disk activity while reproducing the task and compare with the storage health checks."));
        }

        private static int SeverityOrder(Finding row) { return row.Severity == "High" ? 0 : row.Severity == "Review" ? 1 : 2; }

        private static string Label(string status)
        {
            switch (status)
            {
                case "completed": return "checked";
                case "not_run": return "not run";
                default: return status;
            }
        }

        private static string Md(string content)
        {
            return Regex.Replace(content ?? "", @"([\\`*_{}\[\]<>|])", @"\$1");
        }

        private static bool Limitation(string line)
        {
            return Regex.IsMatch(line, @"(?i)\b(?:unavailable|denied|failed|skipped|not (?:run|attempted|requested)|no (?:default route|Wi-Fi adapters?))\b");
        }

        private static IEnumerable<string> Preview(Section section, int max)
        {
            if (section.Lines.Count <= max) return section.Lines;
            return section.Lines.Take(max).Concat(section.Lines.Skip(max).Where(Limitation).Take(3)).Distinct();
        }

        private static IEnumerable<string> NetworkPreview(List<string> lines, int max)
        {
            var categories = new[] { "Wi-Fi adapters:", "Wi-Fi driver:", "Link:", "Connected channel:", "Nearby strong", "Gateway IPv4", "Public IPv4",
                "Configured DNS resolver", "Cloudflare download", "Cloudflare upload", "WLAN history" };
            var prioritized = categories.Select(prefix => lines.FirstOrDefault(line => line.StartsWith(prefix, StringComparison.Ordinal))).Where(line => line != null);
            return prioritized.Concat(lines.Where(Limitation).Take(3)).Concat(lines).Distinct().Take(max);
        }

        private static double? Measure(double? value)
        {
            return value.HasValue && !Double.IsNaN(value.Value) && !Double.IsInfinity(value.Value) ? (double?)Math.Round(value.Value, 1) : null;
        }

        private static double? Delta(double? before, double? after)
        {
            return before.HasValue && after.HasValue ? Measure(after.Value - before.Value) : null;
        }

        private static string Format(double? value)
        {
            return value.HasValue ? value.Value.ToString("0.#", CultureInfo.InvariantCulture) : "—";
        }

        private static string Percent(double? value)
        {
            value = Measure(value);
            return value.HasValue ? Format(value) + "%" : "unavailable";
        }

        private static string Difference(double? before, double? after, string unit)
        {
            var result = Delta(before, after);
            return result.HasValue ? (result.Value > 0 ? "+" : "") + Format(result) + " " + unit : "—";
        }

        private static string BenchLine(Benchmark metric)
        {
            if (metric == null) return "Not captured.";
            return (Date(metric.Captured) ?? "Time unavailable") + "; " + metric.Samples + " samples; average CPU " + Percent(metric.Cpu) +
                ", memory " + Percent(metric.Memory) + ", disk busy " + Percent(metric.Disk) +
                (metric.TaskSeconds.HasValue ? "; observed task " + metric.TaskSeconds.Value + " s." : ".");
        }

        private static string ComparisonLine(Benchmark before, Benchmark after)
        {
            return "Change (after minus before): CPU " + Difference(before.Cpu, after.Cpu, "pp") + ", memory " + Difference(before.Memory, after.Memory, "pp") +
                ", disk busy " + Difference(before.Disk, after.Disk, "pp") + ", task time " + Difference(before.TaskSeconds, after.TaskSeconds, "s") +
                ". Compare under the same workload, power mode and network conditions.";
        }

        public static string Markdown(Assessment assessment, NetworkResult network, Benchmark before, Benchmark after,
            NetworkResult networkBefore, NetworkResult networkAfter, bool detailed)
        {
            var data = Create(assessment, network, before, after, networkBefore, networkAfter);
            var output = new StringBuilder();
            output.AppendLine(detailed ? "# WindowsUtil detailed diagnostic report" : "# WindowsUtil report").AppendLine();
            output.AppendLine("Generated " + Date(data.Generated) + (data.Captured == null ? "." : "; system scan " + data.Captured + "."));
            output.AppendLine("Interpret observed facts independently of suspected causes. Missing checks limit the conclusions.").AppendLine();
            output.AppendLine("## Priority findings").AppendLine();
            if (data.Findings.Count == 0) output.AppendLine("- No priority findings from the available checks.");
            foreach (var finding in data.Findings.Take(detailed ? Int32.MaxValue : 8))
            {
                output.AppendLine("- **" + finding.Severity + " — Fact:** " + Md(finding.Fact));
                if (finding.SuspectedCause != null) output.AppendLine("  - Suspected cause: " + Md(finding.SuspectedCause));
                if (finding.Action != null) output.AppendLine("  - Next action: " + Md(finding.Action));
            }
            if (!detailed && data.Findings.Count > 8) output.AppendLine("- " + (data.Findings.Count - 8) + " additional finding(s) in the detailed export.");
            output.AppendLine().AppendLine("## Performance comparison").AppendLine();
            output.AppendLine("- Before: " + BenchLine(before));
            output.AppendLine("- After: " + BenchLine(after));
            if (before != null && after != null) output.AppendLine("- " + ComparisonLine(before, after));
            AppendNetworkMarkdown(output, "Network before", data.NetworkBefore, detailed);
            AppendNetworkMarkdown(output, "Network after", data.NetworkAfter, detailed);
            output.AppendLine().AppendLine("## Diagnostic evidence");
            foreach (var section in data.Sections)
            {
                output.AppendLine().AppendLine("### " + Md(section.Name) + " (" + Label(section.Status) + ")").AppendLine();
                int max = section.Name == "Network and Wi-Fi" ? 12 : section.Name == "Outlook / Office" ? 5 : 3;
                var lines = detailed ? section.Lines : (section.Name == "Network and Wi-Fi" ? NetworkPreview(section.Lines, 14) : Preview(section, max)).ToList();
                foreach (var line in lines) output.AppendLine("- " + Md(line));
                if (lines.Count < section.Lines.Count) output.AppendLine("- " + (section.Lines.Count - lines.Count) + " more observation(s) in the detailed export.");
            }
            return output.AppendLine().AppendLine("_" + Privacy + "_").ToString();
        }

        private static void AppendNetworkMarkdown(StringBuilder output, string heading, List<string> lines, bool detailed)
        {
            if (lines == null) return;
            output.AppendLine().AppendLine("### " + heading).AppendLine();
            foreach (var line in detailed ? lines : NetworkPreview(lines, 11)) output.AppendLine("- " + Md(line));
        }

        private static object BenchmarkJson(Benchmark benchmark)
        {
            if (benchmark == null) return null;
            return new { capturedUtc = benchmark.Captured == DateTime.MinValue ? null : benchmark.Captured.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture),
                samples = benchmark.Samples, cpuPercent = Measure(benchmark.Cpu),
                memoryPercent = Measure(benchmark.Memory), diskBusyPercent = Measure(benchmark.Disk), taskSeconds = benchmark.TaskSeconds };
        }

        public static string Json(Assessment assessment, NetworkResult network, Benchmark before, Benchmark after,
            NetworkResult networkBefore, NetworkResult networkAfter)
        {
            var data = Create(assessment, network, before, after, networkBefore, networkAfter);
            return new JavaScriptSerializer().Serialize(new {
                schema = "windowsutil.diagnostics.v1",
                generatedUtc = data.Generated.ToString("o", CultureInfo.InvariantCulture),
                systemCapturedUtc = assessment == null ? null : assessment.Captured.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture),
                privacy = Privacy,
                findings = data.Findings.Select(row => new { severity = row.Severity.ToLowerInvariant(), fact = row.Fact, suspectedCause = row.SuspectedCause, nextAction = row.Action }).ToArray(),
                checks = data.Sections.Select(section => new { name = section.Name, status = section.Status, observations = section.Lines }).ToArray(),
                performanceComparison = new { before = BenchmarkJson(before), after = BenchmarkJson(after), change =
                    before == null || after == null ? null : new { cpuPercentagePoints = Delta(before.Cpu, after.Cpu), memoryPercentagePoints = Delta(before.Memory, after.Memory),
                        diskBusyPercentagePoints = Delta(before.Disk, after.Disk), taskSeconds = Delta(before.TaskSeconds, after.TaskSeconds) } },
                networkComparison = new { before = data.NetworkBefore, after = data.NetworkAfter }
            });
        }

        private static string H(string value) { return WebUtility.HtmlEncode(value ?? ""); }

        public static string Html(Assessment assessment, NetworkResult network, Benchmark before, Benchmark after,
            NetworkResult networkBefore, NetworkResult networkAfter)
        {
            var data = Create(assessment, network, before, after, networkBefore, networkAfter);
            var output = new StringBuilder("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>WindowsUtil service report</title>");
            output.Append(@"<style>
:root{color-scheme:light;font-family:'Segoe UI',system-ui,sans-serif;color:#172638;background:#f3f6f9}
*{box-sizing:border-box}body{margin:0}main{max-width:920px;margin:0 auto;padding:32px 24px 56px}
header{border-bottom:2px solid #255f77;margin:0 0 24px;padding:0 0 20px}h1{font-weight:650;font-size:clamp(1.6rem,4vw,2.2rem);margin:.4rem 0}
h2{font-size:1.25rem;margin:0 0 .9rem}h3{font-size:1.04rem;margin:0 0 .5rem}p{margin:.45rem 0;line-height:1.5}
.muted,footer{color:#455b70}.brand{font-size:.84rem;color:#235c72;font-weight:600}.card,details{background:#fff;border:1px solid #d4e0e8;border-radius:9px;padding:17px;margin:0 0 12px}
.finding{border-left:4px solid #2a6b88}.high{border-left-color:#a83b32}.severity{font-size:.8rem;font-weight:650;color:#5a3927}section{margin:24px 0}summary{cursor:pointer;font-weight:600}.state{margin-left:.6rem;font-size:.85rem;font-weight:400;color:#455b70}
ul{margin:.65rem 0;padding-left:1.4rem}li{margin:.27rem 0;line-height:1.45}footer{font-size:.86rem;margin-top:28px}table{width:100%;border-collapse:collapse;text-align:left;font-variant-numeric:tabular-nums}td,th{padding:.45rem;border-bottom:1px solid #d4e0e8}
@media print{:root{background:#fff}main{padding:0;max-width:none}.card,details{break-inside:avoid}.finding{border-left-width:3px}details>summary{list-style:none}}
</style></head><body><main><header><div class=""brand"">WindowsUtil · Powered by CureTech</div><h1>Service report</h1><p class=""muted"">");
            output.Append(H(Date(data.Generated)));
            if (data.Captured != null) output.Append(" · System scan ").Append(H(data.Captured));
            output.Append("</p></header><section><h2>Priority findings</h2>");
            if (data.Findings.Count == 0) output.Append("<p>No priority findings from the available checks.</p>");
            foreach (var finding in data.Findings)
            {
                output.Append("<article class=\"card finding").Append(finding.Severity == "High" ? " high" : "").Append("\"><div class=\"severity\">").Append(H(finding.Severity)).Append(" priority</div>");
                output.Append("<p><strong>What we observed</strong> ").Append(H(finding.Fact)).Append("</p>");
                if (finding.SuspectedCause != null) output.Append("<p><strong>Possible cause</strong> ").Append(H(finding.SuspectedCause)).Append("</p>");
                if (finding.Action != null) output.Append("<p><strong>Next action</strong> ").Append(H(finding.Action)).Append("</p>");
                output.Append("</article>");
            }
            output.Append("</section><section><h2>Before and after</h2><div class=\"card\">");
            if (before == null && after == null) output.Append("<p>Performance samples were not captured.</p>");
            else
            {
                output.Append("<table><thead><tr><th>Measurement</th><th>Before</th><th>After</th><th>Change</th></tr></thead><tbody>");
                double? cpu1 = before == null ? null : before.Cpu, cpu2 = after == null ? null : after.Cpu;
                double? ram1 = before == null ? null : before.Memory, ram2 = after == null ? null : after.Memory;
                double? disk1 = before == null ? null : before.Disk, disk2 = after == null ? null : after.Disk;
                int? task1 = before == null ? null : before.TaskSeconds, task2 = after == null ? null : after.TaskSeconds;
                HtmlRow(output, "Average CPU", Percent(cpu1), Percent(cpu2), Difference(cpu1, cpu2, "pp"));
                HtmlRow(output, "Average memory use", Percent(ram1), Percent(ram2), Difference(ram1, ram2, "pp"));
                HtmlRow(output, "Average disk activity", Percent(disk1), Percent(disk2), Difference(disk1, disk2, "pp"));
                HtmlRow(output, "Observed task time", task1.HasValue ? task1.Value + " s" : "—", task2.HasValue ? task2.Value + " s" : "—", Difference(task1, task2, "s"));
                HtmlRow(output, "Sample count", before == null ? "—" : before.Samples.ToString(), after == null ? "—" : after.Samples.ToString(), "—");
                output.Append("</tbody></table><p class=\"muted\">Compare the same workload and conditions. Lower task time can indicate an improvement. Changes in average utilization need context.</p>");
            }
            output.Append("</div>");
            if (data.NetworkBefore != null) HtmlDetails(output, "Network before", "captured", data.NetworkBefore, false);
            if (data.NetworkAfter != null) HtmlDetails(output, "Network after", "captured", data.NetworkAfter, false);
            output.Append("</section><section><h2>Diagnostic checks</h2>");
            foreach (var check in data.Sections) HtmlDetails(output, check.Name, Label(check.Status), check.Lines, true);
            return output.Append("</section><footer>").Append(H(Privacy)).Append("</footer></main></body></html>").ToString();
        }

        private static void HtmlRow(StringBuilder output, string label, string before, string after, string change)
        {
            output.Append("<tr><th scope=\"row\">").Append(H(label)).Append("</th><td>").Append(H(before)).Append("</td><td>").Append(H(after)).Append("</td><td>").Append(H(change)).Append("</td></tr>");
        }

        private static void HtmlDetails(StringBuilder output, string name, string state, IEnumerable<string> lines, bool open)
        {
            output.Append(open ? "<details open>" : "<details>").Append("<summary>").Append(H(name)).Append("<span class=\"state\">").Append(H(state)).Append("</span></summary><ul>");
            foreach (var line in lines) output.Append("<li>").Append(H(line)).Append("</li>");
            output.Append("</ul></details>");
        }
    }
}
