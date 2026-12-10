using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace WindowsUtil
{
    internal sealed class ToolRelease
    {
        public string Name;
        public string Installed;
        public string Available;
        public string Notes;
        internal UtilitySpec Spec;
        internal string AssetUrl;
        internal string Digest;
        internal string LicenseUrl;
    }

    internal sealed class UtilitySpec
    {
        public string Name, Key, Description, Source, Package, X86, X64, Arm64;

        public UtilitySpec(string name, string key, string description, string source, string package,
            string x86, string x64, string arm64)
        {
            Name = name; Key = key; Description = description; Source = source; Package = package;
            X86 = x86; X64 = x64; Arm64 = arm64;
        }

        public bool Microsoft { get { return Source.StartsWith("https://learn.microsoft.com/", StringComparison.Ordinal); } }
        public bool ReviewOnly { get { return Key == "WinUtil"; } }
    }

    internal static class Utilities
    {
        private const long ArchiveLimit = 100 * 1024 * 1024;
        private const long ExpandedLimit = 200 * 1024 * 1024;
        private const string ManifestName = "windowsutil-package.json";
        private static readonly string Root = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Tools");
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
        private static readonly UtilitySpec[] Catalog = {
            MicrosoftTool("Autoruns", "autoruns", "Autoruns", "Inspect startup entries. Review items before changing them.", "Autoruns"),
            MicrosoftTool("Process Explorer", "process-explorer", "ProcessExplorer", "Investigate CPU, memory, and active processes.", "procexp"),
            MicrosoftTool("RAMMap", "rammap", "RAMMap", "Inspect Windows physical-memory allocation.", "RAMMap"),
            new UtilitySpec("CrystalDiskInfo", "CrystalDiskInfo", "Inspect SMART data and disk temperature when the device exposes them.",
                "https://crystalmark.info/en/download/", null, "DiskInfo32.exe", "DiskInfo64.exe", "DiskInfoA64.exe"),
            new UtilitySpec("Chris Titus WinUtil", "WinUtil", "Official release source for review only. Opens as text.",
                "https://github.com/ChrisTitusTech/winutil/releases/latest", null, "winutil.ps1.txt", null, null)
        };

        static Utilities()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        }

        private static UtilitySpec MicrosoftTool(string name, string page, string key, string description, string executable)
        {
            return new UtilitySpec(name, key, description, "https://learn.microsoft.com/en-us/sysinternals/downloads/" + page,
                "https://download.sysinternals.com/files/" + key + ".zip", executable + ".exe", executable + "64.exe", executable + "64a.exe");
        }

        public static ToolRelease[] Installed()
        {
            return Catalog.Select(spec => new ToolRelease {
                Name = spec.Name, Spec = spec, Installed = InstalledVersion(spec), Available = "Check updates",
                Notes = spec.Description + " " + spec.Source
            }).ToArray();
        }

        public static ToolRelease[] Check()
        {
            ToolRelease[] tools = Installed();
            System.Threading.Tasks.Parallel.ForEach(tools,
                new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = 3 }, release => {
                try { Discover(release); }
                catch (Exception exception) {
                    release.Available = "Unavailable";
                    release.Notes = "Update check failed: " + exception.Message + " " + release.Spec.Source;
                }
            });
            return tools;
        }

        private static void Discover(ToolRelease release)
        {
            UtilitySpec spec = release.Spec;
            if (spec.ReviewOnly)
            {
                const string api = "https://api.github.com/repos/ChrisTitusTech/winutil/releases/latest";
                var data = Json.Deserialize<Dictionary<string, object>>(ReadText(api));
                string version = Convert.ToString(data["tag_name"], CultureInfo.InvariantCulture);
                if (!Regex.IsMatch(version, @"^v?\d+(?:\.\d+){1,3}$")) throw new IOException("Unexpected release tag.");
                foreach (var value in (IEnumerable)data["assets"])
                {
                    var asset = (Dictionary<string, object>)value;
                    if (!String.Equals(asset["name"] as string, "winutil.ps1", StringComparison.Ordinal)) continue;
                    string digest = asset.ContainsKey("digest") ? asset["digest"] as string : null;
                    string expectedUrl = "https://github.com/ChrisTitusTech/winutil/releases/download/" + version + "/winutil.ps1";
                    if (digest == null || !Regex.IsMatch(digest, "^sha256:[a-fA-F0-9]{64}$") ||
                        !String.Equals(asset["browser_download_url"] as string, expectedUrl, StringComparison.Ordinal))
                        throw new IOException("The official asset could not be authenticated.");
                    release.AssetUrl = expectedUrl;
                    release.Available = version;
                    release.Digest = digest.Substring(7);
                    release.LicenseUrl = "https://raw.githubusercontent.com/ChrisTitusTech/winutil/" + version + "/LICENSE";
                    return;
                }
                throw new IOException("The official release has no matching asset.");
            }

            string page = ReadText(spec.Source);
            string versionPattern = spec.Microsoft
                ? @"<h1[^>]*>\s*" + Regex.Escape(spec.Name) + @"\s+v([\d.]+)\s*</h1>"
                : @"CrystalDiskInfo\s+(\d+\.\d+\.\d+)";
            Match match = Regex.Match(page, versionPattern, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2));
            Version versionNumber;
            if (!match.Success || !Version.TryParse(match.Groups[1].Value, out versionNumber))
                throw new IOException("The official page did not expose a recognizable version.");
            release.Available = match.Groups[1].Value;
            if (spec.Microsoft) release.AssetUrl = spec.Package;
            else
            {
                // The publisher sends the versioned standard portable ZIP through an HTML advertising page.
                release.AssetUrl = "https://downloads.sourceforge.net/project/crystaldiskinfo/" + release.Available +
                    "/CrystalDiskInfo" + release.Available.Replace('.', '_') + ".zip";
            }
        }

        public static string Update(ToolRelease[] releases)
        {
            if (releases == null || releases.Length == 0) return "Select a utility first.";
            Directory.CreateDirectory(Root);
            EnsureOrdinaryDirectory(Root);
            var result = new List<string>();
            using (var updateLock = new FileStream(Path.Combine(Root, ".update.lock"), FileMode.OpenOrCreate,
                FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.DeleteOnClose))
            {
                foreach (ToolRelease release in releases)
                {
                    try { result.Add(release.Name + ": " + Install(release)); }
                    catch (Exception exception) { result.Add(release.Name + ": " + exception.Message); }
                }
            }
            return String.Join(Environment.NewLine, result.ToArray());
        }

        private static string Install(ToolRelease release)
        {
            if (String.IsNullOrEmpty(release.AssetUrl)) Discover(release);
            UtilitySpec spec = release.Spec;
            string active = Path.Combine(Root, spec.Key);
            string backup = active + ".previous";
            string current = InstalledVersion(spec);
            Version oldVersion, newVersion;
            if (Version.TryParse(current.TrimStart('v'), out oldVersion) && Version.TryParse(release.Available.TrimStart('v'), out newVersion))
            {
                if (newVersion < oldVersion) return "Installed version is newer. Kept " + current + ".";
                if (newVersion == oldVersion && VerifyInstalled(spec)) return "Current version " + current + ".";
            }

            string staging = Path.Combine(Root, ".update-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(staging);
            try
            {
                string package = Path.Combine(staging, "payload");
                Directory.CreateDirectory(package);
                string asset = Path.Combine(staging, "download.bin");
                Download(release.AssetUrl, asset, ArchiveLimit);
                if (spec.ReviewOnly)
                {
                    if (!String.Equals(Hash(asset), release.Digest, StringComparison.OrdinalIgnoreCase))
                        throw new IOException("The downloaded script did not match GitHub's SHA-256 digest.");
                    File.Move(asset, Path.Combine(package, spec.X86));
                    Download(release.LicenseUrl, Path.Combine(package, "LICENSE.txt"), 64 * 1024);
                }
                else
                {
                    Extract(asset, package, spec);
                    VerifyPublisher(package, release);
                }
                WriteManifest(package, release);
                EnsureOrdinaryDirectory(active);
                EnsureOrdinaryDirectory(backup);
                if (Directory.Exists(active))
                {
                    if (Directory.Exists(backup)) Directory.Delete(backup, true);
                    Directory.Move(active, backup);
                }
                try { Directory.Move(package, active); }
                catch {
                    if (Directory.Exists(backup) && !Directory.Exists(active)) Directory.Move(backup, active);
                    throw;
                }
                return "Verified and installed " + release.Available + ".";
            }
            finally { try { Directory.Delete(staging, true); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
        }

        public static void Open(ToolRelease release)
        {
            if (release == null) throw new ArgumentNullException("release");
            string folder = InstalledFolder(release.Spec);
            if (folder == null) throw new IOException("Download this tool from Utilities first.");
            if (!VerifyInstalled(release.Spec)) throw new IOException("The installed files did not match the verified package. Update this tool first.");
            string executable = Path.Combine(folder, ArchitectureFile(release.Spec));
            if (release.Spec.ReviewOnly)
            {
                Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "notepad.exe"), "\"" + executable + "\"") {
                    WorkingDirectory = folder, UseShellExecute = false
                });
                return;
            }
            Process.Start(new ProcessStartInfo(executable) { WorkingDirectory = folder, UseShellExecute = true });
        }

        private static string ArchitectureFile(UtilitySpec spec)
        {
            if ((Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE") == "ARM64" ||
                Environment.GetEnvironmentVariable("PROCESSOR_ARCHITEW6432") == "ARM64") && spec.Arm64 != null) return spec.Arm64;
            return Environment.Is64BitOperatingSystem && spec.X64 != null ? spec.X64 : spec.X86;
        }

        private static string InstalledFolder(UtilitySpec spec)
        {
            string active = Path.Combine(Root, spec.Key);
            if (File.Exists(Path.Combine(active, ManifestName))) return active;
            string backup = active + ".previous";
            return File.Exists(Path.Combine(backup, ManifestName)) ? backup : null;
        }

        private static string InstalledVersion(UtilitySpec spec)
        {
            try
            {
                string folder = InstalledFolder(spec);
                if (folder == null) return "Not installed";
                var values = ReadManifest(folder);
                return Convert.ToString(values["version"], CultureInfo.InvariantCulture);
            }
            catch { return "Unverified"; }
        }

        private static Dictionary<string, object> ReadManifest(string folder)
        {
            return Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(folder, ManifestName)));
        }

        private static void WriteManifest(string folder, ToolRelease release)
        {
            var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
            {
                if (IsRuntimeFile(file) || IsCrystalGraphFile(Path.GetFileName(file)) || release.Spec.ReviewOnly)
                    files.Add(file.Substring(folder.Length + 1), Hash(file));
            }
            var values = new Dictionary<string, object> {
                { "version", release.Available }, { "source", release.AssetUrl },
                { "verifiedUtc", DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) }, { "hashes", files }
            };
            File.WriteAllText(Path.Combine(folder, ManifestName), Json.Serialize(values), Encoding.UTF8);
        }

        private static bool VerifyInstalled(UtilitySpec spec)
        {
            try
            {
                string folder = InstalledFolder(spec);
                if (folder == null) return false;
                EnsureOrdinaryDirectory(folder);
                var manifest = (Dictionary<string, object>)ReadManifest(folder)["hashes"];
                if (!manifest.ContainsKey(ArchitectureFile(spec))) return false;
                foreach (var file in manifest)
                {
                    string absolute = SafePath(folder, file.Key);
                    if (!String.Equals(Hash(absolute), (string)file.Value, StringComparison.OrdinalIgnoreCase)) return false;
                }
                foreach (string file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
                {
                    if ((IsRuntimeFile(file) || IsCrystalGraphFile(Path.GetFileName(file))) &&
                        !manifest.ContainsKey(file.Substring(folder.Length + 1))) return false;
                }
                return true;
            }
            catch { return false; }
        }

        private static void VerifyPublisher(string folder, ToolRelease release)
        {
            UtilitySpec spec = release.Spec;
            string main = Path.Combine(folder, spec.X86);
            if (!File.Exists(main)) throw new IOException("The portable archive did not contain the expected application.");
            foreach (string file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
            {
                if (!IsRuntimeFile(file)) continue;
                if (!SignedByPublisher(file, spec.Microsoft))
                    throw new IOException("Publisher signature validation failed for " + Path.GetFileName(file) + ".");
            }
            var info = FileVersionInfo.GetVersionInfo(main);
            Version published = new Version(release.Available);
            Version signed = new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
            if (published.Major != signed.Major || published.Minor != signed.Minor ||
                Math.Max(0, published.Build) != signed.Build || Math.Max(0, published.Revision) != signed.Revision)
                throw new IOException("The signed binary version did not match the official listing (" + signed + ").");
            if (spec.Microsoft && !Directory.EnumerateFiles(folder, "eula.txt", SearchOption.TopDirectoryOnly).Any())
                throw new IOException("The Microsoft license was missing from the archive.");
            if (!spec.Microsoft && !Directory.Exists(Path.Combine(folder, "License")))
                throw new IOException("The publisher license was missing from the archive.");
        }

        private static bool IsRuntimeFile(string file)
        {
            string extension = Path.GetExtension(file).ToLowerInvariant();
            return extension == ".exe" || extension == ".dll" || extension == ".sys" || extension == ".ocx";
        }

        private static string Hash(string file)
        {
            using (var algorithm = SHA256.Create())
            using (var stream = File.OpenRead(file))
                return BitConverter.ToString(algorithm.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
        }

        private static void EnsureOrdinaryDirectory(string folder)
        {
            if (Directory.Exists(folder) && (File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The utility directory uses a filesystem redirect.");
        }

        private static string SafePath(string folder, string relative)
        {
            if (relative.IndexOf(':') >= 0 || Path.IsPathRooted(relative)) throw new IOException("The archive has an invalid path.");
            string destination = Path.GetFullPath(Path.Combine(folder, relative));
            if (!destination.StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The archive has an invalid path.");
            return destination;
        }

        private static void Extract(string archive, string destination, UtilitySpec spec)
        {
            using (var zip = ZipFile.OpenRead(archive))
            {
                long total = 0;
                if (zip.Entries.Count > 4000) throw new IOException("The archive contains too many files.");
                foreach (var entry in zip.Entries)
                {
                    if (entry.Name.Length == 0) continue;
                    string relative = entry.FullName.Replace('\\', '/');
                    if (spec.Key == "CrystalDiskInfo" && IsOptionalCrystalComponent(relative)) continue;
                    if (entry.Name.Equals(ManifestName, StringComparison.OrdinalIgnoreCase) ||
                        new[] { ".com", ".ps1", ".bat", ".cmd", ".vbs", ".scr", ".lnk", ".msi" }.Contains(Path.GetExtension(entry.Name).ToLowerInvariant()) ||
                        (Path.GetExtension(entry.Name).Equals(".js", StringComparison.OrdinalIgnoreCase) &&
                         !(spec.Key == "CrystalDiskInfo" && relative.StartsWith("CdiResource/dialog/flot/", StringComparison.Ordinal) && IsCrystalGraphFile(entry.Name))))
                        throw new IOException("The archive contains an unexpected executable type.");
                    string target = SafePath(destination, entry.FullName.Replace('/', Path.DirectorySeparatorChar));
                    if (entry.Length > ExpandedLimit - total) throw new IOException("The archive exceeds the extraction limit.");
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    using (Stream input = entry.Open())
                    using (Stream output = new FileStream(target, FileMode.CreateNew, FileAccess.Write))
                        total += CopyBounded(input, output, ExpandedLimit - total);
                }
            }
        }

        private static bool IsOptionalCrystalComponent(string relative)
        {
            return new[] { "CdiResource/AlertMail.exe", "CdiResource/AlertMail4.exe", "CdiResource/AlertMail48.exe",
                "CdiResource/MailKit.dll", "CdiResource/MimeKit.dll", "CdiResource/System.Buffers.dll", "CdiResource/opus/opusdec.exe" }
                .Contains(relative, StringComparer.OrdinalIgnoreCase);
        }

        private static bool IsCrystalGraphFile(string name)
        {
            return new[] { "excanvas.min.js", "jquery.flot.min.js", "jquery.min.js" }.Contains(name, StringComparer.OrdinalIgnoreCase);
        }

        private static string ReadText(string url)
        {
            using (var content = new MemoryStream())
            {
                Fetch(url, content, 4 * 1024 * 1024);
                return Encoding.UTF8.GetString(content.ToArray());
            }
        }

        private static void Download(string url, string path, long bound)
        {
            using (var content = new FileStream(path, FileMode.CreateNew, FileAccess.Write)) Fetch(url, content, bound);
        }

        private static void Fetch(string url, Stream output, long bound)
        {
            Uri uri = new Uri(url);
            var timer = Stopwatch.StartNew();
            for (int redirects = 0; redirects <= 5; redirects++)
            {
                string host = uri.IdnHost;
                if (uri.Scheme != Uri.UriSchemeHttps || uri.Port != 443 || uri.UserInfo.Length != 0 || !TrustedHost(host))
                    throw new IOException("An unexpected download redirect was blocked.");
                var request = (HttpWebRequest)WebRequest.Create(uri);
                request.UserAgent = "WindowsUtil/1.0 (CureTech portable toolkit)";
                request.AllowAutoRedirect = false;
                request.Timeout = 12000;
                request.ReadWriteTimeout = 12000;
                request.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
                using (var response = (HttpWebResponse)request.GetResponse())
                {
                    int code = (int)response.StatusCode;
                    if (code >= 300 && code <= 399)
                    {
                        uri = new Uri(uri, response.Headers[HttpResponseHeader.Location]);
                        continue;
                    }
                    if (response.StatusCode != HttpStatusCode.OK || response.ContentLength > bound)
                        throw new IOException("The download response was invalid or too large.");
                    using (Stream stream = response.GetResponseStream()) CopyBounded(stream, output, bound, timer);
                    return;
                }
            }
            throw new IOException("The download exceeded the redirect limit.");
        }

        private static bool TrustedHost(string host)
        {
            return new[] { "learn.microsoft.com", "download.sysinternals.com", "crystalmark.info", "sourceforge.net",
                "api.github.com", "github.com", "raw.githubusercontent.com", "release-assets.githubusercontent.com",
                "objects.githubusercontent.com" }.Contains(host) || host.EndsWith(".sourceforge.net", StringComparison.Ordinal);
        }

        private static long CopyBounded(Stream input, Stream output, long bound, Stopwatch timer = null)
        {
            var buffer = new byte[65536];
            long total = 0;
            int count;
            while ((count = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                total += count;
                if (total > bound) throw new IOException("A package exceeded the size limit.");
                if (timer != null && timer.Elapsed.TotalSeconds > 55) throw new IOException("The download exceeded the time limit.");
                output.Write(buffer, 0, count);
            }
            return total;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TrustFile
        {
            public uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] public string Path;
            public IntPtr FileHandle, KnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData
        {
            public uint Size;
            public IntPtr PolicyCallback, ClientData;
            public uint UiChoice, RevocationChecks, UnionChoice;
            public IntPtr File;
            public uint StateAction;
            public IntPtr StateData, UrlReference;
            public uint ProviderFlags, UiContext;
            public IntPtr SignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

        private static bool SignedByPublisher(string path, bool microsoft)
        {
            using (var signed = new X509Certificate2(X509Certificate.CreateFromSignedFile(path)))
            {
                string signer = signed.GetNameInfo(X509NameType.SimpleName, false);
                bool knownSupportLibrary = signer == "Gakuto Matsumura" &&
                    Regex.IsMatch(Path.GetFileName(path), @"^AMD_RC2t7x(?:64|86)\.dll$", RegexOptions.IgnoreCase);
                if (microsoft ? signer != "Microsoft Corporation" : signer != "CrystalMark Inc." &&
                    !signer.Equals("Open Source Developer, Noriyuki Miyazaki", StringComparison.OrdinalIgnoreCase) && !knownSupportLibrary) return false;
            }
            TrustFile file = new TrustFile { Size = (uint)Marshal.SizeOf(typeof(TrustFile)), Path = path };
            IntPtr pointer = Marshal.AllocHGlobal((int)file.Size);
            try
            {
                Marshal.StructureToPtr(file, pointer, false);
                var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                var data = new TrustData { Size = (uint)Marshal.SizeOf(typeof(TrustData)), UiChoice = 2,
                    RevocationChecks = 0, UnionChoice = 1, File = pointer, StateAction = 1 };
                int result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                data.StateAction = 2;
                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                return result == 0;
            }
            finally
            {
                Marshal.DestroyStructure(pointer, typeof(TrustFile));
                Marshal.FreeHGlobal(pointer);
            }
        }
    }
}
