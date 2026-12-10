using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace WindowsUtil
{
    internal sealed class Adapter
    {
        public Guid Id;
        public string Label;

        public override string ToString() { return Label; }
    }

    internal sealed class NetworkResult
    {
        public string[] Lines;
        public Finding[] Findings;
        public Adapter[] Adapters;
        public Guid? Active;
        public string Scope;
    }

    internal static class Network
    {
        private const int WifiType = 71;
        private const string WlanLog = "Microsoft-Windows-WLAN-AutoConfig/Operational";
        private static readonly IPAddress PublicProbe = IPAddress.Parse("1.1.1.1");

        public static NetworkResult Scan(Guid? preferred, bool internet, bool speed)
        {
            return Scan(preferred, internet, speed, false);
        }

        public static NetworkResult Scan(Guid? preferred, bool internet, bool speed, bool refreshNearby)
        {
            var lines = new List<string>();
            var findings = new List<Finding>();
            string scope = internet ? (speed ? "Speed" : "Internet") : "LAN";
            NetworkInterface[] wifi;
            NetworkInterface[] interfaces;
            try
            {
                interfaces = NetworkInterface.GetAllNetworkInterfaces();
                HashSet<Guid> wlanIds = EnumerateWlanIds();
                wifi = interfaces.Where(item => (int)item.NetworkInterfaceType == WifiType && Id(item).HasValue &&
                    (wlanIds == null || wlanIds.Contains(Id(item).Value))).ToArray();
            }
            catch (NetworkInformationException)
            {
                lines.Add("Adapter inventory unavailable (Windows network provider error).");
                return Result(lines, findings, new NetworkInterface[0], null, scope);
            }

            NetworkInterface selected = preferred.HasValue
                ? wifi.FirstOrDefault(item => Id(item) == preferred)
                : wifi.FirstOrDefault(item => item.OperationalStatus == OperationalStatus.Up && HasDefaultRoute(item));
            if (selected == null && !preferred.HasValue)
                selected = wifi.FirstOrDefault(item => item.OperationalStatus == OperationalStatus.Up) ?? wifi.FirstOrDefault();
            if (selected == null)
            {
                lines.Add(preferred.HasValue ? "The previously selected wireless adapter is no longer available." : "Windows reported no Wi-Fi adapters. A USB adapter must have a working Windows driver before it can be selected.");
                ReportFallbackRoute(interfaces, internet, speed, lines, findings);
                History(null, lines, findings);
                return Result(lines, findings, wifi, null, scope);
            }

            Guid id = Id(selected).Value;
            lines.Add("Wi-Fi adapters: " + wifi.Length + ". Selected adapter status: " + selected.OperationalStatus + ".");
            Driver(id, selected.Description, lines, findings);
            Radio radio = ReadRadio(id, refreshNearby, lines);
            History(id, lines, findings);

            if (radio.Quality.HasValue && radio.Quality.Value <= 52)
                Add(findingList: findings, severity: "Attention", fact: "Selected Wi-Fi adapter reported " + radio.Quality + "% signal quality.", suspected: "Weak coverage or local interference may reduce wireless reliability.", action: "Repeat near the access point and compare from the same location with a second adapter.");

            if (selected.OperationalStatus == OperationalStatus.Up)
                Probe(selected, internet, speed, lines, findings, radio);
            else
            {
                lines.Add("Gateway, internet, DNS and throughput checks unavailable while the selected adapter is disconnected.");
                if (internet) ReportFallbackRoute(interfaces, internet, speed, lines, findings);
            }
            return Result(lines, findings, wifi, id, scope);
        }

        private static NetworkResult Result(List<string> lines, List<Finding> findings, NetworkInterface[] wifi, Guid? active, string scope)
        {
            return new NetworkResult
            {
                Active = active,
                Scope = scope,
                Adapters = wifi.Select(item => new Adapter { Id = Id(item).Value, Label = item.Description + " (" + item.OperationalStatus + ")" }).ToArray(),
                Lines = lines.ToArray(), Findings = findings.ToArray()
            };
        }

        private static Guid? Id(NetworkInterface item)
        {
            Guid result;
            return Guid.TryParse(item.Id, out result) ? (Guid?)result : null;
        }

        private static HashSet<Guid> EnumerateWlanIds()
        {
            uint version;
            IntPtr client;
            if (WlanOpenHandle(2, IntPtr.Zero, out version, out client) != 0) return null;
            try
            {
                IntPtr pointer;
                if (WlanEnumInterfaces(client, IntPtr.Zero, out pointer) != 0) return null;
                try
                {
                    var ids = new HashSet<Guid>();
                    int count = Math.Min(256, Marshal.ReadInt32(pointer));
                    const int interfaceEntrySize = 16 + 512 + 4; // GUID, WLAN_MAX_NAME_LENGTH WCHARs, interface state
                    for (int index = 0; index < count; index++)
                        ids.Add((Guid)Marshal.PtrToStructure(IntPtr.Add(pointer, 8 + index * interfaceEntrySize), typeof(Guid)));
                    return ids;
                }
                finally { WlanFreeMemory(pointer); }
            }
            finally { WlanCloseHandle(client, IntPtr.Zero); }
        }

        private static void Add(List<Finding> findingList, string severity, string fact, string suspected, string action)
        {
            findingList.Add(new Finding { Severity = severity, Fact = fact, SuspectedCause = suspected, Action = action });
        }

        private static void Driver(Guid id, string description, List<string> lines, List<Finding> findings)
        {
            string provider = Vendor(description);
            bool adapterFound = false;
            try
            {
                foreach (var item in Query("SELECT PNPDeviceID,ConfigManagerErrorCode FROM Win32_NetworkAdapter WHERE GUID='" + id.ToString("B").ToUpperInvariant() + "'"))
                using (item)
                {
                    adapterFound = true;
                    var device = Convert.ToString(item["PNPDeviceID"], CultureInfo.InvariantCulture);
                    string bus = device.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase) ? "USB" :
                        device.StartsWith("PCI\\", StringComparison.OrdinalIgnoreCase) ? "PCI/PCIe" : "Other or unavailable";
                    uint? code = item["ConfigManagerErrorCode"] as uint?;
                    lines.Add("Wi-Fi hardware: " + provider + "; bus " + bus + "; device status " + (code.HasValue ? code.Value.ToString(CultureInfo.InvariantCulture) : "unavailable") + ".");
                    if (code.HasValue && code.Value != 0)
                        Add(findings, "Attention", "Windows reported wireless device problem code " + code + ".", "The adapter, driver, or local device configuration may need attention.", "Check Device Manager and compare the driver with the PC or adapter vendor's supported driver.");
                    if (string.IsNullOrEmpty(device)) break;
                    string escaped = device.Replace("\\", "\\\\").Replace("'", "\\'");
                    bool driverFound = false;
                    foreach (var driver in Query("SELECT DriverVersion, DriverDate, DriverProviderName, IsSigned FROM Win32_PnPSignedDriver WHERE DeviceID='" + escaped + "'"))
                    using (driver)
                    {
                        driverFound = true;
                        string date = Convert.ToString(driver["DriverDate"], CultureInfo.InvariantCulture);
                        string version = Convert.ToString(driver["DriverVersion"], CultureInfo.InvariantCulture);
                        DateTime parsedDate;
                        if (date.Length < 8 || !DateTime.TryParseExact(date.Substring(0, 8), "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedDate)) date = "unavailable";
                        else date = parsedDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                        if (version.Length > 42 || version.Length == 0 || version.Any(c => !(c >= '0' && c <= '9') && c != '.')) version = "unavailable";
                        lines.Add("Wi-Fi driver: " + Vendor(Convert.ToString(driver["DriverProviderName"], CultureInfo.InvariantCulture)) + "; version " + version + "; dated " + date + "; Windows signed flag " + (driver["IsSigned"] == null ? "unavailable" : driver["IsSigned"].ToString()) + ".");
                        break;
                    }
                    if (!driverFound) lines.Add("Wi-Fi driver version and date unavailable for the selected device.");
                    break;
                }
            }
            catch (Exception error)
            {
                if (!(error is ManagementException) && !(error is UnauthorizedAccessException) && !(error is COMException)) throw;
                lines.Add("Wi-Fi driver diagnostics unavailable (Windows device provider error).");
                return;
            }
            if (!adapterFound) lines.Add("Wi-Fi adapter: " + provider + ". Device bus, status and driver metadata unavailable.");
        }

        private static IEnumerable<ManagementObject> Query(string query)
        {
            using (var search = new ManagementObjectSearcher(@"root\cimv2", query))
            {
                search.Options.Timeout = TimeSpan.FromSeconds(3);
                using (var results = search.Get())
                    foreach (ManagementObject item in results) yield return item;
            }
        }

        private static string Vendor(string description)
        {
            foreach (string vendor in new[] { "Panda Wireless", "Panda", "Intel", "Realtek", "MediaTek", "Qualcomm", "Broadcom", "Ralink", "Microsoft", "ASUS", "TP-Link", "NETGEAR", "D-Link" })
                if (description.IndexOf(vendor, StringComparison.OrdinalIgnoreCase) >= 0) return vendor;
            return "Vendor unavailable or redacted";
        }

        private static void History(Guid? id, List<string> lines, List<Finding> findings)
        {
            const string expression = "*[System[(EventID=8002 or EventID=8003) and TimeCreated[timediff(@SystemTime) <= 604800000]]]";
            try
            {
                int examined = 0, disconnected = 0, unsuccessful = 0, missingAdapter = 0;
                var codes = new Dictionary<uint, int>();
                using (var reader = new EventLogReader(new EventLogQuery(WlanLog, PathType.LogName, expression) { ReverseDirection = true }))
                {
                    for (; examined < 300; examined++)
                    using (EventRecord entry = reader.ReadEvent())
                    {
                        if (entry == null) break;
                        XElement[] data = XDocument.Parse(entry.ToXml()).Descendants().Where(node => node.Name.LocalName == "Data").ToArray();
                        Guid eventAdapter;
                        bool hasAdapter = Guid.TryParse(EventField(data, "InterfaceGuid"), out eventAdapter);
                        if (id.HasValue && !hasAdapter) { missingAdapter++; continue; }
                        if (id.HasValue && eventAdapter != id.Value) continue;
                        if (entry.Id == 8003) disconnected++; else unsuccessful++;
                        uint code;
                        string rawCode = EventField(data, "ReasonCode");
                        bool numeric = rawCode.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                            ? uint.TryParse(rawCode.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code)
                            : uint.TryParse(rawCode, out code);
                        if (numeric && code != 0)
                        {
                            int count;
                            codes.TryGetValue(code, out count);
                            codes[code] = count + 1;
                        }
                    }
                }
                lines.Add("WLAN history (last 7 days, " + (id.HasValue ? "selected adapter" : "all wireless adapters") + "): " + disconnected + " disconnects and " + unsuccessful + " connection failures in up to 300 matching entries" + (examined == 300 ? " (record cap reached)" : "") + ".");
                if (missingAdapter > 0) lines.Add("WLAN history omitted " + missingAdapter + " records that lacked an adapter identifier.");
                if (codes.Count > 0) lines.Add("Most common WLAN reason codes: " + string.Join(", ", codes.OrderByDescending(item => item.Value).ThenBy(item => item.Key).Take(4).Select(item => "0x" + item.Key.ToString("X", CultureInfo.InvariantCulture) + " (" + item.Value + ")")) + ".");
                if (unsuccessful >= 3)
                    Add(findings, "Attention", "Windows recorded " + unsuccessful + " Wi-Fi connection failures in the last 7 days (up to 300 events checked).", "Authentication, driver, or access-point problems are possible. Disconnect counts alone also include normal user activity.", "Compare the reason codes, signal and gateway results and reproduce with the built-in and USB adapter separately.");
            }
            catch (Exception error)
            {
                if (!(error is EventLogException) && !(error is UnauthorizedAccessException) && !(error is System.Xml.XmlException)) throw;
                lines.Add("WLAN disconnect history unavailable (channel disabled, inaccessible, or unreadable).");
            }
        }

        private static string EventField(IEnumerable<XElement> fields, string name)
        {
            XElement match = fields.FirstOrDefault(field => string.Equals((string)field.Attribute("Name"), name, StringComparison.OrdinalIgnoreCase));
            return match == null ? "" : match.Value.Trim();
        }

        private sealed class Radio
        {
            public int? Quality;
        }

        private sealed class AccessPoint
        {
            public int Mhz;
            public int Rssi;
            public bool Connected;
        }

        private sealed class ChannelGroup
        {
            public int Mhz;
            public int Count;
            public int Strongest;
        }

        private static Radio ReadRadio(Guid id, bool refreshNearby, List<string> lines)
        {
            var radio = new Radio();
            IntPtr client, data;
            uint negotiated, size, opcodeType;
            uint result = WlanOpenHandle(2, IntPtr.Zero, out negotiated, out client);
            if (result != 0)
            {
                lines.Add("Wi-Fi radio and nearby channels unavailable (WLAN API error " + result + ").");
                return radio;
            }
            try
            {
                bool fresh = refreshNearby && RefreshNearby(client, id, lines);
                byte[] connectedBssid = null;
                int channel = 0;
                result = WlanQueryInterface(client, ref id, 7, IntPtr.Zero, out size, out data, out opcodeType);
                if (result == 0)
                {
                    try
                    {
                        if (size >= Marshal.SizeOf(typeof(ConnectionAttributes)))
                        {
                            var connection = (ConnectionAttributes)Marshal.PtrToStructure(data, typeof(ConnectionAttributes));
                            radio.Quality = Math.Min(100, (int)connection.Association.Quality);
                            connectedBssid = connection.Association.Bssid;
                            lines.Add("Link: " + Phy(connection.Association.Phy) + "; signal quality " + radio.Quality + "%" + "; receive " + Number(connection.Association.ReceiveKbps / 1000.0) + " Mb/s; transmit " + Number(connection.Association.TransmitKbps / 1000.0) + " Mb/s (negotiated link rates)." );
                            lines.Add("Wi-Fi authentication: " + Authentication(connection.Security.Authentication) + "; link encryption " + (connection.Security.SecurityEnabled ? "enabled" : "disabled") + ".");
                        }
                        else lines.Add("Connected radio measurements unavailable (unexpected Windows response size).");
                    }
                    finally { WlanFreeMemory(data); }
                }
                else lines.Add("Connected radio measurements unavailable (" + RadioError(result) + ").");

                if (connectedBssid != null && WlanQueryInterface(client, ref id, 8, IntPtr.Zero, out size, out data, out opcodeType) == 0)
                {
                    try { if (size >= 4) channel = Marshal.ReadInt32(data); }
                    finally { WlanFreeMemory(data); }
                }

                result = WlanGetNetworkBssList(client, ref id, IntPtr.Zero, 3, false, IntPtr.Zero, out data);
                if (result != 0)
                {
                    if (channel > 0) lines.Add("Connected channel: " + channel + "; exact frequency and RSSI unavailable.");
                    lines.Add("Nearby channel inventory unavailable (" + RadioError(result) + ").");
                    return radio;
                }

                List<AccessPoint> points;
                try { points = DecodeBssList(data, connectedBssid); }
                finally { WlanFreeMemory(data); }
                AccessPoint current = points.FirstOrDefault(item => item.Connected);
                if (current != null)
                    lines.Add("Connected channel: " + Channel(current.Mhz) + "; " + current.Mhz + " MHz; " + current.Rssi + " dBm RSSI from the WLAN scan cache.");
                else if (channel > 0) lines.Add("Connected channel: " + channel + "; exact frequency and RSSI unavailable in the WLAN cache.");

                var groups = points.Where(item => !item.Connected && item.Mhz > 0).GroupBy(item => item.Mhz)
                    .Select(group => new ChannelGroup { Mhz = group.Key, Count = group.Count(), Strongest = group.Max(item => item.Rssi) })
                    .OrderByDescending(group => group.Count).ThenByDescending(group => group.Strongest).Take(8).ToList();
                lines.Add("Nearby channel occupancy proxy (" + (fresh ? "refreshed" : "cached") + ", excludes the connected access point): " + (groups.Count == 0 ? "no other access points visible." : string.Join(", ", groups.Select(group => Channel(group.Mhz) + " / " + group.Mhz + " MHz: " + group.Count + " AP, strongest " + group.Strongest + " dBm")) + ".") + " Access-point count does not measure airtime use.");
                if (current != null)
                {
                    int width = current.Mhz >= 2400 && current.Mhz <= 2500 ? 20 : 0;
                    int strongOverlap = points.Count(item => !item.Connected && item.Mhz > 0 && Math.Abs(item.Mhz - current.Mhz) <= width && item.Rssi >= -75);
                    lines.Add("Nearby strong co-channel" + (width == 20 ? " or overlapping 2.4 GHz" : "") + " access points: " + strongOverlap + " (RSSI at least -75 dBm; scan cache estimate).");
                }
                return radio;
            }
            finally { WlanCloseHandle(client, IntPtr.Zero); }
        }

        private static bool RefreshNearby(IntPtr client, Guid id, List<string> lines)
        {
            const uint autoConfigSource = 8;
            const int scanCompleteCode = 7, scanFailedCode = 8;
            Guid interfaceId = id;
            int notificationCode = 0;
            using (var done = new System.Threading.ManualResetEvent(false))
            {
                NotificationCallback callback = delegate(IntPtr pointer, IntPtr context)
                {
                    int code = Marshal.ReadInt32(pointer, 4);
                    if (code != scanCompleteCode && code != scanFailedCode) return;
                    Guid eventId = (Guid)Marshal.PtrToStructure(IntPtr.Add(pointer, 8), typeof(Guid));
                    if (eventId != interfaceId) return;
                    System.Threading.Interlocked.Exchange(ref notificationCode, code);
                    done.Set();
                };
                uint previous;
                uint result = WlanRegisterNotification(client, autoConfigSource, false, callback, IntPtr.Zero, IntPtr.Zero, out previous);
                if (result != 0)
                {
                    lines.Add("Nearby scan refresh unavailable (" + RadioError(result) + "); reading cached observations.");
                    return false;
                }
                try
                {
                    result = WlanScan(client, ref id, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    if (result != 0)
                    {
                        lines.Add("Nearby scan refresh unavailable (" + RadioError(result) + "); reading cached observations.");
                        return false;
                    }
                    if (done.WaitOne(4000) && System.Threading.Volatile.Read(ref notificationCode) == scanCompleteCode) return true;
                    lines.Add("Nearby scan refresh failed or timed out; reading cached observations.");
                    return false;
                }
                finally
                {
                    WlanRegisterNotification(client, 0, false, null, IntPtr.Zero, IntPtr.Zero, out previous);
                    GC.KeepAlive(callback);
                }
            }
        }

        private static List<AccessPoint> DecodeBssList(IntPtr data, byte[] connectedBssid)
        {
            var points = new List<AccessPoint>();
            int total = Marshal.ReadInt32(data);
            int count = Marshal.ReadInt32(data, 4);
            int entrySize = Marshal.SizeOf(typeof(BssEntry));
            if (total < 8 || count < 0 || count > (total - 8) / entrySize) return points;
            for (int index = 0; index < Math.Min(count, 1024); index++)
            {
                var entry = (BssEntry)Marshal.PtrToStructure(IntPtr.Add(data, 8 + index * entrySize), typeof(BssEntry));
                points.Add(new AccessPoint { Mhz = (int)(entry.CenterKhz / 1000), Rssi = entry.Rssi, Connected = connectedBssid != null && connectedBssid.SequenceEqual(entry.Bssid) });
            }
            return points;
        }

        private static int Channel(int mhz)
        {
            if (mhz == 2484) return 14;
            if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) / 5;
            if (mhz >= 4910 && mhz <= 4980) return (mhz - 4000) / 5;
            if (mhz >= 5000 && mhz <= 5885) return (mhz - 5000) / 5;
            if (mhz == 5935) return 2;
            if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) / 5;
            if (mhz >= 58320 && mhz <= 70200) return (mhz - 56160) / 2160;
            return 0;
        }

        private static string RadioError(uint value)
        {
            return value == 5 ? "Windows restricted WLAN access. Location consent may be required on this Windows build" :
                value == 5023 ? "the adapter is not connected or in a compatible state" : "WLAN API error " + value;
        }

        private static string Phy(uint value)
        {
            switch (value)
            {
                case 4: return "802.11a";
                case 5: return "802.11b";
                case 6: return "802.11g";
                case 7: return "802.11n";
                case 8: return "802.11ac";
                case 9: return "802.11ad";
                case 10: return "802.11ax";
                case 11: return "802.11be";
                default: return "Radio standard unavailable";
            }
        }

        private static string Authentication(uint value)
        {
            switch (value)
            {
                case 1: return "Open";
                case 2: return "Shared key";
                case 3: return "WPA Enterprise";
                case 4: return "WPA Personal";
                case 6: return "WPA2 Enterprise";
                case 7: return "WPA2 Personal";
                case 8: return "WPA3 Enterprise 192-bit";
                case 9: return "WPA3 Personal";
                case 10: return "Enhanced Open (OWE)";
                case 11: return "WPA3 Enterprise";
                default: return "Unavailable";
            }
        }

        private static bool HasDefaultRoute(NetworkInterface item)
        {
            try { return item.GetIPProperties().GatewayAddresses.Any(gateway => !gateway.Address.Equals(IPAddress.Any) && !gateway.Address.Equals(IPAddress.IPv6Any)); }
            catch (NetworkInformationException) { return false; }
        }

        private static void ReportFallbackRoute(NetworkInterface[] interfaces, bool internet, bool speed, List<string> lines, List<Finding> findings)
        {
            var fallback = interfaces.FirstOrDefault(item => item.OperationalStatus == OperationalStatus.Up && IsInternetRoute(item));
            if (fallback == null)
            {
                lines.Add("Network probes unavailable: no active IPv4 route was found.");
                return;
            }
            lines.Add("Probes below use the current system route (" + RouteType(fallback) + "). They do not measure a selected Wi-Fi adapter.");
            Probe(fallback, internet, speed, lines, findings, new Radio());
        }

        private static string RouteType(NetworkInterface item)
        {
            switch (item.NetworkInterfaceType)
            {
                case NetworkInterfaceType.Wireless80211: return "Wi-Fi";
                case NetworkInterfaceType.Ethernet: return "Ethernet or a virtual Ethernet adapter";
                case NetworkInterfaceType.Ppp: case NetworkInterfaceType.Tunnel: return "VPN or tunnel";
                default: return "other network interface";
            }
        }

        private static bool IsInternetRoute(NetworkInterface item)
        {
            try
            {
                uint index;
                IPv4InterfaceProperties ipv4 = item.GetIPProperties().GetIPv4Properties();
                return ipv4 != null && GetBestInterface(Address(PublicProbe), out index) == 0 && index == (uint)ipv4.Index;
            }
            catch (NetworkInformationException) { return false; }
        }

        private static void Probe(NetworkInterface item, bool internet, bool speed, List<string> lines, List<Finding> findings, Radio radio)
        {
            IPInterfaceProperties properties;
            IPAddress source, gateway;
            try
            {
                properties = item.GetIPProperties();
                var address = properties.UnicastAddresses.FirstOrDefault(candidate => IsV4(candidate.Address) && candidate.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred);
                source = address == null ? null : address.Address;
                var route = properties.GatewayAddresses.FirstOrDefault(candidate => IsV4(candidate.Address));
                gateway = route == null ? null : route.Address;
            }
            catch (NetworkInformationException)
            {
                lines.Add("IP configuration and probes unavailable (Windows network provider error).");
                return;
            }
            if (source == null)
            {
                lines.Add("No usable IPv4 address on the tested interface; IPv4 network probes unavailable.");
                return;
            }
            byte[] bytes = source.GetAddressBytes();
            bool selfAssigned = bytes[0] == 169 && bytes[1] == 254;
            var ipv4 = properties.GetIPv4Properties();
            bool dhcp = ipv4 != null && ipv4.IsDhcpEnabled;
            lines.Add("IPv4 configuration: " + (selfAssigned ? "self-assigned link-local" : "preferred address present") + "; " + (dhcp ? "DHCP enabled" : "DHCP off or unavailable") + "; gateway " + (gateway == null ? "unavailable" : "configured") + ". Addresses redacted.");
            if (selfAssigned && dhcp)
                Add(findings, "Attention", "The connected interface has a self-assigned IPv4 address with DHCP enabled.", "The computer may have been unable to get a router DHCP lease.", "Check that the router DHCP service and other devices work, then consider renewing the selected adapter's DHCP lease.");

            ProbeStats lan = gateway == null ? null : PingTarget(source, gateway);
            lines.Add(lan == null ? "Gateway latency and loss unavailable (no IPv4 gateway configured)." : lan.Describe("Gateway IPv4 ICMP"));
            if (lan != null && lan.Successes > 0 && (lan.Loss >= 33 || lan.Average > 35))
            {
                bool weak = radio.Quality.HasValue && radio.Quality.Value <= 65;
                Add(findings, "Attention", "Gateway probe found " + Number(lan.Loss) + "% unanswered and " + Number(lan.Average) + " ms mean RTT.",
                    weak ? "The weak wireless link may contribute. Local router load is another possibility." : "Local wireless, wired, or router-side congestion is possible; the gateway may also deprioritize ICMP.", "Repeat near the router or from wired Ethernet and compare with a second device.");
            }

            if (!internet)
            {
                lines.Add("Internet latency, DNS timing and throughput not run (require explicit network probe selection).");
                return;
            }

            bool systemRoute = IsInternetRoute(item);
            lines.Add(systemRoute ? "Windows routes the public comparison target through the tested interface." : "The public IPv4 comparison target uses another Windows route or has no route. Ethernet or a VPN may take precedence.");
            if (selfAssigned || !systemRoute)
            {
                lines.Add("Public ICMP and throughput skipped because the tested interface lacks a suitable default public route.");
                if (selfAssigned) { lines.Add("DNS benchmark unavailable from a self-assigned link-local address."); return; }
            }

            ProbeStats wan = selfAssigned || !systemRoute ? null : PingTarget(source, PublicProbe);
            if (wan != null)
            {
                lines.Add(wan.Describe("Public IPv4 ICMP (1.1.1.1)"));
                if (lan != null && lan.Successes >= 5 && lan.Average <= 20 && wan.Successes > 0 && (wan.Loss >= 33 || wan.Average > 160))
                    Add(findings, "Attention", "The gateway responded with " + Number(lan.Average) + " ms mean RTT; the public probe measured " + Number(wan.Average) + " ms and " + Number(wan.Loss) + "% unanswered.", "Router uplink, ISP path, VPN, or the public endpoint may be contributing.", "Repeat from a second device and compare with a wired test before attributing the issue to the ISP.");
            }

            IPAddress[] dns = properties.DnsAddresses.Where(IsV4).Distinct().Take(3).ToArray();
            int dnsSuccess = Dns(source, dns, lines);
            if (wan != null && wan.Successes >= 4 && dns.Length > 0 && dnsSuccess == 0)
                Add(findings, "Attention", "Public ICMP replied while all sampled configured DNS servers failed direct UDP queries.", "The resolver may be unavailable, or the network may block unencrypted DNS. Windows may use a different resolver path.", "Compare with Windows name resolution and investigate the configured resolver before changing DNS.");
            if (speed && systemRoute) Throughput(lines);
            else if (systemRoute) lines.Add("Cloudflare throughput not run (separate traffic consent required).");
        }

        private static bool IsV4(IPAddress address)
        {
            return address.AddressFamily == AddressFamily.InterNetwork && !address.Equals(IPAddress.Any);
        }

        private static uint Address(IPAddress address) { return BitConverter.ToUInt32(address.GetAddressBytes(), 0); }

        private sealed class ProbeStats
        {
            public int Samples;
            public int Successes;
            public double Average;
            public double? Jitter;
            public bool Available;
            public double Loss { get { return Samples == 0 ? 0 : (Samples - Successes) * 100.0 / Samples; } }

            public string Describe(string name)
            {
                if (!Available) return name + " unavailable (Windows ICMP probe could not start).";
                string response = Successes + "/" + Samples + " replies; " + Number(Loss) + "% unanswered";
                if (Successes == 0) return name + ": " + response + ". ICMP may be filtered; reachability is inconclusive.";
                return name + ": " + response + "; " + Number(Average) + " ms mean RTT; jitter " +
                    (Jitter.HasValue ? Number(Jitter.Value) + " ms" : "unavailable") + ".";
            }
        }

        private static ProbeStats PingTarget(IPAddress source, IPAddress destination)
        {
            var stats = new ProbeStats();
            IntPtr handle = IcmpCreateFile();
            if (handle == IntPtr.Zero || handle == new IntPtr(-1)) return stats;
            IntPtr reply = Marshal.AllocHGlobal(192);
            try
            {
                stats.Available = true;
                var payload = new byte[24];
                var jitter = new List<int>();
                var times = new List<int>();
                int? previous = null;
                for (int sample = 0; sample < 6; sample++)
                {
                    uint matches = IcmpSendEcho2Ex(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, Address(source), Address(destination), payload,
                        (ushort)payload.Length, IntPtr.Zero, reply, 192, 700);
                    stats.Samples++;
                    if (matches > 0 && Marshal.ReadInt32(reply, 4) == 0)
                    {
                        int milliseconds = Marshal.ReadInt32(reply, 8);
                        times.Add(milliseconds);
                        if (previous.HasValue) jitter.Add(Math.Abs(previous.Value - milliseconds));
                        previous = milliseconds;
                    }
                    else previous = null;
                    if (sample < 5) System.Threading.Thread.Sleep(125);
                }
                stats.Successes = times.Count;
                if (times.Count > 0) stats.Average = times.Average();
                if (jitter.Count > 0) stats.Jitter = jitter.Average();
                return stats;
            }
            finally { Marshal.FreeHGlobal(reply); IcmpCloseHandle(handle); }
        }

        private static int Dns(IPAddress source, IPAddress[] servers, List<string> lines)
        {
            if (servers.Length == 0)
            {
                lines.Add("DNS performance unavailable: no IPv4 DNS servers configured for this interface.");
                return 0;
            }
            int totalSuccess = 0;
            for (int index = 0; index < servers.Length; index++)
            {
                var timings = new List<double>();
                int rejected = 0;
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    bool boolResponseMarker;
                    double? elapsed = DnsSample(source, servers[index], out boolResponseMarker);
                    if (elapsed.HasValue) timings.Add(elapsed.Value);
                    else if (boolResponseMarker) rejected++;
                }
                totalSuccess += timings.Count;
                lines.Add("Configured DNS resolver " + (index + 1) + " (IPv4 UDP example.com A): " + timings.Count + "/3 valid answers" +
                    (timings.Count > 0 ? "; " + Number(timings.OrderBy(value => value).ElementAt(timings.Count / 2)) + " ms middle valid timing" : "") +
                    (rejected > 0 ? "; " + rejected + " replies with no usable answer" : "") + ". Resolver address redacted. Windows encrypted DNS may behave differently.");
            }
            return totalSuccess;
        }

        private static double? DnsSample(IPAddress source, IPAddress server, out bool responded)
        {
            responded = false;
            byte[] query = { 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1 };
            byte[] id = new byte[2];
            using (var random = RandomNumberGenerator.Create()) random.GetBytes(id);
            query[0] = id[0]; query[1] = id[1];
            byte[] reply = new byte[512];
            try
            {
                using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    socket.ReceiveTimeout = 800;
                    socket.SendTimeout = 800;
                    socket.Bind(new IPEndPoint(source, 0));
                    socket.Connect(new IPEndPoint(server, 53));
                    var watch = Stopwatch.StartNew();
                    socket.Send(query);
                    int length = socket.Receive(reply);
                    responded = true;
                    if (length < 12 || reply[0] != id[0] || reply[1] != id[1] || (reply[2] & 0x82) != 0x80 || (reply[3] & 0xf) != 0 || (reply[6] == 0 && reply[7] == 0)) return null;
                    return watch.Elapsed.TotalMilliseconds;
                }
            }
            catch (SocketException) { return null; }
        }

        private static void Throughput(List<string> lines)
        {
            lines.Add("Cloudflare throughput uses the system HTTPS route. VPN routing to this host can differ from the public ICMP route.");
            const int downloadBytes = 10 * 1024 * 1024;
            const int uploadBytes = 2 * 1024 * 1024;
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            try
            {
                var request = SpeedRequest("https://speed.cloudflare.com/__down?bytes=" + downloadBytes + "&cache=" + Guid.NewGuid().ToString("N"));
                var watch = Stopwatch.StartNew();
                int read = 0;
                var buffer = new byte[65536];
                using (var deadline = new System.Threading.Timer(state => request.Abort(), null, 18000, System.Threading.Timeout.Infinite))
                using (var response = (HttpWebResponse)request.GetResponse())
                using (Stream body = response.GetResponseStream())
                {
                    if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException();
                    while (read < downloadBytes)
                    {
                        int count = body.Read(buffer, 0, Math.Min(buffer.Length, downloadBytes - read));
                        if (count <= 0) break;
                        read += count;
                    }
                }
                if (read != downloadBytes) throw new InvalidDataException();
                lines.Add("Cloudflare download estimate: " + Number(read * 8.0 / 1000000 / watch.Elapsed.TotalSeconds) + " Mb/s (10 MiB; includes request setup)." );
            }
            catch (WebException) { lines.Add("Cloudflare download unavailable (HTTPS connection, HTTP response or timeout failure)."); }
            catch (IOException) { lines.Add("Cloudflare download unavailable (incomplete response or network stream failure)."); }
            try
            {
                var request = SpeedRequest("https://speed.cloudflare.com/__up");
                request.Method = "POST";
                request.ContentType = "application/octet-stream";
                request.ContentLength = uploadBytes;
                request.AllowWriteStreamBuffering = false;
                byte[] data = new byte[65536];
                using (var random = RandomNumberGenerator.Create()) random.GetBytes(data);
                var watch = Stopwatch.StartNew();
                using (var deadline = new System.Threading.Timer(state => request.Abort(), null, 18000, System.Threading.Timeout.Infinite))
                {
                    using (Stream body = request.GetRequestStream())
                        for (int written = 0; written < uploadBytes; written += data.Length) body.Write(data, 0, data.Length);
                    using (var response = (HttpWebResponse)request.GetResponse())
                        if (response.StatusCode != HttpStatusCode.OK && response.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException();
                }
                lines.Add("Cloudflare upload estimate: " + Number(uploadBytes * 8.0 / 1000000 / watch.Elapsed.TotalSeconds) + " Mb/s (2 MiB generated data; includes request setup)." );
            }
            catch (WebException) { lines.Add("Cloudflare upload unavailable (HTTPS connection, HTTP response or timeout failure)."); }
            catch (IOException) { lines.Add("Cloudflare upload unavailable (network stream failure)."); }
        }

        private static HttpWebRequest SpeedRequest(string uri)
        {
            var request = (HttpWebRequest)WebRequest.Create(uri);
            request.UserAgent = "WindowsUtil";
            request.Timeout = 16000;
            request.ReadWriteTimeout = 8000;
            request.AllowAutoRedirect = false;
            request.UseDefaultCredentials = false;
            request.KeepAlive = false;
            request.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            return request;
        }

        private static string Number(double value) { return value.ToString("0.0", CultureInfo.InvariantCulture); }

        public static string FlushDns()
        {
            if (!DnsFlushResolverCache()) throw new InvalidOperationException("Windows could not clear its DNS client cache; check administrator permission.");
            return "Cleared the local Windows DNS client cache. Existing DNS settings are unchanged.";
        }

        public static string Renew(Guid id)
        {
            RequireWifi(id);
            return AdapterCommand(id,
                "$cfg = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter ('SettingID = ''' + $id.ToString('B') + ''''); " +
                "if (!$cfg -or !$cfg.DHCPEnabled) { 'NoDhcp'; exit 0 }; " +
                "$renew = Invoke-CimMethod -InputObject $cfg -MethodName RenewDHCPLease; 'DHCP=' + $renew.ReturnValue",
                result =>
                {
                    if (result == "NoDhcp") throw new InvalidOperationException("The selected adapter has no active DHCP configuration to renew.");
                    if (result == "DHCP=0") return "Renewed the selected adapter's IPv4 DHCP lease.";
                    if (result == "DHCP=1") return "Windows reports the DHCP renewal needs a restart to take effect.";
                    uint code;
                    string detail = result.StartsWith("DHCP=", StringComparison.Ordinal) && uint.TryParse(result.Substring(5), out code) ? " (code " + code + ")" : "";
                    throw new InvalidOperationException("Windows could not renew the selected adapter's DHCP lease" + detail + ".");
                });
        }

        public static string Restart(Guid id)
        {
            RequireWifi(id);
            return AdapterCommand(id, "$adapter | Restart-NetAdapter -Confirm:$false; 'OK'", value =>
            {
                if (value != "OK") throw new InvalidOperationException("Windows could not verify the adapter restart.");
                return "Restarted the selected Wi-Fi adapter. Give Windows time to reconnect.";
            });
        }

        public static string PowerState(Guid id)
        {
            RequireWifi(id);
            string state = GetPowerState(id);
            return "Selective suspend: " + state + (File.Exists(PowerSnapshot(id)) ? ". A WindowsUtil restore point is available for this Windows account." : ".");
        }

        public static string ChangePower(Guid id, bool restore)
        {
            RequireWifi(id);
            using (var gate = new System.Threading.Mutex(false, @"Global\CureTech.WindowsUtil.Power." + id.ToString("N")))
            {
                bool acquired = false;
                try
                {
                    try { acquired = gate.WaitOne(TimeSpan.FromSeconds(2)); }
                    catch (System.Threading.AbandonedMutexException) { acquired = true; }
                    if (!acquired) throw new InvalidOperationException("Another WindowsUtil action is already changing this adapter's power settings.");
                    return SetPowerWithSnapshot(id, restore);
                }
                finally { if (acquired) gate.ReleaseMutex(); }
            }
        }

        private static string SetPowerWithSnapshot(Guid id, bool restore)
        {
            string snapshot = PowerSnapshot(id);
            if (restore && !File.Exists(snapshot)) throw new InvalidOperationException("No saved power setting was found for this adapter and Windows account.");
            string state = GetPowerState(id);
            if (state != "Enabled" && state != "Disabled") throw new InvalidOperationException("The selected driver does not expose a verifiable selective suspend setting.");
            if (restore)
            {
                if (!ValidSnapshot(snapshot)) throw new InvalidOperationException("The saved power setting is unreadable; WindowsUtil left it in place.");
                if (state == "Disabled") SetPower(id, true);
                File.Delete(snapshot);
                return "Restored selective suspend to Enabled for this adapter. The driver may require a reconnect or adapter restart.";
            }
            if (state == "Disabled") return "Selective suspend is already Disabled for the selected adapter.";
            if (!File.Exists(snapshot))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(snapshot));
                using (var stream = new FileStream(snapshot, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    byte[] previous = Encoding.ASCII.GetBytes("Enabled\n");
                    stream.Write(previous, 0, previous.Length);
                    stream.Flush(true);
                }
            }
            else if (!ValidSnapshot(snapshot)) throw new InvalidOperationException("The saved power setting is unreadable; WindowsUtil left it in place.");
            SetPower(id, false);
            return "Disabled selective suspend for this adapter and saved its previous state. The driver may require a reconnect or adapter restart.";
        }

        private static string PowerSnapshot(Guid id)
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CureTech", "WindowsUtil", "WiFiPower", id.ToString("N") + ".txt");
        }

        private static bool ValidSnapshot(string path)
        {
            return new FileInfo(path).Length <= 16 && File.ReadAllText(path, Encoding.ASCII).Trim() == "Enabled";
        }

        private static string GetPowerState(Guid id)
        {
            return AdapterCommand(id, "try { $state = Get-NetAdapterPowerManagement -Name $adapterName; [string]$state.SelectiveSuspend } catch { 'Unavailable' }", result =>
            {
                if (result == "Enabled" || result == "Disabled") return result;
                return "Unavailable or unsupported";
            });
        }

        private static void SetPower(Guid id, bool enabled)
        {
            string target = enabled ? "Enabled" : "Disabled";
            AdapterCommand(id, "Set-NetAdapterPowerManagement -InputObject $adapter -SelectiveSuspend " + target + " -NoRestart -Confirm:$false; " +
                "$state = Get-NetAdapterPowerManagement -Name $adapterName; [string]$state.SelectiveSuspend", result =>
            {
                if (result != target) throw new InvalidOperationException("The driver did not confirm the power change. The prior setting remains available for restore.");
                return result;
            });
        }

        private static void RequireWifi(Guid id)
        {
            if (id == Guid.Empty || !NetworkInterface.GetAllNetworkInterfaces().Any(item => item.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && Id(item) == id))
                throw new InvalidOperationException("The selected Wi-Fi adapter is no longer present.");
        }

        private static string AdapterCommand(Guid id, string operation, Func<string, string> parseResult)
        {
            string body = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
                "try { $id = [guid]'" + id.ToString("D") + "'; $adapter = Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq $id }; " +
                "if (@($adapter).Count -ne 1 -or !$adapter) { 'Missing'; exit 0 }; $adapterName = [System.Management.Automation.WildcardPattern]::Escape($adapter.Name); " +
                operation + "; exit 0 } catch { exit 1 }";
            string arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(body));
            string executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var start = new ProcessStartInfo(executable, arguments)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            start.EnvironmentVariables["PSModulePath"] = Path.Combine(Path.GetDirectoryName(executable), "Modules");
            using (Process process = Process.Start(start))
            {
                var output = process.StandardOutput.ReadToEndAsync();
                var error = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(30000))
                {
                    try { process.Kill(); } catch (InvalidOperationException) { }
                    throw new InvalidOperationException("The Windows adapter operation timed out. Check the adapter state before retrying.");
                }
                if (process.ExitCode != 0) throw new InvalidOperationException("Windows could not complete the selected adapter operation. Check permissions and driver support.");
                if (!System.Threading.Tasks.Task.WaitAll(new System.Threading.Tasks.Task[] { output, error }, 1000))
                    throw new InvalidOperationException("Windows did not return a complete adapter-operation response.");
                string result = output.Result.Trim();
                if (result == "Missing") throw new InvalidOperationException("Windows did not find a unique matching Wi-Fi adapter.");
                return parseResult(result);
            }
        }

        // The native SSID, profile, and rate list fields are unused. Their sizes preserve the Windows layouts.
        [StructLayout(LayoutKind.Sequential, Size = 36)] private struct IgnoredSsid { public uint Reserved; }
        [StructLayout(LayoutKind.Sequential, Size = 512)] private struct IgnoredProfile { public ushort Reserved; }
        [StructLayout(LayoutKind.Sequential, Size = 256)] private struct IgnoredRateSet { public uint Reserved; }

        [StructLayout(LayoutKind.Sequential)]
        private struct AssociationAttributes
        {
            public IgnoredSsid Ssid;
            public uint BssType;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] Bssid;
            public uint Phy;
            public uint PhyIndex;
            public uint Quality;
            public uint ReceiveKbps;
            public uint TransmitKbps;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            [MarshalAs(UnmanagedType.Bool)] public bool SecurityEnabled;
            [MarshalAs(UnmanagedType.Bool)] public bool OneX;
            public uint Authentication;
            public uint Cipher;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ConnectionAttributes
        {
            public uint State;
            public uint Mode;
            public IgnoredProfile Profile;
            public AssociationAttributes Association;
            public SecurityAttributes Security;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BssEntry
        {
            public IgnoredSsid Ssid;
            public uint PhyIndex;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] Bssid;
            public uint BssType;
            public uint Phy;
            public int Rssi;
            public uint Quality;
            public byte InRegion;
            public ushort BeaconPeriod;
            public ulong Timestamp;
            public ulong HostTimestamp;
            public ushort Capability;
            public uint CenterKhz;
            public IgnoredRateSet RateSet;
            public uint InformationOffset;
            public uint InformationSize;
        }

        [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint version, out IntPtr handle);
        [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);
        [DllImport("wlanapi.dll")] private static extern uint WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);
        [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr data);
        [DllImport("wlanapi.dll")] private static extern uint WlanQueryInterface(IntPtr handle, ref Guid id, uint opcode, IntPtr reserved, out uint size, out IntPtr data, out uint opcodeType);
        [DllImport("wlanapi.dll")] private static extern uint WlanGetNetworkBssList(IntPtr handle, ref Guid id, IntPtr ssid, uint bssType, [MarshalAs(UnmanagedType.Bool)] bool security, IntPtr reserved, out IntPtr data);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void NotificationCallback(IntPtr data, IntPtr context);
        [DllImport("wlanapi.dll")] private static extern uint WlanScan(IntPtr handle, ref Guid id, IntPtr ssid, IntPtr rawData, IntPtr reserved);
        [DllImport("wlanapi.dll")] private static extern uint WlanRegisterNotification(IntPtr handle, uint source, [MarshalAs(UnmanagedType.Bool)] bool ignoreDuplicate, NotificationCallback callback, IntPtr context, IntPtr reserved, out uint previousSource);
        [DllImport("iphlpapi.dll")] private static extern uint GetBestInterface(uint destination, out uint index);
        [DllImport("iphlpapi.dll")] private static extern IntPtr IcmpCreateFile();
        [DllImport("iphlpapi.dll")] private static extern bool IcmpCloseHandle(IntPtr handle);
        [DllImport("iphlpapi.dll", SetLastError = true)] private static extern uint IcmpSendEcho2Ex(IntPtr handle, IntPtr evt, IntPtr callback, IntPtr context, uint source, uint destination, byte[] request, ushort requestSize, IntPtr options, IntPtr reply, uint replySize, uint timeout);
        [DllImport("dnsapi.dll")] private static extern bool DnsFlushResolverCache();
    }
}
