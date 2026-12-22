using System.Net;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Audit;

/// <summary>Risk for one connection, shown in the connection table.</summary>
public sealed record ConnectionAssessment(NetConnection Connection, RiskLevel Risk, IReadOnlyList<string> Reasons)
{
    public string ReasonText => string.Join("; ", Reasons);
}

/// <summary>
/// Static rules over a network snapshot. Nothing here blocks or changes anything; it only explains what it sees.
/// Pure logic (no OS calls) so it is unit-tested on any platform.
/// </summary>
public static class NetworkAnalyzer
{
    public static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "cmd", "certutil",
        "bitsadmin", "msbuild", "installutil", "regasm", "regsvcs", "cmstp", "wmic", "forfiles", "hh",
    };

    /// <summary>Process names (without .exe) of common remote-access / RMM tools.</summary>
    public static readonly Dictionary<string, string> RemoteTools = new(StringComparer.OrdinalIgnoreCase)
    {
        ["anydesk"] = "AnyDesk",
        ["teamviewer"] = "TeamViewer",
        ["teamviewer_service"] = "TeamViewer",
        ["tv_w32"] = "TeamViewer",
        ["tv_x64"] = "TeamViewer",
        ["rustdesk"] = "RustDesk",
        ["screenconnect.clientservice"] = "ScreenConnect / ConnectWise Control",
        ["screenconnect.windowsclient"] = "ScreenConnect / ConnectWise Control",
        ["connectwisecontrol.client"] = "ConnectWise Control",
        ["srservice"] = "Splashtop",
        ["strwinclt"] = "Splashtop",
        ["ateraagent"] = "Atera",
        ["ninjarmmagent"] = "NinjaRMM",
        ["rserver3"] = "Radmin",
        ["radmin"] = "Radmin",
        ["winvnc"] = "VNC",
        ["tvnserver"] = "TightVNC",
        ["vncserver"] = "RealVNC",
        ["uvnc_service"] = "UltraVNC",
        ["ammyy_admin"] = "Ammyy Admin",
        ["aa_v3"] = "Ammyy Admin",
        ["logmein"] = "LogMeIn",
        ["lmiguardiansvc"] = "LogMeIn",
        ["remoting_host"] = "Chrome Remote Desktop",
        ["supremo"] = "Supremo",
        ["supremoservice"] = "Supremo",
        ["dwagent"] = "DWService",
        ["meshagent"] = "MeshCentral",
        ["action1_agent"] = "Action1",
        ["zohoassist"] = "Zoho Assist",
        ["netsupport"] = "NetSupport",
        ["client32"] = "NetSupport Manager (client32)",
    };

    private static readonly HashSet<int> BackdoorPorts = [4444, 1337, 31337, 6666, 6667, 6668, 6669, 12345, 54321];
    private static readonly HashSet<int> TorPorts = [9001, 9030, 9050, 9150];
    private static readonly HashSet<int> VncPorts = [5900, 5901, 5902, 5903];

    public static string? RemoteToolName(string? processName) =>
        processName is not null && RemoteTools.TryGetValue(StripExe(processName), out var n) ? n : null;

    public static IReadOnlyList<ConnectionAssessment> AssessConnections(IEnumerable<NetConnection> connections, string windowsDir)
    {
        var list = new List<ConnectionAssessment>();
        foreach (var c in connections)
        {
            var reasons = new List<string>();
            var risk = RiskLevel.None;
            void Hit(RiskLevel r, string why) { reasons.Add(why); if (r > risk) risk = r; }

            string name = StripExe(c.ProcessName ?? "");
            string? path = c.ExecutablePath;
            bool system = c.Pid is 0 or 4 || (path is not null && IsUnder(path, windowsDir));
            bool outboundExternal = c.IsExternal && c.IsActiveOutbound;

            if (outboundExternal && ScriptHosts.Contains(name))
                Hit(RiskLevel.High, $"{name}.exe (interpreter/alat bawaan Windows) terhubung langsung ke internet");

            if (RemoteToolName(name) is { } tool && (outboundExternal || c.IsListening))
                Hit(RiskLevel.Medium, $"Software akses jarak jauh aktif: {tool}");

            if (path is not null && !system)
            {
                var loc = UserWritableLocation(path);
                if (loc is "Temp" or "Downloads" or "Public" && (outboundExternal || c.IsListening))
                    Hit(RiskLevel.Medium, $"Program berjalan dari folder {loc}");
                if (c.Signature is SignatureStatus.Unsigned or SignatureStatus.Invalid && outboundExternal)
                    Hit(loc is not null ? RiskLevel.Medium : RiskLevel.Low,
                        c.Signature == SignatureStatus.Invalid ? "Tanda tangan digital program TIDAK VALID" : "Program tidak memiliki tanda tangan digital");
            }

            if (path is null && c.Pid > 4 && outboundExternal)
                Hit(RiskLevel.Low, "Program tidak dapat diidentifikasi (jalankan sebagai Administrator untuk detail)");

            if (c.RemotePort is { } rp && c.IsExternal)
            {
                if (BackdoorPorts.Contains(rp)) Hit(RiskLevel.Medium, $"Port tujuan {rp} sering dipakai backdoor/botnet IRC");
                if (TorPorts.Contains(rp)) Hit(RiskLevel.Medium, $"Port tujuan {rp} khas jaringan Tor");
            }

            if (c.IsListening)
            {
                bool allInterfaces = IpClassifier.IsUnspecified(c.LocalAddress);
                if (BackdoorPorts.Contains(c.LocalPort))
                    Hit(RiskLevel.High, $"Membuka port {c.LocalPort} yang sering dipakai backdoor");
                else if (c.Protocol == "TCP" && c.LocalPort == 3389)
                    Hit(RiskLevel.Medium, "Remote Desktop (port 3389) menerima koneksi");
                else if (c.Protocol == "TCP" && VncPorts.Contains(c.LocalPort))
                    Hit(RiskLevel.Medium, $"Server VNC (port {c.LocalPort}) menerima koneksi");
                else if (c.LocalPort is 9050 or 9150)
                    Hit(RiskLevel.Medium, "Proxy Tor lokal aktif");
                else if (allInterfaces && !system && c.Protocol == "TCP" && path is not null && UserWritableLocation(path) is not null)
                    Hit(RiskLevel.Low, $"Program dari folder pengguna membuka port {c.LocalPort} untuk jaringan");
            }

            list.Add(new ConnectionAssessment(c, risk, reasons));
        }
        return list;
    }

    /// <summary>Turns per-connection results into one indicator per process and reason.</summary>
    public static List<SecurityIndicator> SummarizeConnections(IReadOnlyList<ConnectionAssessment> assessed)
    {
        var result = new List<SecurityIndicator>();
        foreach (var g in assessed.Where(a => a.Risk > RiskLevel.None)
                     .SelectMany(a => a.Reasons.Select(r => (a, r)))
                     .GroupBy(x => (Proc: x.a.Connection.ProcessName ?? $"PID {x.a.Connection.Pid}", x.r)))
        {
            var items = g.Select(x => x.a).ToList();
            var c0 = items[0].Connection;
            result.Add(new SecurityIndicator
            {
                Id = "NET-CONN",
                Module = "Jaringan",
                Title = $"{g.Key.Proc}: {g.Key.r}",
                Explanation = "Ditemukan pada tabel koneksi Windows saat ini.",
                Risk = items.Max(i => i.Risk),
                Kind = IndicatorKind.Observation,
                Evidence = items.Take(8).Select(i => Describe(i.Connection))
                    .Prepend($"Program: {c0.ExecutablePath ?? "(tidak diketahui)"} (PID {c0.Pid})").ToList(),
                Recommendation = "Pastikan Anda mengenali program ini. Jika tidak, pindai file programnya dan pertimbangkan menghentikan prosesnya.",
            });
        }
        return result;
    }

    public static string Describe(NetConnection c) =>
        c.RemoteAddress is null
            ? $"{c.Protocol} mendengarkan di {Ep(c.LocalAddress, c.LocalPort)}"
            : $"{c.Protocol} {Ep(c.LocalAddress, c.LocalPort)} → {Ep(c.RemoteAddress, c.RemotePort ?? 0)} [{c.State}]";

    private static string Ep(IPAddress a, int port)
    {
        a = IpClassifier.Normalize(a);
        return a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{a}]:{port}" : $"{a}:{port}";
    }

    // --------------------------------------------------------------- configuration checks

    internal static readonly HashSet<string> WellKnownDns = new(StringComparer.OrdinalIgnoreCase)
    {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
        "94.140.14.14", "94.140.15.15", "76.76.2.0", "76.76.10.0", "185.228.168.9", "185.228.169.9",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
    };

    private static readonly string[] ProtectedDomains =
    [
        "microsoft.com", "windowsupdate.com", "windows.com", "live.com", "office.com", "google.com", "gmail.com",
        "facebook.com", "instagram.com", "whatsapp.com", "apple.com", "paypal.com", "github.com",
        "kaspersky", "avast", "avg.com", "eset", "norton", "mcafee", "malwarebytes", "bitdefender", "sophos",
        "virustotal", "trendmicro", "symantec", "f-secure", "drweb",
        "bca.co.id", "klikbca", "bankmandiri", "bri.co.id", "bni.co.id", "btn.co.id",
    ];

    public static List<SecurityIndicator> AnalyzeConfiguration(NetworkSnapshot snap)
    {
        var list = new List<SecurityIndicator>();

        // Proxy
        if (snap.Proxy is { } p && (p.Enabled || !string.IsNullOrWhiteSpace(p.AutoConfigUrl)))
        {
            bool local = (p.Server ?? "").Contains("127.0.0.1") || (p.Server ?? "").Contains("localhost", StringComparison.OrdinalIgnoreCase);
            list.Add(new SecurityIndicator
            {
                Id = "NET-PROXY",
                Module = "Jaringan",
                Title = p.Enabled ? $"Proxy sistem aktif: {p.Server}" : $"Skrip konfigurasi proxy (PAC) aktif: {p.AutoConfigUrl}",
                Explanation = "Semua lalu lintas web dialihkan lewat proxy. Wajar di jaringan kantor; jika Anda tidak memasangnya, "
                              + "proxy bisa dipakai adware atau penyerang untuk menyadap lalu lintas (man-in-the-middle).",
                Risk = RiskLevel.Medium,
                Kind = IndicatorKind.Observation,
                Evidence = new[] { $"ProxyEnable={p.Enabled}", $"ProxyServer={p.Server ?? "-"}", $"AutoConfigURL={p.AutoConfigUrl ?? "-"}", $"Bypass={p.Bypass ?? "-"}" }
                    .Concat(local ? ["Proxy mengarah ke komputer ini sendiri (127.0.0.1) — program lokal mencegat lalu lintas web."] : Array.Empty<string>()).ToList(),
                Recommendation = "Periksa Settings → Network & internet → Proxy. Matikan jika Anda tidak mengenalinya.",
            });
        }

        // DNS
        var dns = snap.Adapters.Where(a => a.Status == "Up").SelectMany(a => a.DnsServers.Select(d => (a.Name, d))).ToList();
        var unknownPublic = dns.Where(x => IPAddress.TryParse(x.d.Split('%')[0], out var ip)
                                           && IpClassifier.IsExternal(ip) && !WellKnownDns.Contains(x.d)).ToList();
        if (unknownPublic.Count > 0)
        {
            list.Add(new SecurityIndicator
            {
                Id = "NET-DNS",
                Module = "Jaringan",
                Title = "Memakai server DNS publik yang tidak dikenal",
                Explanation = "Biasanya ini DNS milik penyedia internet (ISP) Anda dan aman. Namun malware dapat mengganti DNS agar situs asli diarahkan ke situs palsu.",
                Risk = RiskLevel.Low,
                Kind = IndicatorKind.PossibleIndicator,
                Evidence = unknownPublic.Select(x => $"{x.Name}: {x.d}").Distinct().ToList(),
                Recommendation = "Pastikan DNS ini dari ISP/router Anda atau yang Anda pasang sendiri.",
            });
        }

        // Hosts file
        if (snap.HostsFileText is { } hosts)
        {
            var entries = ParseHosts(hosts);
            var custom = entries.Where(e => !(e.Host is "localhost" or "localhost.localdomain" or "local" or "broadcasthost")).ToList();
            var hijack = custom.Where(e => ProtectedDomains.Any(d => e.Host.Contains(d, StringComparison.OrdinalIgnoreCase))).ToList();
            if (hijack.Count > 0)
                list.Add(new SecurityIndicator
                {
                    Id = "NET-HOSTS-HIJACK",
                    Module = "Jaringan",
                    Title = "File hosts mengalihkan atau memblokir situs penting",
                    Explanation = "Entri file hosts membuat domain keamanan, update, perbankan atau layanan populer diarahkan ke alamat lain. "
                                  + "Malware memakai ini untuk memblokir antivirus atau membuat phishing.",
                    Risk = RiskLevel.High,
                    Kind = IndicatorKind.Observation,
                    Evidence = hijack.Take(20).Select(e => $"{e.Address}  {e.Host}").ToList(),
                    Recommendation = @"Periksa C:\Windows\System32\drivers\etc\hosts dan hapus entri yang tidak Anda kenal.",
                });
            else if (custom.Count > 0)
                list.Add(new SecurityIndicator
                {
                    Id = "NET-HOSTS",
                    Module = "Jaringan",
                    Title = $"File hosts berisi {custom.Count} entri khusus",
                    Explanation = "Entri hosts mengalihkan nama domain secara lokal. Sering dipasang oleh software pengembangan atau pemblokir iklan.",
                    Risk = RiskLevel.Low,
                    Kind = IndicatorKind.Observation,
                    Evidence = custom.Take(20).Select(e => $"{e.Address}  {e.Host}").ToList(),
                });
        }

        // ARP: another device using the gateway's MAC address → possible ARP spoofing.
        var gateways = snap.Adapters.Where(a => a.Status == "Up").SelectMany(a => a.Gateways)
            .Select(g => IPAddress.TryParse(g, out var ip) ? IpClassifier.Normalize(ip) : null)
            .Where(ip => ip is not null && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            .Cast<IPAddress>().ToHashSet();
        foreach (var gw in gateways)
        {
            var gwEntry = snap.Arp.FirstOrDefault(e => e.Address.Equals(gw) && IsUsableMac(e.Mac));
            if (gwEntry is null) continue;
            var dupes = snap.Arp.Where(e => !e.Address.Equals(gw) && IsUsableMac(e.Mac)
                                            && string.Equals(e.Mac, gwEntry.Mac, StringComparison.OrdinalIgnoreCase)
                                            && !IpClassifier.IsMulticastOrBroadcast(e.Address)).ToList();
            if (dupes.Count == 0) continue;
            list.Add(new SecurityIndicator
            {
                Id = "NET-ARP-SPOOF",
                Module = "Jaringan",
                Title = $"Alamat MAC gateway {gw} juga dipakai perangkat lain",
                Explanation = "Pada tabel ARP, perangkat lain memakai alamat MAC yang sama dengan router/gateway. Ini tanda klasik ARP spoofing "
                              + "(penyerang di jaringan yang sama menyamar sebagai router untuk menyadap lalu lintas). "
                              + "Bisa juga normal pada beberapa router/repeater.",
                Risk = RiskLevel.High,
                Kind = IndicatorKind.PossibleIndicator,
                Evidence = dupes.Select(d => $"{d.Address} → {d.Mac} ({d.Type})").Prepend($"Gateway {gw} → {gwEntry.Mac}").ToList(),
                Recommendation = "Hindari login/transaksi penting di jaringan ini. Jika ini jaringan Anda, periksa perangkat yang terhubung ke router.",
            });
        }

        return list;
    }

    public static List<(string Address, string Host)> ParseHosts(string text)
    {
        var list = new List<(string, string)>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Split('#')[0].Trim();
            if (line.Length == 0) continue;
            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !IPAddress.TryParse(parts[0], out _)) continue;
            foreach (var h in parts.Skip(1)) list.Add((parts[0], h.ToLowerInvariant()));
        }
        return list;
    }

    private static bool IsUsableMac(string mac)
    {
        var m = mac.Replace("-", "").Replace(":", "").ToUpperInvariant();
        return m.Length == 12 && m != "000000000000" && m != "FFFFFFFFFFFF" && !m.StartsWith("01005E") && !m.StartsWith("3333");
    }

    // --------------------------------------------------------------- helpers shared with the audit

    public static string StripExe(string name) =>
        name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;

    public static bool IsUnder(string path, string dir) =>
        path.StartsWith(dir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    /// <summary>Classifies user-writable locations commonly abused by malware; null when none.</summary>
    public static string? UserWritableLocation(string path)
    {
        string p = path.Replace('/', '\\');
        if (p.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) || p.Contains(@"\Tmp\", StringComparison.OrdinalIgnoreCase)) return "Temp";
        if (p.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)) return "Downloads";
        if (p.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase)) return "Public";
        if (p.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase)) return "AppData";
        if (p.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase)) return "Desktop";
        return null;
    }
}
