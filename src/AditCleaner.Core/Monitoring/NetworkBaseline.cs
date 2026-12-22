using System.Net;
using System.Text.Json;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Monitoring;

public sealed record RootCertInfo
{
    /// <summary>LocalMachine or CurrentUser.</summary>
    public required string Store { get; init; }
    public required string Thumbprint { get; init; }
    public required string Subject { get; init; }
    public required string Issuer { get; init; }
    public DateTime NotBefore { get; init; }
    public DateTime NotAfter { get; init; }
    public string? KeyAlgorithm { get; init; }
    public int? KeySize { get; init; }
    public string? FriendlyName { get; init; }

    public string Key => Thumbprint.ToUpperInvariant();
    public string StoreText => Store == "CurrentUser" ? "Akun ini" : "Komputer";
    public string SimpleName => CnOf(Subject) ?? Subject;
    public bool SelfSigned => string.Equals(Subject, Issuer, StringComparison.OrdinalIgnoreCase);

    internal static string? CnOf(string dn)
    {
        foreach (var part in dn.Split(','))
        {
            var p = part.Trim();
            if (p.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)) return p[3..].Trim('"');
        }
        foreach (var part in dn.Split(','))
        {
            var p = part.Trim();
            if (p.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) || p.StartsWith("O=", StringComparison.OrdinalIgnoreCase)) return p[(p.IndexOf('=') + 1)..].Trim('"');
        }
        return null;
    }
}

public sealed record AdapterState(string Name, string Description, string? Mac, string Type, string Status);
public sealed record GatewayState(string Address, string? Mac, string Adapter);

/// <summary>
/// The parts of the network configuration that change when someone intercepts traffic: gateway MAC (ARP spoofing),
/// DNS servers (DNS hijacking), proxy, new capture/tunnel adapters and trusted root certificates (HTTPS interception).
/// </summary>
public sealed class NetworkState
{
    public DateTimeOffset At { get; init; } = DateTimeOffset.Now;
    public List<AdapterState> Adapters { get; init; } = new();
    public List<GatewayState> Gateways { get; init; } = new();
    public List<string> DnsServers { get; init; } = new();
    public string? Proxy { get; init; }
    public List<RootCertInfo> RootCerts { get; init; } = new();
    public bool RootCertsRead { get; init; } = true;

    public string ToJson() => JsonSerializer.Serialize(this);
    public static NetworkState? FromJson(string json)
    {
        try { return JsonSerializer.Deserialize<NetworkState>(json); } catch (JsonException) { return null; }
    }

    public static NetworkState From(NetworkSnapshot snap, IReadOnlyList<RootCertInfo> roots, bool rootsRead, DateTimeOffset now)
    {
        var up = snap.Adapters.Where(a => a.Status == "Up").ToList();
        var gws = new List<GatewayState>();
        foreach (var a in up)
            foreach (var g in a.Gateways)
            {
                IPAddress.TryParse(g, out var ip);
                var mac = ip is null ? null : snap.Arp.FirstOrDefault(e => e.Address.Equals(ip))?.Mac;
                gws.Add(new GatewayState(g, mac is null ? null : NormalizeMac(mac), a.Name));
            }
        string? proxy = snap.Proxy is null ? null
            : snap.Proxy.Enabled ? "server " + snap.Proxy.Server : snap.Proxy.AutoConfigUrl is { Length: > 0 } pac ? "PAC " + pac : null;
        return new NetworkState
        {
            At = now,
            Adapters = snap.Adapters.Select(a => new AdapterState(a.Name, a.Description, a.Mac is null ? null : NormalizeMac(a.Mac), a.Type, a.Status)).ToList(),
            Gateways = gws,
            DnsServers = up.SelectMany(a => a.DnsServers).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList(),
            Proxy = proxy,
            RootCerts = roots.ToList(),
            RootCertsRead = rootsRead,
        };
    }

    public static string NormalizeMac(string mac) => mac.Replace('-', ':').ToUpperInvariant();
}

public static class NetworkStateAnalyzer
{
    private static readonly string[] CaptureOrTunnel =
        ["npcap", "winpcap", "pcap", "tap-windows", "tap adapter", "wintun", "wireguard", "openvpn", "loopback", "hyper-v virtual", "virtualbox", "vmware", "zerotier", "tailscale", "hamachi"];

    /// <summary>Compares the latest state to the previous one. Each change is reported once (the new state becomes the baseline).</summary>
    public static List<SecurityIndicator> Compare(NetworkState previous, NetworkState current)
    {
        var list = new List<SecurityIndicator>();
        string since = $"Dibandingkan dengan kondisi {previous.At:dd MMM yyyy HH:mm}";

        // Same gateway IP, different MAC.
        bool dnsChanged = !previous.DnsServers.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(current.DnsServers);
        foreach (var g in current.Gateways.Where(g => g.Mac is not null))
        {
            var old = previous.Gateways.FirstOrDefault(p => p.Address == g.Address && p.Mac is not null);
            if (old is null || old.Mac == g.Mac) continue;
            list.Add(new SecurityIndicator
            {
                Id = "SNIFF-GW-MAC",
                Module = "Jaringan",
                Title = $"Alamat MAC gateway {g.Address} berubah",
                Risk = dnsChanged ? RiskLevel.Medium : RiskLevel.High,
                Explanation = "Alamat IP router sama, tetapi perangkat fisik yang menjawab berbeda. Penyebab wajar: Anda pindah ke jaringan lain yang kebetulan memakai IP router yang sama, atau router diganti. "
                              + "Penyebab berbahaya: ARP spoofing — perangkat lain di jaringan menyamar sebagai router untuk menyadap lalu lintas.",
                Recommendation = "Jika Anda tidak berpindah jaringan dan router tidak diganti, putuskan koneksi Wi-Fi/LAN dan periksa perangkat lain di jaringan.",
                Evidence = [$"Sebelumnya: {old.Mac}", $"Sekarang: {g.Mac} (adapter {g.Adapter})", since],
            });
        }

        // DNS servers.
        var oldDns = previous.DnsServers.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var newDns = current.DnsServers.Where(d => !oldDns.Contains(d)).ToList();
        if (newDns.Count > 0)
        {
            var suspicious = newDns.Where(d => IPAddress.TryParse(d, out var ip) && IpClassifier.IsExternal(ip) && !NetworkAnalyzer.WellKnownDns.Contains(d)).ToList();
            list.Add(new SecurityIndicator
            {
                Id = "SNIFF-DNS-CHANGED",
                Module = "Jaringan",
                Title = suspicious.Count > 0 ? $"Server DNS berubah ke alamat publik yang tidak dikenal: {string.Join(", ", suspicious)}" : "Server DNS berubah",
                Risk = suspicious.Count > 0 ? RiskLevel.High : RiskLevel.Low,
                Kind = suspicious.Count > 0 ? IndicatorKind.PossibleIndicator : IndicatorKind.Observation,
                Explanation = suspicious.Count > 0
                    ? "Malware atau router yang disusupi sering mengganti DNS agar situs asli diarahkan ke server penyerang. Server ini bukan DNS publik yang umum (Google, Cloudflare, Quad9, OpenDNS, dll.)."
                    : "Server DNS berbeda dari sebelumnya, biasanya karena Anda berpindah jaringan.",
                Recommendation = suspicious.Count > 0 ? "Jika Anda tidak mengubahnya sendiri, kembalikan DNS ke otomatis (DHCP) dan periksa pengaturan router." : null,
                Evidence = [$"Sebelumnya: {Join(previous.DnsServers)}", $"Sekarang: {Join(current.DnsServers)}", since],
            });
        }

        // Proxy.
        if (!string.Equals(previous.Proxy, current.Proxy, StringComparison.OrdinalIgnoreCase) && current.Proxy is not null)
            list.Add(new SecurityIndicator
            {
                Id = "SNIFF-PROXY-CHANGED",
                Module = "Jaringan",
                Title = "Pengaturan proxy berubah",
                Risk = RiskLevel.Medium,
                Explanation = "Semua lalu lintas web kini dapat melewati proxy ini. Proxy yang dipasang tanpa sepengetahuan Anda adalah cara umum menyadap atau memanipulasi lalu lintas.",
                Recommendation = "Jika bukan Anda atau kantor Anda yang mengaturnya, matikan di Pengaturan → Jaringan & Internet → Proxy.",
                Evidence = [$"Sebelumnya: {previous.Proxy ?? "tidak ada"}", $"Sekarang: {current.Proxy}", since],
            });

        // New adapters.
        var oldAdapters = previous.Adapters.Select(a => a.Mac ?? a.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var a in current.Adapters.Where(a => !oldAdapters.Contains(a.Mac ?? a.Name)))
        {
            bool capture = CaptureOrTunnel.Any(k => (a.Description + " " + a.Name).Contains(k, StringComparison.OrdinalIgnoreCase));
            bool pcap = (a.Description + a.Name).Contains("pcap", StringComparison.OrdinalIgnoreCase);
            list.Add(new SecurityIndicator
            {
                Id = "SNIFF-NEW-ADAPTER",
                Module = "Jaringan",
                Title = $"Adapter jaringan baru: {a.Description}",
                Risk = pcap ? RiskLevel.Medium : RiskLevel.Low,
                Kind = IndicatorKind.Observation,
                Explanation = pcap
                    ? "Driver penangkap paket (Npcap/WinPcap) memungkinkan program merekam lalu lintas jaringan. Wajar bila Anda memasang Wireshark atau alat jaringan; mencurigakan bila tidak."
                    : capture ? "Adapter virtual/VPN baru. Biasanya dari VPN, mesin virtual atau alat jaringan yang Anda pasang."
                    : "Perangkat jaringan baru terpasang (misalnya USB Wi-Fi/LAN atau adapter virtual).",
                Recommendation = "Pastikan Anda mengenali program yang memasang adapter ini.",
                Evidence = [$"Nama: {a.Name}", $"Tipe: {a.Type}", $"MAC: {a.Mac ?? "-"}", since],
            });
        }

        // Root certificates.
        if (previous.RootCertsRead && current.RootCertsRead)
        {
            var oldRoots = previous.RootCerts.Select(r => r.Store + "|" + r.Key).ToHashSet();
            foreach (var r in current.RootCerts.Where(r => !oldRoots.Contains(r.Store + "|" + r.Key)))
            {
                var known = RootCertificateAuditor.Classify(r);
                var risk = known.Category switch
                {
                    RootCategory.KnownMalicious => RiskLevel.Critical,
                    RootCategory.InterceptionTool => RiskLevel.High,
                    RootCategory.SecurityProduct => RiskLevel.Low,
                    RootCategory.PublicCa when r.Store == "LocalMachine" => RiskLevel.None,
                    _ => r.Store == "CurrentUser" ? RiskLevel.High : RiskLevel.Medium,
                };
                if (risk == RiskLevel.None) continue; // Windows root-certificate auto-update adds public CAs regularly.
                list.Add(new SecurityIndicator
                {
                    Id = "SNIFF-NEW-ROOT",
                    Module = "Sertifikat",
                    Title = $"Sertifikat root baru dipercaya: {r.SimpleName}",
                    Risk = risk,
                    Explanation = "Sertifikat root menentukan situs HTTPS mana yang dipercaya. Siapa pun yang memegang kunci root baru ini dapat membuat sertifikat palsu untuk situs apa pun (misalnya bank) dan membaca lalu lintas HTTPS Anda tanpa peringatan browser. "
                                  + known.Note,
                    Recommendation = risk >= RiskLevel.Medium ? "Jika Anda tidak memasang program yang membutuhkannya, hapus lewat certmgr.msc (Trusted Root Certification Authorities) setelah memastikan asalnya." : null,
                    Evidence = [$"Subjek: {r.Subject}", $"Thumbprint: {r.Thumbprint}", $"Disimpan di: {r.StoreText}", $"Berlaku: {r.NotBefore:dd MMM yyyy} – {r.NotAfter:dd MMM yyyy}", since],
                });
            }
        }
        return list;
    }

    private static string Join(IEnumerable<string> s) => s.Any() ? string.Join(", ", s) : "tidak ada";
}

public enum RootCategory { PublicCa, Microsoft, SecurityProduct, InterceptionTool, KnownMalicious, Unknown }

public sealed record RootClassification(RootCategory Category, string Note);

/// <summary>Audits trusted root certificates for signs of HTTPS interception.</summary>
public static class RootCertificateAuditor
{
    // Certificates shipped by adware or vendors that exposed users to interception (all publicly documented).
    private static readonly string[] Malicious = ["superfish", "edellroot", "dsdtestprovider", "komodia", "privdog", "lenovo customer"];
    // Debugging / interception proxies: legitimate developer tools, but they let the holder read HTTPS.
    private static readonly string[] Interception =
        ["do_not_trust", "fiddler", "mitmproxy", "charles proxy", "charlesproxy", "portswigger", "burp", "proxyman", "http toolkit", "httptoolkit", "telerik", "owasp zap", "zap root", "packet capture", "httpcanary", "netfilter", "sslsplit"];
    // Antivirus / company web filters that inspect HTTPS by design.
    private static readonly string[] SecurityProducts =
        ["avast", "avg ", "avg web", "kaspersky", "eset", "bitdefender", "sophos", "norton", "symantec web", "mcafee web", "trend micro", "f-secure", "dr.web", "zscaler", "netskope", "forcepoint", "fortinet", "fortigate", "palo alto", "cisco umbrella", "opendns", "blue coat", "bluecoat", "checkpoint", "check point", "websense", "cloudflare for teams", "cloudflare gateway", "watchguard", "sonicwall", "barracuda", "untangle", "gdata", "g data", "emsisoft", "comodo internet security", "adguard", "malwarebytes"];
    private static readonly string[] PublicCas =
        ["digicert", "globalsign", "sectigo", "usertrust", "comodo", "entrust", "isrg", "let's encrypt", "baltimore", "verisign", "godaddy", "go daddy", "starfield", "amazon", "google trust", "gts root", "quovadis", "certum", "buypass", "identrust",
         "ssl.com", "actalis", "harica", "hellenic", "telia", "t-telesec", "t-systems", "d-trust", "swisssign", "izenpe", "microsec", "ac raiz", "certigna", "emsign", "hongkong post", "twca", "secom", "security communication", "gdca", "atos",
         "autoridad", "netlock", "trustwave", "securetrust", "xramp", "network solutions", "affirmtrust", "certainly", "e-szigno", "accv", "chunghwa", "cybertrust", "thawte", "geotrust", "symantec", "equifax", "fnmt", "ucs", "cfca", "szafir",
         "naver", "trustasia", "e-tugra", "secure global", "sk id", "firmaprofesional", "camerfirma", "anf ", "dhimyotis", "certsign", "turktrust", "kisa", "japan certification", "staat der nederlanden", "pkioverheid", "visa ", "wisekey", "oiste", "certplus", "keynectis", "opentrust", "unizeto", "trustcor", "ca disig", "e-guven", "kamu sm", "cisco", "apple", "mozilla", "class 3 public", "class 2 public", "addtrust", "utn-userfirst"];

    public static RootClassification Classify(RootCertInfo r)
    {
        string text = (r.Subject + " " + r.Issuer + " " + r.FriendlyName).ToLowerInvariant();
        if (Malicious.Any(text.Contains))
            return new(RootCategory.KnownMalicious, "Sertifikat ini dikenal berasal dari adware/perangkat lunak yang membuka celah penyadapan HTTPS dan sudah dicabut secara publik.");
        if (Interception.Any(text.Contains))
            return new(RootCategory.InterceptionTool, "Ini sertifikat alat debugging/penyadap HTTPS (misalnya Fiddler, mitmproxy, Burp, Charles). Wajar hanya bila Anda sendiri sedang memakainya.");
        if (SecurityProducts.Any(text.Contains))
            return new(RootCategory.SecurityProduct, "Kemungkinan dipasang oleh antivirus atau filter web perusahaan yang memeriksa lalu lintas HTTPS. Itu memang cara kerjanya, tetapi tetap berarti lalu lintas HTTPS Anda dibuka oleh program tersebut.");
        if (text.Contains("microsoft"))
            return new(RootCategory.Microsoft, "Sertifikat root Microsoft.");
        if (PublicCas.Any(text.Contains))
            return new(RootCategory.PublicCa, "Otoritas sertifikat publik yang umum.");
        return new(RootCategory.Unknown, "Penerbit tidak termasuk otoritas sertifikat publik yang dikenal Adit Cleaner.");
    }

    /// <summary>Drops audit findings for certificates that a change finding already reports (same thumbprint).</summary>
    public static List<SecurityIndicator> WithoutDuplicates(IEnumerable<SecurityIndicator> audit, IEnumerable<SecurityIndicator> changes)
    {
        var reported = changes.SelectMany(c => c.Evidence).Where(e => e.StartsWith("Thumbprint: ")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return audit.Where(a => !a.Evidence.Any(reported.Contains)).ToList();
    }

    /// <summary>Static audit of the current root stores.</summary>
    public static List<SecurityIndicator> Audit(IReadOnlyList<RootCertInfo> roots, DateTime now)
    {
        var list = new List<SecurityIndicator>();
        var machine = roots.Where(r => r.Store == "LocalMachine").Select(r => r.Key).ToHashSet();
        foreach (var r in roots)
        {
            var c = Classify(r);
            bool userOnly = r.Store == "CurrentUser" && !machine.Contains(r.Key);
            bool recent = (now - r.NotBefore).TotalDays is >= 0 and <= 60;
            RiskLevel risk;
            string title;
            switch (c.Category)
            {
                case RootCategory.KnownMalicious: risk = RiskLevel.Critical; title = $"Sertifikat root berbahaya yang dikenal: {r.SimpleName}"; break;
                case RootCategory.InterceptionTool: risk = RiskLevel.High; title = $"Sertifikat root alat penyadap HTTPS: {r.SimpleName}"; break;
                case RootCategory.SecurityProduct: risk = RiskLevel.Low; title = $"HTTPS diperiksa oleh produk keamanan: {r.SimpleName}"; break;
                case RootCategory.Unknown when userOnly: risk = RiskLevel.Medium; title = $"Sertifikat root tidak dikenal dipasang khusus untuk akun ini: {r.SimpleName}"; break;
                case RootCategory.Unknown when recent && r.SelfSigned: risk = RiskLevel.Medium; title = $"Sertifikat root tidak dikenal yang baru dibuat: {r.SimpleName}"; break;
                default: continue;
            }
            list.Add(new SecurityIndicator
            {
                Id = "CERT-ROOT-" + c.Category.ToString().ToUpperInvariant(),
                Module = "Sertifikat",
                Title = title,
                Risk = risk,
                Kind = c.Category == RootCategory.SecurityProduct ? IndicatorKind.Observation : IndicatorKind.PossibleIndicator,
                Explanation = c.Note + " Pemegang kunci sertifikat root dapat membuat sertifikat untuk situs mana pun yang dipercaya browser.",
                Recommendation = risk >= RiskLevel.Medium ? "Jika Anda tidak mengenalinya, hapus lewat certmgr.msc (Trusted Root Certification Authorities) lalu jalankan scan malware." : null,
                Evidence = [$"Subjek: {r.Subject}", $"Penerbit: {r.Issuer}", $"Thumbprint: {r.Thumbprint}", $"Disimpan di: {r.StoreText}", $"Berlaku sejak: {r.NotBefore:dd MMM yyyy}"],
            });
        }
        return list;
    }
}
