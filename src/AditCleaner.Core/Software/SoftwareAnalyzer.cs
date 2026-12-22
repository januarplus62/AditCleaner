using System.Text.RegularExpressions;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Software;

public sealed record InstalledApp
{
    public required string Name { get; init; }
    public string? Publisher { get; init; }
    public string? Version { get; init; }
    public DateTime? InstallDate { get; init; }
    public string? InstallLocation { get; init; }
    public long? SizeBytes { get; init; }
    public required string Architecture { get; init; } // "64-bit", "32-bit", "Pengguna"
    public string? UninstallString { get; init; }
    public string? QuietUninstallString { get; init; }
    public string? MainExecutable { get; init; }
    public SignatureStatus Signature { get; init; }
    public required string RegistryKey { get; init; }
    public bool IsMsi { get; init; }
}

public sealed record AppAssessment(InstalledApp App, RiskLevel Risk, IReadOnlyList<string> Flags, bool Outdated, bool Pup, bool Duplicate)
{
    public string FlagText => string.Join("; ", Flags);
}

/// <summary>
/// Offline checks of installed software. Version status is based on a built-in list of end-of-life products and
/// known-vulnerable versions; it does not look anything up online. An unknown publisher alone is never a finding.
/// </summary>
public static partial class SoftwareAnalyzer
{
    /// <summary>Potentially unwanted programs / adware / bundleware (name fragments).</summary>
    public static readonly string[] PupNames =
    [
        "WebCompanion", "Web Companion", "Wave Browser", "OneLaunch", "Shift Browser", "PC App Store", "Search Protect",
        "Conduit", "Ask Toolbar", "Babylon", "MyPCBackup", "Segurazo", "SAntivirus", "ByteFence", "Reimage", "Restoro",
        "PC Accelerate", "Driver Support", "Mindspark", "Yontoo", "Hola VPN", "Hola Better Internet", "Chromium Browser Helper",
        "PDF Pro Tool", "SearchBar", "Browser Assistant", "Web Bar", "Coupon Server", "Clean My PC", "PC Cleaner Pro",
    ];

    /// <summary>Tools that are very often bundled with malware.</summary>
    public static readonly string[] HighRiskNames = ["KMSpico", "KMSAuto", "KMS Auto", "AutoKMS", "Windows Loader", "KMSPico"];

    private sealed record EolRule(Regex Name, string Reason, RiskLevel Risk, Version? FixedIn = null);

    private static readonly EolRule[] EolRules =
    [
        new(new(@"Adobe Flash Player", RegexOptions.IgnoreCase), "Adobe Flash tidak didukung sejak 2020 dan punya banyak celah keamanan.", RiskLevel.High),
        new(new(@"\bQuickTime\b", RegexOptions.IgnoreCase), "QuickTime untuk Windows tidak didukung lagi sejak 2016 dan memiliki celah yang tidak ditambal.", RiskLevel.High),
        new(new(@"^Java(\(TM\))?\s+(6|7)\s+Update|^J2SE Runtime", RegexOptions.IgnoreCase), "Java 6/7 sudah lama tidak didukung.", RiskLevel.High),
        new(new(@"Microsoft Silverlight", RegexOptions.IgnoreCase), "Silverlight tidak didukung sejak Oktober 2021.", RiskLevel.Medium),
        new(new(@"\bPython 2\.", RegexOptions.IgnoreCase), "Python 2 tidak didukung sejak Januari 2020.", RiskLevel.Medium),
        new(new(@"Microsoft Office.*\b(2007|2010|2013)\b|Microsoft Office (Professional|Standard|Home).*\b(14|15)\.0", RegexOptions.IgnoreCase), "Versi Microsoft Office ini sudah tidak menerima update keamanan.", RiskLevel.Medium),
        new(new(@"Adobe (Reader|Acrobat)\s+(8|9|X|XI)\b", RegexOptions.IgnoreCase), "Versi Adobe Reader/Acrobat ini sudah tidak didukung.", RiskLevel.Medium),
        new(new(@"^WinRAR\b", RegexOptions.IgnoreCase), "WinRAR sebelum 6.23 rentan dieksploitasi lewat arsip berbahaya (CVE-2023-38831).", RiskLevel.Medium, new Version(6, 23)),
        new(new(@"^7-Zip\b", RegexOptions.IgnoreCase), "7-Zip sebelum 24.09 punya celah yang melewati peringatan Mark-of-the-Web (CVE-2025-0411).", RiskLevel.Medium, new Version(24, 9)),
    ];

    private static readonly string[] DuplicateExclusions =
    [
        "microsoft visual c++", "microsoft .net", ".net runtime", ".net sdk", "windows sdk", "windows software development kit",
        "windows desktop runtime", "asp.net core", "update for", "security update", "hotfix", "microsoft edge webview2",
        "python launcher", "redistributable", "driver", "intel(r)", "realtek", "nvidia", "amd ",
    ];

    public static List<AppAssessment> Assess(IReadOnlyList<InstalledApp> apps, DateTime now)
    {
        var dupes = apps
            .Where(a => !DuplicateExclusions.Any(x => a.Name.Contains(x, StringComparison.OrdinalIgnoreCase)))
            .GroupBy(a => NormalizeName(a.Name))
            .Where(g => g.Key.Length > 2 && g.Select(a => a.Version ?? "").Distinct().Count() > 1)
            .SelectMany(g => g)
            .ToHashSet();

        var result = new List<AppAssessment>();
        foreach (var a in apps)
        {
            var flags = new List<string>();
            var risk = RiskLevel.None;
            bool outdated = false, pup = false;
            void Hit(RiskLevel r, string f) { flags.Add(f); if (r > risk) risk = r; }

            if (HighRiskNames.Any(n => a.Name.Contains(n, StringComparison.OrdinalIgnoreCase)))
            {
                pup = true;
                Hit(RiskLevel.High, "Alat aktivasi ilegal — sangat sering membawa malware");
            }
            else if (PupNames.Any(n => a.Name.Contains(n, StringComparison.OrdinalIgnoreCase)))
            {
                pup = true;
                Hit(RiskLevel.Medium, "Program yang berpotensi tidak diinginkan (adware/bundleware)");
            }

            foreach (var rule in EolRules)
            {
                if (!rule.Name.IsMatch(a.Name)) continue;
                if (rule.FixedIn is { } fixedIn)
                {
                    var v = ParseVersion(a.Version) ?? ParseVersion(a.Name);
                    if (v is null || v >= fixedIn) continue;
                }
                outdated = true;
                Hit(rule.Risk, rule.Reason);
            }

            if (NetworkAnalyzer.RemoteTools.Values.Distinct().FirstOrDefault(t => a.Name.Contains(t.Split(' ')[0], StringComparison.OrdinalIgnoreCase)) is { } tool)
                Hit(RiskLevel.Low, $"Software akses jarak jauh ({tool}) — pastikan Anda yang memasangnya");

            if (a.Signature == SignatureStatus.Invalid)
                Hit(RiskLevel.Medium, "Tanda tangan digital program utama tidak valid");

            if (!outdated && a.InstallDate is { } d && (now - d).TotalDays > 3 * 365
                && !(a.Publisher ?? "").Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            {
                outdated = true;
                Hit(RiskLevel.Low, $"Tidak diperbarui sejak {d:yyyy} — periksa versi terbaru di situs resminya");
            }

            bool dup = dupes.Contains(a);
            if (dup) Hit(RiskLevel.Low, "Terpasang lebih dari satu versi");

            result.Add(new AppAssessment(a, risk, flags, outdated, pup, dup));
        }
        return result;
    }

    public static Version? ParseVersion(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var m = VersionRegex().Match(s);
        if (!m.Success) return null;
        var parts = m.Value.Split('.').Select(p => int.TryParse(p, out var n) ? n : 0).ToArray();
        return parts.Length switch
        {
            1 => new Version(parts[0], 0),
            2 => new Version(parts[0], parts[1]),
            3 => new Version(parts[0], parts[1], parts[2]),
            _ => new Version(parts[0], parts[1], parts[2], parts[3]),
        };
    }

    public static string NormalizeName(string name)
    {
        string n = name.ToLowerInvariant();
        n = Regex.Replace(n, @"\((x64|x86|64-bit|32-bit|64 bit|32 bit|amd64)\)|\b(x64|x86|64-bit|32-bit)\b", "");
        n = VersionRegex().Replace(n, "");
        n = Regex.Replace(n, @"\bversion\b|\bupdate\s*\d*\b|\bv\d+\b", "");
        n = Regex.Replace(n, @"[^a-z0-9]+", " ").Trim();
        return n;
    }

    [GeneratedRegex(@"\d+(\.\d+){0,3}")]
    private static partial Regex VersionRegex();

    /// <summary>
    /// Splits an UninstallString into executable + arguments without involving cmd.exe, so the string cannot
    /// inject extra commands. MsiExec /I is converted to /X (uninstall).
    /// </summary>
    public static (string File, string Arguments)? ParseUninstall(string? uninstall)
    {
        if (string.IsNullOrWhiteSpace(uninstall)) return null;
        string s = uninstall.Trim();
        string file, args;
        if (s.StartsWith('"'))
        {
            int end = s.IndexOf('"', 1);
            if (end < 0) return null;
            file = s[1..end];
            args = s[(end + 1)..].Trim();
        }
        else
        {
            int exe = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exe < 0) return null;
            file = s[..(exe + 4)];
            args = s[(exe + 4)..].Trim();
        }
        if (Path.GetFileName(file).Equals("MsiExec.exe", StringComparison.OrdinalIgnoreCase))
        {
            args = Regex.Replace(args, @"/I\s*(\{[0-9A-Fa-f-]+\})", "/X$1", RegexOptions.IgnoreCase);
            if (!Regex.IsMatch(args, @"^/X\{[0-9A-Fa-f-]+\}$", RegexOptions.IgnoreCase))
            {
                var guid = Regex.Match(args, @"\{[0-9A-Fa-f-]{36}\}");
                if (!guid.Success) return null;
                args = "/X" + guid.Value;
            }
        }
        return (file, args);
    }
}
