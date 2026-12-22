using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Privacy;

public sealed record CapabilityApp(string Capability, string App, bool Allowed, DateTime? LastUsedUtc, bool IsDesktopApp);

public sealed record PrivacyInputs
{
    /// <summary>Per capability (webcam, microphone, location): user-level switch (HKCU) and device-level switch (HKLM).</summary>
    public IReadOnlyDictionary<string, (bool? User, bool? Device)> CapabilitySwitches { get; init; } = new Dictionary<string, (bool?, bool?)>();
    public IReadOnlyList<CapabilityApp> CapabilityApps { get; init; } = [];
    /// <summary>0 = Security, 1 = Required, 3 = Optional; null = not configured (Windows default: Optional on consumer editions).</summary>
    public int? TelemetryLevel { get; init; }
    public bool? AdvertisingId { get; init; }
    public bool? TailoredExperiences { get; init; }
    public bool? ActivityHistory { get; init; }
    public bool? ScreenSaverActive { get; init; }
    public bool? ScreenSaverSecure { get; init; }
    public int? ScreenSaverTimeoutSec { get; init; }
    public int? InactivityLockSec { get; init; }
    public bool? UacEnabled { get; init; }
    public int? UacAdminPrompt { get; init; }
    public string? SmartScreen { get; init; }
    public bool? DefenderRealTime { get; init; }
    public int? DefenderCloud { get; init; }
    public int? DefenderPua { get; init; }
    public int? DefenderNetworkProtection { get; init; }
    public int? DefenderControlledFolders { get; init; }
    public bool? DefenderTamper { get; init; }
    public bool? BitLockerSystemDrive { get; init; }
    public IReadOnlyList<LocalAccount> Accounts { get; init; } = [];
    public IReadOnlyList<(string Profile, bool Enabled)> FirewallProfiles { get; init; } = [];
}

/// <summary>One row of the privacy & security settings table.</summary>
public sealed record PrivacyCheck(string Area, string Setting, string Value, RiskLevel Risk, string? Recommendation)
{
    public bool IsUnknown => Value == "Tidak terbaca";
}

/// <summary>Turns privacy-related Windows settings into explained checks. Reads nothing private (no passwords, cookies or tokens).</summary>
public static class PrivacyAnalyzer
{
    private const string Unknown = "Tidak terbaca";
    public static readonly TimeSpan RecentUse = TimeSpan.FromDays(7);

    public static List<PrivacyCheck> Analyze(PrivacyInputs i, DateTime utcNow)
    {
        var c = new List<PrivacyCheck>();
        void Add(string area, string setting, string value, RiskLevel r, string? rec = null) => c.Add(new PrivacyCheck(area, setting, value, r, rec));
        static string OnOff(bool? b, string on = "Aktif", string off = "Nonaktif") => b is null ? Unknown : b.Value ? on : off;

        // ---------- Camera, microphone, location
        foreach (var (cap, label) in new[] { ("webcam", "Kamera"), ("microphone", "Mikrofon"), ("location", "Lokasi") })
        {
            i.CapabilitySwitches.TryGetValue(cap, out var sw);
            bool? effective = sw.Device == false ? false : sw.User;
            var apps = i.CapabilityApps.Where(a => a.Capability == cap).ToList();
            int allowed = apps.Count(a => a.Allowed);
            Add("Izin aplikasi", $"Akses {label.ToLowerInvariant()}", effective is null ? Unknown
                : effective.Value ? $"Diizinkan • {allowed} aplikasi diberi akses" : "Diblokir untuk semua aplikasi", RiskLevel.None,
                "Tinjau daftar aplikasi di bawah; cabut izin aplikasi yang tidak membutuhkannya (Settings → Privacy & security).");

            var recentDesktop = apps.Where(a => a.IsDesktopApp && a.LastUsedUtc is { } t && utcNow - t < RecentUse).ToList();
            if (recentDesktop.Count > 0)
                Add("Izin aplikasi", $"Program desktop yang memakai {label.ToLowerInvariant()} (7 hari)",
                    string.Join(", ", recentDesktop.Select(a => Path.GetFileName(a.App)).Distinct()), RiskLevel.Low,
                    $"Pastikan Anda mengenali semua program yang memakai {label.ToLowerInvariant()}. Program asing yang merekam {label.ToLowerInvariant()} adalah tanda spyware.");
        }

        // ---------- Diagnostics & advertising
        Add("Telemetri", "Data diagnostik", i.TelemetryLevel switch
        {
            0 => "Security (minimum, khusus Enterprise)",
            1 => "Wajib saja (Required)",
            3 => "Opsional (Optional)",
            null => "Default Windows",
            var v => $"Level {v}",
        }, i.TelemetryLevel == 3 ? RiskLevel.Low : RiskLevel.None,
            i.TelemetryLevel is 3 or null ? "Untuk privasi maksimal pilih 'Required diagnostic data' di Settings → Privacy & security → Diagnostics & feedback." : null);
        Add("Telemetri", "Advertising ID (iklan personal)", OnOff(i.AdvertisingId), i.AdvertisingId == true ? RiskLevel.Low : RiskLevel.None,
            i.AdvertisingId == true ? "Matikan di Settings → Privacy & security → General." : null);
        Add("Telemetri", "Pengalaman yang disesuaikan (Tailored experiences)", OnOff(i.TailoredExperiences),
            i.TailoredExperiences == true ? RiskLevel.Low : RiskLevel.None, i.TailoredExperiences == true ? "Matikan di Settings → Privacy & security → Diagnostics & feedback." : null);
        Add("Telemetri", "Riwayat aktivitas", i.ActivityHistory is null ? "Default Windows" : OnOff(i.ActivityHistory), RiskLevel.None);

        // ---------- Screen lock
        bool ssLock = i.ScreenSaverActive == true && i.ScreenSaverSecure == true;
        bool policyLock = i.InactivityLockSec is > 0;
        string lockValue = policyLock ? $"Terkunci otomatis setelah {i.InactivityLockSec / 60} menit (kebijakan)"
            : ssLock ? $"Screensaver dengan kunci setelah {(i.ScreenSaverTimeoutSec ?? 0) / 60} menit"
            : "Tidak ada kunci otomatis lewat screensaver/kebijakan";
        Add("Kunci layar", "Penguncian otomatis saat tidak dipakai", lockValue, ssLock || policyLock ? RiskLevel.None : RiskLevel.Low,
            ssLock || policyLock ? null : "Pastikan layar terkunci saat laptop sleep (Settings → Accounts → Sign-in options → 'If you've been away'), atau aktifkan Dynamic Lock. Tekan Win+L saat meninggalkan laptop.");

        // ---------- Accounts & authentication
        var noPass = i.Accounts.Where(a => a.Enabled && !a.PasswordRequired).ToList();
        Add("Akun", "Akun aktif yang boleh tanpa password", noPass.Count == 0 ? "Tidak ada" : string.Join(", ", noPass.Select(a => a.Name)),
            noPass.Any(a => a.IsAdmin) ? RiskLevel.High : noPass.Count > 0 ? RiskLevel.Medium : RiskLevel.None,
            noPass.Count > 0 ? "Pasang password/PIN untuk semua akun." : null);
        Add("Akun", "User Account Control (UAC)", OnOff(i.UacEnabled), i.UacEnabled == false ? RiskLevel.High : RiskLevel.None,
            i.UacEnabled == false ? "Aktifkan UAC; tanpa UAC setiap program berjalan dengan hak admin penuh." : null);
        if (i.UacAdminPrompt == 0)
            Add("Akun", "Konfirmasi UAC untuk admin", "Dinaikkan tanpa bertanya", RiskLevel.High,
                "Kembalikan UAC ke level default ('Notify me only when apps try to make changes').");

        // ---------- Protection
        Add("Perlindungan", "SmartScreen", i.SmartScreen switch { null => "Default (aktif)", "Off" => "Nonaktif", var v => v },
            i.SmartScreen == "Off" ? RiskLevel.Medium : RiskLevel.None, i.SmartScreen == "Off" ? "Aktifkan di Windows Security → App & browser control." : null);
        Add("Perlindungan", "Defender: perlindungan real-time", OnOff(i.DefenderRealTime),
            i.DefenderRealTime == false ? RiskLevel.High : RiskLevel.None, i.DefenderRealTime == false ? "Aktifkan kecuali ada antivirus lain yang aktif." : null);
        Add("Perlindungan", "Defender: perlindungan cloud", i.DefenderCloud is null ? Unknown : i.DefenderCloud == 0 ? "Nonaktif" : "Aktif",
            i.DefenderCloud == 0 ? RiskLevel.Medium : RiskLevel.None, i.DefenderCloud == 0 ? "Aktifkan 'Cloud-delivered protection' untuk deteksi ancaman baru lebih cepat." : null);
        Add("Perlindungan", "Defender: blokir aplikasi tak diinginkan (PUA)", i.DefenderPua is null ? Unknown : i.DefenderPua == 1 ? "Aktif" : i.DefenderPua == 2 ? "Audit saja" : "Nonaktif",
            i.DefenderPua is 0 ? RiskLevel.Low : RiskLevel.None, i.DefenderPua is 0 or 2 ? "Aktifkan 'Potentially unwanted app blocking' di App & browser control." : null);
        Add("Perlindungan", "Defender: Tamper Protection", OnOff(i.DefenderTamper),
            i.DefenderTamper == false ? RiskLevel.Medium : RiskLevel.None, i.DefenderTamper == false ? "Aktifkan agar malware tidak bisa mematikan Defender." : null);
        Add("Perlindungan", "Defender: Controlled folder access (anti-ransomware)",
            i.DefenderControlledFolders is null ? Unknown : i.DefenderControlledFolders == 1 ? "Aktif" : i.DefenderControlledFolders == 2 ? "Audit saja" : "Nonaktif",
            RiskLevel.None, i.DefenderControlledFolders is 0 or 2 ? "Pertimbangkan mengaktifkan Ransomware protection (bisa memblokir program sah yang menulis ke Documents)." : null);
        Add("Perlindungan", "Defender: Network protection",
            i.DefenderNetworkProtection is null ? Unknown : i.DefenderNetworkProtection == 1 ? "Aktif" : i.DefenderNetworkProtection == 2 ? "Audit saja" : "Nonaktif",
            RiskLevel.None, null);
        var fwOff = i.FirewallProfiles.Where(f => !f.Enabled).Select(f => f.Profile).ToList();
        Add("Perlindungan", "Windows Firewall", i.FirewallProfiles.Count == 0 ? Unknown : fwOff.Count == 0 ? "Aktif di semua profil" : "Mati: " + string.Join(", ", fwOff),
            fwOff.Count > 0 ? RiskLevel.High : RiskLevel.None, fwOff.Count > 0 ? "Aktifkan di Windows Security → Firewall & network protection." : null);
        Add("Perlindungan", "Enkripsi drive sistem (BitLocker/Device Encryption)",
            i.BitLockerSystemDrive is null ? Unknown : i.BitLockerSystemDrive.Value ? "Terenkripsi" : "Tidak terenkripsi",
            i.BitLockerSystemDrive == false ? RiskLevel.Low : RiskLevel.None,
            i.BitLockerSystemDrive == false ? "Jika laptop hilang, data bisa dibaca tanpa password. Aktifkan BitLocker/Device encryption jika edisi Windows Anda mendukung." : null);

        return c;
    }

    public static List<SecurityIndicator> ToIndicators(IEnumerable<PrivacyCheck> checks) =>
        checks.Where(c => c.Risk > RiskLevel.None).Select(c => new SecurityIndicator
        {
            Id = "PRIV",
            Module = c.Area,
            Title = $"{c.Setting}: {c.Value}",
            Explanation = c.Recommendation ?? "",
            Risk = c.Risk,
            Kind = IndicatorKind.Observation,
            Recommendation = c.Recommendation,
        }).ToList();
}
