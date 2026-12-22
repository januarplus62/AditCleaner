using System.Runtime.Versioning;

namespace AditCleaner.Windows;

public sealed record AntivirusProduct(string Name, bool Enabled, bool UpToDate, string State);

public sealed record DefenderStatus(
    bool? ServiceEnabled,
    bool? RealTimeProtection,
    bool? TamperProtected,
    DateTime? SignatureUpdated,
    string? SignatureVersion,
    int? QuickScanAgeDays,
    int? FullScanAgeDays);

public sealed record FirewallProfile(string Name, bool Enabled);

public sealed record SecurityStatus(
    IReadOnlyList<AntivirusProduct> Antivirus,
    DefenderStatus? Defender,
    IReadOnlyList<FirewallProfile> Firewall)
{
    public bool? AnyAntivirusActive => Antivirus.Count == 0 && Defender is null ? null
        : Antivirus.Any(a => a.Enabled) || Defender?.RealTimeProtection == true;

    public bool? FirewallAllOn => Firewall.Count == 0 ? null : Firewall.All(f => f.Enabled);
}

/// <summary>
/// Reads security state from Windows Security Center, Microsoft Defender and the firewall via WMI.
/// Read-only: Adit Cleaner never changes these settings.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SecurityStatusProvider
{
    public Task<SecurityStatus> GetAsync(CancellationToken ct = default) => Task.Run(() =>
        new SecurityStatus(ReadAntivirus(), ReadDefender(), ReadFirewall()), ct);

    private static List<AntivirusProduct> ReadAntivirus()
    {
        var list = new List<AntivirusProduct>();
        foreach (var o in Wmi.Query(@"\\.\root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct"))
        {
            // productState is an undocumented bitfield; the widely used decoding is:
            // byte 1 (0x00FF00): 0x10 = enabled; byte 0 (0x0000FF): 0x00 = definitions up to date.
            uint state = Wmi.Val<uint>(o, "productState") ?? 0;
            bool enabled = ((state >> 8) & 0xF0) == 0x10;
            bool upToDate = (state & 0xFF) == 0x00;
            list.Add(new AntivirusProduct(Wmi.Str(o, "displayName") ?? "Antivirus", enabled, upToDate, $"0x{state:X6}"));
        }
        return list;
    }

    private static DefenderStatus? ReadDefender()
    {
        var o = Wmi.Query(@"\\.\root\Microsoft\Windows\Defender",
            "SELECT AMServiceEnabled, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureLastUpdated, AntivirusSignatureVersion, QuickScanAge, FullScanAge FROM MSFT_MpComputerStatus")
            .FirstOrDefault();
        if (o is null) return null;
        int? Age(string p) => Wmi.Val<uint>(o, p) is { } v && v != uint.MaxValue ? (int)Math.Min(v, 100000) : null;
        return new DefenderStatus(
            Wmi.Val<bool>(o, "AMServiceEnabled"),
            Wmi.Val<bool>(o, "RealTimeProtectionEnabled"),
            Wmi.Val<bool>(o, "IsTamperProtected"),
            Wmi.Date(o, "AntivirusSignatureLastUpdated"),
            Wmi.Str(o, "AntivirusSignatureVersion"),
            Age("QuickScanAge"),
            Age("FullScanAge"));
    }

    private static List<FirewallProfile> ReadFirewall() =>
        Wmi.Query(@"\\.\root\StandardCimv2", "SELECT Name, Enabled FROM MSFT_NetFirewallProfile")
            .Select(o => new FirewallProfile(
                Wmi.Str(o, "Name") ?? "?",
                // Enabled is a GPO-style boolean: 1 = True, 0 = False, 2 = NotConfigured (treated as on, Windows default).
                (Wmi.Val<ushort>(o, "Enabled") ?? 1) != 0))
            .ToList();
}
