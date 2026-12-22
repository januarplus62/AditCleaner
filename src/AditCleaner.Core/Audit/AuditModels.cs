using System.Net;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Audit;

/// <summary>
/// Whether something was directly observed (e.g. "RDP is enabled") or is only a possible sign of an attack
/// (e.g. "two IPs share the gateway's MAC address"). The UI shows these differently.
/// </summary>
public enum IndicatorKind
{
    Observation,
    PossibleIndicator,
}

public sealed record SecurityIndicator
{
    public required string Id { get; init; }
    /// <summary>Area, e.g. "Jaringan", "Login", "Akun", "Akses jarak jauh", "Persistensi", "Defender".</summary>
    public required string Module { get; init; }
    public required string Title { get; init; }
    public required string Explanation { get; init; }
    public required RiskLevel Risk { get; init; }
    public IndicatorKind Kind { get; init; } = IndicatorKind.PossibleIndicator;
    public IReadOnlyList<string> Evidence { get; init; } = [];
    public string? Recommendation { get; init; }
    public DateTimeOffset ObservedAt { get; init; } = DateTimeOffset.Now;

    public string KindText => Kind == IndicatorKind.Observation ? "Pengamatan" : "Kemungkinan indikator";
    public string EvidenceText => string.Join(Environment.NewLine, Evidence);
}

/// <summary>Result of one audit run. Never claims certainty: see <see cref="Assessment"/>.</summary>
public sealed class AuditReport
{
    public DateTimeOffset StartedAt { get; init; } = DateTimeOffset.Now;
    public TimeSpan Duration { get; set; }
    public List<SecurityIndicator> Indicators { get; } = new();
    /// <summary>Sources that could not be read (e.g. Security event log without admin rights).</summary>
    public List<string> UnreadableSources { get; } = new();
    public List<string> CheckedSources { get; } = new();

    public RiskLevel Overall
    {
        get
        {
            if (Indicators.Count == 0) return RiskLevel.None;
            var max = Indicators.Max(i => i.Risk);
            if (max == RiskLevel.High && Indicators.Count(i => i.Risk >= RiskLevel.High) >= 3) return RiskLevel.Critical;
            return max;
        }
    }

    public string Assessment => Overall switch
    {
        RiskLevel.None => "Tidak ada indikator mencurigakan yang terdeteksi.",
        RiskLevel.Low => "Risiko rendah — ada beberapa hal yang sebaiknya Anda ketahui.",
        RiskLevel.Medium => "Risiko sedang — tinjau temuan berikut.",
        RiskLevel.High => "Risiko tinggi — ada indikator yang perlu segera diperiksa.",
        _ => "Risiko kritis — beberapa indikator kuat bahwa sistem mungkin telah disusupi.",
    };

    public string Disclaimer =>
        "Pemeriksaan lokal tidak dapat memastikan secara mutlak apakah perangkat pernah atau tidak pernah diretas. "
        + (UnreadableSources.Count > 0 ? $"{UnreadableSources.Count} sumber data tidak dapat dibaca, sehingga cakupan tidak lengkap." : "");
}

// ------------------------------------------------------------------ Network inputs

public sealed record NetConnection
{
    public required string Protocol { get; init; } // TCP / UDP
    public required IPAddress LocalAddress { get; init; }
    public required int LocalPort { get; init; }
    public IPAddress? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    public required string State { get; init; } // Listen, Established, SynSent, …, "-" for UDP
    public required int Pid { get; init; }
    public string? ProcessName { get; init; }
    public string? ExecutablePath { get; init; }
    public SignatureStatus Signature { get; init; } = SignatureStatus.Unknown;

    public bool IsListening => State == "Listen" || (Protocol == "UDP" && RemoteAddress is null);
    public bool IsExternal => RemoteAddress is not null && IpClassifier.IsExternal(RemoteAddress);
    public bool IsActiveOutbound => State is "Established" or "SynSent" or "SynReceived";
}

public enum SignatureStatus { Unknown, Signed, Unsigned, Invalid, SystemCatalog }

public sealed record AdapterInfo(
    string Name, string Description, string Type, string Status, string? Mac,
    IReadOnlyList<string> Addresses, IReadOnlyList<string> Gateways, IReadOnlyList<string> DnsServers,
    long BytesReceived, long BytesSent);

public sealed record ProxySettings(bool Enabled, string? Server, string? AutoConfigUrl, string? Bypass);

public sealed record ArpEntry(IPAddress Address, string Mac, string Type);

public sealed record NetworkSnapshot(
    IReadOnlyList<NetConnection> Connections,
    IReadOnlyList<AdapterInfo> Adapters,
    ProxySettings? Proxy,
    string? HostsFileText,
    IReadOnlyList<ArpEntry> Arp);

// ------------------------------------------------------------------ Audit inputs

/// <summary>Security event 4624 (success) / 4625 (failure).</summary>
public sealed record LogonEvent(int EventId, DateTimeOffset Time, string Account, string? Domain, int LogonType,
    string? SourceIp, string? Workstation);

/// <summary>Account / group / log / service events (4720, 4726, 4728, 4732, 4756, 1102, 104, 7045, 4697, 4698, Defender …).</summary>
public sealed record SecurityEvent(int EventId, string Log, DateTimeOffset Time, string Summary,
    IReadOnlyDictionary<string, string> Data);

public sealed record LocalAccount(string Name, string Sid, bool Enabled, bool PasswordRequired, bool IsAdmin);

public sealed record RemoteAccessConfig(bool? RdpEnabled, bool? NetworkLevelAuth, int? RdpPort, bool? RemoteAssistance);

public sealed record ServiceEntry(string Name, string? DisplayName, string? ImagePath, int StartType, bool IsDriver);

public sealed record ScheduledTaskEntry(string Path, string Command, string? Arguments, bool Enabled, string? Author);

public sealed record AutostartEntry(string Location, string Name, string Value);

public sealed record AuditInputs
{
    public IReadOnlyList<LogonEvent> Logons { get; init; } = [];
    public IReadOnlyList<SecurityEvent> Events { get; init; } = [];
    public IReadOnlyList<LocalAccount> Accounts { get; init; } = [];
    public RemoteAccessConfig? RemoteAccess { get; init; }
    public IReadOnlyList<string> InstalledRemoteTools { get; init; } = [];
    public IReadOnlyList<string> RunningRemoteTools { get; init; } = [];
    public IReadOnlyList<ServiceEntry> Services { get; init; } = [];
    public IReadOnlyList<ScheduledTaskEntry> Tasks { get; init; } = [];
    /// <summary>Run keys, Winlogon Shell/Userinit, IFEO debuggers, AppInit_DLLs.</summary>
    public IReadOnlyList<AutostartEntry> Autostarts { get; init; } = [];
    public IReadOnlyList<string> DefenderExclusions { get; init; } = [];
    public IReadOnlyList<(string Profile, bool Enabled)> FirewallProfiles { get; init; } = [];
    public string WindowsDirectory { get; init; } = @"C:\Windows";
    public string ComputerName { get; init; } = Environment.MachineName;
}
