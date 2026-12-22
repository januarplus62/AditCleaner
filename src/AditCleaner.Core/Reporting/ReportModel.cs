namespace AditCleaner.Core.Reporting;

public enum ReportKind
{
    FullScan,
    Malware,
    ScriptAnalysis,
    Network,
    HackingIndicators,
    SniffingIndicators,
    SoftwareInventory,
    SystemHealth,
    Cleaning,
    PrivacyAudit,
    HardwareHealth,
    Interception,
    SystemChanges,
    Realtime,
}

public sealed record ReportTable(IReadOnlyList<string> Columns, IReadOnlyList<IReadOnlyList<string>> Rows);

public sealed record ReportSection(string Heading)
{
    public string? Text { get; init; }
    public IReadOnlyList<string> Bullets { get; init; } = [];
    public ReportTable? Table { get; init; }
}

/// <summary>
/// Format-independent report. Exported to PDF, HTML, CSV and JSON by AditCleaner.Reports.
/// Every report carries the same summary block (scan date/time, duration, coverage, inspected/skipped,
/// threats, actions, recommendations); fields that do not apply say so instead of being left out.
/// </summary>
public sealed class Report
{
    public const string NotApplicable = "Tidak berlaku";

    public required ReportKind Kind { get; init; }
    public required string Title { get; init; }
    public string Application { get; init; } = "Adit Cleaner";
    public string ApplicationVersion { get; init; } = "";
    public DateTimeOffset GeneratedAt { get; init; } = DateTimeOffset.Now;
    public IReadOnlyList<KeyValuePair<string, string>> Device { get; init; } = [];

    public DateTimeOffset? ScanStartedAt { get; init; }
    public TimeSpan? Duration { get; init; }
    public string Coverage { get; init; } = NotApplicable;
    public string FilesInspected { get; init; } = NotApplicable;
    public string FilesSkipped { get; init; } = NotApplicable;
    public string ThreatsDetected { get; init; } = NotApplicable;
    public IReadOnlyList<string> ActionsPerformed { get; init; } = [];
    public IReadOnlyList<string> Recommendations { get; init; } = [];

    public List<ReportSection> Sections { get; } = new();

    public Report WithSections(IEnumerable<ReportSection> sections)
    {
        Sections.AddRange(sections);
        return this;
    }

    public IReadOnlyList<KeyValuePair<string, string>> Summary =>
    [
        new("Aplikasi", $"{Application} {ApplicationVersion}".Trim()),
        new("Jenis laporan", Title),
        new("Tanggal pemeriksaan", ScanStartedAt?.ToString("dddd, dd MMMM yyyy", System.Globalization.CultureInfo.GetCultureInfo("id-ID")) ?? GeneratedAt.ToString("dd MMMM yyyy")),
        new("Waktu pemeriksaan", (ScanStartedAt ?? GeneratedAt).ToString("HH:mm:ss zzz")),
        new("Durasi", Duration is { } d ? (d.TotalHours >= 1 ? d.ToString(@"h\:mm\:ss") : d.ToString(@"m\:ss")) : NotApplicable),
        new("Cakupan", Coverage),
        new("File diperiksa", FilesInspected),
        new("File tidak diperiksa", FilesSkipped),
        new("Ancaman / temuan", ThreatsDetected),
        new("Tindakan dilakukan", ActionsPerformed.Count == 0 ? "Tidak ada" : string.Join("; ", ActionsPerformed)),
        new("Laporan dibuat", GeneratedAt.ToString("dd MMM yyyy HH:mm:ss")),
    ];

    public static string KindTitle(ReportKind k) => k switch
    {
        ReportKind.FullScan => "Laporan Pemindaian Sistem",
        ReportKind.Malware => "Laporan Deteksi Malware",
        ReportKind.ScriptAnalysis => "Laporan Analisis Script",
        ReportKind.Network => "Laporan Keamanan Jaringan",
        ReportKind.HackingIndicators => "Laporan Indikator Peretasan",
        ReportKind.SniffingIndicators => "Laporan Indikator Penyadapan (Sniffing/MITM)",
        ReportKind.SoftwareInventory => "Laporan Inventaris Software",
        ReportKind.SystemHealth => "Laporan Kesehatan Sistem",
        ReportKind.Cleaning => "Laporan Pembersihan",
        ReportKind.HardwareHealth => "Laporan Kesehatan Hardware",
        ReportKind.Interception => "Laporan Deteksi Penyadapan (Perubahan Jaringan & Sertifikat Root)",
        ReportKind.SystemChanges => "Laporan Perubahan Sistem",
        ReportKind.Realtime => "Laporan Perlindungan Real-time",
        _ => "Laporan Audit Privasi",
    };
}
