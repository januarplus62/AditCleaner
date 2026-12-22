namespace AditCleaner.Core.Models;

public sealed class ScanRequest
{
    public ScanMode Mode { get; init; } = ScanMode.Quick;

    /// <summary>Explicit roots for Custom scans (files or directories).</summary>
    public IReadOnlyList<string> CustomTargets { get; init; } = Array.Empty<string>();

    /// <summary>Files larger than this are hashed and signature-checked but not content-analyzed.</summary>
    public long MaxContentAnalysisBytes { get; init; } = 32L * 1024 * 1024;

    /// <summary>Files larger than this are skipped entirely (still reported as skipped).</summary>
    public long MaxFileBytes { get; init; } = 2L * 1024 * 1024 * 1024;

    public bool InspectArchives { get; init; } = true;

    /// <summary>Ask Microsoft Defender for a second opinion on items we flag as Suspicious or worse.</summary>
    public bool ConfirmWithDefender { get; init; } = true;

    /// <summary>Deep scan only: send every executable/script to Defender too (slow).</summary>
    public bool DefenderForAllExecutables { get; init; }

    public int DegreeOfParallelism { get; init; } = Math.Max(1, Environment.ProcessorCount / 2);
}

public sealed record ScanProgress(
    long FilesInspected,
    long FilesSkipped,
    long ThreatsFound,
    long BytesInspected,
    string? CurrentPath,
    TimeSpan Elapsed);

public sealed class ScanSession
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public ScanMode Mode { get; init; }
    public DateTimeOffset StartedAt { get; init; } = DateTimeOffset.Now;
    public DateTimeOffset? FinishedAt { get; set; }
    public ScanStatus Status { get; set; } = ScanStatus.NotStarted;
    public List<string> Roots { get; } = new();
    public long FilesInspected { get; set; }
    public long BytesInspected { get; set; }
    public List<FileScanResult> Detections { get; } = new();
    public List<SkippedItem> Skipped { get; } = new();
    public string? Error { get; set; }

    /// <summary>True when the process was not elevated, so some protected locations could not be read.</summary>
    public bool RanWithoutElevation { get; set; }

    public bool DefenderAvailable { get; set; }

    public TimeSpan Duration => (FinishedAt ?? DateTimeOffset.Now) - StartedAt;

    public int ThreatCount => Detections.Count(d => d.Verdict >= Verdict.Suspicious);

    /// <summary>
    /// Honest coverage statement. We never claim a system is malware-free when coverage was partial.
    /// </summary>
    public string CoverageStatement
    {
        get
        {
            if (Status == ScanStatus.Cancelled) return "Scan dibatalkan — cakupan tidak lengkap.";
            if (Status == ScanStatus.Failed) return "Scan gagal — hasil tidak dapat diandalkan.";
            var notes = new List<string>();
            if (Skipped.Count > 0) notes.Add($"{Skipped.Count:N0} item tidak dapat diperiksa");
            if (RanWithoutElevation) notes.Add("berjalan tanpa hak administrator");
            if (Mode == ScanMode.Quick) notes.Add("Quick Scan hanya memeriksa lokasi penting");
            var verdict = ThreatCount == 0
                ? "Tidak ada ancaman terdeteksi pada file yang diperiksa"
                : $"{ThreatCount} temuan memerlukan peninjauan";
            return notes.Count == 0 ? verdict + "." : $"{verdict}. Catatan: {string.Join("; ", notes)}.";
        }
    }
}
