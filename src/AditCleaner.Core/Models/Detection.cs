namespace AditCleaner.Core.Models;

/// <summary>A single piece of evidence produced by one detection method.</summary>
public sealed record Finding
{
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required string Explanation { get; init; }
    public required RiskLevel Risk { get; init; }
    public required DetectionSource Source { get; init; }
    public ThreatCategory Category { get; init; } = ThreatCategory.Unknown;

    /// <summary>1-based line number for script findings; null when not applicable.</summary>
    public int? Line { get; init; }

    /// <summary>Short excerpt of the matched content (truncated, never executed).</summary>
    public string? Excerpt { get; init; }

    public string? Remediation { get; init; }

    /// <summary>Threat name, for signature/Defender detections.</summary>
    public string? ThreatName { get; init; }
}

/// <summary>Everything we concluded about one file (or one entry inside an archive).</summary>
public sealed class FileScanResult
{
    public required string Path { get; init; }

    /// <summary>For archive entries: "C:\a.zip!/inner/b.js". Null for plain files.</summary>
    public string? ContainerPath { get; init; }

    public string FileName => System.IO.Path.GetFileName(Path.Split('!')[^1].TrimEnd('/'));
    public long SizeBytes { get; init; }
    public string? Sha256 { get; set; }
    public string? DetectedLanguage { get; set; }
    public List<Finding> Findings { get; } = new();
    public Verdict Verdict { get; set; }
    public RiskLevel Risk { get; set; }
    public DateTimeOffset DetectedAt { get; init; } = DateTimeOffset.Now;
    public UserAction Action { get; set; } = UserAction.None;

    /// <summary>Result of the Microsoft Defender second opinion, when one was requested.</summary>
    public string? SecondOpinion { get; set; }

    public bool IsArchiveEntry => ContainerPath is not null;

    public string PrimaryCategory =>
        Findings.OrderByDescending(f => f.Risk).Select(f => f.Category.ToString()).FirstOrDefault() ?? "";

    public string Summary =>
        Findings.OrderByDescending(f => f.Risk).Select(f => f.Title).FirstOrDefault() ?? "";
}

public sealed record SkippedItem(string Path, SkipReason Reason, string? Detail = null);
