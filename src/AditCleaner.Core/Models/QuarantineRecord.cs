namespace AditCleaner.Core.Models;

public sealed class QuarantineRecord
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string OriginalPath { get; init; }
    public required string Sha256 { get; init; }
    public long SizeBytes { get; init; }
    public DateTimeOffset QuarantinedAt { get; init; } = DateTimeOffset.Now;
    public required string DetectionReason { get; init; }
    public string? ThreatName { get; init; }
    public RiskLevel Risk { get; init; }
    public DetectionSource Source { get; init; }

    // Preserved metadata so a restore puts the file back as it was.
    public DateTime CreationTimeUtc { get; init; }
    public DateTime LastWriteTimeUtc { get; init; }
    public FileAttributes Attributes { get; init; }

    public bool Restored { get; set; }
    public DateTimeOffset? RestoredAt { get; set; }
    public bool Deleted { get; set; }
    public DateTimeOffset? DeletedAt { get; set; }

    /// <summary>HMAC-SHA256 over the record's immutable fields, protecting against tampering.</summary>
    public string? Signature { get; set; }

    public string FileName => Path.GetFileName(OriginalPath);
}
