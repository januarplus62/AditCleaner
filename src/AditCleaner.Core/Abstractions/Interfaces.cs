using AditCleaner.Core.Models;

namespace AditCleaner.Core.Abstractions;

/// <summary>
/// Context handed to every detector for one file. Content is read once into memory by the engine
/// (bounded by ScanRequest.MaxContentAnalysisBytes) and is NEVER executed.
/// </summary>
public sealed class FileContext
{
    public required string DisplayPath { get; init; }
    public required string FileName { get; init; }
    public required string Extension { get; init; }
    public required long Length { get; init; }
    public required string Sha256 { get; init; }

    /// <summary>File bytes; may be null when the file was too large for content analysis.</summary>
    public byte[]? Content { get; init; }

    public bool IsArchiveEntry { get; init; }

    /// <summary>True if the real file lives in a user-writable "drop" location (Downloads, Temp, Desktop).</summary>
    public bool InUserDropLocation { get; init; }
}

/// <summary>A static detector. Must be thread-safe and must not execute or open the file with a shell.</summary>
public interface IFileDetector
{
    string Name { get; }
    IEnumerable<Finding> Inspect(FileContext context);
}

/// <summary>Second-opinion scanner such as Microsoft Defender.</summary>
public interface ISecondOpinionScanner
{
    string Name { get; }
    bool IsAvailable { get; }
    Task<Finding?> ScanFileAsync(string path, CancellationToken ct);
}

/// <summary>
/// Integration point for YARA. No YARA engine is bundled: libyara must be supplied as a native
/// dependency and wired up here. Until then the engine reports itself as unavailable — we do not
/// pretend to run YARA rules.
/// </summary>
public interface IYaraEngine : IFileDetector
{
    bool IsAvailable { get; }
    int LoadedRuleCount { get; }
}

/// <summary>Persistent scan history. Implemented by AditCleaner.Data (SQLite).</summary>
public interface IScanHistoryStore
{
    Task SaveSessionAsync(ScanSession session, CancellationToken ct = default);
    Task<DateTimeOffset?> GetLastScanTimeAsync(CancellationToken ct = default);
    Task<IReadOnlyList<ScanSessionSummary>> GetRecentSessionsAsync(int count, CancellationToken ct = default);
    Task<int> CountOpenThreatsAsync(CancellationToken ct = default);
    Task<int> CountSuspiciousScriptsAsync(CancellationToken ct = default);
    Task UpdateDetectionActionAsync(Guid sessionId, string path, UserAction action, CancellationToken ct = default);
    Task AddAuditAsync(string action, string target, string? detail, CancellationToken ct = default);
}

public sealed record ScanSessionSummary(
    Guid Id, ScanMode Mode, DateTimeOffset StartedAt, TimeSpan Duration, ScanStatus Status,
    long FilesInspected, int Skipped, int Threats);

/// <summary>Protects small secrets at rest (DPAPI on Windows).</summary>
public interface IKeyProtector
{
    byte[] Protect(byte[] plain);
    byte[] Unprotect(byte[] protectedBytes);
}

public interface IAppLogger
{
    void Info(string message, object? data = null);
    void Warn(string message, object? data = null);
    void Error(string message, Exception? ex = null, object? data = null);
}

public sealed class NullLogger : IAppLogger
{
    public static readonly NullLogger Instance = new();
    public void Info(string message, object? data = null) { }
    public void Warn(string message, object? data = null) { }
    public void Error(string message, Exception? ex = null, object? data = null) { }
}
