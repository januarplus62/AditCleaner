using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading.Channels;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Hashing;
using AditCleaner.Core.Models;
using AditCleaner.Core.Platform;

namespace AditCleaner.Core.Scanning;

/// <summary>
/// Multi-threaded static file scanner. Files are opened read-only and shared; nothing is executed,
/// modified, moved or deleted by the engine. Remediation is a separate, user-confirmed step (QuarantineManager).
/// </summary>
public sealed class ScanEngine
{
    private readonly IReadOnlyList<IFileDetector> _detectors;
    private readonly ISecondOpinionScanner? _secondOpinion;
    private readonly ArchiveInspector _archives;
    private readonly IAppLogger _log;
    private readonly Func<ScanRequest, IReadOnlyList<ScanRoot>> _rootProvider;

    public ScanEngine(IReadOnlyList<IFileDetector> detectors, ISecondOpinionScanner? secondOpinion = null,
        ArchiveInspector? archives = null, IAppLogger? log = null,
        Func<ScanRequest, IReadOnlyList<ScanRoot>>? rootProvider = null)
    {
        _detectors = detectors;
        _secondOpinion = secondOpinion;
        _archives = archives ?? new ArchiveInspector();
        _log = log ?? NullLogger.Instance;
        _rootProvider = rootProvider ?? ScanTargets.For;
    }

    public async Task<ScanSession> RunAsync(ScanRequest request, IProgress<ScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var session = new ScanSession
        {
            Mode = request.Mode,
            Status = ScanStatus.Running,
            RanWithoutElevation = !WindowsPlatform.IsElevated(),
            DefenderAvailable = _secondOpinion?.IsAvailable == true,
        };
        var sw = Stopwatch.StartNew();
        var detections = new ConcurrentBag<FileScanResult>();
        var skipped = new ConcurrentBag<SkippedItem>();
        long inspected = 0, bytes = 0, threats = 0;
        string? current = null;

        void Report() => progress?.Report(new ScanProgress(
            Interlocked.Read(ref inspected), skipped.Count, Interlocked.Read(ref threats),
            Interlocked.Read(ref bytes), current, sw.Elapsed));

        using var ticker = new Timer(_ => Report(), null, 250, 250);

        try
        {
            var roots = _rootProvider(request);
            session.Roots.AddRange(roots.Select(r => r.Path));
            _log.Info("Scan started", new { session.Id, request.Mode, Roots = roots.Count });

            var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(2048)
            {
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.Wait,
            });

            var producer = Task.Run(async () =>
            {
                try
                {
                    var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var root in roots)
                    foreach (var file in Walk(root, request, s => skipped.Add(s), ct))
                        if (seen.Add(file)) await channel.Writer.WriteAsync(file, ct).ConfigureAwait(false);
                }
                finally { channel.Writer.TryComplete(); }
            }, ct);

            var workers = Enumerable.Range(0, Math.Max(1, request.DegreeOfParallelism)).Select(_ => Task.Run(async () =>
            {
                await foreach (var path in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
                {
                    current = path;
                    var results = await ScanFileAsync(path, request, s => skipped.Add(s), ct).ConfigureAwait(false);
                    if (results.Inspected)
                    {
                        Interlocked.Increment(ref inspected);
                        Interlocked.Add(ref bytes, results.Bytes);
                    }
                    foreach (var r in results.Detections)
                    {
                        detections.Add(r);
                        if (r.Verdict >= Verdict.Suspicious) Interlocked.Increment(ref threats);
                    }
                }
            }, ct)).ToList();

            await Task.WhenAll(workers.Append(producer)).ConfigureAwait(false);
            session.Status = ScanStatus.Completed;
        }
        catch (OperationCanceledException)
        {
            session.Status = ScanStatus.Cancelled;
        }
        catch (Exception ex)
        {
            session.Status = ScanStatus.Failed;
            session.Error = ex.Message;
            _log.Error("Scan failed", ex);
        }
        finally
        {
            session.FinishedAt = DateTimeOffset.Now;
            session.FilesInspected = inspected;
            session.BytesInspected = bytes;
            session.Detections.AddRange(detections.OrderByDescending(d => d.Verdict).ThenByDescending(d => d.Risk));
            session.Skipped.AddRange(skipped);
            current = null;
            Report();
            _log.Info("Scan finished", new
            {
                session.Id, session.Status, session.FilesInspected, Skipped = session.Skipped.Count,
                Threats = session.ThreatCount, Seconds = (int)session.Duration.TotalSeconds,
            });
        }
        return session;
    }

    private sealed record FileOutcome(bool Inspected, long Bytes, List<FileScanResult> Detections);

    /// <summary>Scans one file (and its archive entries). Public for the "scan a single file" UI action.</summary>
    public async Task<(List<FileScanResult> Detections, List<SkippedItem> Skipped)> ScanSingleFileAsync(
        string path, ScanRequest request, CancellationToken ct = default)
    {
        var skipped = new List<SkippedItem>();
        var outcome = await ScanFileAsync(path, request, skipped.Add, ct).ConfigureAwait(false);
        return (outcome.Detections, skipped);
    }

    private async Task<FileOutcome> ScanFileAsync(string path, ScanRequest req, Action<SkippedItem> skip, CancellationToken ct)
    {
        var detections = new List<FileScanResult>();
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return new(false, 0, detections);
            if (info.Length > req.MaxFileBytes)
            {
                skip(new SkippedItem(path, SkipReason.TooLarge, $"{info.Length:N0} byte"));
                return new(false, 0, detections);
            }

            string ext = info.Extension;
            byte[]? content = null;
            string sha256;

            await using (var fs = FileHasher.OpenForScan(path))
            {
                if (fs.Length <= req.MaxContentAnalysisBytes)
                {
                    content = new byte[fs.Length];
                    await fs.ReadExactlyAsync(content, ct).ConfigureAwait(false);
                    sha256 = FileHasher.Sha256Hex(content);
                }
                else
                {
                    sha256 = FileHasher.Sha256Hex(fs); // still hash-checked, just not content-analyzed
                }
            }

            // Files with no extension are only interesting if they are executables.
            if (ext.Length == 0 && req.Mode != ScanMode.Deep && content is not null && !Detection.PeFile.LooksLikePe(content))
                return new(true, info.Length, detections);

            var ctx = new FileContext
            {
                DisplayPath = path,
                FileName = info.Name,
                Extension = ext,
                Length = info.Length,
                Sha256 = sha256,
                Content = content,
                InUserDropLocation = ScanTargets.IsUserDropLocation(path),
            };

            var result = Evaluate(ctx, containerPath: null);

            if (result is not null && req.ConfirmWithDefender && _secondOpinion?.IsAvailable == true
                && result.Verdict >= Verdict.Suspicious
                && !result.Findings.Any(f => f.Source == DetectionSource.MicrosoftDefender))
            {
                await AddSecondOpinionAsync(result, path, ct).ConfigureAwait(false);
            }
            else if (result is null && req.Mode == ScanMode.Deep && req.DefenderForAllExecutables
                     && _secondOpinion?.IsAvailable == true && content is not null && Detection.PeFile.LooksLikePe(content))
            {
                var probe = NewResult(ctx, null);
                if (await AddSecondOpinionAsync(probe, path, ct).ConfigureAwait(false)) result = probe;
            }

            if (result is not null) detections.Add(result);

            if (req.InspectArchives)
            {
                if (ArchiveInspector.IsUnsupportedArchive(ext))
                {
                    skip(new SkippedItem(path, SkipReason.UnsupportedArchiveFormat,
                        $"Isi arsip {ext} tidak diperiksa oleh engine bawaan" + (_secondOpinion?.IsAvailable == true ? "" : "; Defender tidak tersedia")));
                }
                else if (content is not null && ArchiveInspector.IsZipLike(ext, content))
                {
                    using var ms = new MemoryStream(content, writable: false);
                    foreach (var entry in _archives.Enumerate(ms, path, skip, ct))
                    {
                        var ectx = new FileContext
                        {
                            DisplayPath = entry.VirtualPath,
                            FileName = Path.GetFileName(entry.EntryName),
                            Extension = Path.GetExtension(entry.EntryName),
                            Length = entry.Length,
                            Sha256 = FileHasher.Sha256Hex(entry.Content),
                            Content = entry.Content,
                            IsArchiveEntry = true,
                            InUserDropLocation = ctx.InUserDropLocation,
                        };
                        if (Evaluate(ectx, containerPath: path) is { } er) detections.Add(er);
                    }
                }
            }

            return new(true, info.Length, detections);
        }
        catch (OperationCanceledException) { throw; }
        catch (UnauthorizedAccessException) { skip(new SkippedItem(path, SkipReason.AccessDenied)); }
        catch (PathTooLongException) { skip(new SkippedItem(path, SkipReason.PathTooLong)); }
        catch (IOException ex) { skip(new SkippedItem(path, ClassifyIo(ex), ex.Message)); }
        catch (Exception ex)
        {
            _log.Warn("Unexpected error scanning file", new { path, ex.Message });
            skip(new SkippedItem(path, SkipReason.IoError, ex.Message));
        }
        return new(false, 0, detections);
    }

    private async Task<bool> AddSecondOpinionAsync(FileScanResult result, string path, CancellationToken ct)
    {
        var finding = await _secondOpinion!.ScanFileAsync(path, ct).ConfigureAwait(false);
        if (finding is not null)
        {
            result.Findings.Add(finding);
            RiskEvaluator.Apply(result);
            result.SecondOpinion = $"{_secondOpinion.Name}: {finding.ThreatName}";
            return true;
        }
        result.SecondOpinion = $"{_secondOpinion.Name}: tidak mendeteksi ancaman";
        return false;
    }

    /// <summary>Runs all detectors. Returns null when nothing at all was found.</summary>
    private FileScanResult? Evaluate(FileContext ctx, string? containerPath)
    {
        var findings = new List<Finding>();
        foreach (var d in _detectors)
        {
            try { findings.AddRange(d.Inspect(ctx)); }
            catch (Exception ex) { _log.Warn($"Detector {d.Name} failed", new { ctx.DisplayPath, ex.Message }); }
        }
        if (findings.Count == 0) return null;

        var r = NewResult(ctx, containerPath);
        r.Findings.AddRange(findings);
        var lang = Scripts.ScriptLanguages.FromExtension(ctx.Extension);
        if (lang != Scripts.ScriptLanguage.None) r.DetectedLanguage = Scripts.ScriptLanguages.DisplayName(lang);
        RiskEvaluator.Apply(r);
        return r;
    }

    private static FileScanResult NewResult(FileContext ctx, string? containerPath) => new()
    {
        Path = ctx.DisplayPath,
        ContainerPath = containerPath,
        SizeBytes = ctx.Length,
        Sha256 = ctx.Sha256,
    };

    private static SkipReason ClassifyIo(IOException ex) => (ex.HResult & 0xFFFF) switch
    {
        32 or 33 => SkipReason.FileLocked,              // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
        225 or 226 => SkipReason.BlockedBySecurityProduct, // ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED
        1392 => SkipReason.CorruptedFile,              // ERROR_FILE_CORRUPT
        _ => SkipReason.IoError,
    };

    /// <summary>Iterative directory walk that survives access-denied folders and never follows reparse points.</summary>
    private IEnumerable<string> Walk(ScanRoot root, ScanRequest req, Action<SkippedItem> skip, CancellationToken ct)
    {
        if (File.Exists(root.Path))
        {
            yield return root.Path;
            yield break;
        }
        if (!Directory.Exists(root.Path)) yield break;

        bool everyFile = req.Mode == ScanMode.Deep || req.Mode == ScanMode.Custom;
        var stack = new Stack<(string dir, int depth)>();
        stack.Push((root.Path, 0));
        var opts = new EnumerationOptions
        {
            IgnoreInaccessible = false,
            AttributesToSkip = 0,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false,
        };

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (dir, depth) = stack.Pop();
            List<string> files, dirs;
            try
            {
                files = Directory.EnumerateFiles(dir, "*", opts).ToList();
                dirs = depth < root.MaxDepth ? Directory.EnumerateDirectories(dir, "*", opts).ToList() : [];
            }
            catch (UnauthorizedAccessException) { skip(new SkippedItem(dir, SkipReason.AccessDenied, "Folder")); continue; }
            catch (DirectoryNotFoundException) { continue; }
            catch (IOException ex) { skip(new SkippedItem(dir, SkipReason.IoError, ex.Message)); continue; }

            foreach (var f in files)
            {
                if (everyFile || ScanTargets.InterestingExtensions.Contains(Path.GetExtension(f)))
                    yield return f;
            }

            foreach (var d in dirs)
            {
                FileAttributes attrs;
                try { attrs = File.GetAttributes(d); }
                catch (Exception) { skip(new SkippedItem(d, SkipReason.AccessDenied, "Folder")); continue; }

                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    // Junctions/symlinks are not followed (avoids loops and double counting).
                    continue;
                }
                if (ScanTargets.IsExcludedDirectory(d))
                {
                    skip(new SkippedItem(d, SkipReason.ExcludedByPolicy, "Dikecualikan: folder sistem terlindungi atau karantina Adit Cleaner"));
                    continue;
                }
                stack.Push((d, depth + 1));
            }
        }
    }
}
