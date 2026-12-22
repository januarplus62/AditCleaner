using System.Collections.Concurrent;
using System.Threading.Channels;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Models;
using AditCleaner.Core.Scanning;

namespace AditCleaner.Core.Protection;

public enum FileChangeKind { Created, Changed, Renamed, Deleted }

public sealed record FileChangeEvent(DateTimeOffset At, FileChangeKind Kind, string Path, string? OldPath = null);

public enum RealtimeEventKind { Started, Stopped, FileScanned, FileFlagged, MassChange, Error }

public sealed record RealtimeEvent(DateTimeOffset At, RealtimeEventKind Kind, RiskLevel Risk, string Title, string Detail, string? Path = null);

/// <summary>
/// Detects ransomware-like behaviour from file events alone: many files modified/renamed in a short time,
/// many files renamed to the same unusual extension, or ransom notes appearing in several folders.
/// It only raises alerts — a user-mode watcher cannot block writes, and Microsoft Defender's
/// Controlled Folder Access is the right tool for actually preventing them.
/// </summary>
public sealed class MassChangeDetector(int changeThreshold = 150, int extensionThreshold = 20, TimeSpan? window = null, TimeSpan? cooldown = null)
{
    private readonly TimeSpan _window = window ?? TimeSpan.FromSeconds(60);
    private readonly TimeSpan _cooldown = cooldown ?? TimeSpan.FromMinutes(10);
    private readonly Queue<FileChangeEvent> _events = new();
    private DateTimeOffset _lastAlert = DateTimeOffset.MinValue;
    private readonly object _gate = new();

    private static readonly HashSet<string> CommonExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".mp3", ".mp4", ".mkv", ".mov", ".avi", ".wav",
        ".zip", ".rar", ".7z", ".csv", ".json", ".xml", ".html", ".htm", ".css", ".js", ".ts", ".cs", ".py", ".java", ".cpp", ".h", ".md", ".log", ".ini", ".lnk", ".exe", ".dll",
        ".tmp", ".bak", ".old", ".crdownload", ".part", ".partial", ".download", ".psd", ".ai", ".svg", ".odt", ".ods", ".rtf", ".db", ".sqlite", ".iso", ".msi",
    };

    private static readonly string[] NoteWords = ["decrypt", "restore", "recover", "ransom", "how_to", "how-to", "readme_for", "your_files", "files_encrypted", "help_decrypt", "!!!"];

    public static bool LooksLikeRansomNote(string path)
    {
        string name = System.IO.Path.GetFileName(path).ToLowerInvariant();
        string ext = System.IO.Path.GetExtension(name);
        return ext is ".txt" or ".html" or ".hta" or ".htm" or ".url" && NoteWords.Any(name.Contains);
    }

    /// <summary>Folder part of a path; works for Windows paths on any OS (used by tests too).</summary>
    private static string DirOf(string path)
    {
        int i = path.LastIndexOfAny(['\\', '/']);
        return i < 0 ? "" : path[..i];
    }

    public MassChangeAlert? Record(FileChangeEvent e)
    {
        lock (_gate)
        {
            _events.Enqueue(e);
            while (_events.Count > 0 && e.At - _events.Peek().At > _window) _events.Dequeue();
            if (e.At - _lastAlert < _cooldown) return null;

            var evs = _events.ToList();
            var modifying = evs.Where(x => x.Kind is FileChangeKind.Changed or FileChangeKind.Renamed or FileChangeKind.Deleted).ToList();

            // 1. Many renames to one unusual extension (e.g. *.locked).
            var renamedExt = evs.Where(x => x.Kind == FileChangeKind.Renamed && x.OldPath is not null)
                .Select(x => (x, Ext: System.IO.Path.GetExtension(x.Path)))
                .Where(t => t.Ext.Length > 1 && !CommonExtensions.Contains(t.Ext) && !string.Equals(t.Ext, System.IO.Path.GetExtension(t.x.OldPath!), StringComparison.OrdinalIgnoreCase))
                .GroupBy(t => t.Ext, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).FirstOrDefault();
            if (renamedExt is not null && renamedExt.Count() >= extensionThreshold)
                return Alert(e.At, RiskLevel.Critical, $"{renamedExt.Count()} file diganti namanya menjadi *{renamedExt.Key} dalam {_window.TotalSeconds:N0} detik",
                    "Pola ini sangat mirip ransomware yang mengenkripsi file lalu menambahkan ekstensi baru.", renamedExt.Select(t => t.x.Path));

            // 2. Ransom notes in several folders.
            var notes = evs.Where(x => x.Kind is FileChangeKind.Created or FileChangeKind.Renamed && LooksLikeRansomNote(x.Path)).ToList();
            int noteDirs = notes.Select(x => DirOf(x.Path)).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (noteDirs >= 3)
                return Alert(e.At, RiskLevel.High, $"File mirip catatan tebusan muncul di {noteDirs} folder",
                    "Ransomware biasanya meninggalkan catatan berisi cara membayar tebusan di setiap folder yang dienkripsi.", notes.Select(x => x.Path));

            // 3. Volume of modifications.
            if (modifying.Count >= changeThreshold)
            {
                int dirs = modifying.Select(x => DirOf(x.Path)).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                return Alert(e.At, dirs >= 5 ? RiskLevel.High : RiskLevel.Medium, $"{modifying.Count} file diubah/diganti nama/dihapus dalam {_window.TotalSeconds:N0} detik di {dirs} folder",
                    "Perubahan file massal bisa wajar (sinkronisasi cloud, ekstrak arsip, build program, merapikan foto), tetapi juga merupakan ciri ransomware.", modifying.Select(x => x.Path));
            }
            return null;
        }
    }

    private MassChangeAlert Alert(DateTimeOffset at, RiskLevel risk, string title, string why, IEnumerable<string> files)
    {
        _lastAlert = at;
        var sample = files.Distinct(StringComparer.OrdinalIgnoreCase).Take(8).ToList();
        return new MassChangeAlert(at, risk, title, why, sample);
    }
}

public sealed record MassChangeAlert(DateTimeOffset At, RiskLevel Risk, string Title, string Explanation, IReadOnlyList<string> SampleFiles);

/// <summary>
/// Watches folders where new malware usually lands (Downloads, Desktop, Startup) and scans each new or renamed file with
/// the same pipeline as a manual scan (hash, YARA, signatures, heuristics; optional Defender). Personal folders are watched
/// for mass changes. Files are never executed, deleted or quarantined automatically: findings are reported.
/// </summary>
public sealed class RealtimeGuard : IDisposable
{
    private readonly ScanEngine _engine;
    private readonly Func<ScanRequest> _request;
    private readonly IAppLogger _log;
    private readonly MassChangeDetector _mass;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Channel<string> _queue = Channel.CreateBounded<string>(new BoundedChannelOptions(2000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recent = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _inFlight = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _excluded;
    private CancellationTokenSource? _cts;
    private Task? _worker;

    public event Action<RealtimeEvent>? Event;
    public bool IsRunning => _cts is { IsCancellationRequested: false };
    public IReadOnlyList<string> ScanFolders { get; private set; } = [];
    public IReadOnlyList<string> BehaviourFolders { get; private set; } = [];
    public int FilesScanned => _filesScanned;
    private int _filesScanned;
    /// <summary>How long a file must stay unchanged before it is scanned (download still being written).</summary>
    public TimeSpan SettleTime { get; init; } = TimeSpan.FromSeconds(2);

    private static readonly HashSet<string> PartialDownload = new(StringComparer.OrdinalIgnoreCase) { ".crdownload", ".part", ".partial", ".download", ".tmp", ".opdownload", ".!ut" };

    public RealtimeGuard(ScanEngine engine, Func<ScanRequest> request, IAppLogger? log = null, MassChangeDetector? mass = null, IEnumerable<string>? excludedRoots = null)
    {
        _engine = engine;
        _request = request;
        _log = log ?? NullLogger.Instance;
        _mass = mass ?? new MassChangeDetector();
        _excluded = new HashSet<string>((excludedRoots ?? []).Select(Norm), StringComparer.OrdinalIgnoreCase);
    }

    private static string Norm(string p) => System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(p));

    private bool IsExcluded(string path)
    {
        var full = System.IO.Path.GetFullPath(path);
        return _excluded.Any(x => full.StartsWith(x + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) || full.Equals(x, StringComparison.OrdinalIgnoreCase));
    }

    public void Start(IEnumerable<string> scanFolders, IEnumerable<string> behaviourFolders)
    {
        if (IsRunning) return;
        _cts = new CancellationTokenSource();
        ScanFolders = scanFolders.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        BehaviourFolders = behaviourFolders.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        foreach (var f in ScanFolders) AddWatcher(f, scan: true, subdirs: false);
        foreach (var f in BehaviourFolders) AddWatcher(f, scan: false, subdirs: true);
        _worker = Task.Run(() => WorkerAsync(_cts.Token));
        Raise(RealtimeEventKind.Started, RiskLevel.None, "Perlindungan real-time aktif",
            $"Memindai file baru di {ScanFolders.Count} folder dan memantau perubahan massal di {BehaviourFolders.Count} folder.");
    }

    private void AddWatcher(string folder, bool scan, bool subdirs)
    {
        try
        {
            var w = new FileSystemWatcher(folder)
            {
                IncludeSubdirectories = subdirs,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 64 * 1024,
            };
            w.Created += (_, e) => OnChange(FileChangeKind.Created, e.FullPath, null, scan);
            w.Changed += (_, e) => OnChange(FileChangeKind.Changed, e.FullPath, null, scan);
            w.Renamed += (_, e) => OnChange(FileChangeKind.Renamed, e.FullPath, e.OldFullPath, scan);
            w.Deleted += (_, e) => OnChange(FileChangeKind.Deleted, e.FullPath, null, scan);
            w.Error += (_, e) => _log.Warn("Watcher error", new { folder, e.GetException().Message });
            w.EnableRaisingEvents = true;
            _watchers.Add(w);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            _log.Warn("Cannot watch folder", new { folder, ex.Message });
        }
    }

    private void OnChange(FileChangeKind kind, string path, string? oldPath, bool scan)
    {
        if (IsExcluded(path)) return;
        var now = DateTimeOffset.Now;
        if (!scan)
        {
            var alert = _mass.Record(new FileChangeEvent(now, kind, path, oldPath));
            if (alert is not null)
                Raise(RealtimeEventKind.MassChange, alert.Risk, alert.Title,
                    alert.Explanation + " Contoh file: " + string.Join(", ", alert.SampleFiles.Select(System.IO.Path.GetFileName)) +
                    ". Jika Anda tidak sedang melakukan perubahan besar, putuskan internet, jangan matikan paksa komputer, dan jalankan Full Scan serta pemindaian Microsoft Defender.");
            return;
        }
        if (kind is FileChangeKind.Deleted) return;
        if (PartialDownload.Contains(System.IO.Path.GetExtension(path))) return; // scanned after the browser renames it
        _queue.Writer.TryWrite(path);
    }

    public void Enqueue(string path) => _queue.Writer.TryWrite(path);

    private async Task WorkerAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var path in _queue.Reader.ReadAllAsync(ct))
            {
                // A download fires many Created/Changed events: one scan per file, after it settles.
                if (!_inFlight.TryAdd(path, 0)) continue;
                if (_recent.TryGetValue(path, out var last) && DateTimeOffset.Now - last < TimeSpan.FromSeconds(10)) { _inFlight.TryRemove(path, out _); continue; }
                _ = Task.Run(async () =>
                {
                    try { await ScanWhenSettledAsync(path, ct); }
                    finally { _recent[path] = DateTimeOffset.Now; _inFlight.TryRemove(path, out _); }
                }, ct);
            }
        }
        catch (OperationCanceledException) { }
    }

    private readonly SemaphoreSlim _scanSlots = new(2);

    private async Task ScanWhenSettledAsync(string path, CancellationToken ct)
    {
        try
        {
            long lastSize = -1;
            for (int i = 0; i < 60; i++) // up to ~2 minutes for large downloads
            {
                await Task.Delay(SettleTime, ct);
                var fi = new FileInfo(path);
                if (!fi.Exists || (fi.Attributes & FileAttributes.Directory) != 0) return;
                if (fi.Length == lastSize && CanOpen(path)) break;
                lastSize = fi.Length;
            }
            await _scanSlots.WaitAsync(ct);
            try
            {
                var (detections, _) = await _engine.ScanSingleFileAsync(path, _request(), ct);
                Interlocked.Increment(ref _filesScanned);
                _recent[path] = DateTimeOffset.Now;
                var top = detections.Where(d => d.Verdict >= Verdict.Suspicious).OrderByDescending(d => d.Risk).FirstOrDefault();
                if (top is null)
                {
                    Raise(RealtimeEventKind.FileScanned, RiskLevel.None, "File baru diperiksa: aman", System.IO.Path.GetFileName(path), path);
                    return;
                }
                string verdict = top.Verdict == Verdict.Malicious ? "berbahaya" : "mencurigakan";
                Raise(RealtimeEventKind.FileFlagged, top.Risk, $"File baru {verdict}: {top.FileName}",
                    string.Join("; ", top.Findings.OrderByDescending(f => f.Risk).Take(3).Select(f => f.Title)) +
                    ". File tidak dijalankan atau dihapus otomatis. Buka Adit Cleaner → Perlindungan Real-time untuk mengarantina.", path);
            }
            finally { _scanSlots.Release(); }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _log.Warn("Realtime scan failed", new { path, ex.Message });
        }
    }

    private static bool CanOpen(string path)
    {
        try { using var _ = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); return true; }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    private void Raise(RealtimeEventKind kind, RiskLevel risk, string title, string detail, string? path = null)
    {
        try { Event?.Invoke(new RealtimeEvent(DateTimeOffset.Now, kind, risk, title, detail, path)); }
        catch (Exception ex) { _log.Warn("Realtime event handler failed", new { ex.Message }); }
    }

    public void Stop()
    {
        if (_cts is null) return;
        foreach (var w in _watchers) { w.EnableRaisingEvents = false; w.Dispose(); }
        _watchers.Clear();
        _cts.Cancel();
        _cts = null;
        Raise(RealtimeEventKind.Stopped, RiskLevel.None, "Perlindungan real-time berhenti", "");
    }

    public void Dispose() => Stop();
}
