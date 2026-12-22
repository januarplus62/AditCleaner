using AditCleaner.Core.Abstractions;

namespace AditCleaner.Core.Cleaning;

/// <summary>A folder (or file pattern) that a junk category may clean.</summary>
public sealed record JunkRoot(string Path, string Pattern = "*", bool Recursive = true, TimeSpan? MinAge = null, bool ProtectDocuments = false);

public sealed record JunkCategory
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Description { get; init; }
    public IReadOnlyList<JunkRoot> Roots { get; init; } = [];
    public bool RequiresAdmin { get; init; }
    public bool DefaultSelected { get; init; } = true;
    public string? Warning { get; init; }
    /// <summary>Handled through the Shell API rather than by deleting files.</summary>
    public bool IsRecycleBin { get; init; }
}

public sealed record JunkItem(string Path, long Size, DateTime LastWriteUtc, string CategoryId);

public sealed class JunkCategoryResult
{
    public required JunkCategory Category { get; init; }
    public List<JunkItem> Items { get; } = new();
    public long TotalBytes { get; set; }
    public int ItemCount { get; set; }
    public int Inaccessible { get; set; }
    public int ProtectedSkipped { get; set; }
}

public sealed record CleanResult(int Deleted, long BytesFreed, int Failed, int ChangedSinceScan, IReadOnlyList<string> Errors);

/// <summary>Paths of the standard junk locations. A separate record so tests can point at a fake tree.</summary>
public sealed record JunkEnvironment(string LocalAppData, string UserTemp, string WindowsDir, string ProgramData)
{
    public static JunkEnvironment Current() => new(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        Path.GetTempPath(),
        Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
}

public static class JunkCatalog
{
    public static readonly TimeSpan TempMinAge = TimeSpan.FromHours(24);

    public static IReadOnlyList<JunkCategory> Default(JunkEnvironment e)
    {
        string la = e.LocalAppData, win = e.WindowsDir, pd = e.ProgramData;
        static string P(params string[] parts) => System.IO.Path.Combine(parts);

        var chromium = new[]
        {
            (P(la, "Google", "Chrome", "User Data"), "Chrome"),
            (P(la, "Microsoft", "Edge", "User Data"), "Edge"),
            (P(la, "BraveSoftware", "Brave-Browser", "User Data"), "Brave"),
            (P(la, "Vivaldi", "User Data"), "Vivaldi"),
        };
        var browserRoots = new List<JunkRoot>();
        foreach (var (userData, _) in chromium)
        {
            if (!Directory.Exists(userData)) continue;
            foreach (var profile in SafeDirs(userData).Where(d => Path.GetFileName(d) is "Default" || Path.GetFileName(d).StartsWith("Profile ", StringComparison.Ordinal)))
            {
                browserRoots.Add(new JunkRoot(P(profile, "Cache", "Cache_Data")));
                browserRoots.Add(new JunkRoot(P(profile, "Code Cache")));
                browserRoots.Add(new JunkRoot(P(profile, "GPUCache")));
                browserRoots.Add(new JunkRoot(P(profile, "Service Worker", "CacheStorage")));
            }
            browserRoots.Add(new JunkRoot(P(userData, "ShaderCache")));
            browserRoots.Add(new JunkRoot(P(userData, "GrShaderCache")));
        }
        var ff = P(la, "Mozilla", "Firefox", "Profiles");
        if (Directory.Exists(ff))
            foreach (var profile in SafeDirs(ff))
            {
                browserRoots.Add(new JunkRoot(P(profile, "cache2")));
                browserRoots.Add(new JunkRoot(P(profile, "startupCache")));
            }

        return
        [
            new()
            {
                Id = "user-temp", Name = "File sementara pengguna",
                Description = "Isi folder %TEMP% yang lebih tua dari 24 jam. Dokumen, foto dan video tidak disentuh.",
                Roots = [new JunkRoot(e.UserTemp, MinAge: TempMinAge, ProtectDocuments: true)],
            },
            new()
            {
                Id = "win-temp", Name = "File sementara Windows",
                Description = @"Isi C:\Windows\Temp yang lebih tua dari 24 jam.",
                Roots = [new JunkRoot(P(win, "Temp"), MinAge: TempMinAge, ProtectDocuments: true)],
                RequiresAdmin = true,
            },
            new()
            {
                Id = "recycle-bin", Name = "Recycle Bin",
                Description = "File yang sudah Anda hapus ke Recycle Bin di semua drive.",
                IsRecycleBin = true, DefaultSelected = false,
                Warning = "File di Recycle Bin tidak dapat dipulihkan lagi setelah dikosongkan.",
            },
            new()
            {
                Id = "browser-cache", Name = "Cache browser",
                Description = "Cache halaman, gambar, shader dan kode dari Chrome, Edge, Brave, Vivaldi dan Firefox. Riwayat, password, cookie, bookmark dan login TIDAK dihapus.",
                Roots = browserRoots,
                Warning = "Tutup browser agar cache yang sedang dipakai ikut terhapus. Situs mungkin sedikit lebih lambat dibuka pertama kali.",
            },
            new()
            {
                Id = "crash-dumps", Name = "Crash dump & laporan error",
                Description = "File dump saat program crash dan arsip Windows Error Reporting.",
                Roots =
                [
                    new JunkRoot(P(la, "CrashDumps")),
                    new JunkRoot(P(la, "Microsoft", "Windows", "WER", "ReportArchive")),
                    new JunkRoot(P(la, "Microsoft", "Windows", "WER", "ReportQueue")),
                    new JunkRoot(P(pd, "Microsoft", "Windows", "WER", "ReportArchive")),
                    new JunkRoot(P(pd, "Microsoft", "Windows", "WER", "ReportQueue")),
                    new JunkRoot(P(win, "Minidump")),
                    new JunkRoot(win, "MEMORY.DMP", Recursive: false),
                ],
            },
            new()
            {
                Id = "thumbnails", Name = "Cache thumbnail & ikon",
                Description = "Cache gambar mini Explorer. Windows membuatnya ulang otomatis.",
                Roots =
                [
                    new JunkRoot(P(la, "Microsoft", "Windows", "Explorer"), "thumbcache_*.db", Recursive: false),
                    new JunkRoot(P(la, "Microsoft", "Windows", "Explorer"), "iconcache_*.db", Recursive: false),
                ],
                Warning = "File yang sedang dipakai Explorer akan dilewati.",
            },
            new()
            {
                Id = "wu-download", Name = "Unduhan Windows Update",
                Description = @"File installer update yang sudah diunduh (C:\Windows\SoftwareDistribution\Download), lebih tua dari 10 hari.",
                Roots = [new JunkRoot(P(win, "SoftwareDistribution", "Download"), MinAge: TimeSpan.FromDays(10))],
                RequiresAdmin = true, DefaultSelected = false,
                Warning = "Jangan bersihkan saat Windows sedang memasang update.",
            },
            new()
            {
                Id = "old-logs", Name = "Log Windows lama",
                Description = @"File .log dan .etl di C:\Windows\Logs yang lebih tua dari 30 hari.",
                Roots =
                [
                    new JunkRoot(P(win, "Logs"), "*.log", MinAge: TimeSpan.FromDays(30)),
                    new JunkRoot(P(win, "Logs"), "*.etl", MinAge: TimeSpan.FromDays(30)),
                ],
                RequiresAdmin = true, DefaultSelected = false,
            },
        ];
    }

    private static IEnumerable<string> SafeDirs(string dir)
    {
        try { return Directory.GetDirectories(dir); }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { return []; }
    }
}

/// <summary>
/// Finds and deletes junk. Safety rules:
/// - only files under a category's own roots, matched again at delete time (paths are re-normalized);
/// - never follows junctions/symlinks; never deletes the root folders themselves;
/// - never touches Documents/Desktop/Pictures/Videos/Music/OneDrive, and in temp folders skips documents,
///   pictures, videos and password databases;
/// - age limits avoid files that programs are still using; files changed after the scan are skipped;
/// - locked files are skipped, never forced.
/// </summary>
public sealed class JunkCleaner(IAppLogger? log = null)
{
    private readonly IAppLogger _log = log ?? NullLogger.Instance;

    public static readonly HashSet<string> ProtectedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".pdf",
        ".jpg", ".jpeg", ".png", ".gif", ".heic", ".raw", ".cr2", ".nef", ".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav",
        ".kdbx", ".kdb", ".pst", ".ost", ".psd", ".ai", ".dwg", ".sql", ".bak",
    };

    private static readonly string[] NeverTouch = [@"\Documents\", @"\Desktop\", @"\Pictures\", @"\Videos\", @"\Music\", @"\OneDrive", @"\Favorites\"];

    public JunkCategoryResult Scan(JunkCategory category, CancellationToken ct = default)
    {
        var result = new JunkCategoryResult { Category = category };
        var now = DateTime.UtcNow;
        foreach (var root in category.Roots)
        {
            if (!Directory.Exists(root.Path)) continue;
            var stack = new Stack<string>([root.Path]);
            while (stack.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                string dir = stack.Pop();
                string[] files, dirs;
                try
                {
                    files = Directory.GetFiles(dir, root.Pattern);
                    dirs = root.Recursive ? Directory.GetDirectories(dir) : [];
                }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException) { result.Inaccessible++; continue; }

                foreach (var d in dirs)
                {
                    try
                    {
                        if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0) stack.Push(d);
                    }
                    catch (Exception e) when (e is UnauthorizedAccessException or IOException) { result.Inaccessible++; }
                }

                foreach (var f in files)
                {
                    try
                    {
                        var fi = new FileInfo(f);
                        if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (root.MinAge is { } age && now - fi.LastWriteTimeUtc < age) continue;
                        if (!IsDeletable(fi.FullName, root))
                        {
                            result.ProtectedSkipped++;
                            continue;
                        }
                        result.Items.Add(new JunkItem(fi.FullName, fi.Length, fi.LastWriteTimeUtc, category.Id));
                        result.TotalBytes += fi.Length;
                    }
                    catch (Exception e) when (e is UnauthorizedAccessException or IOException) { result.Inaccessible++; }
                }
            }
        }
        result.ItemCount = result.Items.Count;
        return result;
    }

    public static bool IsDeletable(string fullPath, JunkRoot root)
    {
        if (!IsUnderRoot(fullPath, root.Path)) return false;
        // Only the part below the junk root is checked, so a junk root may itself live under AppData etc.
        string rootFull = Path.GetFullPath(root.Path).TrimEnd('\\', '/');
        string relative = "\\" + Path.GetFullPath(fullPath)[rootFull.Length..].TrimStart('\\', '/').Replace('/', '\\') + "\\";
        if (NeverTouch.Any(n => relative.Contains(n.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))) return false;
        if (root.ProtectDocuments && ProtectedExtensions.Contains(Path.GetExtension(fullPath))) return false;
        return true;
    }

    public static bool IsUnderRoot(string path, string root)
    {
        string full = Path.GetFullPath(path);
        string r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return full.StartsWith(r, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    /// <summary>Deletes the given items. Call only after the user confirmed. Every item is re-checked first.</summary>
    public CleanResult Clean(IEnumerable<JunkItem> items, IReadOnlyList<JunkCategory> categories, CancellationToken ct = default)
    {
        var byId = categories.ToDictionary(c => c.Id);
        int deleted = 0, failed = 0, changed = 0;
        long freed = 0;
        var errors = new List<string>();
        var touchedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();
            if (!byId.TryGetValue(item.CategoryId, out var cat)) { failed++; continue; }
            var root = cat.Roots.FirstOrDefault(r => IsUnderRoot(item.Path, r.Path) && IsDeletable(item.Path, r));
            if (root is null) { failed++; errors.Add($"Ditolak (di luar folder kategori): {item.Path}"); continue; }
            try
            {
                var fi = new FileInfo(item.Path);
                if (!fi.Exists) continue;
                if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) { failed++; continue; }
                if (fi.LastWriteTimeUtc != item.LastWriteUtc || fi.Length != item.Size) { changed++; continue; }
                if (fi.IsReadOnly) fi.IsReadOnly = false;
                fi.Delete();
                deleted++;
                freed += item.Size;
                touchedRoots.Add(root.Path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                failed++;
                if (errors.Count < 50) errors.Add($"{item.Path}: {e.Message}");
            }
        }

        foreach (var r in touchedRoots) RemoveEmptySubdirectories(r);
        _log.Info("Junk cleaned", new { deleted, freed, failed, changed });
        return new CleanResult(deleted, freed, failed, changed, errors);
    }

    /// <summary>Removes empty folders below root (never root itself, never through reparse points).</summary>
    public static void RemoveEmptySubdirectories(string root)
    {
        if (!Directory.Exists(root)) return;
        string[] dirs;
        try { dirs = Directory.GetDirectories(root); }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { return; }
        foreach (var d in dirs)
        {
            try
            {
                if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                RemoveEmptySubdirectories(d);
                if (!Directory.EnumerateFileSystemEntries(d).Any()) Directory.Delete(d);
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException) { }
        }
    }
}
