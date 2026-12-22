using AditCleaner.Core.Models;
using AditCleaner.Core.Platform;

namespace AditCleaner.Core.Scanning;

/// <summary>A directory or file to scan, with an optional recursion limit.</summary>
public sealed record ScanRoot(string Path, int MaxDepth = int.MaxValue, string? Label = null);

/// <summary>Decides what each scan mode covers.</summary>
public static class ScanTargets
{
    public static IReadOnlyList<ScanRoot> For(ScanRequest request) => request.Mode switch
    {
        ScanMode.Quick => QuickRoots(),
        ScanMode.Full or ScanMode.Deep => DriveRoots(),
        ScanMode.Custom => request.CustomTargets.Select(t => new ScanRoot(t, int.MaxValue, "Pilihan pengguna")).ToList(),
        _ => [],
    };

    /// <summary>Locations where malware most often lands or persists.</summary>
    public static IReadOnlyList<ScanRoot> QuickRoots()
    {
        var roots = new List<ScanRoot>();
        void Add(string? path, int depth, string label)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            path = Environment.ExpandEnvironmentVariables(path);
            if ((Directory.Exists(path) || File.Exists(path)) &&
                !roots.Any(r => string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase)))
                roots.Add(new ScanRoot(path, depth, label));
        }

        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Add(WindowsPlatform.DownloadsFolder(), int.MaxValue, "Downloads");
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), 3, "Desktop");
        Add(Path.GetTempPath(), 4, "Temp pengguna");
        Add(Environment.GetFolderPath(Environment.SpecialFolder.Startup), 2, "Startup pengguna");
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), 2, "Startup semua pengguna");
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), 2, "AppData\\Roaming");
        Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), 2, "AppData\\Local");
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp"), 4, "Temp pengguna");
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), 2, "ProgramData");
        Add(Environment.GetEnvironmentVariable("PUBLIC"), 3, "Folder Public");
        Add(profile, 1, "Profil pengguna (tingkat atas)");
        if (OperatingSystem.IsWindows())
        {
            Add(@"%SystemRoot%\Temp", 3, "Temp Windows");
            foreach (var proc in WindowsPlatform.RunningProcessImages()) Add(proc, 0, "Proses berjalan");
            foreach (var run in WindowsPlatform.ReadRunKeys()) Add(run.ExecutablePath, 0, "Autorun registry");
        }
        return roots;
    }

    public static IReadOnlyList<ScanRoot> DriveRoots() =>
        DriveInfo.GetDrives()
            .Where(d => d.IsReady && d.DriveType is DriveType.Fixed or DriveType.Removable)
            .Select(d => new ScanRoot(d.RootDirectory.FullName, int.MaxValue, $"Drive {d.Name} ({d.DriveType})"))
            .ToList();

    /// <summary>Extensions inspected by Quick/Full/Custom scans. Deep scan inspects every file.</summary>
    public static readonly HashSet<string> InterestingExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".msi", ".msp",
        ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".mjs", ".wsf", ".hta",
        ".py", ".pyw", ".php", ".phtml", ".html", ".htm", ".reg", ".lnk", ".url",
        ".zip", ".jar", ".rar", ".7z", ".iso", ".img", ".cab",
        ".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm", ".rtf", ".dotm", ".xltm",
        "", // files without extension are sniffed for an MZ header
    };

    /// <summary>Folders that are never useful to scan and only waste time.</summary>
    public static bool IsExcludedDirectory(string path)
    {
        string name = Path.GetFileName(path.TrimEnd(Path.DirectorySeparatorChar));
        // Note: $Recycle.Bin is deliberately NOT excluded — malware is sometimes hidden there.
        return name.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase)
            || name.Equals("WinSxS", StringComparison.OrdinalIgnoreCase) // huge, Windows-protected component store
            || name.Equals("AditCleaner.Quarantine", StringComparison.OrdinalIgnoreCase)
            || name.Equals("AditCleaner.Updates", StringComparison.OrdinalIgnoreCase); // downloaded rule text matches its own rules
    }

    public static bool IsUserDropLocation(string path)
    {
        string p = path.Replace('/', '\\');
        return p.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\INetCache\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\Content.Outlook\", StringComparison.OrdinalIgnoreCase);
    }
}
