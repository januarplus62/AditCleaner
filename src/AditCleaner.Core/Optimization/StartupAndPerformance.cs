using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;

namespace AditCleaner.Core.Optimization;

public enum StartupSource { RunUser, RunMachine, RunMachine32, StartupFolderUser, StartupFolderCommon }

public sealed record StartupItem
{
    public required string Name { get; init; }
    public required string Command { get; init; }
    public required StartupSource Source { get; init; }
    public required string Location { get; init; }
    /// <summary>Name of the value under the matching StartupApproved key (value name for Run keys, file name for folders).</summary>
    public required string ApprovedValueName { get; init; }
    public bool Enabled { get; init; } = true;
    public string? ExecutablePath { get; init; }
    public string? Publisher { get; init; }
    public SignatureStatus Signature { get; init; }
    public RiskLevel Risk { get; init; }
    public string? RiskReason { get; init; }

    public bool RequiresAdmin => Source is StartupSource.RunMachine or StartupSource.RunMachine32 or StartupSource.StartupFolderCommon;
    public string SourceText => Source switch
    {
        StartupSource.RunUser => "Registry (pengguna)",
        StartupSource.RunMachine => "Registry (semua pengguna)",
        StartupSource.RunMachine32 => "Registry 32-bit (semua pengguna)",
        StartupSource.StartupFolderUser => "Folder Startup (pengguna)",
        _ => "Folder Startup (semua pengguna)",
    };
}

/// <summary>
/// Windows' own enable/disable switch for startup apps (what Task Manager → Startup apps uses):
/// a binary value under ...\Explorer\StartupApproved\{Run|Run32|StartupFolder}. Disabling this way is fully
/// reversible and never deletes the program's own autorun entry.
/// </summary>
public static class StartupApproved
{
    public const string BaseKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    public static string SubKey(StartupSource s) => s switch
    {
        StartupSource.RunUser or StartupSource.RunMachine => BaseKey + @"\Run",
        StartupSource.RunMachine32 => BaseKey + @"\Run32",
        _ => BaseKey + @"\StartupFolder",
    };

    /// <summary>HKCU for per-user sources, HKLM for machine-wide ones.</summary>
    public static bool UsesMachineHive(StartupSource s) => s is StartupSource.RunMachine or StartupSource.RunMachine32 or StartupSource.StartupFolderCommon;

    /// <summary>No value = enabled. First byte even (0x02, 0x06) = enabled; odd (0x03, 0x07) = disabled.</summary>
    public static bool IsEnabled(byte[]? data) => data is not { Length: > 0 } || (data[0] & 1) == 0;

    public static byte[] Build(bool enabled, DateTime utcNow)
    {
        var b = new byte[12];
        b[0] = enabled ? (byte)0x02 : (byte)0x03;
        if (!enabled) BitConverter.GetBytes(utcNow.ToFileTimeUtc()).CopyTo(b, 4);
        return b;
    }
}

public sealed record ProcessSample(int Pid, string Name, string? Path, double CpuPercent, long WorkingSet, long PrivateBytes, int Threads, int Handles);

public sealed record PerformanceInputs(
    IReadOnlyList<ProcessSample> Processes,
    int? MemoryLoadPercent,
    double? CpuPercent,
    double? SystemDriveFreePercent,
    long? SystemDriveFreeBytes,
    double UptimeDays,
    int StartupEnabled,
    int StartupRisky,
    long? JunkBytes);

/// <summary>Safe, explained optimization recommendations. It never changes anything by itself.</summary>
public static class PerformanceAnalyzer
{
    public static List<SecurityIndicator> Recommend(PerformanceInputs i)
    {
        var list = new List<SecurityIndicator>();
        void Add(string id, string title, string expl, RiskLevel r, string rec, params string[] evidence) => list.Add(new SecurityIndicator
        {
            Id = id, Module = "Performa", Title = title, Explanation = expl, Risk = r, Kind = IndicatorKind.Observation,
            Recommendation = rec, Evidence = evidence,
        });

        if (i.SystemDriveFreePercent is { } free)
        {
            if (free < 10)
                Add("PERF-DISK-LOW", $"Ruang drive sistem tinggal {free:0}%", "Windows butuh ruang kosong untuk update, file sementara dan memori virtual. Di bawah 10% sistem bisa melambat dan update gagal.",
                    free < 5 ? RiskLevel.High : RiskLevel.Medium, "Jalankan Junk Cleaner, kosongkan Recycle Bin, dan pindahkan file besar ke drive lain.",
                    $"Bebas: {Fmt(i.SystemDriveFreeBytes ?? 0)}");
            else if (free < 20)
                Add("PERF-DISK", $"Ruang drive sistem {free:0}%", "Ruang mulai menipis.", RiskLevel.Low, "Bersihkan file sampah secara berkala.");
        }

        if (i.JunkBytes is > 500L * 1024 * 1024)
            Add("PERF-JUNK", $"{Fmt(i.JunkBytes.Value)} file sampah dapat dibersihkan", "File sementara dan cache yang menumpuk memakan ruang disk.", RiskLevel.Low, "Buka Junk Cleaner.");

        if (i.MemoryLoadPercent is >= 85)
        {
            var top = i.Processes.OrderByDescending(p => p.PrivateBytes).Take(5)
                .Select(p => $"{p.Name} (PID {p.Pid}): {Fmt(p.PrivateBytes)}").ToArray();
            Add("PERF-RAM", $"Pemakaian RAM {i.MemoryLoadPercent}%", "Memori hampir penuh; Windows memakai disk sebagai memori tambahan sehingga terasa lambat.",
                i.MemoryLoadPercent >= 95 ? RiskLevel.Medium : RiskLevel.Low, "Tutup program yang tidak dipakai. Program dengan pemakaian memori terbesar:", top);
        }

        var cpuHogs = i.Processes.Where(p => p.CpuPercent >= 25 && p.Pid > 4 && !p.Name.Equals("Idle", StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(p => p.CpuPercent).Take(5).ToList();
        if (cpuHogs.Count > 0)
            Add("PERF-CPU", "Program dengan pemakaian CPU tinggi", "Program berikut memakai CPU secara signifikan saat diperiksa.",
                cpuHogs.Any(p => p.CpuPercent >= 70) ? RiskLevel.Medium : RiskLevel.Low,
                "Jika Anda tidak sedang memakainya, tutup programnya. Penambang kripto tersembunyi juga memakai CPU tinggi — pindai program yang tidak dikenal.",
                cpuHogs.Select(p => $"{p.Name} (PID {p.Pid}): {p.CpuPercent:0}% CPU • {p.Path ?? "-"}").ToArray());

        if (i.StartupEnabled > 12)
            Add("PERF-STARTUP", $"{i.StartupEnabled} program berjalan saat startup", "Banyak program startup memperlambat waktu booting dan memakai RAM.",
                i.StartupEnabled > 20 ? RiskLevel.Medium : RiskLevel.Low, "Nonaktifkan program yang tidak perlu berjalan otomatis di tab Startup.");
        if (i.StartupRisky > 0)
            Add("PERF-STARTUP-RISK", $"{i.StartupRisky} program startup perlu ditinjau", "Ada program startup yang ditandai mencurigakan (lokasi atau perintah tidak wajar).",
                RiskLevel.Medium, "Lihat kolom Risiko di tab Startup.");

        if (i.UptimeDays > 14)
            Add("PERF-UPTIME", $"Komputer belum di-restart selama {i.UptimeDays:0} hari", "Restart menyelesaikan pemasangan update dan membersihkan kebocoran memori program.",
                RiskLevel.Low, "Restart komputer saat sempat.");

        return list.OrderByDescending(x => x.Risk).ToList();
    }

    public static string Fmt(long b)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB"];
        double v = b;
        int k = 0;
        while (v >= 1024 && k < u.Length - 1) { v /= 1024; k++; }
        return $"{v:0.#} {u[k]}";
    }
}
