using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32;

namespace AditCleaner.Core.Platform;

/// <summary>Windows helpers implemented with BCL APIs and P/Invoke only (no NuGet dependencies).</summary>
public static partial class WindowsPlatform
{
    public static bool IsElevated()
    {
        if (!OperatingSystem.IsWindows()) return Environment.UserName == "root";
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static readonly Guid DownloadsFolderId = new("374DE290-123F-4565-9164-39C4925E467B");

    public static string? DownloadsFolder()
    {
        if (OperatingSystem.IsWindows() && SHGetKnownFolderPath(DownloadsFolderId, 0, IntPtr.Zero, out var p) == 0)
        {
            try { return Marshal.PtrToStringUni(p); }
            finally { Marshal.FreeCoTaskMem(p); }
        }
        var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        return Directory.Exists(fallback) ? fallback : null;
    }

    /// <summary>Executable paths of running processes that we are allowed to query.</summary>
    public static IEnumerable<string> RunningProcessImages()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            string? path = null;
            try { path = p.MainModule?.FileName; }
            catch { /* access denied for protected/system processes — expected */ }
            finally { p.Dispose(); }
            if (!string.IsNullOrEmpty(path) && seen.Add(path)) yield return path;
        }
    }

    public sealed record AutorunEntry(string Location, string Name, string Command, string? ExecutablePath);

    /// <summary>Run/RunOnce entries from HKCU and HKLM (both registry views).</summary>
    [SupportedOSPlatform("windows")]
    public static List<AutorunEntry> ReadRunKeys()
    {
        var list = new List<AutorunEntry>();
        string[] subkeys =
        [
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ];
        foreach (var (hive, hiveName) in new[] { (RegistryHive.CurrentUser, "HKCU"), (RegistryHive.LocalMachine, "HKLM") })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                foreach (var sk in subkeys)
                {
                    using var key = root.OpenSubKey(sk);
                    if (key is null) continue;
                    foreach (var name in key.GetValueNames())
                    {
                        var cmd = key.GetValue(name)?.ToString();
                        if (string.IsNullOrWhiteSpace(cmd)) continue;
                        list.Add(new AutorunEntry($@"{hiveName}\{sk}", name, cmd, ExtractExecutable(cmd)));
                    }
                }
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
        }
        return list.DistinctBy(e => (e.Location, e.Name, e.Command)).ToList();
    }

    /// <summary>Extracts the program path from a command line such as "\"C:\a b\x.exe\" /arg" or "C:\x.exe -y".</summary>
    public static string? ExtractExecutable(string command)
    {
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        if (command.StartsWith('"'))
        {
            int end = command.IndexOf('"', 1);
            return end > 1 ? command[1..end] : null;
        }
        int exe = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0) return command[..(exe + 4)];
        int space = command.IndexOf(' ');
        return space > 0 ? command[..space] : command;
    }

    // ---------------- Memory / CPU (dashboard) ----------------

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    public sealed record MemoryInfo(ulong TotalBytes, ulong AvailableBytes, int LoadPercent);

    public static MemoryInfo? GetMemory()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var s = new MemoryStatusEx { dwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        return GlobalMemoryStatusEx(ref s) ? new MemoryInfo(s.ullTotalPhys, s.ullAvailPhys, (int)s.dwMemoryLoad) : null;
    }

    /// <summary>System-wide CPU usage sampled from GetSystemTimes between two calls.</summary>
    public sealed class CpuSampler
    {
        private ulong _idle, _kernel, _user;
        private bool _primed;

        public double? Sample()
        {
            if (!OperatingSystem.IsWindows()) return null;
            if (!GetSystemTimes(out var idle, out var kernel, out var user)) return null;
            ulong i = idle.Value, k = kernel.Value, u = user.Value;
            double? result = null;
            if (_primed)
            {
                ulong di = i - _idle, dk = k - _kernel, du = u - _user, total = dk + du; // kernel includes idle
                if (total > 0) result = Math.Clamp(100.0 * (total - di) / total, 0, 100);
            }
            (_idle, _kernel, _user, _primed) = (i, k, u, true);
            return result;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;
        public readonly ulong Value => ((ulong)High << 32) | Low;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MemoryStatusEx buffer);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

    [LibraryImport("shell32.dll")]
    private static partial int SHGetKnownFolderPath(in Guid rfid, uint flags, IntPtr token, out IntPtr path);
}
