using System.Diagnostics;
using System.Runtime.Versioning;
using System.ServiceProcess;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;
using AditCleaner.Core.Optimization;
using AditCleaner.Core.Platform;
using AditCleaner.Core.Software;
using Microsoft.Win32;

namespace AditCleaner.Windows;

public sealed record ServiceInfo(string Name, string DisplayName, string Status, string StartType, string? ImagePath, bool IsWindows);

/// <summary>Startup apps, processes, services and installed software. Changes are limited to what Task Manager
/// itself does (StartupApproved) and to user-confirmed uninstallers.</summary>
[SupportedOSPlatform("windows")]
public static class OptimizationCollectors
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    // ------------------------------------------------------------------ startup apps

    public static List<StartupItem> ReadStartupItems()
    {
        var list = new List<StartupItem>();
        var auditor = new SecurityAuditAnalyzer();
        string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        void FromKey(RegistryKey baseKey, string label, StartupSource source)
        {
            try
            {
                using var k = baseKey.OpenSubKey(RunKey);
                if (k is null) return;
                foreach (var name in k.GetValueNames())
                {
                    if (k.GetValue(name) is not string cmd || string.IsNullOrWhiteSpace(cmd)) continue;
                    list.Add(Build(name, cmd, source, $@"{label}\{RunKey}", name));
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        }

        FromKey(Registry.CurrentUser, "HKCU", StartupSource.RunUser);
        using (var hklm64 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)) FromKey(hklm64, "HKLM", StartupSource.RunMachine);
        using (var hklm32 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32)) FromKey(hklm32, "HKLM (32-bit)", StartupSource.RunMachine32);

        foreach (var (folder, source) in new[] { (Environment.SpecialFolder.Startup, StartupSource.StartupFolderUser), (Environment.SpecialFolder.CommonStartup, StartupSource.StartupFolderCommon) })
        {
            string dir = Environment.GetFolderPath(folder);
            if (!Directory.Exists(dir)) continue;
            foreach (var f in Directory.GetFiles(dir))
            {
                if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                string target = f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? ResolveShortcut(f) ?? f : f;
                list.Add(Build(Path.GetFileNameWithoutExtension(f), target, source, dir, Path.GetFileName(f)));
            }
        }
        return list.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList();

        StartupItem Build(string name, string cmd, StartupSource source, string location, string approvedName)
        {
            string? exe = WindowsPlatform.ExtractExecutable(cmd);
            if (exe is not null && !File.Exists(exe)) exe = null;
            string? publisher = null;
            try { if (exe is not null) publisher = FileVersionInfo.GetVersionInfo(exe).CompanyName; } catch { }
            var (risk, why) = auditor.JudgeCommand(cmd, windir, strict: false);
            var sig = Authenticode.Check(exe);
            if (sig == SignatureStatus.Invalid && risk < RiskLevel.Medium) { risk = RiskLevel.Medium; why = "Tanda tangan digital tidak valid."; }
            return new StartupItem
            {
                Name = name, Command = cmd, Source = source, Location = location, ApprovedValueName = approvedName,
                Enabled = StartupApproved.IsEnabled(ReadApproved(source, approvedName)),
                ExecutablePath = exe, Publisher = string.IsNullOrWhiteSpace(publisher) ? null : publisher.Trim(),
                Signature = sig, Risk = risk, RiskReason = why,
            };
        }
    }

    private static byte[]? ReadApproved(StartupSource s, string valueName)
    {
        try
        {
            using var root = StartupApproved.UsesMachineHive(s)
                ? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                : RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
            using var k = root.OpenSubKey(StartupApproved.SubKey(s));
            return k?.GetValue(valueName) as byte[];
        }
        catch (Exception) { return null; }
    }

    /// <summary>Enables or disables a startup item exactly like Task Manager does. Reversible; the program's own entry is untouched.</summary>
    public static void SetStartupEnabled(StartupItem item, bool enabled)
    {
        using var root = StartupApproved.UsesMachineHive(item.Source)
            ? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
            : RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        using var k = root.CreateSubKey(StartupApproved.SubKey(item.Source), writable: true)
                      ?? throw new UnauthorizedAccessException("Tidak dapat membuka kunci StartupApproved.");
        k.SetValue(item.ApprovedValueName, StartupApproved.Build(enabled, DateTime.UtcNow), RegistryValueKind.Binary);
    }

    private static string? ResolveShortcut(string lnk)
    {
        try
        {
            var t = Type.GetTypeFromProgID("WScript.Shell");
            if (t is null) return null;
            dynamic shell = Activator.CreateInstance(t)!;
            dynamic sc = shell.CreateShortcut(lnk);
            string target = sc.TargetPath;
            string args = sc.Arguments;
            if (string.IsNullOrWhiteSpace(target)) return null;
            return string.IsNullOrWhiteSpace(args) ? $"\"{target}\"" : $"\"{target}\" {args}";
        }
        catch (Exception) { return null; }
    }

    // ------------------------------------------------------------------ processes

    /// <summary>Samples every process twice to compute CPU usage over the interval.</summary>
    public static async Task<List<ProcessSample>> SampleProcessesAsync(TimeSpan interval, CancellationToken ct = default)
    {
        var first = new Dictionary<int, TimeSpan>();
        foreach (var p in Process.GetProcesses())
        {
            using (p) { try { first[p.Id] = p.TotalProcessorTime; } catch { } }
        }
        var sw = Stopwatch.StartNew();
        await Task.Delay(interval, ct);
        double elapsed = sw.Elapsed.TotalMilliseconds * Environment.ProcessorCount;

        var list = new List<ProcessSample>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                try
                {
                    double cpu = 0;
                    try
                    {
                        if (first.TryGetValue(p.Id, out var t0)) cpu = Math.Clamp((p.TotalProcessorTime - t0).TotalMilliseconds / elapsed * 100, 0, 100);
                    }
                    catch { }
                    list.Add(new ProcessSample(p.Id, p.ProcessName, NetworkCollector.QueryImagePath(p.Id), cpu, p.WorkingSet64,
                        p.PrivateMemorySize64, SafeInt(() => p.Threads.Count), SafeInt(() => p.HandleCount)));
                }
                catch (InvalidOperationException) { /* exited */ }
            }
        }
        return list;
    }

    private static int SafeInt(Func<int> f) { try { return f(); } catch { return 0; } }

    // ------------------------------------------------------------------ services (read-only)

    public static List<ServiceInfo> ReadServices()
    {
        string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var list = new List<ServiceInfo>();
        foreach (var s in ServiceController.GetServices())
        {
            using (s)
            {
                try
                {
                    string? image = Registry.GetValue($@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\{s.ServiceName}", "ImagePath", null) as string;
                    image = image is null ? null : Environment.ExpandEnvironmentVariables(image);
                    string? exe = image is null ? null : WindowsPlatform.ExtractExecutable(image);
                    bool isWindows = exe is not null && (NetworkAnalyzer.IsUnder(exe, windir) || exe.StartsWith("system32", StringComparison.OrdinalIgnoreCase));
                    list.Add(new ServiceInfo(s.ServiceName, s.DisplayName, StatusText(s.Status), StartText(s.StartType), image, isWindows));
                }
                catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
        }
        return list.OrderBy(s => s.IsWindows).ThenBy(s => s.DisplayName).ToList();
    }

    private static string StatusText(ServiceControllerStatus s) => s switch
    {
        ServiceControllerStatus.Running => "Berjalan",
        ServiceControllerStatus.Stopped => "Berhenti",
        ServiceControllerStatus.Paused => "Dijeda",
        _ => s.ToString(),
    };

    private static string StartText(ServiceStartMode m) => m switch
    {
        ServiceStartMode.Automatic => "Otomatis",
        ServiceStartMode.Manual => "Manual",
        ServiceStartMode.Disabled => "Nonaktif",
        ServiceStartMode.Boot => "Boot",
        ServiceStartMode.System => "System",
        _ => m.ToString(),
    };

    // ------------------------------------------------------------------ installed software

    public static List<InstalledApp> ReadInstalledApps(bool checkSignatures)
    {
        var list = new List<InstalledApp>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, view, arch) in new[]
                 {
                     (RegistryHive.LocalMachine, RegistryView.Registry64, "64-bit"),
                     (RegistryHive.LocalMachine, RegistryView.Registry32, "32-bit"),
                     (RegistryHive.CurrentUser, RegistryView.Default, "Pengguna"),
                 })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var un = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall");
                if (un is null) continue;
                foreach (var sub in un.GetSubKeyNames())
                {
                    using var k = un.OpenSubKey(sub);
                    if (k?.GetValue("DisplayName") is not string name || string.IsNullOrWhiteSpace(name)) continue;
                    if (k.GetValue("SystemComponent") is int sc && sc == 1) continue;
                    if (k.GetValue("ParentKeyName") is string || k.GetValue("ReleaseType") is string rt && rt.Contains("Update", StringComparison.OrdinalIgnoreCase)) continue;
                    string? version = k.GetValue("DisplayVersion")?.ToString();
                    if (!seen.Add($"{name}|{version}|{arch}")) continue;

                    string? icon = (k.GetValue("DisplayIcon") as string)?.Split(',')[0].Trim('"');
                    string? exe = icon is not null && icon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(icon) ? icon : null;
                    long? size = k.GetValue("EstimatedSize") is int kb && kb > 0 ? kb * 1024L : null;
                    DateTime? date = DateTime.TryParseExact(k.GetValue("InstallDate")?.ToString(), "yyyyMMdd",
                        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) ? d : null;

                    list.Add(new InstalledApp
                    {
                        Name = name.Trim(),
                        Publisher = (k.GetValue("Publisher") as string)?.Trim(),
                        Version = version,
                        InstallDate = date,
                        InstallLocation = k.GetValue("InstallLocation") as string,
                        SizeBytes = size,
                        Architecture = arch,
                        UninstallString = k.GetValue("UninstallString") as string,
                        QuietUninstallString = k.GetValue("QuietUninstallString") as string,
                        MainExecutable = exe,
                        Signature = checkSignatures && exe is not null ? Authenticode.Check(exe) : SignatureStatus.Unknown,
                        RegistryKey = $@"{(hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU")}\...\Uninstall\{sub}",
                        IsMsi = k.GetValue("WindowsInstaller") is int wi && wi == 1,
                    });
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        }
        return list.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Starts the program's own uninstaller (never silently). The caller must have the user's confirmation.</summary>
    public static void LaunchUninstaller(InstalledApp app)
    {
        var parsed = SoftwareAnalyzer.ParseUninstall(app.UninstallString)
                     ?? throw new InvalidOperationException("Program ini tidak menyediakan uninstaller yang dapat dijalankan. Gunakan Settings → Apps.");
        Process.Start(new ProcessStartInfo(parsed.File, parsed.Arguments) { UseShellExecute = true });
    }
}
