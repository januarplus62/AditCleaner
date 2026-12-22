using System.Diagnostics;
using System.IO;
using AditCleaner.Core.Models;
using AditCleaner.Core.Platform;
using AditCleaner.Core.Protection;
using AditCleaner.Core.Scanning;
using AditCleaner.Core.Settings;

namespace AditCleaner.App.Services;

/// <summary>
/// The background monitor process (AditCleaner.exe --monitor): real-time scanning of new files, ransomware-like
/// mass-change detection and periodic interception checks. One instance per user (named mutex); the app stops it
/// by signalling a named event. Nothing is deleted or quarantined automatically.
/// </summary>
public static class BackgroundMonitor
{
    // "Local\" objects are per logon session, so each signed-in user has their own monitor.
    private const string MutexName = @"Local\AditCleaner.Monitor";
    private const string StopEventName = @"Local\AditCleaner.Monitor.Stop";
    public const string NotificationSource = "Realtime";

    public static bool IsRunning()
    {
        if (Mutex.TryOpenExisting(MutexName, out var m)) { m.Dispose(); return true; }
        return false;
    }

    /// <summary>Starts the monitor as a separate background process of the current exe.</summary>
    public static void StartProcess()
    {
        var exe = Environment.ProcessPath ?? throw new InvalidOperationException("Lokasi AditCleaner.exe tidak diketahui.");
        Process.Start(new ProcessStartInfo(exe, AditCleaner.Core.Scheduling.ScheduleInfo.MonitorArgument) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe) });
    }

    public static bool RequestStop()
    {
        if (!EventWaitHandle.TryOpenExisting(StopEventName, out var ev)) return false;
        using (ev) ev.Set();
        return true;
    }

    public static (IReadOnlyList<string> Scan, IReadOnlyList<string> Behaviour) Folders()
    {
        string P(Environment.SpecialFolder f) => Environment.GetFolderPath(f);
        var scan = new[]
        {
            WindowsPlatform.DownloadsFolder() ?? Path.Combine(P(Environment.SpecialFolder.UserProfile), "Downloads"),
            P(Environment.SpecialFolder.DesktopDirectory),
            P(Environment.SpecialFolder.Startup),
            P(Environment.SpecialFolder.CommonStartup),
            P(Environment.SpecialFolder.CommonDesktopDirectory),
        };
        var behaviour = new[]
        {
            P(Environment.SpecialFolder.MyDocuments), P(Environment.SpecialFolder.MyPictures), P(Environment.SpecialFolder.MyVideos),
            P(Environment.SpecialFolder.MyMusic), P(Environment.SpecialFolder.DesktopDirectory),
        };
        return (scan.Where(s => !string.IsNullOrEmpty(s)).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                behaviour.Where(s => !string.IsNullOrEmpty(s)).Distinct(StringComparer.OrdinalIgnoreCase).ToList());
    }

    /// <summary>Runs until the stop event is signalled. Returns the process exit code.</summary>
    public static async Task<int> RunAsync()
    {
        using var mutex = new Mutex(initiallyOwned: true, MutexName, out bool created);
        if (!created) return 0; // already running for this user
        using var stop = new EventWaitHandle(false, EventResetMode.ManualReset, StopEventName);

        var s = await AppServices.CreateAsync();
        if (!await s.License.RefreshAndCheckAsync(AditCleaner.Licensing.Features.RealtimeProtection))
        {
            await NotifyUnlicensedAsync(s, "Perlindungan real-time tidak dimulai");
            mutex.ReleaseMutex();
            return 0;
        }
        s.Log.Info("Background monitor started");
        await Task.WhenAny(s.DetectionContentReady, Task.Delay(TimeSpan.FromMinutes(3)));

        ScanRequest Request() => new()
        {
            Mode = ScanMode.Custom,
            InspectArchives = s.Settings.InspectArchives,
            ConfirmWithDefender = s.Settings.RealtimeUseDefender,
            MaxContentAnalysisBytes = Math.Clamp(s.Settings.MaxContentAnalysisMb, 1, 512) * 1024L * 1024,
        };

        using var guard = new RealtimeGuard(s.Engine, Request, s.Log, excludedRoots: [AppPaths.DataRoot, AppContext.BaseDirectory]);
        guard.Event += e =>
        {
            if (e.Kind is RealtimeEventKind.FileFlagged or RealtimeEventKind.MassChange)
                _ = Notifier.NotifyAsync(s, NotificationSource, e.Risk, e.Title, e.Path is null ? e.Detail : $"{e.Detail}\n{e.Path}", toast: true);
        };
        var (scan, behaviour) = Folders();
        guard.Start(scan, behaviour);
        await s.Store.AddAuditAsync("RealtimeMonitor", "start", $"{scan.Count} folder pindai, {behaviour.Count} folder perilaku");

        // Interception check loop.
        using var cts = new CancellationTokenSource();
        var netLoop = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30), cts.Token);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var r = await MonitoringTasks.CheckNetworkAsync(s, cts.Token);
                    var important = r.Changes.Where(c => c.Risk >= RiskLevel.Medium).ToList();
                    if (important.Count > 0)
                        await Notifier.NotifyAsync(s, "NetworkWatch", important.Max(c => c.Risk), "Kemungkinan tanda penyadapan jaringan",
                            MonitoringTasks.Bullets(important.Select(c => c.Title)) + ". Buka Adit Cleaner → Deteksi Penyadapan.", toast: true);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { s.Log.Warn("Monitor network check failed", new { ex.Message }); }
                await Task.Delay(TimeSpan.FromMinutes(Math.Clamp(s.Settings.NetworkWatchMinutes, 5, 240)), cts.Token);
            }
        }, cts.Token);

        // License heartbeat: keeps the license validated while the window is closed, and stops when it ends.
        bool unlicensed = false;
        var licenseLoop = Task.Run(async () =>
        {
            while (true)
            {
                await Task.Delay(LicenseGate.RefreshEvery, cts.Token);
                if (await s.License.RefreshAndCheckAsync(AditCleaner.Licensing.Features.RealtimeProtection)) continue;
                unlicensed = true;
                stop.Set();
                return;
            }
        }, cts.Token);

        await Task.Run(() => stop.WaitOne());
        cts.Cancel();
        try { await netLoop; } catch (OperationCanceledException) { }
        try { await licenseLoop; } catch (OperationCanceledException) { }
        guard.Stop();
        if (unlicensed) await NotifyUnlicensedAsync(s, "Perlindungan real-time berhenti");
        await s.Store.AddAuditAsync("RealtimeMonitor", "stop", $"{guard.FilesScanned} file diperiksa");
        s.Log.Info("Background monitor stopped", new { guard.FilesScanned });
        mutex.ReleaseMutex();
        return 0;
    }

    private static async Task NotifyUnlicensedAsync(AppServices s, string title)
    {
        await s.Store.AddAuditAsync("RealtimeMonitor", "no-license", s.License.StatusSummary());
        await Notifier.NotifyAsync(s, NotificationSource, RiskLevel.Medium, title,
            $"File baru TIDAK lagi diperiksa otomatis. Status lisensi: {s.License.StatusSummary()}. Buka Adit Cleaner → Lisensi.", toast: true);
    }
}
