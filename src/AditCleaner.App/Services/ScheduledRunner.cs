using AditCleaner.Core.Cleaning;
using AditCleaner.Core.Models;
using AditCleaner.Core.Optimization;
using AditCleaner.Core.Scheduling;
using AditCleaner.Core.Updates;
using AditCleaner.Core.Monitoring;
using AditCleaner.Windows;

namespace AditCleaner.App.Services;

/// <summary>
/// Runs a scheduled job without a window (started by Task Scheduler with --scheduled JOB).
/// Jobs only scan, audit, measure or download rules: nothing is deleted or quarantined automatically.
/// Exit code: 0 = nothing found, 1 = findings, 2 = error (visible as "Last Run Result" in Task Scheduler).
/// </summary>
public static class ScheduledRunner
{
    public static async Task<int> RunAsync(AppServices s, ScheduledJob job)
    {
        s.Log.Info("Scheduled job started", new { job });
        await s.Store.AddAuditAsync("ScheduledRun", job.ToString(), "start");
        if (!await s.License.RefreshAndCheckAsync(AditCleaner.Licensing.Features.ScheduledTasks))
        {
            await s.Store.AddAuditAsync("ScheduledRun", job.ToString(), "skipped: no license");
            await Notifier.NotifyAsync(s, job.ToString(), RiskLevel.Low, $"{ScheduleInfo.Title(job)} tidak dijalankan",
                "Jadwal memerlukan lisensi aktif. Buka Adit Cleaner → Lisensi, atau hapus jadwal ini di halaman Jadwal.", toast: true);
            return 2;
        }
        try
        {
            int code = job switch
            {
                ScheduledJob.QuickScan => await ScanAsync(s, ScanMode.Quick),
                ScheduledJob.FullScan => await ScanAsync(s, ScanMode.Full),
                ScheduledJob.SecurityAudit => await AuditAsync(s),
                ScheduledJob.JunkScan => await JunkAsync(s),
                ScheduledJob.NetworkWatch => await NetworkWatchAsync(s),
                ScheduledJob.SystemChanges => await SystemChangesAsync(s),
                ScheduledJob.HardwareHealth => await HardwareAsync(s),
                _ => await UpdatesAsync(s),
            };
            await s.Store.AddAuditAsync("ScheduledRun", job.ToString(), $"exit {code}");
            return code;
        }
        catch (Exception ex)
        {
            s.Log.Error("Scheduled job failed", ex, new { job });
            await Notifier.NotifyAsync(s, job.ToString(), RiskLevel.Medium, $"{ScheduleInfo.Title(job)} gagal", ex.Message, toast: true);
            return 2;
        }
    }

    private static async Task<int> ScanAsync(AppServices s, ScanMode mode)
    {
        // Rules load in the background at start-up; scheduled scans wait (bounded) so YARA is included.
        await Task.WhenAny(s.DetectionContentReady, Task.Delay(TimeSpan.FromMinutes(3)));
        var c = s.Settings;
        var session = await s.Engine.RunAsync(new ScanRequest
        {
            Mode = mode,
            InspectArchives = c.InspectArchives,
            ConfirmWithDefender = c.ConfirmWithDefender,
            MaxContentAnalysisBytes = Math.Clamp(c.MaxContentAnalysisMb, 1, 512) * 1024L * 1024,
            // Background runs use fewer threads so the PC stays responsive.
            DegreeOfParallelism = Math.Max(1, Math.Min(c.ScanThreads, Environment.ProcessorCount / 2)),
        });
        await s.Store.SaveSessionAsync(session);
        int threats = session.ThreatCount;
        string title = threats == 0 ? $"{mode} Scan terjadwal: tidak ada ancaman" : $"{mode} Scan terjadwal: {threats} temuan perlu ditinjau";
        string body = $"{session.FilesInspected:N0} file diperiksa dalam {session.Duration:hh\\:mm\\:ss}. {session.CoverageStatement}";
        await Notifier.NotifyAsync(s, mode + "Scan", threats == 0 ? RiskLevel.None : session.Detections.Max(d => d.Risk), title,
            threats == 0 ? body : body + " Buka Adit Cleaner → " + mode + " Scan untuk melihat dan menangani temuan.", toast: threats > 0);
        return threats > 0 ? 1 : 0;
    }

    private static async Task<int> AuditAsync(AppServices s)
    {
        var report = await new SecurityAuditCollector(s.Log).RunAsync(7);
        await s.Store.SaveAuditAsync(report, 7);
        bool alert = report.Overall >= RiskLevel.Medium;
        await Notifier.NotifyAsync(s, "SecurityAudit", report.Overall, "Hacking Detection terjadwal: " + report.Assessment,
            $"{report.Indicators.Count} temuan. " + (report.UnreadableSources.Count > 0 ? $"{report.UnreadableSources.Count} sumber tidak terbaca." : ""), toast: alert);
        return alert ? 1 : 0;
    }

    private static async Task<int> JunkAsync(AppServices s)
    {
        var cleaner = new JunkCleaner(s.Log);
        var results = await Task.Run(() => JunkCatalog.Default(JunkEnvironment.Current())
            .Where(c => !c.IsRecycleBin && (!c.RequiresAdmin || s.IsElevated)).Select(c => cleaner.Scan(c)).ToList());
        long total = results.Sum(r => r.TotalBytes);
        bool alert = total > 1L << 30;
        await Notifier.NotifyAsync(s, "JunkScan", alert ? RiskLevel.Low : RiskLevel.None, $"{PerformanceAnalyzer.Fmt(total)} file sampah dapat dibersihkan",
            "Tidak ada file yang dihapus otomatis. Buka Adit Cleaner → Junk Cleaner untuk meninjau dan membersihkan.", toast: alert);
        return 0;
    }

    private static async Task<int> UpdatesAsync(AppServices s)
    {
        await s.DetectionContentReady;
        var results = await s.RunUpdatesAsync();
        var failed = results.Where(r => r.Status == UpdateStatus.Failed).ToList();
        var updated = results.Where(r => r.Status == UpdateStatus.Updated).ToList();
        string title = failed.Count > 0 ? $"Update Center: {failed.Count} sumber gagal diperbarui"
            : updated.Count > 0 ? "Update Center: aturan deteksi diperbarui" : "Update Center: semua sudah terbaru";
        await Notifier.NotifyAsync(s, "Updates", failed.Count > 0 ? RiskLevel.Low : RiskLevel.None, title,
            string.Join(" • ", results.Select(r => $"{r.SourceId}: {r.Message}")), toast: failed.Count > 0);

        // New Adit Cleaner version: notify only — installing always needs the user's confirmation in the app.
        if (AppUpdater.IsValidRepo(s.Settings.AppUpdateRepo))
        {
            try
            {
                var rel = await s.AppUpdater.GetLatestAsync(s.Settings.AppUpdateRepo!);
                s.Settings.LastAppUpdateCheck = DateTimeOffset.Now;
                await s.Store.SaveSettingsAsync(s.Settings);
                if (AppUpdater.IsNewer(rel.Version, s.CurrentVersion))
                    await Notifier.NotifyAsync(s, "AppUpdate", RiskLevel.Low, $"Adit Cleaner {rel.Version.ToString(3)} tersedia",
                        "Buka Adit Cleaner → Update Center untuk mengunduh, memverifikasi dan memasangnya.", toast: true);
            }
            catch (Exception ex) { s.Log.Warn("App update check failed", new { ex.Message }); }
        }
        return failed.Count > 0 ? 2 : 0;
    }

    private static async Task<int> NetworkWatchAsync(AppServices s)
    {
        var r = await MonitoringTasks.CheckNetworkAsync(s);
        var important = r.Changes.Concat(r.RootAudit.Where(a => a.Risk >= RiskLevel.High)).Where(c => c.Risk >= RiskLevel.Medium).ToList();
        string title = r.Previous is null ? "Deteksi penyadapan: kondisi awal jaringan disimpan"
            : important.Count == 0 ? "Deteksi penyadapan: tidak ada perubahan mencurigakan" : $"Deteksi penyadapan: {important.Count} hal perlu diperiksa";
        await Notifier.NotifyAsync(s, "NetworkWatch", important.Count == 0 ? RiskLevel.None : important.Max(c => c.Risk), title,
            important.Count == 0 ? $"{r.Current.Gateways.Count} gateway, {r.Current.DnsServers.Count} DNS, {r.Current.RootCerts.Count} sertifikat root diperiksa."
                : MonitoringTasks.Bullets(important.Select(c => c.Title)), toast: important.Count > 0);
        return important.Count > 0 ? 1 : 0;
    }

    private static async Task<int> SystemChangesAsync(AppServices s)
    {
        var r = await MonitoringTasks.CheckSystemAsync(s);
        var important = r.Changes.Where(c => c.Risk >= RiskLevel.Medium).ToList();
        string title = r.Previous is null ? "Perbandingan sistem: snapshot pertama disimpan"
            : important.Count == 0 ? $"Perbandingan sistem: {r.Changes.Count} perubahan, tidak ada yang perlu diperhatikan"
            : $"Perbandingan sistem: {important.Count} perubahan perlu ditinjau";
        await Notifier.NotifyAsync(s, "SystemChanges", important.Count == 0 ? RiskLevel.None : important.Max(c => c.Risk), title,
            important.Count == 0 ? SnapshotComparer.Summary(r.Changes) : MonitoringTasks.Bullets(important.Select(c => $"{c.KindText} {c.Category.ToLowerInvariant()}: {c.Label}")) + ". Buka Adit Cleaner → Perubahan Sistem.",
            toast: important.Count > 0);
        return important.Count > 0 ? 1 : 0;
    }

    private static async Task<int> HardwareAsync(AppServices s)
    {
        var r = await MonitoringTasks.CheckHardwareAsync(s);
        var important = r.Findings.Where(f => f.Risk >= RiskLevel.Medium).ToList();
        await Notifier.NotifyAsync(s, "HardwareHealth", important.Count == 0 ? RiskLevel.None : important.Max(f => f.Risk),
            important.Count == 0 ? "Hardware Health: tidak ada masalah" : $"Hardware Health: {important.Count} masalah ditemukan",
            important.Count == 0 ? $"{r.Snapshot.Disks.Count} disk, {r.Snapshot.Thermals.Count} sensor suhu, {r.Snapshot.Batteries.Count} baterai diperiksa."
                : MonitoringTasks.Bullets(important.Select(f => f.Title)), toast: important.Count > 0);
        return important.Count > 0 ? 1 : 0;
    }
}
