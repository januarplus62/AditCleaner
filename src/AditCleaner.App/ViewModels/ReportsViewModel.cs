using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Cleaning;
using AditCleaner.Core.Optimization;
using AditCleaner.Core.Platform;
using AditCleaner.Core.Privacy;
using AditCleaner.Core.Reporting;
using AditCleaner.Core.Software;
using AditCleaner.Reports;
using AditCleaner.Windows;
using Microsoft.Win32;

namespace AditCleaner.App.ViewModels;

public sealed record ReportOption(ReportKind Kind, string Title, string Description, string Source);

public sealed record GeneratedReport(string Path, string Title, string Format, DateTime At)
{
    public string FileName => System.IO.Path.GetFileName(Path);
}

public sealed class ReportsViewModel : PageViewModel
{
    private readonly AppServices _s;
    private ReportOption? _selected;
    private ReportFormat _format = ReportFormat.Pdf;
    private bool _busy;
    private string? _status;

    public ReportsViewModel(AppServices services)
    {
        _s = services;
        Options =
        [
            new(ReportKind.FullScan, Report.KindTitle(ReportKind.FullScan), "Seluruh hasil scan terakhir: cakupan, temuan, bukti, item yang tidak diperiksa, tindakan.", "Scan terakhir"),
            new(ReportKind.Malware, Report.KindTitle(ReportKind.Malware), "Hanya file program/dokumen yang terdeteksi (tanpa script).", "Scan terakhir"),
            new(ReportKind.ScriptAnalysis, Report.KindTitle(ReportKind.ScriptAnalysis), "Script mencurigakan dengan aturan yang terpicu dan nomor barisnya.", "Scan terakhir"),
            new(ReportKind.Network, Report.KindTitle(ReportKind.Network), "Koneksi internet, port yang mendengarkan, adapter dan indikator jaringan.", "Snapshot saat ini"),
            new(ReportKind.HackingIndicators, Report.KindTitle(ReportKind.HackingIndicators), "Hasil Hacking Detection beserta bukti dan sumber yang tidak terbaca.", "Audit terakhir (dijalankan bila belum ada)"),
            new(ReportKind.SniffingIndicators, Report.KindTitle(ReportKind.SniffingIndicators), "Proxy, DNS, file hosts, ARP spoofing dan konfigurasi adapter.", "Snapshot saat ini"),
            new(ReportKind.SoftwareInventory, Report.KindTitle(ReportKind.SoftwareInventory), "Semua aplikasi terpasang, aplikasi usang, PUP dan duplikat.", "Registry saat ini"),
            new(ReportKind.SystemHealth, Report.KindTitle(ReportKind.SystemHealth), "OS, perangkat keras, disk, baterai, status perlindungan dan rekomendasi performa.", "Snapshot saat ini"),
            new(ReportKind.Cleaning, Report.KindTitle(ReportKind.Cleaning), "Hasil Junk Cleaner terakhir dan riwayat pembersihan.", "Junk Cleaner terakhir"),
            new(ReportKind.HardwareHealth, Report.KindTitle(ReportKind.HardwareHealth), "Disk (status Windows, SMART, suhu, keausan), sensor suhu, baterai dan riwayat kapasitasnya.", "Dibaca saat ini"),
            new(ReportKind.Interception, Report.KindTitle(ReportKind.Interception), "Perubahan gateway/MAC, DNS, proxy, adapter, serta audit sertifikat root.", "Dua pemeriksaan penyadapan terakhir"),
            new(ReportKind.SystemChanges, Report.KindTitle(ReportKind.SystemChanges), "Startup, software, port, layanan, task dan sertifikat yang baru, berubah atau hilang.", "Dua snapshot sistem terakhir"),
            new(ReportKind.Realtime, Report.KindTitle(ReportKind.Realtime), "Status perlindungan real-time, folder yang dipantau dan peringatan 30 hari terakhir.", "Riwayat peringatan"),
            new(ReportKind.PrivacyAudit, Report.KindTitle(ReportKind.PrivacyAudit), "Pengaturan privasi & keamanan dan aplikasi dengan akses kamera/mikrofon/lokasi.", "Snapshot saat ini"),
        ];
        _selected = Options[0];
        GenerateCommand = new AsyncRelayCommand(GenerateAsync, () => !IsBusy && Selected is not null);
        OpenCommand = new RelayCommand(p => { if (p is GeneratedReport g && File.Exists(g.Path)) Process.Start(new ProcessStartInfo(g.Path) { UseShellExecute = true }); });
        ShowCommand = new RelayCommand(p => { if (p is GeneratedReport g) Dialogs.ShowInExplorer(g.Path); });
    }

    public override string Title => "Reports";
    public IReadOnlyList<ReportOption> Options { get; }
    public IReadOnlyList<ReportFormat> Formats { get; } = [ReportFormat.Pdf, ReportFormat.Html, ReportFormat.Csv, ReportFormat.Json];
    public ObservableCollection<GeneratedReport> Generated { get; } = new();
    public ReportOption? Selected { get => _selected; set => Set(ref _selected, value); }
    public ReportFormat Format { get => _format; set => Set(ref _format, value); }
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }

    public AsyncRelayCommand GenerateCommand { get; }
    public RelayCommand OpenCommand { get; }
    public RelayCommand ShowCommand { get; }

    private async Task GenerateAsync()
    {
        var opt = Selected!;
        var fmt = Format;
        // These reports run the premium checks themselves.
        string? feature = opt.Kind switch
        {
            ReportKind.HardwareHealth => AditCleaner.Licensing.Features.HardwareHealth,
            ReportKind.Interception => AditCleaner.Licensing.Features.InterceptionDetection,
            ReportKind.SystemChanges => AditCleaner.Licensing.Features.SystemChanges,
            _ => null,
        };
        if (feature is not null && !_s.License.Allowed(feature))
        {
            Dialogs.Error(LicenseGate.LockedMessage("Laporan ini"));
            return;
        }
        IsBusy = true;
        try
        {
            Status = "Mengumpulkan data…";
            var device = await Task.Run(_s.DeviceInfo);
            var f = new ReportFactory(device, _s.Version);
            Report? report = opt.Kind switch
            {
                ReportKind.FullScan or ReportKind.Malware or ReportKind.ScriptAnalysis => await ScanReportAsync(f, opt.Kind),
                ReportKind.HackingIndicators => await HackingAsync(f),
                ReportKind.Network or ReportKind.SniffingIndicators => await NetworkAsync(f, opt.Kind),
                ReportKind.SoftwareInventory => await SoftwareAsync(f),
                ReportKind.SystemHealth => await SystemHealthAsync(f),
                ReportKind.Cleaning => await CleaningAsync(f),
                ReportKind.HardwareHealth => await HardwareAsync(f),
                ReportKind.Interception => await InterceptionAsync(f),
                ReportKind.SystemChanges => await SystemChangesAsync(f),
                ReportKind.Realtime => await RealtimeAsync(f),
                _ => await PrivacyAsync(f),
            };
            if (report is null) return;

            var dlg = new SaveFileDialog
            {
                Title = "Simpan laporan",
                FileName = ReportWriter.SuggestedFileName(report, fmt),
                Filter = fmt switch
                {
                    ReportFormat.Pdf => "PDF|*.pdf",
                    ReportFormat.Html => "HTML|*.html",
                    ReportFormat.Csv => "CSV|*.csv",
                    _ => "JSON|*.json",
                },
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            };
            if (dlg.ShowDialog(System.Windows.Application.Current.MainWindow) != true) { Status = "Dibatalkan."; return; }

            Status = "Menulis laporan…";
            await Task.Run(() => ReportWriter.Write(report, fmt, dlg.FileName));
            var g = new GeneratedReport(dlg.FileName, report.Title, fmt.ToString().ToUpperInvariant(), DateTime.Now);
            Generated.Insert(0, g);
            await _s.Store.AddAuditAsync("ReportGenerated", dlg.FileName, report.Title);
            Status = $"Laporan disimpan: {dlg.FileName}";
            if (Dialogs.Confirm($"Laporan disimpan:\n{dlg.FileName}\n\nBuka sekarang?", "Laporan", warning: false))
                Process.Start(new ProcessStartInfo(dlg.FileName) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Dialogs.Error("Laporan gagal disimpan: " + ex.Message);
        }
        finally { IsBusy = false; }
    }

    private async Task<Report?> ScanReportAsync(ReportFactory f, ReportKind kind)
    {
        var session = _s.LastScanSession ?? await _s.Store.LoadLastSessionAsync();
        if (session is null)
        {
            Dialogs.Info("Belum ada hasil scan. Jalankan Quick/Full/Deep/Custom Scan terlebih dahulu.");
            return null;
        }
        return kind switch { ReportKind.Malware => f.Malware(session), ReportKind.ScriptAnalysis => f.Scripts(session), _ => f.FullScan(session) };
    }

    private async Task<Report> HackingAsync(ReportFactory f)
    {
        if (_s.LastAudit is null)
        {
            Status = "Menjalankan Hacking Detection (7 hari)…";
            _s.LastAudit = await new SecurityAuditCollector(_s.Log).RunAsync(7);
            _s.LastAuditDays = 7;
            await _s.Store.SaveAuditAsync(_s.LastAudit, 7);
        }
        return f.Hacking(_s.LastAudit, _s.LastAuditDays);
    }

    private static async Task<Report> NetworkAsync(ReportFactory f, ReportKind kind)
    {
        var snap = await new NetworkCollector().CollectAsync(checkSignatures: kind == ReportKind.Network);
        var config = NetworkAnalyzer.AnalyzeConfiguration(snap);
        if (kind == ReportKind.SniffingIndicators) return f.Sniffing(config, snap.Adapters);
        var assessed = NetworkAnalyzer.AssessConnections(snap.Connections, Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        return f.Network(assessed, config.Concat(NetworkAnalyzer.SummarizeConnections(assessed)).ToList(), snap.Adapters);
    }

    private static async Task<Report> SoftwareAsync(ReportFactory f)
    {
        var apps = await Task.Run(() => OptimizationCollectors.ReadInstalledApps(checkSignatures: true));
        return f.Software(SoftwareAnalyzer.Assess(apps, DateTime.Now));
    }

    private async Task<Report> SystemHealthAsync(ReportFactory f)
    {
        var info = await _s.SystemInfo.CollectAsync();
        var procs = await OptimizationCollectors.SampleProcessesAsync(TimeSpan.FromSeconds(1));
        var startup = await Task.Run(OptimizationCollectors.ReadStartupItems);
        var mem = WindowsPlatform.GetMemory();
        var sys = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\");
        var perf = PerformanceAnalyzer.Recommend(new PerformanceInputs(procs, mem?.LoadPercent, null,
            sys.IsReady ? 100.0 * sys.AvailableFreeSpace / sys.TotalSize : null, sys.IsReady ? sys.AvailableFreeSpace : null,
            TimeSpan.FromMilliseconds(Environment.TickCount64).TotalDays, startup.Count(s => s.Enabled),
            startup.Count(s => s.Enabled && s.Risk >= Core.Models.RiskLevel.Medium), _s.LastJunkScan?.Sum(j => j.TotalBytes)));
        var sec = await _s.SecurityStatus.GetAsync();
        var status = new List<KeyValuePair<string, string>>
        {
            new("Antivirus aktif", sec.Antivirus.Count == 0 ? "Tidak terbaca" : string.Join(", ", sec.Antivirus.Where(a => a.Enabled).Select(a => a.Name).DefaultIfEmpty("Tidak ada"))),
            new("Defender real-time", sec.Defender?.RealTimeProtection switch { true => "Aktif", false => "Mati", _ => "Tidak terbaca" }),
            new("Firewall", sec.Firewall.Count == 0 ? "Tidak terbaca" : string.Join(", ", sec.Firewall.Select(x => $"{x.Name}: {(x.Enabled ? "aktif" : "mati")}"))),
            new("RAM terpakai", mem is null ? "-" : $"{mem.LoadPercent}%"),
            new("Ruang bebas drive sistem", sys.IsReady ? $"{PerformanceAnalyzer.Fmt(sys.AvailableFreeSpace)} dari {PerformanceAnalyzer.Fmt(sys.TotalSize)}" : "-"),
            new("Program startup aktif", startup.Count(s => s.Enabled).ToString()),
            new("Uptime", SystemInfoProvider.FormatUptime(TimeSpan.FromMilliseconds(Environment.TickCount64))),
        };
        return f.SystemHealth(info.Select(i => (i.Group, i.Name, i.Value)).ToList(), perf, status);
    }

    private async Task<Report> CleaningAsync(ReportFactory f)
    {
        var scanned = _s.LastJunkScan;
        if (scanned is null)
        {
            Status = "Memindai file sampah (tanpa menghapus)…";
            var cleaner = new JunkCleaner();
            scanned = await Task.Run(() => JunkCatalog.Default(JunkEnvironment.Current())
                .Where(c => !c.IsRecycleBin && (!c.RequiresAdmin || _s.IsElevated)).Select(c => cleaner.Scan(c)).ToList());
        }
        var report = f.Cleaning(scanned, _s.LastClean, _s.LastCleanedCategories, _s.LastCleanDuration);
        var history = await _s.Store.GetCleaningHistoryAsync(50);
        report.Sections.Add(new ReportSection("Riwayat pembersihan")
        {
            Table = new ReportTable(["Waktu", "Kategori", "File", "Ukuran"],
                history.Select(h => (IReadOnlyList<string>)[h.At.ToString("dd MMM yyyy HH:mm"), h.Category, h.Files.ToString("N0"), PerformanceAnalyzer.Fmt(h.Bytes)]).ToList()),
        });
        return report;
    }

    private async Task<Report> HardwareAsync(ReportFactory f)
    {
        Status = "Membaca disk, suhu dan baterai…";
        var r = await MonitoringTasks.CheckHardwareAsync(_s);
        return f.Hardware(r.Snapshot, r.Findings, r.History);
    }

    /// <summary>Uses the last two stored checks so that making a report does not "consume" a change; checks once if none exist.</summary>
    private async Task<Report> InterceptionAsync(ReportFactory f)
    {
        var rows = await _s.Store.GetSnapshotsAsync(MonitoringTasks.KindNetwork, 2);
        if (rows.Count == 0)
        {
            Status = "Belum ada pemeriksaan penyadapan; memeriksa sekarang…";
            var r = await MonitoringTasks.CheckNetworkAsync(_s);
            return f.Interception(r.Current, null, r.Changes, r.RootAudit);
        }
        var current = AditCleaner.Core.Monitoring.NetworkState.FromJson(rows[0].Json)!;
        var previous = rows.Count > 1 ? AditCleaner.Core.Monitoring.NetworkState.FromJson(rows[1].Json) : null;
        var changes = previous is null ? [] : AditCleaner.Core.Monitoring.NetworkStateAnalyzer.Compare(previous, current);
        return f.Interception(current, previous, changes, AditCleaner.Core.Monitoring.RootCertificateAuditor.WithoutDuplicates(
            AditCleaner.Core.Monitoring.RootCertificateAuditor.Audit(current.RootCerts, DateTime.Now), changes));
    }

    private async Task<Report> SystemChangesAsync(ReportFactory f)
    {
        var rows = await _s.Store.GetSnapshotsAsync(MonitoringTasks.KindSystem, 2);
        if (rows.Count == 0)
        {
            Status = "Belum ada snapshot sistem; mengambil snapshot sekarang…";
            var r = await MonitoringTasks.CheckSystemAsync(_s);
            return f.SystemChanges(r.Current, r.Previous, r.Changes);
        }
        var current = AditCleaner.Core.Monitoring.SystemSnapshot.FromJson(rows[0].Json)!;
        var previous = rows.Count > 1 ? AditCleaner.Core.Monitoring.SystemSnapshot.FromJson(rows[1].Json) : null;
        var changes = previous is null ? [] : AditCleaner.Core.Monitoring.SnapshotComparer.Compare(previous, current);
        return f.SystemChanges(current, previous, changes);
    }

    private async Task<Report> RealtimeAsync(ReportFactory f)
    {
        const int days = 30;
        var since = DateTimeOffset.Now.AddDays(-days);
        var rows = (await _s.Store.GetNotificationsBySourceAsync(BackgroundMonitor.NotificationSource, 1000))
            .Concat(await _s.Store.GetNotificationsBySourceAsync("NetworkWatch", 500))
            .Where(r => r.At >= since).OrderByDescending(r => r.At)
            .Select(r => new ReportFactory.RealtimeEntry(r.At, r.Risk, r.Source == "NetworkWatch" ? "Penyadapan" : "Real-time", r.Title, r.Body)).ToList();
        var task = await Task.Run(ScheduledTaskService.GetMonitor);
        string auto = task.Exists && task.Enabled ? "Dimulai otomatis saat login." : "Tidak dimulai otomatis saat login.";
        var (scan, behaviour) = BackgroundMonitor.Folders();
        return f.Realtime(BackgroundMonitor.IsRunning(), auto, scan, behaviour, rows, days);
    }

    private static async Task<Report> PrivacyAsync(ReportFactory f)
    {
        var inputs = await PrivacyCollector.CollectAsync();
        return f.Privacy(PrivacyAnalyzer.Analyze(inputs, DateTime.UtcNow), inputs.CapabilityApps);
    }
}
