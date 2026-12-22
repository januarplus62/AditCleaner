using System.Collections.ObjectModel;
using System.IO;
using System.Windows.Threading;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;
using AditCleaner.Core.Platform;
using AditCleaner.Windows;
using AditCleaner.Licensing;

namespace AditCleaner.App.ViewModels;

/// <summary>A status row on the dashboard. Risk drives the colour; null risk = unknown (grey).</summary>
public sealed class StatusTile : ObservableObject
{
    private string _value = "…";
    private string? _detail;
    private RiskLevel? _risk;

    public StatusTile(string label) => Label = label;
    public string Label { get; }
    public string Value { get => _value; set => Set(ref _value, value); }
    public string? Detail { get => _detail; set => Set(ref _detail, value); }
    public RiskLevel? Risk { get => _risk; set => Set(ref _risk, value); }

    public void Update(string value, RiskLevel? risk, string? detail = null)
    {
        Value = value;
        Risk = risk;
        Detail = detail;
    }
}

public sealed class DashboardViewModel : PageViewModel
{
    private readonly AppServices _s;
    private readonly Action<ScanMode> _startScan;
    private readonly DispatcherTimer _fast = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly DispatcherTimer _slow = new() { Interval = TimeSpan.FromMinutes(1) };
    private readonly WindowsPlatform.CpuSampler _cpu = new();
    private readonly NetworkSampler _net = new();
    private bool _slowRunning;

    private int _score;
    private RiskLevel _scoreLevel = RiskLevel.None;
    private string _scoreTitle = "Menghitung…";
    private string _clockTime = "", _clockDate = "";
    private double _cpuPercent, _ramPercent, _diskPercent;
    private string _cpuText = "…", _ramText = "…", _diskText = "…", _netText = "…";
    private string? _activation;

    public DashboardViewModel(AppServices services, Action<ScanMode> startScan)
    {
        _s = services;
        _startScan = startScan;
        _fast.Tick += (_, _) => RefreshFast();
        _slow.Tick += async (_, _) => await RefreshSlowAsync();
        services.DataChanged += async (_, _) => await RefreshSlowAsync();
        QuickScanCommand = new RelayCommand(() => _startScan(ScanMode.Quick));
        FullScanCommand = new RelayCommand(() => _startScan(ScanMode.Full));
        RefreshCommand = new AsyncRelayCommand(RefreshSlowAsync);
        MarkReadCommand = new AsyncRelayCommand(async () =>
        {
            await _s.Store.MarkNotificationsReadAsync();
            Notifications.Clear();
            OnPropertyChanged(nameof(HasNotifications));
        });
    }

    public override string Title => "Dashboard";

    public int Score { get => _score; private set => Set(ref _score, value); }
    public RiskLevel ScoreLevel { get => _scoreLevel; private set => Set(ref _scoreLevel, value); }
    public string ScoreTitle { get => _scoreTitle; private set => Set(ref _scoreTitle, value); }
    public ObservableCollection<string> ScoreReasons { get; } = new();

    public string ClockTime { get => _clockTime; private set => Set(ref _clockTime, value); }
    public string ClockDate { get => _clockDate; private set => Set(ref _clockDate, value); }
    public string ComputerName => Environment.MachineName;
    public string UserName => Environment.UserName;

    public double CpuPercent { get => _cpuPercent; private set => Set(ref _cpuPercent, value); }
    public double RamPercent { get => _ramPercent; private set => Set(ref _ramPercent, value); }
    public double DiskPercent { get => _diskPercent; private set => Set(ref _diskPercent, value); }
    public string CpuText { get => _cpuText; private set => Set(ref _cpuText, value); }
    public string RamText { get => _ramText; private set => Set(ref _ramText, value); }
    public string DiskText { get => _diskText; private set => Set(ref _diskText, value); }
    public string NetText { get => _netText; private set => Set(ref _netText, value); }

    // Security & status tiles
    public StatusTile Antivirus { get; } = new("Antivirus terpasang");
    public StatusTile Defender { get; } = new("Microsoft Defender");
    public StatusTile Firewall { get; } = new("Windows Firewall");
    public StatusTile Internet { get; } = new("Konektivitas");
    public StatusTile LastScan { get; } = new("Scan terakhir");
    public StatusTile Threats { get; } = new("Ancaman belum ditangani");
    public StatusTile Quarantined { get; } = new("File dikarantina");
    public StatusTile Scripts { get; } = new("Script mencurigakan");
    public StatusTile DiskHealth { get; } = new("Kesehatan disk");
    public StatusTile Activation { get; } = new("Aktivasi Windows");
    public StatusTile Uptime { get; } = new("Uptime sistem");
    public StatusTile AuditTile { get; } = new("Audit keamanan (Hacking Detection)");
    public StatusTile NetTile { get; } = new("Koneksi internet aktif");
    public StatusTile JunkTile { get; } = new("File sampah");
    public StatusTile YaraTile { get; } = new("Aturan deteksi (YARA & hash)");
    public StatusTile RealtimeTile { get; } = new("Perlindungan real-time");
    public StatusTile LicenseTile { get; } = new("Lisensi");
    public ObservableCollection<AditCleaner.Data.SqliteStore.NotificationRow> Notifications { get; } = new();
    public bool HasNotifications => Notifications.Count > 0;
    public AsyncRelayCommand MarkReadCommand { get; private set; } = null!;
    public StatusTile SoftwareTile { get; } = new("Aplikasi perlu perhatian");
    private (DateTime At, int Attention, int Outdated)? _softwareCache;

    public RelayCommand QuickScanCommand { get; }
    public RelayCommand FullScanCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        RefreshFast();
        _fast.Start();
        _slow.Start();
        await RefreshSlowAsync();
    }

    private void RefreshFast()
    {
        var now = DateTime.Now;
        var id = new System.Globalization.CultureInfo("id-ID");
        ClockTime = now.ToString("HH:mm:ss");
        ClockDate = now.ToString("dddd, dd MMMM yyyy", id) + " • " + TimeZoneInfo.Local.StandardName;

        if (_cpu.Sample() is { } cpu) { CpuPercent = cpu; CpuText = $"{cpu:0}%"; }

        if (WindowsPlatform.GetMemory() is { } m)
        {
            RamPercent = m.LoadPercent;
            RamText = $"{m.LoadPercent}% • {SystemInfoProvider.Bytes(m.TotalBytes - m.AvailableBytes)} / {SystemInfoProvider.Bytes(m.TotalBytes)}";
        }

        try
        {
            var sys = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\");
            if (sys.IsReady)
            {
                double used = 100.0 * (sys.TotalSize - sys.TotalFreeSpace) / sys.TotalSize;
                DiskPercent = used;
                DiskText = $"{used:0}% • {SystemInfoProvider.Bytes((ulong)sys.TotalFreeSpace)} bebas di {sys.Name}";
            }
        }
        catch (IOException) { DiskText = "Tidak tersedia"; }

        if (_net.Sample() is { } t)
            NetText = $"↓ {SystemInfoProvider.Bytes((ulong)t.RxBytesPerSec)}/s   ↑ {SystemInfoProvider.Bytes((ulong)t.TxBytesPerSec)}/s • {t.ActiveAdapters} adapter";

        var up = TimeSpan.FromMilliseconds(Environment.TickCount64);
        Uptime.Update(SystemInfoProvider.FormatUptime(up), up.TotalDays > 30 ? RiskLevel.Low : RiskLevel.None,
            up.TotalDays > 30 ? "Restart diperlukan agar pembaruan Windows terpasang penuh" : null);
    }

    private async Task RefreshSlowAsync()
    {
        if (_slowRunning) return;
        _slowRunning = true;
        try
        {
            var statusTask = _s.SecurityStatus.GetAsync();
            var connTask = NetworkSampler.CheckConnectivityAsync(_s.Settings.AllowConnectivityCheck);
            var lastScan = await _s.Store.GetLastScanTimeAsync();
            int openThreats = await _s.Store.CountOpenThreatsAsync();
            int scripts = await _s.Store.CountSuspiciousScriptsAsync();
            int quarantined = await Task.Run(() => _s.Quarantine.List().Count);
            var status = await statusTask;
            var conn = await connTask;
            _activation ??= await Task.Run(SystemInfoProvider.ActivationStatus);
            var disks = await Task.Run(DiskHealthSummary);
            var lastAudit = await _s.Store.GetLastAuditAsync();
            var netSnap = await new NetworkCollector().CollectAsync(checkSignatures: false);
            var netAssessed = NetworkAnalyzer.AssessConnections(netSnap.Connections, Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            int extConns = netAssessed.Count(a => a.Connection.IsExternal && a.Connection.State == "Established");
            int netFlagged = netAssessed.Count(a => a.Risk >= RiskLevel.Medium);
            NetTile.Update($"{extConns} koneksi", netFlagged > 0 ? RiskLevel.Medium : RiskLevel.None,
                netFlagged > 0 ? $"{netFlagged} perlu ditinjau di Network Security" : "Tidak ada koneksi yang ditandai");
            Notifications.Clear();
            foreach (var n in await _s.Store.GetNotificationsAsync(unreadOnly: true, 6)) Notifications.Add(n);
            OnPropertyChanged(nameof(HasNotifications));
            YaraTile.Update(_s.Yara.IsAvailable ? $"{_s.Yara.LoadedRuleCount:N0} aturan YARA" : "YARA belum aktif",
                _s.Yara.LoadedRuleCount > 100 ? RiskLevel.None : RiskLevel.Low,
                _s.HashStatus + (_s.Settings.LastUpdateCheck is { } lu ? $" • diperbarui {lu:dd MMM}" : " • buka Update Center untuk mengunduh aturan"));
            var lic = _s.License;
            var le = lic.Manager.Evaluate();
            LicenseTile.Update(
                lic.Enforced ? le.Status.ToIndonesian() : "Tidak diberlakukan",
                !lic.Enforced || le.PremiumEnabled ? RiskLevel.None : RiskLevel.High,
                !lic.Enforced ? "Buka halaman Lisensi untuk mengaktifkan"
                    : le.PremiumEnabled ? $"{(le.Token?.PlanCode == "VVIP" ? "VVIP" : "Professional")} • {le.RemainingDays} hari tersisa"
                    : "Fitur premium nonaktif — buka halaman Lisensi");
            bool rt = BackgroundMonitor.IsRunning();
            RealtimeTile.Update(rt ? "Aktif" : "Tidak aktif", rt ? RiskLevel.None : RiskLevel.Low,
                rt ? "Memantau Downloads, Desktop, Startup & pola ransomware" : "Nyalakan di halaman Perlindungan Real-time");
            if (_s.LastJunkScan is { } junk)
            {
                long jb = junk.Sum(j => j.TotalBytes);
                JunkTile.Update(AditCleaner.Core.Optimization.PerformanceAnalyzer.Fmt(jb), jb > 1L << 30 ? RiskLevel.Low : RiskLevel.None, "Bersihkan di Junk Cleaner");
            }
            else JunkTile.Update("Belum dipindai", null, "Buka Junk Cleaner untuk menghitung");
            if (_softwareCache is null || DateTime.Now - _softwareCache.Value.At > TimeSpan.FromMinutes(10))
            {
                var assessed = await Task.Run(() => AditCleaner.Core.Software.SoftwareAnalyzer.Assess(OptimizationCollectors.ReadInstalledApps(false), DateTime.Now));
                _softwareCache = (DateTime.Now, assessed.Count(a => a.Risk >= RiskLevel.Medium), assessed.Count(a => a.Outdated));
            }
            var sc = _softwareCache.Value;
            SoftwareTile.Update($"{sc.Attention} aplikasi", sc.Attention > 0 ? RiskLevel.Medium : RiskLevel.None, $"{sc.Outdated} usang/rentan • lihat Software Manager");
            if (lastAudit is null) AuditTile.Update("Belum pernah dijalankan", RiskLevel.Low, "Buka Hacking Detection untuk memeriksa tanda peretasan");
            else AuditTile.Update(lastAudit.Overall switch
                {
                    RiskLevel.None => "Tidak ada indikator",
                    RiskLevel.Low => "Risiko rendah",
                    RiskLevel.Medium => "Risiko sedang",
                    RiskLevel.High => "Risiko tinggi",
                    _ => "Risiko kritis",
                }, lastAudit.Overall, $"{lastAudit.RunAt:dd MMM yyyy HH:mm} • {lastAudit.Indicators} temuan");

            // --- Antivirus ---
            if (status.Antivirus.Count == 0) Antivirus.Update("Tidak terbaca", null, "Windows Security Center tidak melaporkan produk antivirus");
            else
            {
                var active = status.Antivirus.Where(a => a.Enabled).ToList();
                Antivirus.Update(active.Count > 0 ? string.Join(", ", active.Select(a => a.Name)) : "Tidak ada yang aktif",
                    active.Count > 0 ? (active.All(a => a.UpToDate) ? RiskLevel.None : RiskLevel.Medium) : RiskLevel.Critical,
                    active.Count > 0 && !active.All(a => a.UpToDate) ? "Definisi virus tidak up to date" : null);
            }

            // --- Defender ---
            var d = status.Defender;
            int? sigAge = d?.SignatureUpdated is { } su ? (int)(DateTime.Now - su).TotalDays : null;
            if (d is null) Defender.Update("Tidak terbaca", null, "Defender mungkin dinonaktifkan oleh antivirus lain");
            else Defender.Update(
                d.RealTimeProtection == true ? "Perlindungan real-time aktif" : "Perlindungan real-time MATI",
                d.RealTimeProtection == true ? (sigAge > 7 ? RiskLevel.Medium : RiskLevel.None) : RiskLevel.High,
                $"Signature {d.SignatureVersion ?? "?"} ({(sigAge is null ? "tanggal tidak diketahui" : $"{sigAge} hari lalu")})"
                + (d.TamperProtected == true ? " • Tamper Protection aktif" : ""));

            // --- Firewall ---
            if (status.Firewall.Count == 0) Firewall.Update("Tidak terbaca", null);
            else
            {
                var off = status.Firewall.Where(f => !f.Enabled).Select(f => f.Name).ToList();
                Firewall.Update(off.Count == 0 ? "Aktif di semua profil" : "Mati: " + string.Join(", ", off),
                    off.Count == 0 ? RiskLevel.None : RiskLevel.High,
                    string.Join(" • ", status.Firewall.Select(f => $"{f.Name}: {(f.Enabled ? "on" : "off")}")));
            }

            Internet.Update(conn switch
            {
                NetworkSampler.Connectivity.Internet => "Terhubung ke internet",
                NetworkSampler.Connectivity.LocalOnly => "Jaringan lokal saja",
                NetworkSampler.Connectivity.NoNetwork => "Tidak ada jaringan",
                _ => "Terhubung (cek internet dimatikan)",
            }, conn == NetworkSampler.Connectivity.Internet ? RiskLevel.None : conn == NetworkSampler.Connectivity.Unknown ? null : RiskLevel.Low);

            int? daysSinceScan = lastScan is null ? null : (int)(DateTimeOffset.Now - lastScan.Value).TotalDays;
            LastScan.Update(lastScan?.ToString("dd MMM yyyy HH:mm") ?? "Belum pernah",
                daysSinceScan is null || daysSinceScan > 14 ? RiskLevel.Low : RiskLevel.None,
                daysSinceScan is null ? "Jalankan Quick Scan untuk memulai" : $"{daysSinceScan} hari lalu");
            Threats.Update(openThreats.ToString(), openThreats == 0 ? RiskLevel.None : RiskLevel.Critical,
                openThreats == 0 ? "Dari scan terakhir" : "Buka hasil scan untuk meninjau");
            Scripts.Update(scripts.ToString(), scripts == 0 ? RiskLevel.None : RiskLevel.High);
            Quarantined.Update(quarantined.ToString(), RiskLevel.None);
            Activation.Update(_activation, _activation.StartsWith("Aktif") ? RiskLevel.None : RiskLevel.Low);

            if (disks.Count == 0) DiskHealth.Update("Tidak terbaca", null);
            else
            {
                bool bad = disks.Any(x => x.Health != "Sehat");
                DiskHealth.Update(bad ? "Perlu perhatian" : "Sehat", bad ? RiskLevel.High : RiskLevel.None,
                    string.Join(" • ", disks.Select(x => $"{x.Name}: {x.Health}")));
            }

            // --- Score ---
            var result = SecurityScore.Compute(new SecurityScore.Inputs(
                status.AnyAntivirusActive, d?.RealTimeProtection ?? (status.AnyAntivirusActive == true ? true : null),
                status.FirewallAllOn, sigAge, openThreats, scripts, daysSinceScan, lastAudit?.Overall));
            Score = result.Score;
            ScoreLevel = result.Level;
            ScoreTitle = result.Level switch
            {
                RiskLevel.None => "Aman",
                RiskLevel.Low => "Cukup aman",
                RiskLevel.Medium => "Perlu perhatian",
                RiskLevel.High => "Berisiko",
                _ => "Kritis",
            };
            ScoreReasons.Clear();
            foreach (var r in result.Reasons) ScoreReasons.Add(r);
            if (result.UnknownInputs > 0) ScoreReasons.Add($"{result.UnknownInputs} status tidak dapat dibaca dan tidak dihitung");
            if (ScoreReasons.Count == 0) ScoreReasons.Add("Tidak ada masalah keamanan yang terdeteksi pada pemeriksaan ini.");
        }
        catch (Exception ex)
        {
            _s.Log.Error("Dashboard refresh failed", ex);
        }
        finally { _slowRunning = false; }
    }

    private static List<(string Name, string Health)> DiskHealthSummary() =>
        new SystemInfoProvider().DiskHealth();
}
