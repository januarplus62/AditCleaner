using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Hardware;
using AditCleaner.Licensing;
using AditCleaner.Core.Models;
using AditCleaner.Core.Monitoring;
using AditCleaner.Core.Quarantine;
using AditCleaner.Core.Scanning;
using AditCleaner.Core.Scheduling;
using AditCleaner.Data;
using AditCleaner.Windows;

namespace AditCleaner.App.ViewModels;

// ============================================================================ Hardware Health

public sealed class HardwareHealthViewModel(AppServices s) : PageViewModel
{
    private bool _busy, _loaded;
    private string _status = "Belum diperiksa.";
    private int _score = -1;
    private SecurityIndicator? _selected;

    public override string Title => "Hardware Health";
    public ObservableCollection<DiskHealth> Disks { get; } = new();
    public ObservableCollection<ThermalReading> Thermals { get; } = new();
    public ObservableCollection<BatteryHealth> Batteries { get; } = new();
    public ObservableCollection<SecurityIndicator> Findings { get; } = new();
    public ObservableCollection<BatteryHistoryPoint> History { get; } = new();
    public ObservableCollection<string> Unavailable { get; } = new();
    public PointCollection HistoryLine { get; private set; } = new();
    public string HistoryRange { get; private set; } = "";
    public bool HasBattery => Batteries.Count > 0;
    public bool HasHistory => History.Count >= 2;
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public int Score { get => _score; private set { Set(ref _score, value); OnPropertyChanged(nameof(ScoreText)); OnPropertyChanged(nameof(ScoreRisk)); } }
    public string ScoreText => Score < 0 ? "-" : Score.ToString();
    public RiskLevel ScoreRisk => Score >= 90 ? RiskLevel.None : Score >= 70 ? RiskLevel.Low : Score >= 40 ? RiskLevel.Medium : RiskLevel.High;
    public SecurityIndicator? Selected { get => _selected; set => Set(ref _selected, value); }
    public bool IsElevated => s.IsElevated;

    public AsyncRelayCommand CheckCommand => _check ??= new AsyncRelayCommand(CheckAsync, () => !IsBusy);
    private AsyncRelayCommand? _check;

    public override async Task OnNavigatedToAsync()
    {
        if (!_loaded) await CheckAsync();
    }

    private async Task CheckAsync()
    {
        IsBusy = true;
        Status = "Membaca sensor disk, suhu dan baterai…";
        try
        {
            var r = await MonitoringTasks.CheckHardwareAsync(s);
            _loaded = true;
            Replace(Disks, r.Snapshot.Disks);
            Replace(Thermals, r.Snapshot.Thermals);
            Replace(Batteries, r.Snapshot.Batteries);
            Replace(Findings, r.Findings.OrderByDescending(f => f.Risk));
            Replace(Unavailable, r.Snapshot.Unavailable);
            Replace(History, r.History);
            Selected = Findings.FirstOrDefault();
            Score = HardwareAnalyzer.Score(r.Findings);
            BuildChart(r.History);
            Status = $"Diperiksa {r.Snapshot.At:dd MMM yyyy HH:mm} • {Disks.Count} disk • {Thermals.Count} sensor suhu • {Batteries.Count} baterai"
                     + (s.IsElevated ? "" : " • Jalankan sebagai Administrator untuk data SMART, suhu dan keausan disk yang lengkap.");
            foreach (var p in new[] { nameof(HasBattery), nameof(HasHistory), nameof(HistoryLine), nameof(HistoryRange) }) OnPropertyChanged(p);
        }
        finally { IsBusy = false; }
    }

    private void BuildChart(IReadOnlyList<BatteryHistoryPoint> h)
    {
        HistoryLine = new PointCollection();
        if (h.Count < 2) { HistoryRange = ""; return; }
        double w = 560, height = 110;
        var t0 = h[0].At; double span = Math.Max(1, (h[^1].At - t0).TotalHours);
        double min = Math.Floor(Math.Min(h.Min(p => p.HealthPercent), 100) / 10) * 10 - 5, max = 100;
        foreach (var p in h)
            HistoryLine.Add(new Point((p.At - t0).TotalHours / span * w, height - (p.HealthPercent - min) / (max - min) * height));
        HistoryRange = $"{h[0].At:dd MMM yyyy}: {h[0].HealthPercent:N1}%   →   {h[^1].At:dd MMM yyyy}: {h[^1].HealthPercent:N1}%   (skala {min:N0}–100%)";
    }

    internal static void Replace<T>(ObservableCollection<T> c, IEnumerable<T> items)
    {
        c.Clear();
        foreach (var i in items) c.Add(i);
    }
}

// ============================================================================ Interception (sniffing) detection

public sealed class InterceptionViewModel(AppServices s) : PageViewModel
{
    private bool _busy, _loaded;
    private string _status = "Belum diperiksa.";
    private SecurityIndicator? _selected;

    public override string Title => "Deteksi Penyadapan";
    public ObservableCollection<SecurityIndicator> Findings { get; } = new();
    public ObservableCollection<GatewayState> Gateways { get; } = new();
    public ObservableCollection<AdapterState> Adapters { get; } = new();
    public ObservableCollection<RootRow> Roots { get; } = new();
    public string DnsText { get; private set; } = "-";
    public string ProxyText { get; private set; } = "-";
    public string BaselineText { get; private set; } = "";
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public SecurityIndicator? Selected { get => _selected; set => Set(ref _selected, value); }

    public sealed record RootRow(RootCertInfo Cert, string Category)
    {
        public string Name => Cert.SimpleName;
        public string Store => Cert.StoreText;
        public string Valid => $"{Cert.NotBefore:dd MMM yyyy} – {Cert.NotAfter:dd MMM yyyy}";
        public string Thumbprint => Cert.Thumbprint;
    }

    public AsyncRelayCommand CheckCommand => _check ??= new AsyncRelayCommand(CheckAsync, () => !IsBusy);
    private AsyncRelayCommand? _check;
    public RelayCommand OpenCertMgrCommand { get; } = new(() => Process.Start(new ProcessStartInfo("certmgr.msc") { UseShellExecute = true }));

    public override async Task OnNavigatedToAsync()
    {
        if (!_loaded) await CheckAsync();
    }

    private async Task CheckAsync()
    {
        IsBusy = true;
        Status = "Membaca gateway, ARP, DNS, proxy, adapter dan sertifikat root…";
        try
        {
            var r = await MonitoringTasks.CheckNetworkAsync(s);
            _loaded = true;
            HardwareHealthViewModel.Replace(Findings, r.Changes.Concat(r.RootAudit).OrderByDescending(f => f.Risk));
            HardwareHealthViewModel.Replace(Gateways, r.Current.Gateways);
            HardwareHealthViewModel.Replace(Adapters, r.Current.Adapters.Where(a => a.Status == "Up"));
            HardwareHealthViewModel.Replace(Roots, r.Current.RootCerts
                .Select(c => new RootRow(c, RootCertificateAuditor.Classify(c).Category switch
                {
                    RootCategory.PublicCa => "CA publik", RootCategory.Microsoft => "Microsoft", RootCategory.SecurityProduct => "Produk keamanan",
                    RootCategory.InterceptionTool => "Alat penyadap HTTPS", RootCategory.KnownMalicious => "Berbahaya (dikenal)", _ => "Tidak dikenal",
                }))
                .OrderBy(x => x.Category is "CA publik" or "Microsoft").ThenBy(x => x.Name));
            Selected = Findings.FirstOrDefault();
            DnsText = r.Current.DnsServers.Count == 0 ? "-" : string.Join(", ", r.Current.DnsServers);
            ProxyText = r.Current.Proxy ?? "Tidak memakai proxy";
            BaselineText = r.Previous is null
                ? "Ini pemeriksaan pertama: kondisi jaringan disimpan sebagai acuan. Perubahan akan dilaporkan pada pemeriksaan berikutnya (manual, terjadwal, atau oleh perlindungan real-time)."
                : $"Dibandingkan dengan kondisi {r.Previous.At:dd MMM yyyy HH:mm}. Setiap perubahan dilaporkan satu kali, lalu kondisi baru menjadi acuan.";
            Status = Findings.Any(f => f.Risk >= RiskLevel.Medium)
                ? $"{Findings.Count(f => f.Risk >= RiskLevel.Medium)} hal perlu diperiksa."
                : "Tidak ada tanda penyadapan yang terdeteksi." + (r.Current.RootCertsRead ? "" : " (Sertifikat root tidak dapat dibaca.)");
            foreach (var p in new[] { nameof(DnsText), nameof(ProxyText), nameof(BaselineText) }) OnPropertyChanged(p);
        }
        finally { IsBusy = false; }
    }
}

// ============================================================================ System changes (scan comparison)

public sealed class SystemChangesViewModel(AppServices s) : PageViewModel
{
    private bool _busy, _onlyImportant;
    private string _status = "";
    private SqliteStore.SnapshotRow? _baseRow;
    private List<ChangeItem> _all = new();

    public override string Title => "Perubahan Sistem";
    public ObservableCollection<ChangeItem> Changes { get; } = new();
    public ObservableCollection<SqliteStore.SnapshotRow> Snapshots { get; } = new();
    public ObservableCollection<string> Counts { get; } = new();
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public bool OnlyImportant { get => _onlyImportant; set { if (Set(ref _onlyImportant, value)) Filter(); } }
    public SqliteStore.SnapshotRow? BaseRow { get => _baseRow; set => Set(ref _baseRow, value); }

    public AsyncRelayCommand TakeCommand => _take ??= new AsyncRelayCommand(TakeAsync, () => !IsBusy);
    public AsyncRelayCommand CompareCommand => _cmp ??= new AsyncRelayCommand(CompareSelectedAsync, () => !IsBusy && BaseRow is not null && Snapshots.Count >= 2);
    private AsyncRelayCommand? _take, _cmp;

    public override async Task OnNavigatedToAsync()
    {
        await LoadSnapshotsAsync();
        if (Snapshots.Count >= 2 && _all.Count == 0)
        {
            BaseRow = Snapshots[1];
            await CompareSelectedAsync();
        }
        else if (Snapshots.Count == 0) Status = "Belum ada snapshot. Tekan \"Ambil snapshot & bandingkan\" untuk membuat acuan pertama.";
        else if (Snapshots.Count == 1) Status = $"Satu snapshot tersimpan ({Snapshots[0].At:dd MMM yyyy HH:mm}). Ambil snapshot lagi nanti untuk melihat perubahan.";
    }

    private async Task LoadSnapshotsAsync()
    {
        var rows = await s.Store.GetSnapshotsAsync(MonitoringTasks.KindSystem, 60);
        HardwareHealthViewModel.Replace(Snapshots, rows);
    }

    private async Task TakeAsync()
    {
        IsBusy = true;
        Status = "Mengambil snapshot: startup, software, port, layanan, task terjadwal, sertifikat root…";
        try
        {
            var r = await MonitoringTasks.CheckSystemAsync(s);
            await LoadSnapshotsAsync();
            BaseRow = Snapshots.Count > 1 ? Snapshots[1] : null;
            Show(r.Current, r.Previous, r.Changes);
        }
        finally { IsBusy = false; }
    }

    private async Task CompareSelectedAsync()
    {
        if (BaseRow is null || Snapshots.Count == 0) return;
        var latest = SystemSnapshot.FromJson(Snapshots[0].Json);
        var basis = SystemSnapshot.FromJson(BaseRow.Json);
        if (latest is null || basis is null) { Status = "Snapshot tidak dapat dibaca."; return; }
        var changes = await Task.Run(() => SnapshotComparer.Compare(basis, latest));
        Show(latest, basis, changes);
    }

    private void Show(SystemSnapshot current, SystemSnapshot? previous, List<ChangeItem> changes)
    {
        _all = changes;
        Filter();
        HardwareHealthViewModel.Replace(Counts, SystemSnapshot.Categories.All.Select(c =>
            current.Unreadable.Contains(c) ? $"{c}: tidak terbaca" : $"{c}: {current.Items.Count(i => i.Category == c):N0}"));
        Status = previous is null
            ? $"Snapshot pertama disimpan ({current.At:dd MMM yyyy HH:mm}). Perubahan akan terlihat pada snapshot berikutnya."
            : $"Snapshot {current.At:dd MMM yyyy HH:mm} dibandingkan dengan {previous.At:dd MMM yyyy HH:mm}: {SnapshotComparer.Summary(changes)}"
              + (current.Unreadable.Count > 0 ? $" • Tidak terbaca: {string.Join(", ", current.Unreadable)}" : "");
    }

    private void Filter() => HardwareHealthViewModel.Replace(Changes, OnlyImportant ? _all.Where(c => c.Risk >= RiskLevel.Medium) : _all);
}

// ============================================================================ Real-time protection

public sealed class RealtimeViewModel : PageViewModel
{
    private readonly AppServices _s;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private bool _running, _autoStart, _useDefender;
    private int _netMinutes;
    private string _status = "", _autoStartText = "";
    private SqliteStore.NotificationRow? _selected;

    public RealtimeViewModel(AppServices s)
    {
        _s = s;
        _useDefender = s.Settings.RealtimeUseDefender;
        _netMinutes = s.Settings.NetworkWatchMinutes;
        var (scan, behaviour) = BackgroundMonitor.Folders();
        ScanFolders = scan;
        BehaviourFolders = behaviour;
        _timer.Tick += (_, _) => RefreshRunning();
        StartCommand = new AsyncRelayCommand(StartAsync, () => !IsRunning);
        StopCommand = new AsyncRelayCommand(StopAsync, () => IsRunning);
        EnableAutoStartCommand = new AsyncRelayCommand(EnableAutoStartAsync, () => !AutoStart);
        DisableAutoStartCommand = new AsyncRelayCommand(DisableAutoStartAsync, () => AutoStart);
        SaveCommand = new AsyncRelayCommand(SaveAsync);
        RefreshCommand = new AsyncRelayCommand(LoadAsync);
        QuarantineCommand = new AsyncRelayCommand(QuarantineAsync, () => SelectedPath is not null && File.Exists(SelectedPath));
        OpenRansomwareProtectionCommand = new RelayCommand(() => Process.Start(new ProcessStartInfo("windowsdefender://ransomwareprotection") { UseShellExecute = true }));
    }

    public override string Title => "Perlindungan Real-time";
    public IReadOnlyList<string> ScanFolders { get; }
    public IReadOnlyList<string> BehaviourFolders { get; }
    public ObservableCollection<SqliteStore.NotificationRow> Events { get; } = new();
    public bool IsRunning { get => _running; private set { if (Set(ref _running, value)) OnPropertyChanged(nameof(StateText)); } }
    public string StateText => IsRunning ? "AKTIF — file baru sedang dipantau" : "TIDAK AKTIF";
    public bool AutoStart { get => _autoStart; private set => Set(ref _autoStart, value); }
    public string AutoStartText { get => _autoStartText; private set => Set(ref _autoStartText, value); }
    public bool UseDefender { get => _useDefender; set => Set(ref _useDefender, value); }
    public int NetworkWatchMinutes { get => _netMinutes; set => Set(ref _netMinutes, Math.Clamp(value, 5, 240)); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public SqliteStore.NotificationRow? Selected { get => _selected; set { Set(ref _selected, value); OnPropertyChanged(nameof(SelectedPath)); } }
    /// <summary>The file path stored as the last line of a "file flagged" notification.</summary>
    public string? SelectedPath => Selected?.Body?.Split('\n').LastOrDefault() is { } l && Path.IsPathRooted(l) ? l : null;

    public AsyncRelayCommand StartCommand { get; }
    public AsyncRelayCommand StopCommand { get; }
    public AsyncRelayCommand EnableAutoStartCommand { get; }
    public AsyncRelayCommand DisableAutoStartCommand { get; }
    public AsyncRelayCommand SaveCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand QuarantineCommand { get; }
    public RelayCommand OpenRansomwareProtectionCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        await LoadAsync();
        _timer.Start();
    }

    public override Task OnNavigatedFromAsync()
    {
        _timer.Stop();
        return Task.CompletedTask;
    }

    private void RefreshRunning() => IsRunning = BackgroundMonitor.IsRunning();

    private async Task LoadAsync()
    {
        RefreshRunning();
        var t = await Task.Run(ScheduledTaskService.GetMonitor);
        AutoStart = t.Exists && t.Enabled;
        AutoStartText = !t.Exists ? "Tidak dimulai otomatis saat login."
            : !string.Equals(t.Command, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ? $"⚠ Task login menunjuk ke lokasi lain: {t.Command}. Aktifkan ulang agar memakai lokasi saat ini."
            : t.Enabled ? "Dimulai otomatis setiap kali Anda login (Task Scheduler → AditCleaner → RealtimeMonitor)." : "Task login ada tetapi dinonaktifkan di Task Scheduler.";
        var rows = (await _s.Store.GetNotificationsBySourceAsync(BackgroundMonitor.NotificationSource, 100))
            .Concat(await _s.Store.GetNotificationsBySourceAsync("NetworkWatch", 30)).OrderByDescending(r => r.At).Take(100);
        HardwareHealthViewModel.Replace(Events, rows);
    }

    private async Task StartAsync()
    {
        if (!_s.License.Allowed(Features.RealtimeProtection))
        {
            Dialogs.Error("Perlindungan real-time adalah fitur premium. Buka halaman Lisensi untuk mengaktifkan lisensi Professional atau VVIP Anda.");
            return;
        }
        await SaveAsync();
        BackgroundMonitor.StartProcess();
        for (int i = 0; i < 20 && !BackgroundMonitor.IsRunning(); i++) await Task.Delay(250);
        RefreshRunning();
        Status = IsRunning ? "Perlindungan real-time berjalan di latar belakang. Menutup jendela Adit Cleaner tidak menghentikannya." : "Monitor sedang dimulai (memuat aturan deteksi)…";
    }

    private async Task StopAsync()
    {
        if (!Dialogs.Confirm("Hentikan perlindungan real-time?\n\nFile baru di Downloads/Desktop/Startup tidak akan diperiksa sampai Anda menyalakannya lagi (atau login berikutnya bila mulai otomatis aktif).", "Hentikan", warning: true))
            return;
        BackgroundMonitor.RequestStop();
        for (int i = 0; i < 40 && BackgroundMonitor.IsRunning(); i++) await Task.Delay(250);
        RefreshRunning();
        await _s.Store.AddAuditAsync("RealtimeMonitor", "stop-request", null);
        Status = IsRunning ? "Monitor sedang berhenti…" : "Perlindungan real-time dihentikan.";
    }

    private async Task EnableAutoStartAsync()
    {
        if (!_s.License.Allowed(Features.RealtimeProtection))
        {
            Dialogs.Error("Perlindungan real-time adalah fitur premium. Buka halaman Lisensi untuk mengaktifkannya.");
            return;
        }
        string exe = Environment.ProcessPath ?? "";
        if (!Dialogs.Confirm($"Mulai perlindungan real-time otomatis setiap kali Anda login?\n\nTask Windows akan dibuat di Task Scheduler (folder AditCleaner, nama RealtimeMonitor) yang menjalankan:\n{exe} --monitor\n\nTask berjalan sebagai akun Anda tanpa hak Administrator dan bisa dihapus kapan saja dari halaman ini.", "Mulai otomatis", warning: false))
            return;
        try
        {
            await Task.Run(() => ScheduledTaskService.SaveMonitor(exe));
            await _s.Store.AddAuditAsync("RealtimeAutoStart", "enabled", exe);
            if (!BackgroundMonitor.IsRunning()) await StartAsync();
        }
        catch (Exception ex) { Dialogs.Error("Task login tidak dapat dibuat: " + ex.Message); }
        await LoadAsync();
    }

    private async Task DisableAutoStartAsync()
    {
        if (!Dialogs.Confirm("Hapus task login? Perlindungan real-time tidak akan menyala otomatis lagi (yang sedang berjalan tetap aktif sampai dihentikan).", "Mulai otomatis", warning: false)) return;
        await Task.Run(ScheduledTaskService.DeleteMonitor);
        await _s.Store.AddAuditAsync("RealtimeAutoStart", "disabled", null);
        await LoadAsync();
    }

    private async Task SaveAsync()
    {
        bool changed = _s.Settings.RealtimeUseDefender != UseDefender || _s.Settings.NetworkWatchMinutes != NetworkWatchMinutes;
        _s.Settings.RealtimeUseDefender = UseDefender;
        _s.Settings.NetworkWatchMinutes = NetworkWatchMinutes;
        await _s.Store.SaveSettingsAsync(_s.Settings);
        if (changed && IsRunning) Status = "Pengaturan disimpan. Hentikan lalu nyalakan lagi monitor agar pengaturan baru dipakai.";
        else if (changed) Status = "Pengaturan disimpan.";
    }

    private async Task QuarantineAsync()
    {
        var path = SelectedPath!;
        Status = "Memeriksa ulang file…";
        var (detections, _) = await _s.Engine.ScanSingleFileAsync(path, new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = _s.Settings.ConfirmWithDefender });
        var top = detections.Where(d => !d.IsArchiveEntry).OrderByDescending(d => d.Risk).FirstOrDefault() ?? detections.OrderByDescending(d => d.Risk).FirstOrDefault();
        if (top is null || top.Verdict < Verdict.Suspicious)
        {
            Status = "";
            Dialogs.Info("Pemeriksaan ulang tidak menemukan masalah pada file ini lagi (misalnya aturan deteksi sudah diperbarui). File tidak dikarantina.");
            return;
        }
        bool system = CriticalPathGuard.IsProtectedSystemPath(path);
        if (system)
        {
            Dialogs.Error("File ini berada di folder sistem Windows. Gunakan halaman scan untuk menanganinya.");
            return;
        }
        string reasons = string.Join("\n• ", top.Findings.OrderByDescending(f => f.Risk).Take(4).Select(f => f.Title));
        if (!Dialogs.Confirm($"Karantina file berikut?\n\n{path}\n\nAlasan:\n• {reasons}\n\nFile dipindahkan ke karantina terenkripsi dan bisa dipulihkan kapan saja.", "Karantina")) { Status = ""; return; }
        try
        {
            var rec = await Task.Run(() => _s.Quarantine.QuarantineFile(path, top));
            await _s.Store.UpsertQuarantineAsync(rec, "Quarantined");
            await _s.Store.AddAuditAsync("Quarantine", path, "Perlindungan real-time");
            Status = "File dikarantina.";
            _s.NotifyDataChanged();
        }
        catch (QuarantineException ex) { Dialogs.Error(ex.Message); }
        catch (UnauthorizedAccessException) { Dialogs.Error("Akses ditolak. Coba jalankan Adit Cleaner sebagai Administrator."); }
    }
}
