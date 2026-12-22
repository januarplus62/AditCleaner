using System.IO;
using System.Collections.ObjectModel;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Scheduling;
using AditCleaner.Core.Updates;
using AditCleaner.Windows;

namespace AditCleaner.App.ViewModels;

public sealed class UpdateSourceRow(UpdateSource source, AppServices s) : ObservableObject
{
    private bool _enabled = s.Settings.EnabledUpdateSources.Contains(source.Id);
    private string? _authKeyInput;
    private string? _lastMessage;

    public UpdateSource Source { get; } = source;
    public string Name => Source.Name;
    public string Description => Source.Description;
    public string License => Source.License;
    public string Publisher => Source.Publisher;
    public string Url => Source.UrlTemplate.Replace("{AUTH_KEY}", "<Auth-Key>");
    public bool RequiresAuthKey => Source.RequiresAuthKey;
    public string? AuthKeyHelp => Source.AuthKeyHelp;
    public bool HasAuthKey => s.GetAuthKey(Source.Id) is not null;
    public string Integrity => Source.PublisherSigned
        ? "Tanda tangan digital penerbit diverifikasi"
        : "Penerbit tidak menyediakan tanda tangan digital — integritas dijamin HTTPS, hash SHA-256 dicatat, dan isi divalidasi (compile/parse) sebelum dipakai.";

    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }
    public string? AuthKeyInput { get => _authKeyInput; set => Set(ref _authKeyInput, value); }
    public string? LastMessage { get => _lastMessage; set => Set(ref _lastMessage, value); }

    public string ActiveText
    {
        get
        {
            var a = s.Updates.ActiveInfo(Source.Id);
            if (a is null) return "Belum pernah diunduh";
            string items = Source.Kind == UpdateKind.YaraRules ? $"{a.Items:N0} aturan" : $"{a.Items:N0} hash";
            return $"Versi {a.Version} • {items} • diunduh {a.DownloadedAt:dd MMM yyyy HH:mm} • SHA-256 {a.Sha256[..16]}…";
        }
    }

    public int VersionCount => s.Updates.Versions(Source.Id).Count;
    public void Refresh()
    {
        OnPropertyChanged(nameof(ActiveText));
        OnPropertyChanged(nameof(VersionCount));
        OnPropertyChanged(nameof(HasAuthKey));
    }
}

public sealed class UpdateCenterViewModel : PageViewModel
{
    private readonly AppServices _s;
    private bool _busy;
    private string? _status;

    public UpdateCenterViewModel(AppServices services)
    {
        _s = services;
        foreach (var src in services.Updates.Sources) Sources.Add(new UpdateSourceRow(src, services));
        AutoUpdate = services.Settings.AutoUpdateOnStart;
        AppRepo = services.Settings.AppUpdateRepo;
        UpdateAllCommand = new AsyncRelayCommand(UpdateAllAsync, () => !IsBusy);
        UpdateOneCommand = new AsyncRelayCommand(p => UpdateOneAsync((UpdateSourceRow)p!), _ => !IsBusy);
        RollbackCommand = new AsyncRelayCommand(p => RollbackAsync((UpdateSourceRow)p!), p => !IsBusy && p is UpdateSourceRow { VersionCount: > 1 });
        SaveCommand = new AsyncRelayCommand(SaveAsync, () => !IsBusy);
        SaveKeyCommand = new AsyncRelayCommand(p => SaveKeyAsync((UpdateSourceRow)p!));
    }

    public override string Title => "Update Center";
    public ObservableCollection<UpdateSourceRow> Sources { get; } = new();
    public ObservableCollection<AditCleaner.Data.SqliteStore.UpdateHistoryRow> History { get; } = new();
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public bool AutoUpdate { get; set; }
    public string YaraStatus => _s.YaraStatus;
    public string HashStatus => _s.HashStatus;
    public string SignatureStatus => $"Database signature bawaan versi {_s.Signatures.Version}";
    public string AppVersion => $"Adit Cleaner {_s.Version}";
    public string LastCheck => _s.Settings.LastUpdateCheck is { } t ? $"Pemeriksaan terakhir: {t:dd MMM yyyy HH:mm}" : "Belum pernah diperiksa";

    public AsyncRelayCommand UpdateAllCommand { get; }
    public AsyncRelayCommand UpdateOneCommand { get; }
    public AsyncRelayCommand RollbackCommand { get; }
    public AsyncRelayCommand SaveCommand { get; }
    public AsyncRelayCommand SaveKeyCommand { get; }

    // ---- Adit Cleaner itself ----
    private string? _appRepo, _appStatus;
    private AppReleaseInfo? _latest;
    public string? AppRepo { get => _appRepo; set => Set(ref _appRepo, value); }
    public string? AppStatus { get => _appStatus; private set => Set(ref _appStatus, value); }
    public bool CanInstallApp => _latest is not null && AppUpdater.IsNewer(_latest.Version, _s.CurrentVersion) && _latest.InstallerUrl is not null;
    public AsyncRelayCommand CheckAppCommand => _checkApp ??= new AsyncRelayCommand(CheckAppAsync, () => !IsBusy);
    public AsyncRelayCommand InstallAppCommand => _installApp ??= new AsyncRelayCommand(InstallAppAsync, () => !IsBusy && CanInstallApp);
    private AsyncRelayCommand? _checkApp, _installApp;

    private async Task CheckAppAsync()
    {
        var repo = AppRepo?.Trim();
        if (!AppUpdater.IsValidRepo(repo)) { AppStatus = "Isi repositori GitHub rilis dengan format pemilik/nama, misalnya namaanda/AditCleaner."; return; }
        _s.Settings.AppUpdateRepo = repo;
        await _s.Store.SaveSettingsAsync(_s.Settings);
        IsBusy = true;
        AppStatus = "Memeriksa rilis terbaru di GitHub…";
        try
        {
            _latest = await _s.AppUpdater.GetLatestAsync(repo!);
            _s.Settings.LastAppUpdateCheck = DateTimeOffset.Now;
            await _s.Store.SaveSettingsAsync(_s.Settings);
            AppStatus = AppUpdater.IsNewer(_latest.Version, _s.CurrentVersion)
                ? $"Versi baru tersedia: {_latest.Version.ToString(3)} (Anda memakai {_s.CurrentVersion.ToString(3)}). "
                  + (_latest.InstallerUrl is null ? "Rilis ini tidak memuat AditCleanerSetup*.exe." : _latest.ChecksumUrl is null ? "Rilis ini tidak memuat SHA256SUMS.txt sehingga tidak dapat diverifikasi." : $"Installer: {_latest.InstallerName}.")
                : $"Anda sudah memakai versi terbaru ({_s.CurrentVersion.ToString(3)}). Rilis terbaru di GitHub: {_latest.Tag}.";
        }
        catch (Exception ex) { _latest = null; AppStatus = "Pemeriksaan gagal: " + ex.Message; }
        finally { IsBusy = false; OnPropertyChanged(nameof(CanInstallApp)); }
    }

    private async Task InstallAppAsync()
    {
        var rel = _latest!;
        if (!Dialogs.Confirm($"Unduh dan pasang Adit Cleaner {rel.Version.ToString(3)}?\n\nSumber: {rel.HtmlUrl}\nFile: {rel.InstallerName}\n\nFile hanya disimpan bila SHA-256-nya cocok dengan SHA256SUMS.txt di rilis. Setelah itu installer dibuka dan Adit Cleaner ditutup.", "Pembaruan aplikasi", warning: false))
            return;
        IsBusy = true;
        try
        {
            AppStatus = "Mengunduh dan memverifikasi…";
            var path = await _s.AppUpdater.DownloadVerifiedAsync(rel);
            var sig = AditCleaner.Core.Platform.Authenticode.Check(path);
            await _s.Store.AddAuditAsync("AppUpdate", rel.Tag, $"downloaded {path} signature {sig}");
            if (sig == AditCleaner.Core.Audit.SignatureStatus.Invalid)
            {
                try { File.Delete(path); } catch (IOException) { }
                AppStatus = "Tanda tangan digital installer RUSAK (file mungkin dimodifikasi). File dihapus dan tidak dijalankan.";
                return;
            }
            if (sig != AditCleaner.Core.Audit.SignatureStatus.Signed && !Dialogs.Confirm("SHA-256 cocok, tetapi installer ini TIDAK ditandatangani secara digital, jadi Windows SmartScreen mungkin memberi peringatan. Lanjutkan hanya bila repositori ini milik Anda atau Anda percayai.\n\nJalankan installer?", "Installer tanpa tanda tangan"))
            {
                AppStatus = $"Installer terverifikasi disimpan di {path}, tidak dijalankan.";
                return;
            }
            BackgroundMonitor.RequestStop();
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true });
            System.Windows.Application.Current.Shutdown();
        }
        catch (Exception ex) { AppStatus = "Pembaruan gagal: " + ex.Message; }
        finally { IsBusy = false; }
    }

    public override async Task OnNavigatedToAsync()
    {
        await _s.DetectionContentReady;
        await RefreshAsync();
    }

    private async Task RefreshAsync()
    {
        foreach (var r in Sources) r.Refresh();
        History.Clear();
        foreach (var h in await _s.Store.GetUpdateHistoryAsync(50)) History.Add(h);
        foreach (var p in new[] { nameof(YaraStatus), nameof(HashStatus), nameof(LastCheck) }) OnPropertyChanged(p);
    }

    private async Task SaveAsync()
    {
        var before = _s.Settings.EnabledUpdateSources.ToHashSet();
        _s.Settings.EnabledUpdateSources = Sources.Where(r => r.Enabled).Select(r => r.Source.Id).ToList();
        _s.Settings.AutoUpdateOnStart = AutoUpdate;
        await _s.Store.SaveSettingsAsync(_s.Settings);
        await _s.Store.AddAuditAsync("UpdateSourcesChanged", string.Join(",", _s.Settings.EnabledUpdateSources), null);
        if (!before.SetEquals(_s.Settings.EnabledUpdateSources))
        {
            IsBusy = true;
            Status = "Memuat ulang aturan deteksi…";
            try { await Task.Run(_s.ReloadDetectionContent); }
            finally { IsBusy = false; }
        }
        Status = "Pengaturan Update Center disimpan.";
        await RefreshAsync();
    }

    private async Task SaveKeyAsync(UpdateSourceRow row)
    {
        await _s.SetAuthKeyAsync(row.Source.Id, row.AuthKeyInput);
        await _s.Store.AddAuditAsync("AuthKeyChanged", row.Source.Id, string.IsNullOrWhiteSpace(row.AuthKeyInput) ? "removed" : "set");
        row.AuthKeyInput = null;
        row.Refresh();
        Status = row.HasAuthKey ? $"Auth-Key untuk {row.Name} disimpan terenkripsi (DPAPI)." : $"Auth-Key untuk {row.Name} dihapus.";
    }

    private async Task UpdateAllAsync()
    {
        await SaveAsync();
        if (_s.Settings.EnabledUpdateSources.Count == 0) { Status = "Aktifkan minimal satu sumber terlebih dahulu."; return; }
        IsBusy = true;
        try
        {
            var results = await _s.RunUpdatesAsync(new Progress<string>(m => Status = m));
            foreach (var r in results)
                if (Sources.FirstOrDefault(x => x.Source.Id == r.SourceId) is { } row) row.LastMessage = $"{StatusText(r.Status)}: {r.Message}";
            Status = $"Selesai • {_s.YaraStatus} • {_s.HashStatus}";
        }
        finally { IsBusy = false; await RefreshAsync(); }
    }

    private async Task UpdateOneAsync(UpdateSourceRow row)
    {
        IsBusy = true;
        try
        {
            Status = $"Memperbarui {row.Name}…";
            var r = await _s.Updates.UpdateAsync(row.Source.Id);
            await _s.Store.AddUpdateHistoryAsync(r);
            row.LastMessage = $"{StatusText(r.Status)}: {r.Message}";
            if (r.Status == UpdateStatus.Updated && row.Enabled) await Task.Run(_s.ReloadDetectionContent);
            Status = row.Enabled || r.Status != UpdateStatus.Updated ? row.LastMessage : row.LastMessage + " (sumber belum diaktifkan — centang dan simpan agar dipakai)";
        }
        finally { IsBusy = false; await RefreshAsync(); }
    }

    private async Task RollbackAsync(UpdateSourceRow row)
    {
        if (!Dialogs.Confirm($"Kembalikan {row.Name} ke versi sebelumnya?\n\nVersi saat ini tetap disimpan dan bisa diaktifkan lagi dengan memperbarui.", "Rollback", warning: false))
            return;
        IsBusy = true;
        try
        {
            var r = _s.Updates.Rollback(row.Source.Id);
            await _s.Store.AddUpdateHistoryAsync(r);
            row.LastMessage = r.Message;
            if (r.Status == UpdateStatus.RolledBack) await Task.Run(_s.ReloadDetectionContent);
            Status = r.Message;
        }
        finally { IsBusy = false; await RefreshAsync(); }
    }

    public static string StatusText(UpdateStatus s) => s switch
    {
        UpdateStatus.Updated => "Diperbarui",
        UpdateStatus.UpToDate => "Sudah terbaru",
        UpdateStatus.RolledBack => "Dikembalikan",
        _ => "Gagal",
    };
}

// ---------------------------------------------------------------------------- Scheduler

public sealed class ScheduleRow : ObservableObject
{
    private bool _active;
    private ScheduleFrequency _frequency = ScheduleFrequency.Weekly;
    private DayOfWeek _day = DayOfWeek.Sunday;
    private string _time = "10:00";
    private bool _highest, _skipOnBattery = true;
    private string _stateText = "";

    public ScheduleRow(ScheduledJob job) => Job = job;
    public ScheduledJob Job { get; }
    public string Title => ScheduleInfo.Title(Job);
    public string Description => ScheduleInfo.Description(Job);

    public bool Active { get => _active; set => Set(ref _active, value); }
    public ScheduleFrequency Frequency { get => _frequency; set { Set(ref _frequency, value); OnPropertyChanged(nameof(IsWeekly)); } }
    public bool IsWeekly => Frequency == ScheduleFrequency.Weekly;
    public DayOfWeek Day { get => _day; set => Set(ref _day, value); }
    public string Time { get => _time; set => Set(ref _time, value); }
    public bool Highest { get => _highest; set => Set(ref _highest, value); }
    public bool SkipOnBattery { get => _skipOnBattery; set => Set(ref _skipOnBattery, value); }
    public string StateText { get => _stateText; set => Set(ref _stateText, value); }
    public string? TaskCommand { get; set; }

    public void Load(ScheduledTaskState st)
    {
        Active = st.Exists;
        if (st.Definition is { } d)
        {
            Frequency = d.Frequency;
            Day = d.Day;
            Time = d.Time.ToString("HH:mm");
            Highest = d.Highest;
            SkipOnBattery = d.SkipOnBattery;
        }
        TaskCommand = st.Command;
        StateText = !st.Exists ? "Tidak dijadwalkan"
            : $"{(st.Enabled ? "Aktif" : "Dinonaktifkan di Task Scheduler")} • berikutnya: {st.NextRun?.ToString("ddd, dd MMM yyyy HH:mm") ?? "-"} • terakhir: {st.LastRun?.ToString("dd MMM HH:mm") ?? "-"} ({ScheduledTaskService.ResultText(st.LastResult)})";
    }
}

public sealed class SchedulerViewModel : PageViewModel
{
    private readonly AppServices _s;
    private string? _status;

    public SchedulerViewModel(AppServices services)
    {
        _s = services;
        foreach (var j in Enum.GetValues<ScheduledJob>()) Jobs.Add(new ScheduleRow(j));
        SaveCommand = new AsyncRelayCommand(p => SaveAsync((ScheduleRow)p!));
        RemoveCommand = new AsyncRelayCommand(p => RemoveAsync((ScheduleRow)p!), p => p is ScheduleRow { Active: true });
        RunNowCommand = new AsyncRelayCommand(p => RunNowAsync((ScheduleRow)p!), p => p is ScheduleRow { Active: true });
        RefreshCommand = new AsyncRelayCommand(LoadAsync);
    }

    public override string Title => "Jadwal";
    public ObservableCollection<ScheduleRow> Jobs { get; } = new();
    public IReadOnlyList<ScheduleFrequency> Frequencies { get; } = [ScheduleFrequency.Daily, ScheduleFrequency.Weekly];
    public IReadOnlyList<DayOfWeek> Days { get; } = [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday];
    public bool CanUseHighest => _s.IsElevated;
    public string ExePath => Environment.ProcessPath ?? "";
    public string? Status { get => _status; private set => Set(ref _status, value); }

    public AsyncRelayCommand SaveCommand { get; }
    public AsyncRelayCommand RemoveCommand { get; }
    public AsyncRelayCommand RunNowCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }

    public override Task OnNavigatedToAsync() => LoadAsync();

    private async Task LoadAsync()
    {
        var states = await Task.Run(ScheduledTaskService.GetAll);
        foreach (var st in states) Jobs.First(j => j.Job == st.Job).Load(st);
        var moved = Jobs.Where(j => j.Active && j.TaskCommand is not null && !string.Equals(j.TaskCommand, ExePath, StringComparison.OrdinalIgnoreCase)).ToList();
        Status = moved.Count > 0
            ? $"⚠ {moved.Count} jadwal menunjuk ke lokasi AditCleaner.exe yang berbeda. Simpan ulang jadwal tersebut agar memakai lokasi saat ini."
            : "Jadwal berjalan lewat Windows Task Scheduler walaupun Adit Cleaner tidak dibuka. Tidak ada file yang dihapus atau dikarantina otomatis.";
    }

    private async Task SaveAsync(ScheduleRow row)
    {
        if (!_s.License.Allowed(AditCleaner.Licensing.Features.ScheduledTasks))
        {
            Dialogs.Error(LicenseGate.LockedMessage("Jadwal"));
            return;
        }
        if (!TimeOnly.TryParseExact(row.Time.Trim(), ["HH:mm", "H:mm"], out var time))
        {
            Dialogs.Error("Format jam harus HH:mm, misalnya 09:30.");
            return;
        }
        if (row.Highest && !_s.IsElevated)
        {
            Dialogs.Error("Jadwal dengan hak tertinggi hanya bisa dibuat saat Adit Cleaner berjalan sebagai Administrator.");
            return;
        }
        var def = new ScheduleDefinition { Job = row.Job, Frequency = row.Frequency, Day = row.Day, Time = time, Highest = row.Highest, SkipOnBattery = row.SkipOnBattery };
        string when = def.Frequency == ScheduleFrequency.Daily ? $"setiap hari pukul {time:HH:mm}" : $"setiap {DayName(def.Day)} pukul {time:HH:mm}";
        if (!Dialogs.Confirm($"Jadwalkan \"{row.Title}\" {when}?\n\nTask Windows akan dibuat di Task Scheduler (folder AditCleaner) dan menjalankan:\n{ExePath} {ScheduleInfo.CommandLineArgument(row.Job)}\n\n"
                             + "Hasil muncul sebagai notifikasi Windows dan di Dashboard. Tidak ada file yang dihapus atau dikarantina otomatis.", "Buat jadwal", warning: false))
            return;
        try
        {
            await Task.Run(() => ScheduledTaskService.Save(def, ExePath));
            await _s.Store.AddAuditAsync("ScheduleSaved", row.Job.ToString(), when);
            Status = $"Jadwal \"{row.Title}\" disimpan: {when}.";
        }
        catch (Exception ex)
        {
            Dialogs.Error("Jadwal tidak dapat dibuat: " + ex.Message);
        }
        await LoadAsync();
    }

    private async Task RemoveAsync(ScheduleRow row)
    {
        if (!Dialogs.Confirm($"Hapus jadwal \"{row.Title}\" dari Task Scheduler?", "Hapus jadwal", warning: false)) return;
        await Task.Run(() => ScheduledTaskService.Delete(row.Job));
        await _s.Store.AddAuditAsync("ScheduleRemoved", row.Job.ToString(), null);
        await LoadAsync();
    }

    private async Task RunNowAsync(ScheduleRow row)
    {
        if (!_s.License.Allowed(AditCleaner.Licensing.Features.ScheduledTasks))
        {
            Dialogs.Error(LicenseGate.LockedMessage("Jadwal"));
            return;
        }
        try
        {
            await Task.Run(() => ScheduledTaskService.RunNow(row.Job));
            Status = $"\"{row.Title}\" dijalankan di latar belakang. Hasilnya akan muncul sebagai notifikasi.";
        }
        catch (Exception ex) { Dialogs.Error("Tidak dapat menjalankan task: " + ex.Message); }
    }

    public static string DayName(DayOfWeek d) => System.Globalization.CultureInfo.GetCultureInfo("id-ID").DateTimeFormat.GetDayName(d);
}
