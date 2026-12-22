using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Windows.Data;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;
using AditCleaner.Core.Optimization;
using AditCleaner.Core.Platform;
using AditCleaner.Windows;

namespace AditCleaner.App.ViewModels;

public sealed class StartupRow(StartupItem item) : ObservableObject
{
    public StartupItem Item { get; private set; } = item;
    public string Name => Item.Name;
    public string Command => Item.Command;
    public string Publisher => Item.Publisher ?? "(tidak diketahui)";
    public string SourceText => Item.SourceText;
    public RiskLevel Risk => Item.Risk;
    public string? RiskReason => Item.RiskReason;
    public bool Enabled => Item.Enabled;
    public string StateText => Item.Enabled ? "Aktif" : "Nonaktif";
    public string Signature => Item.Signature switch
    {
        SignatureStatus.Signed => "Bertanda tangan",
        SignatureStatus.SystemCatalog => "Windows",
        SignatureStatus.Unsigned => "Tanpa tanda tangan",
        SignatureStatus.Invalid => "TIDAK VALID",
        _ => "—",
    };

    public void SetEnabled(bool enabled)
    {
        Item = Item with { Enabled = enabled };
        OnPropertyChanged(nameof(Enabled));
        OnPropertyChanged(nameof(StateText));
    }
}

public sealed record ProcessRow(int Pid, string Name, string Cpu, string Memory, double CpuValue, long MemValue, string Path);

public sealed class StartupPerformanceViewModel : PageViewModel
{
    private readonly AppServices _s;
    private bool _busy, _onlyThirdParty = true;
    private string? _status;
    private StartupRow? _selectedStartup;
    private ProcessRow? _selectedProcess;

    public StartupPerformanceViewModel(AppServices services)
    {
        _s = services;
        ServicesView = CollectionViewSource.GetDefaultView(Services);
        ServicesView.Filter = o => o is ServiceInfo si && (!OnlyThirdParty || !si.IsWindows);
        RefreshCommand = new AsyncRelayCommand(RefreshAsync, () => !IsBusy);
        DisableCommand = new AsyncRelayCommand(() => ToggleAsync(false), () => SelectedStartup is { Enabled: true });
        EnableCommand = new AsyncRelayCommand(() => ToggleAsync(true), () => SelectedStartup is { Enabled: false });
        OpenStartupLocationCommand = new RelayCommand(() => Dialogs.ShowInExplorer(SelectedStartup!.Item.ExecutablePath!), () => SelectedStartup?.Item.ExecutablePath is not null);
        TerminateCommand = new AsyncRelayCommand(TerminateAsync, () => SelectedProcess is { Pid: > 4 });
        OpenProcessLocationCommand = new RelayCommand(() => Dialogs.ShowInExplorer(SelectedProcess!.Path), () => SelectedProcess is { Path.Length: > 0 });
    }

    public override string Title => "Startup & Performance";
    public ObservableCollection<StartupRow> Startup { get; } = new();
    public ObservableCollection<ProcessRow> Processes { get; } = new();
    public ObservableCollection<ServiceInfo> Services { get; } = new();
    public ICollectionView ServicesView { get; }
    public ObservableCollection<SecurityIndicator> Recommendations { get; } = new();

    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public bool OnlyThirdParty { get => _onlyThirdParty; set { if (Set(ref _onlyThirdParty, value)) ServicesView.Refresh(); } }
    public StartupRow? SelectedStartup { get => _selectedStartup; set => Set(ref _selectedStartup, value); }
    public ProcessRow? SelectedProcess { get => _selectedProcess; set => Set(ref _selectedProcess, value); }
    public int StartupEnabledCount => Startup.Count(s => s.Enabled);

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand DisableCommand { get; }
    public AsyncRelayCommand EnableCommand { get; }
    public RelayCommand OpenStartupLocationCommand { get; }
    public AsyncRelayCommand TerminateCommand { get; }
    public RelayCommand OpenProcessLocationCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        if (Startup.Count == 0) await RefreshAsync();
    }

    private async Task RefreshAsync()
    {
        IsBusy = true;
        try
        {
            Status = "Membaca program startup…";
            var items = await Task.Run(OptimizationCollectors.ReadStartupItems);
            Startup.Clear();
            foreach (var i in items.OrderByDescending(i => i.Risk).ThenBy(i => i.Name)) Startup.Add(new StartupRow(i));
            OnPropertyChanged(nameof(StartupEnabledCount));

            Status = "Mengukur pemakaian CPU dan memori (2 detik)…";
            var procs = await OptimizationCollectors.SampleProcessesAsync(TimeSpan.FromSeconds(2));
            Processes.Clear();
            foreach (var p in procs.OrderByDescending(p => p.CpuPercent).ThenByDescending(p => p.PrivateBytes).Take(80))
                Processes.Add(new ProcessRow(p.Pid, p.Name, $"{p.CpuPercent:0.0}%", PerformanceAnalyzer.Fmt(p.PrivateBytes), p.CpuPercent, p.PrivateBytes, p.Path ?? ""));

            Status = "Membaca daftar service…";
            var svcs = await Task.Run(OptimizationCollectors.ReadServices);
            Services.Clear();
            foreach (var s in svcs) Services.Add(s);

            var mem = WindowsPlatform.GetMemory();
            var sys = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\");
            var junk = _s.LastJunkScan?.Sum(j => j.TotalBytes);
            var rec = PerformanceAnalyzer.Recommend(new PerformanceInputs(procs, mem?.LoadPercent, null,
                sys.IsReady ? 100.0 * sys.AvailableFreeSpace / sys.TotalSize : null, sys.IsReady ? sys.AvailableFreeSpace : null,
                TimeSpan.FromMilliseconds(Environment.TickCount64).TotalDays,
                items.Count(i => i.Enabled), items.Count(i => i.Enabled && i.Risk >= RiskLevel.Medium), junk));
            Recommendations.Clear();
            foreach (var r in rec) Recommendations.Add(r);
            Status = $"Diperbarui {DateTime.Now:HH:mm:ss} • {StartupEnabledCount} program startup aktif • {rec.Count} rekomendasi";
        }
        catch (Exception ex)
        {
            Status = "Gagal: " + ex.Message;
            _s.Log.Error("Startup/performance refresh failed", ex);
        }
        finally { IsBusy = false; }
    }

    private async Task ToggleAsync(bool enable)
    {
        var row = SelectedStartup!;
        if (row.Item.RequiresAdmin && !_s.IsElevated)
        {
            Dialogs.Error("Program ini terdaftar untuk semua pengguna. Mengubahnya memerlukan hak Administrator — klik 'Mulai ulang sebagai Admin' di sidebar.");
            return;
        }
        string action = enable ? "Aktifkan" : "Nonaktifkan";
        if (!Dialogs.Confirm($"{action} program startup ini?\n\n{row.Name}\n{row.Command}\n\n"
                             + (enable ? "Program akan kembali berjalan otomatis saat login." :
                                 "Program tidak akan berjalan otomatis saat login (programnya tidak dihapus; bisa diaktifkan lagi kapan saja). Sama seperti Task Manager → Startup apps."),
                action, warning: false))
            return;
        try
        {
            await Task.Run(() => OptimizationCollectors.SetStartupEnabled(row.Item, enable));
            row.SetEnabled(enable);
            OnPropertyChanged(nameof(StartupEnabledCount));
            await _s.Store.AddAuditAsync(enable ? "StartupEnable" : "StartupDisable", row.Name, row.Command);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            Dialogs.Error("Tidak dapat mengubah startup: " + ex.Message);
        }
    }

    private async Task TerminateAsync()
    {
        var p = SelectedProcess!;
        if (!Dialogs.Confirm($"Hentikan proses berikut?\n\n{p.Name} (PID {p.Pid})\n{p.Path}\n\nPekerjaan yang belum disimpan di program ini akan hilang.", "Hentikan proses"))
            return;
        try
        {
            NetworkCollector.TerminateProcess(p.Pid, p.Name);
            Processes.Remove(p);
            await _s.Store.AddAuditAsync("TerminateProcess", $"{p.Name} ({p.Pid})", p.Path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException)
        {
            Dialogs.Error("Proses tidak dapat dihentikan: " + ex.Message);
        }
    }
}
