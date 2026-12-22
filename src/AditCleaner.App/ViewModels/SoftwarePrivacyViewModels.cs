using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows.Data;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;
using AditCleaner.Core.Optimization;
using AditCleaner.Core.Privacy;
using AditCleaner.Core.Software;
using AditCleaner.Windows;

namespace AditCleaner.App.ViewModels;

public sealed class AppRow(AppAssessment a)
{
    public AppAssessment A { get; } = a;
    public string Name => A.App.Name;
    public string Version => A.App.Version ?? "";
    public string Publisher => A.App.Publisher ?? "";
    public string Installed => A.App.InstallDate?.ToString("dd MMM yyyy") ?? "";
    public string Size => A.App.SizeBytes is { } b ? PerformanceAnalyzer.Fmt(b) : "";
    public string Architecture => A.App.Architecture;
    public RiskLevel Risk => A.Risk;
    public string Flags => A.FlagText;
    public string Location => A.App.InstallLocation ?? "";
    public string Signature => A.App.Signature switch
    {
        SignatureStatus.Signed => "Bertanda tangan",
        SignatureStatus.SystemCatalog => "Windows",
        SignatureStatus.Unsigned => "Tanpa tanda tangan",
        SignatureStatus.Invalid => "TIDAK VALID",
        _ => "—",
    };
    public bool CanUninstall => SoftwareAnalyzer.ParseUninstall(A.App.UninstallString) is not null;
}

public sealed class SoftwareViewModel : PageViewModel
{
    private readonly AppServices _s;
    private bool _busy;
    private string _filter = "Semua", _search = "";
    private string? _status;
    private AppRow? _selected;

    public SoftwareViewModel(AppServices services)
    {
        _s = services;
        AppsView = CollectionViewSource.GetDefaultView(Apps);
        AppsView.Filter = o => o is AppRow r && Filter switch
        {
            "Perlu perhatian" => r.Risk > RiskLevel.None,
            "Berpotensi tidak diinginkan" => r.A.Pup,
            "Usang / rentan" => r.A.Outdated,
            "Duplikat" => r.A.Duplicate,
            _ => true,
        } && (Search.Length == 0 || r.Name.Contains(Search, StringComparison.OrdinalIgnoreCase) || r.Publisher.Contains(Search, StringComparison.OrdinalIgnoreCase));
        RefreshCommand = new AsyncRelayCommand(LoadAsync, () => !IsBusy);
        UninstallCommand = new AsyncRelayCommand(UninstallAsync, () => Selected is { CanUninstall: true });
        OpenLocationCommand = new RelayCommand(() => Process.Start(new ProcessStartInfo("explorer.exe", $"\"{Selected!.Location}\"") { UseShellExecute = false }),
            () => Selected is { Location.Length: > 0 } s && Directory.Exists(s.Location));
        OpenAppsSettingsCommand = new RelayCommand(() => Process.Start(new ProcessStartInfo("ms-settings:appsfeatures") { UseShellExecute = true }));
    }

    public override string Title => "Software Manager";
    public ObservableCollection<AppRow> Apps { get; } = new();
    public ICollectionView AppsView { get; }
    public IReadOnlyList<string> FilterOptions { get; } = ["Semua", "Perlu perhatian", "Berpotensi tidak diinginkan", "Usang / rentan", "Duplikat"];
    public string Filter { get => _filter; set { if (Set(ref _filter, value)) AppsView.Refresh(); } }
    public string Search { get => _search; set { if (Set(ref _search, value)) AppsView.Refresh(); } }
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public AppRow? Selected { get => _selected; set => Set(ref _selected, value); }
    public int Total => Apps.Count;
    public int Attention => Apps.Count(a => a.Risk > RiskLevel.None);
    public int PupCount => Apps.Count(a => a.A.Pup);
    public int OutdatedCount => Apps.Count(a => a.A.Outdated);
    public int DuplicateCount => Apps.Count(a => a.A.Duplicate);

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand UninstallCommand { get; }
    public RelayCommand OpenLocationCommand { get; }
    public RelayCommand OpenAppsSettingsCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        if (Apps.Count == 0) await LoadAsync();
    }

    private async Task LoadAsync()
    {
        IsBusy = true;
        Status = "Membaca daftar aplikasi dan memeriksa tanda tangan digital…";
        try
        {
            var apps = await Task.Run(() => OptimizationCollectors.ReadInstalledApps(checkSignatures: true));
            var assessed = SoftwareAnalyzer.Assess(apps, DateTime.Now);
            Apps.Clear();
            foreach (var a in assessed.OrderByDescending(a => a.Risk).ThenBy(a => a.App.Name)) Apps.Add(new AppRow(a));
            foreach (var p in new[] { nameof(Total), nameof(Attention), nameof(PupCount), nameof(OutdatedCount), nameof(DuplicateCount) }) OnPropertyChanged(p);
            Status = $"{Total} aplikasi • diperbarui {DateTime.Now:HH:mm:ss}. Status versi berdasarkan daftar bawaan (tanpa cek online). Penerbit yang tidak dikenal tidak dianggap malware.";
            await _s.Store.SaveSoftwareInventoryAsync(apps);
        }
        finally { IsBusy = false; }
    }

    private async Task UninstallAsync()
    {
        var a = Selected!;
        if (!Dialogs.Confirm($"Jalankan uninstaller untuk:\n\n{a.Name} {a.Version}\n{a.Publisher}\n\nUninstaller resmi program ini akan terbuka; ikuti langkahnya. Adit Cleaner tidak menghapus apa pun secara diam-diam.", "Uninstall", warning: false))
            return;
        try
        {
            OptimizationCollectors.LaunchUninstaller(a.A.App);
            await _s.Store.AddAuditAsync("UninstallLaunched", a.Name, a.A.App.UninstallString);
            Status = $"Uninstaller {a.Name} dijalankan. Klik 'Muat ulang' setelah selesai.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            Dialogs.Error(ex.Message);
        }
    }
}

// ---------------------------------------------------------------------------- Privacy

public sealed class PrivacyViewModel : PageViewModel
{
    private readonly AppServices _s;
    private bool _busy, _hasResult;
    private string? _status;
    private RiskLevel _overall;

    public PrivacyViewModel(AppServices services)
    {
        _s = services;
        RunCommand = new AsyncRelayCommand(RunAsync, () => !IsBusy);
        OpenSettingsCommand = new RelayCommand(p =>
        {
            // Only Windows Settings / Windows Security deep links are ever opened.
            if (p is string uri && (uri.StartsWith("ms-settings:", StringComparison.Ordinal) || uri.StartsWith("windowsdefender:", StringComparison.Ordinal)))
                Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true });
        });
    }

    public override string Title => "Privacy Audit";
    public ObservableCollection<PrivacyCheck> Checks { get; } = new();
    public ObservableCollection<CapabilityApp> AppAccess { get; } = new();
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public bool HasResult { get => _hasResult; private set => Set(ref _hasResult, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public RiskLevel Overall { get => _overall; private set => Set(ref _overall, value); }
    public PrivacyInputs? LastInputs { get; private set; }

    public AsyncRelayCommand RunCommand { get; }
    public RelayCommand OpenSettingsCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        if (!HasResult) await RunAsync();
    }

    private async Task RunAsync()
    {
        IsBusy = true;
        Status = "Memeriksa pengaturan privasi dan keamanan…";
        try
        {
            var inputs = await PrivacyCollector.CollectAsync();
            LastInputs = inputs;
            var checks = PrivacyAnalyzer.Analyze(inputs, DateTime.UtcNow);
            Checks.Clear();
            foreach (var c in checks.OrderByDescending(c => c.Risk)) Checks.Add(c);
            AppAccess.Clear();
            foreach (var a in inputs.CapabilityApps.OrderByDescending(a => a.LastUsedUtc ?? DateTime.MinValue)) AppAccess.Add(a);
            Overall = checks.Count == 0 ? RiskLevel.None : checks.Max(c => c.Risk);
            int issues = checks.Count(c => c.Risk > RiskLevel.None), unknown = checks.Count(c => c.IsUnknown);
            Status = (issues == 0 ? "Tidak ada pengaturan berisiko yang ditemukan." : $"{issues} pengaturan dapat ditingkatkan.")
                     + (unknown > 0 ? $" {unknown} pengaturan tidak terbaca" + (_s.IsElevated ? "." : " (sebagian perlu hak Administrator).") : "");
            HasResult = true;
            await _s.Store.AddAuditAsync("PrivacyAudit", Overall.ToString(), $"{issues} issues");
        }
        finally { IsBusy = false; }
    }
}
