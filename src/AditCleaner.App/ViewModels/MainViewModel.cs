using System.Collections.ObjectModel;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Models;
using AditCleaner.Licensing;

namespace AditCleaner.App.ViewModels;

public sealed class NavItem(string title, string glyph, Action activate) : ObservableObject
{
    private bool _isSelected;
    public string Title { get; } = title;
    public string Glyph { get; } = glyph;

    public bool IsSelected
    {
        get => _isSelected;
        set { if (Set(ref _isSelected, value) && value) activate(); }
    }
}

public sealed class MainViewModel : ObservableObject
{
    private PageViewModel _current;

    public ObservableCollection<NavItem> Navigation { get; } = new();
    public AppServices Services { get; }
    public DashboardViewModel Dashboard { get; }
    public ScanViewModel Scan { get; }
    public ScriptAnalyzerViewModel ScriptAnalyzer { get; }
    public QuarantineViewModel Quarantine { get; }
    public NetworkViewModel Network { get; }
    public SecurityAuditViewModel Audit { get; }
    public JunkCleanerViewModel Junk { get; }
    public StartupPerformanceViewModel StartupPerf { get; }
    public SoftwareViewModel Software { get; }
    public PrivacyViewModel Privacy { get; }
    public ReportsViewModel Reports { get; }
    public UpdateCenterViewModel UpdateCenter { get; }
    public LicenseViewModel License { get; }
    public SchedulerViewModel Scheduler { get; }
    public RealtimeViewModel Realtime { get; }
    public HardwareHealthViewModel Hardware { get; }
    public InterceptionViewModel Interception { get; }
    public SystemChangesViewModel Changes { get; }
    public SystemInfoViewModel SystemInfo { get; }
    public SettingsViewModel Settings { get; }
    public AboutViewModel About { get; }

    public PageViewModel CurrentPage
    {
        get => _current;
        private set => Set(ref _current, value);
    }

    public bool IsElevated => Services.IsElevated;
    public string ElevationText => IsElevated ? "Berjalan sebagai Administrator" : "Mode pengguna standar — sebagian folder sistem tidak dapat diperiksa";
    public RelayCommand RestartElevatedCommand { get; } = new(Dialogs.RestartElevated, () => !(AppServices.Current?.IsElevated ?? true));

    public MainViewModel(AppServices services)
    {
        Services = services;
        ScriptAnalyzer = new ScriptAnalyzerViewModel(services);
        Scan = new ScanViewModel(services, openInAnalyzer: path => { ScriptAnalyzer.LoadFile(path); Select("Script Analyzer"); });
        Dashboard = new DashboardViewModel(services, startScan: mode => StartScanFromDashboard(mode));
        Quarantine = new QuarantineViewModel(services);
        Network = new NetworkViewModel(services);
        Audit = new SecurityAuditViewModel(services);
        Junk = new JunkCleanerViewModel(services);
        StartupPerf = new StartupPerformanceViewModel(services);
        Software = new SoftwareViewModel(services);
        Privacy = new PrivacyViewModel(services);
        Reports = new ReportsViewModel(services);
        UpdateCenter = new UpdateCenterViewModel(services);
        License = new LicenseViewModel(services);
        Scheduler = new SchedulerViewModel(services);
        Realtime = new RealtimeViewModel(services);
        Hardware = new HardwareHealthViewModel(services);
        Interception = new InterceptionViewModel(services);
        Changes = new SystemChangesViewModel(services);
        SystemInfo = new SystemInfoViewModel(services);
        Settings = new SettingsViewModel(services);
        About = new AboutViewModel(services);
        _current = Dashboard;

        Navigation.Add(new NavItem("Dashboard", "\uE80F", () => Go(Dashboard)));
        Navigation.Add(new NavItem("Quick Scan", "\uE945", () => GoScan(ScanMode.Quick)));
        Navigation.Add(new NavItem("Full Scan", "\uEDA2", () => GoScan(ScanMode.Full)));
        Navigation.Add(new NavItem("Deep Scan", "\uE9D9", () => GoScan(ScanMode.Deep)));
        Navigation.Add(new NavItem("Custom Scan", "\uE721", () => GoScan(ScanMode.Custom)));
        Navigation.Add(new NavItem("Perlindungan Real-time", "\uE83D", () => Go(Realtime)));
        Navigation.Add(new NavItem("Script Analyzer", "\uE943", () => Go(ScriptAnalyzer)));
        Navigation.Add(new NavItem("Network Security", "\uE968", () => Go(Network)));
        Navigation.Add(new NavItem("Hacking Detection", "\uE7BA", () => Go(Audit)));
        Navigation.Add(new NavItem("Deteksi Penyadapan", "\uE701", () => GoPremium(Interception, Features.InterceptionDetection)));
        Navigation.Add(new NavItem("Perubahan Sistem", "\uE81C", () => GoPremium(Changes, Features.SystemChanges)));
        Navigation.Add(new NavItem("Privacy Audit", "\uE8D7", () => Go(Privacy)));
        Navigation.Add(new NavItem("Junk Cleaner", "\uE74D", () => Go(Junk)));
        Navigation.Add(new NavItem("Startup & Performance", "\uEC4A", () => Go(StartupPerf)));
        Navigation.Add(new NavItem("Software Manager", "\uE71D", () => Go(Software)));
        Navigation.Add(new NavItem("Hardware Health", "\uE950", () => GoPremium(Hardware, Features.HardwareHealth)));
        Navigation.Add(new NavItem("Informasi Sistem", "\uE7F8", () => Go(SystemInfo)));
        Navigation.Add(new NavItem("Karantina", "\uE72E", () => Go(Quarantine)));
        Navigation.Add(new NavItem("Reports", "\uE8A5", () => Go(Reports)));
        Navigation.Add(new NavItem("Jadwal", "\uE787", () => Go(Scheduler)));
        Navigation.Add(new NavItem("Update Center", "\uE895", () => GoPremium(UpdateCenter, Features.UpdateCenter)));
        Navigation.Add(new NavItem("Lisensi", "\uE8D7", () => Go(License)));
        Navigation.Add(new NavItem("Pengaturan", "\uE713", () => Go(Settings)));
        Navigation.Add(new NavItem("Tentang", "\uE946", () => Go(About)));
        Navigation[0].IsSelected = true;
    }

    private void Select(string title)
    {
        foreach (var n in Navigation) n.IsSelected = n.Title == title;
    }

    private void GoScan(ScanMode mode)
    {
        Scan.SelectMode(mode);
        Go(Scan);
    }

    /// <summary>Opens a premium page, or an explanation when the license does not cover it. Real-time and Jadwal
    /// are not gated here: their pages must stay reachable to stop the monitor and remove schedules.</summary>
    private void GoPremium(PageViewModel page, string feature) =>
        Go(Services.License.Allowed(feature) ? page : new LockedFeatureViewModel(page.Title, Services.License.StatusSummary(), () => Select("Lisensi")));

    private void StartScanFromDashboard(ScanMode mode)
    {
        Select(mode switch { ScanMode.Full => "Full Scan", ScanMode.Deep => "Deep Scan", ScanMode.Custom => "Custom Scan", _ => "Quick Scan" });
        if (Scan.StartCommand.CanExecute(null)) Scan.StartCommand.Execute(null);
    }

    private async void Go(PageViewModel page)
    {
        var previous = CurrentPage;
        if (!ReferenceEquals(previous, page))
        {
            try { await previous.OnNavigatedFromAsync(); } catch (Exception ex) { Services.Log.Warn("Navigation leave failed", new { ex.Message }); }
        }
        CurrentPage = page;
        try { await page.OnNavigatedToAsync(); }
        catch (Exception ex) { Services.Log.Error("Navigation load failed", ex, new { page.Title }); }
    }
}
