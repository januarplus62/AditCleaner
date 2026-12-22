using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Windows;

namespace AditCleaner.App.ViewModels;

public sealed class SystemInfoViewModel : PageViewModel
{
    private readonly AppServices _s;
    private bool _loading, _loaded;
    private string? _status;

    public SystemInfoViewModel(AppServices services)
    {
        _s = services;
        InfoView = CollectionViewSource.GetDefaultView(Info);
        InfoView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(InfoItem.Group)));
        RefreshCommand = new AsyncRelayCommand(LoadAsync, () => !IsLoading);
    }

    public override string Title => "Informasi Sistem";
    public ObservableCollection<InfoItem> Info { get; } = new();
    public ObservableCollection<DriverInfo> Drivers { get; } = new();
    public ICollectionView InfoView { get; }
    public bool IsLoading { get => _loading; private set => Set(ref _loading, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public int ProblemDrivers => Drivers.Count(d => d.IsProblem);
    public AsyncRelayCommand RefreshCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        if (!_loaded) await LoadAsync();
    }

    private async Task LoadAsync()
    {
        IsLoading = true;
        Status = "Mengumpulkan informasi dari WMI…";
        try
        {
            var infoTask = _s.SystemInfo.CollectAsync();
            var driverTask = _s.SystemInfo.CollectDriversAsync();
            var info = await infoTask;
            Info.Clear();
            foreach (var i in info) Info.Add(i);
            var drivers = await driverTask;
            Drivers.Clear();
            foreach (var d in drivers) Drivers.Add(d);
            OnPropertyChanged(nameof(ProblemDrivers));
            _loaded = true;
            Status = $"Diperbarui {DateTime.Now:HH:mm:ss} • {Drivers.Count} driver, {ProblemDrivers} bermasalah";
        }
        finally { IsLoading = false; }
    }
}
