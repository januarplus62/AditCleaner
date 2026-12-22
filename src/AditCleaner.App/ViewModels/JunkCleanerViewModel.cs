using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Cleaning;
using AditCleaner.Core.Optimization;
using AditCleaner.Core.Platform;

namespace AditCleaner.App.ViewModels;

public sealed class JunkCategoryRow(JunkCategory category, bool canUse) : ObservableObject
{
    private bool _selected = category.DefaultSelected && canUse;
    private JunkCategoryResult? _result;
    private long _recycleBytes, _recycleItems;

    public JunkCategory Category { get; } = category;
    public string Name => Category.Name;
    public string Description => Category.Description;
    public string? Warning => Category.Warning;
    public bool CanUse { get; } = canUse;
    public string? AdminNote => CanUse ? null : "Perlu hak Administrator";

    public bool IsSelected { get => _selected; set => Set(ref _selected, value && CanUse); }

    public JunkCategoryResult? Result
    {
        get => _result;
        set { Set(ref _result, value); Refresh(); }
    }

    public void SetRecycleBin(long bytes, long items) { _recycleBytes = bytes; _recycleItems = items; Refresh(); }

    public long Bytes => Category.IsRecycleBin ? _recycleBytes : Result?.TotalBytes ?? 0;
    public long Count => Category.IsRecycleBin ? _recycleItems : Result?.ItemCount ?? 0;
    public string SizeText => Result is null && !Category.IsRecycleBin ? "—" : PerformanceAnalyzer.Fmt(Bytes);
    public string CountText => Result is null && !Category.IsRecycleBin ? "belum dipindai" : $"{Count:N0} file"
        + (Result is { Inaccessible: > 0 } r ? $" • {r.Inaccessible} tidak dapat diakses" : "")
        + (Result is { ProtectedSkipped: > 0 } p ? $" • {p.ProtectedSkipped} dilindungi" : "");

    private void Refresh()
    {
        OnPropertyChanged(nameof(Bytes));
        OnPropertyChanged(nameof(Count));
        OnPropertyChanged(nameof(SizeText));
        OnPropertyChanged(nameof(CountText));
    }
}

public sealed record JunkPreviewRow(string Path, string Size, string Modified);

public sealed class JunkCleanerViewModel : PageViewModel
{
    private readonly AppServices _s;
    private readonly JunkCleaner _cleaner;
    private bool _busy;
    private string? _status;
    private JunkCategoryRow? _selected;

    public JunkCleanerViewModel(AppServices services)
    {
        _s = services;
        _cleaner = new JunkCleaner(services.Log);
        foreach (var c in JunkCatalog.Default(JunkEnvironment.Current()))
        {
            var row = new JunkCategoryRow(c, !c.RequiresAdmin || services.IsElevated);
            row.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(JunkCategoryRow.IsSelected)) OnPropertyChanged(nameof(TotalText)); };
            Categories.Add(row);
        }
        ScanCommand = new AsyncRelayCommand(ScanAsync, () => !IsBusy);
        CleanCommand = new AsyncRelayCommand(CleanAsync, () => !IsBusy && Categories.Any(c => c.IsSelected && c.Bytes > 0));
        OpenFolderCommand = new RelayCommand(() =>
        {
            var root = Selected?.Category.Roots.Select(r => r.Path).FirstOrDefault(Directory.Exists);
            if (root is not null) Process.Start(new ProcessStartInfo("explorer.exe", $"\"{root}\"") { UseShellExecute = false });
        }, () => Selected?.Category.Roots.Any(r => Directory.Exists(r.Path)) == true);
    }

    public override string Title => "Junk Cleaner";
    public ObservableCollection<JunkCategoryRow> Categories { get; } = new();
    public ObservableCollection<JunkPreviewRow> Preview { get; } = new();
    public bool IsBusy { get => _busy; private set => Set(ref _busy, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public bool HasScanned => Categories.Any(c => c.Result is not null);
    public string TotalText => PerformanceAnalyzer.Fmt(Categories.Where(c => c.IsSelected).Sum(c => c.Bytes));
    public string AllText => PerformanceAnalyzer.Fmt(Categories.Sum(c => c.Bytes));

    public JunkCategoryRow? Selected
    {
        get => _selected;
        set { if (Set(ref _selected, value)) FillPreview(); }
    }

    public AsyncRelayCommand ScanCommand { get; }
    public AsyncRelayCommand CleanCommand { get; }
    public RelayCommand OpenFolderCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        if (!HasScanned) await ScanAsync();
    }

    private void FillPreview()
    {
        Preview.Clear();
        if (Selected?.Result is not { } r) return;
        foreach (var i in r.Items.OrderByDescending(i => i.Size).Take(500))
            Preview.Add(new JunkPreviewRow(i.Path, PerformanceAnalyzer.Fmt(i.Size), i.LastWriteUtc.ToLocalTime().ToString("dd MMM yyyy HH:mm")));
    }

    private async Task ScanAsync()
    {
        IsBusy = true;
        try
        {
            foreach (var row in Categories)
            {
                Status = $"Memindai: {row.Name}…";
                if (row.Category.IsRecycleBin)
                {
                    var q = RecycleBin.Query();
                    row.SetRecycleBin(q?.Bytes ?? 0, q?.Items ?? 0);
                    continue;
                }
                if (!row.CanUse) continue;
                row.Result = await Task.Run(() => _cleaner.Scan(row.Category));
            }
            _s.LastJunkScan = Categories.Where(c => c.Result is not null).Select(c => c.Result!).ToList();
            Status = $"Ditemukan {AllText} yang dapat dibersihkan. Pilih kategori lalu klik 'Bersihkan'.";
            OnPropertyChanged(nameof(HasScanned));
            OnPropertyChanged(nameof(TotalText));
            OnPropertyChanged(nameof(AllText));
            FillPreview();
            _s.NotifyDataChanged();
        }
        finally { IsBusy = false; }
    }

    private async Task CleanAsync()
    {
        var chosen = Categories.Where(c => c.IsSelected && c.Bytes > 0).ToList();
        var lines = string.Join("\n", chosen.Select(c => $"• {c.Name}: {c.SizeText} ({c.Count:N0} file)"));
        var warnings = string.Join("\n", chosen.Where(c => c.Warning is not null).Select(c => "⚠ " + c.Warning));
        if (!Dialogs.Confirm($"Hapus file sampah berikut?\n\n{lines}\n\nTotal: {TotalText}\n\n{warnings}\n\nFile yang terhapus tidak masuk Recycle Bin.", "Bersihkan file sampah"))
            return;

        IsBusy = true;
        var sw = Stopwatch.StartNew();
        try
        {
            int deleted = 0, failed = 0, changed = 0;
            long freed = 0;
            var errors = new List<string>();
            var history = new List<(string, int, long)>();
            var categories = Categories.Select(c => c.Category).ToList();
            foreach (var row in chosen)
            {
                Status = $"Membersihkan: {row.Name}…";
                if (row.Category.IsRecycleBin)
                {
                    long bytes = row.Bytes, items = row.Count;
                    if (await Task.Run(RecycleBin.Empty)) { deleted += (int)items; freed += bytes; history.Add((row.Name, (int)items, bytes)); }
                    else failed++;
                    continue;
                }
                var res = await Task.Run(() => _cleaner.Clean(row.Result!.Items, categories));
                deleted += res.Deleted; failed += res.Failed; changed += res.ChangedSinceScan; freed += res.BytesFreed;
                errors.AddRange(res.Errors);
                history.Add((row.Name, res.Deleted, res.BytesFreed));
            }
            var total = new CleanResult(deleted, freed, failed, changed, errors);
            _s.LastClean = total;
            _s.LastCleanedCategories = chosen.Select(c => c.Name).ToList();
            _s.LastCleanDuration = sw.Elapsed;
            await _s.Store.SaveCleaningAsync(history);
            await _s.Store.AddAuditAsync("JunkClean", string.Join(", ", _s.LastCleanedCategories), $"{deleted} files, {freed} bytes, {failed} failed");

            Dialogs.Info($"Selesai. {deleted:N0} file dihapus, {PerformanceAnalyzer.Fmt(freed)} ruang dikosongkan."
                         + (failed > 0 ? $"\n{failed:N0} file dilewati karena sedang dipakai atau akses ditolak." : "")
                         + (changed > 0 ? $"\n{changed:N0} file dilewati karena berubah setelah dipindai." : ""), "Junk Cleaner");
            await ScanAsync();
        }
        finally { IsBusy = false; }
    }
}
