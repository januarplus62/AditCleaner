using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Windows.Data;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core;
using AditCleaner.Core.Models;
using AditCleaner.Core.Quarantine;

namespace AditCleaner.App.ViewModels;

/// <summary>Bindable wrapper around a detection.</summary>
public sealed class DetectionItem(FileScanResult result) : ObservableObject
{
    public FileScanResult Result { get; } = result;
    public string FileName => Result.FileName;
    public string Path => Result.Path;
    public string Summary => Result.Summary;
    public string Category => Result.PrimaryCategory;
    public RiskLevel Risk => Result.Risk;
    public Verdict Verdict => Result.Verdict;
    public string? Sha256 => Result.Sha256;
    public string? Language => Result.DetectedLanguage;
    public string? SecondOpinion => Result.SecondOpinion;
    public bool IsArchiveEntry => Result.IsArchiveEntry;
    public string DetectedAt => Result.DetectedAt.ToString("dd MMM yyyy HH:mm:ss");
    public IReadOnlyList<Finding> Findings => Result.Findings.OrderByDescending(f => f.Risk).ToList();
    public bool IsScript => Language is not null && !IsArchiveEntry;

    /// <summary>The file on disk that holds this item (the outer archive for archive entries).</summary>
    public string DiskPath => Result.Path.Split('!')[0];

    public UserAction Action
    {
        get => Result.Action;
        set { Result.Action = value; OnPropertyChanged(); OnPropertyChanged(nameof(IsOpen)); }
    }

    public bool IsOpen => Action == UserAction.None;
}

public sealed class ScanViewModel : PageViewModel
{
    private readonly AppServices _s;
    private readonly Action<string> _openInAnalyzer;
    private CancellationTokenSource? _cts;
    private ScanSession? _session;

    private ScanMode _mode = ScanMode.Quick;
    private bool _isRunning;
    private long _filesInspected, _filesSkipped, _threats;
    private string? _currentPath;
    private string _elapsed = "00:00";
    private string? _coverage;
    private DetectionItem? _selected;
    private bool _showInformational;

    public ScanViewModel(AppServices services, Action<string> openInAnalyzer)
    {
        _s = services;
        _openInAnalyzer = openInAnalyzer;
        _showInformational = services.Settings.ShowInformationalFindings;
        ResultsView = CollectionViewSource.GetDefaultView(Results);
        ResultsView.Filter = o => o is DetectionItem d && (ShowInformational || d.Verdict >= Verdict.Suspicious);

        StartCommand = new AsyncRelayCommand(StartAsync, () => !IsRunning && (Mode != ScanMode.Custom || CustomTargets.Count > 0));
        CancelCommand = new RelayCommand(() => _cts?.Cancel(), () => IsRunning);
        AddFoldersCommand = new RelayCommand(() => AddTargets(Dialogs.PickFolders("Pilih folder untuk dipindai")), () => !IsRunning);
        AddFilesCommand = new RelayCommand(() => AddTargets(Dialogs.PickFiles("Pilih file untuk dipindai")), () => !IsRunning);
        AddDrivesCommand = new RelayCommand(() => AddTargets(DriveInfo.GetDrives().Where(d => d.IsReady).Select(d => d.RootDirectory.FullName).ToArray()), () => !IsRunning);
        ClearTargetsCommand = new RelayCommand(() => CustomTargets.Clear(), () => !IsRunning && CustomTargets.Count > 0);
        RemoveTargetCommand = new RelayCommand(p => { if (p is string t) CustomTargets.Remove(t); });

        QuarantineCommand = new AsyncRelayCommand(QuarantineSelectedAsync, () => Selected is { IsOpen: true });
        IgnoreCommand = new AsyncRelayCommand(IgnoreSelectedAsync, () => Selected is { IsOpen: true });
        DeleteCommand = new AsyncRelayCommand(DeleteSelectedAsync, () => Selected is { IsOpen: true, IsArchiveEntry: false });
        OpenLocationCommand = new RelayCommand(() => Dialogs.ShowInExplorer(Selected!.Path), () => Selected is not null);
        AnalyzeScriptCommand = new RelayCommand(() => _openInAnalyzer(Selected!.Path), () => Selected is { IsScript: true });
    }

    public override string Title => Mode switch
    {
        ScanMode.Quick => "Quick Scan",
        ScanMode.Full => "Full Scan",
        ScanMode.Deep => "Deep Scan",
        _ => "Custom Scan",
    };

    public string ModeDescription => Mode switch
    {
        ScanMode.Quick => "Memeriksa lokasi yang paling sering dipakai malware: Downloads, Desktop, Temp, folder Startup, AppData, ProgramData, program yang sedang berjalan, dan entri autorun registry.",
        ScanMode.Full => "Memeriksa semua drive lokal dan removable. File executable, script, dokumen, shortcut dan arsip dianalisis; file lain dilewati.",
        ScanMode.Deep => "Seperti Full Scan, tetapi SETIAP file dianalisis (hash, signature, heuristik, script). Paling menyeluruh dan paling lama.",
        _ => "Pilih sendiri folder, file atau drive yang akan diperiksa. Semua file pada target dianalisis.",
    };

    public ScanMode Mode
    {
        get => _mode;
        private set
        {
            if (Set(ref _mode, value))
            {
                OnPropertyChanged(nameof(Title));
                OnPropertyChanged(nameof(ModeDescription));
                OnPropertyChanged(nameof(IsCustom));
            }
        }
    }

    public bool IsCustom => Mode == ScanMode.Custom;

    public void SelectMode(ScanMode mode)
    {
        if (!IsRunning) Mode = mode;
    }

    public ObservableCollection<string> CustomTargets { get; } = new();
    public ObservableCollection<DetectionItem> Results { get; } = new();
    public ObservableCollection<SkippedItem> Skipped { get; } = new();
    public ICollectionView ResultsView { get; }

    public bool IsRunning { get => _isRunning; private set { Set(ref _isRunning, value); OnPropertyChanged(nameof(IsIdle)); } }
    public bool IsIdle => !IsRunning;
    public long FilesInspected { get => _filesInspected; private set => Set(ref _filesInspected, value); }
    public long FilesSkipped { get => _filesSkipped; private set => Set(ref _filesSkipped, value); }
    public long Threats { get => _threats; private set => Set(ref _threats, value); }
    public string? CurrentPath { get => _currentPath; private set => Set(ref _currentPath, value); }
    public string Elapsed { get => _elapsed; private set => Set(ref _elapsed, value); }
    public string? Coverage { get => _coverage; private set => Set(ref _coverage, value); }
    public bool HasSession => _session is not null;

    public bool ShowInformational
    {
        get => _showInformational;
        set { if (Set(ref _showInformational, value)) ResultsView.Refresh(); }
    }

    public DetectionItem? Selected
    {
        get => _selected;
        set => Set(ref _selected, value);
    }

    public AsyncRelayCommand StartCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand AddFoldersCommand { get; }
    public RelayCommand AddFilesCommand { get; }
    public RelayCommand AddDrivesCommand { get; }
    public RelayCommand ClearTargetsCommand { get; }
    public RelayCommand RemoveTargetCommand { get; }
    public AsyncRelayCommand QuarantineCommand { get; }
    public AsyncRelayCommand IgnoreCommand { get; }
    public AsyncRelayCommand DeleteCommand { get; }
    public RelayCommand OpenLocationCommand { get; }
    public RelayCommand AnalyzeScriptCommand { get; }

    private void AddTargets(IEnumerable<string> paths)
    {
        foreach (var p in paths)
            if (!CustomTargets.Contains(p, StringComparer.OrdinalIgnoreCase)) CustomTargets.Add(p);
    }

    private async Task StartAsync()
    {
        if (Mode is ScanMode.Full or ScanMode.Deep && !_s.IsElevated &&
            !Dialogs.Confirm("Adit Cleaner tidak berjalan sebagai Administrator, sehingga sebagian folder sistem tidak dapat dibaca dan akan dilaporkan sebagai 'tidak diperiksa'.\n\nLanjutkan scan tanpa hak Administrator?", "Cakupan terbatas", warning: false))
            return;

        Results.Clear();
        Skipped.Clear();
        Selected = null;
        Coverage = null;
        FilesInspected = FilesSkipped = Threats = 0;
        IsRunning = true;
        _cts = new CancellationTokenSource();

        var cfg = _s.Settings;
        var request = new ScanRequest
        {
            Mode = Mode,
            CustomTargets = CustomTargets.ToList(),
            InspectArchives = cfg.InspectArchives,
            ConfirmWithDefender = cfg.ConfirmWithDefender,
            DefenderForAllExecutables = cfg.DeepScanDefenderAllExecutables,
            MaxContentAnalysisBytes = Math.Clamp(cfg.MaxContentAnalysisMb, 1, 512) * 1024L * 1024,
            DegreeOfParallelism = Math.Clamp(cfg.ScanThreads, 1, Environment.ProcessorCount),
        };

        var progress = new Progress<ScanProgress>(p =>
        {
            FilesInspected = p.FilesInspected;
            FilesSkipped = p.FilesSkipped;
            Threats = p.ThreatsFound;
            CurrentPath = p.CurrentPath;
            Elapsed = p.Elapsed.ToString(p.Elapsed.TotalHours >= 1 ? @"hh\:mm\:ss" : @"mm\:ss");
        });

        await _s.Store.AddAuditAsync("ScanStarted", Mode.ToString(), string.Join("; ", request.CustomTargets));
        try
        {
            _session = await Task.Run(() => _s.Engine.RunAsync(request, progress, _cts.Token));
            foreach (var d in _session.Detections) Results.Add(new DetectionItem(d));
            foreach (var sk in _session.Skipped.Take(10_000)) Skipped.Add(sk);
            FilesInspected = _session.FilesInspected;
            FilesSkipped = _session.Skipped.Count;
            Threats = _session.ThreatCount;
            Coverage = _session.CoverageStatement;
            CurrentPath = null;
            OnPropertyChanged(nameof(HasSession));

            _s.LastScanSession = _session;
            await _s.Store.SaveSessionAsync(_session);
            await _s.Store.AddAuditAsync("ScanFinished", Mode.ToString(), Coverage);
            _s.NotifyDataChanged();
        }
        finally
        {
            IsRunning = false;
            _cts.Dispose();
            _cts = null;
        }
    }

    private async Task QuarantineSelectedAsync()
    {
        var item = Selected!;
        string target = item.DiskPath;
        bool conclusive = item.Result.Findings.Any(f => RiskEvaluator.IsConclusive(f));
        bool system = CriticalPathGuard.IsProtectedSystemPath(target);

        if (system && !conclusive)
        {
            Dialogs.Error("File ini berada di folder sistem Windows dan hanya ditandai oleh heuristik. Adit Cleaner tidak akan mengarantinanya.\n\nJika Anda tetap khawatir, jalankan pemindaian Microsoft Defender dari Windows Security.");
            return;
        }

        string what = item.IsArchiveEntry
            ? $"Item ini berada di dalam arsip. Seluruh arsip akan dikarantina:\n{target}"
            : target;
        if (!Dialogs.Confirm($"Karantina file berikut?\n\n{what}\n\nAlasan: {item.Summary}\n\nFile akan dipindahkan ke karantina terenkripsi dan bisa dipulihkan kapan saja.", "Karantina"))
            return;
        if (system && !Dialogs.Confirm("PERINGATAN: ini adalah file di folder Windows. Mengarantina file sistem bisa membuat Windows tidak stabil.\n\nDeteksi berasal dari signature/Microsoft Defender. Tetap lanjutkan?", "File sistem"))
            return;

        try
        {
            var rec = await Task.Run(() => _s.Quarantine.QuarantineFile(target, item.Result, userConfirmedSystemFile: system));
            await _s.Store.UpsertQuarantineAsync(rec, "Quarantined");
            await _s.Store.UpdateActionForFileAsync(target, null, UserAction.Quarantined);
            await _s.Store.AddAuditAsync("Quarantine", target, item.Summary);
            foreach (var r in Results.Where(r => string.Equals(r.DiskPath, target, StringComparison.OrdinalIgnoreCase)))
                r.Action = UserAction.Quarantined;
            _s.NotifyDataChanged();
        }
        catch (QuarantineException ex) { Dialogs.Error(ex.Message); }
        catch (UnauthorizedAccessException)
        {
            Dialogs.Error("Akses ditolak. Coba jalankan Adit Cleaner sebagai Administrator.");
        }
    }

    private async Task IgnoreSelectedAsync()
    {
        var item = Selected!;
        item.Action = UserAction.Ignored;
        if (_session is not null) await _s.Store.UpdateDetectionActionAsync(_session.Id, item.Path, UserAction.Ignored);
        await _s.Store.AddAuditAsync("Ignore", item.Path, item.Summary);
        _s.NotifyDataChanged();
    }

    private async Task DeleteSelectedAsync()
    {
        var item = Selected!;
        if (CriticalPathGuard.IsProtectedSystemPath(item.Path))
        {
            Dialogs.Error("Adit Cleaner tidak menghapus file di folder sistem Windows.");
            return;
        }
        if (!Dialogs.Confirm($"HAPUS PERMANEN file berikut?\n\n{item.Path}\n\nTindakan ini TIDAK dapat dibatalkan. Gunakan Karantina jika Anda ragu.", "Hapus permanen"))
            return;
        try
        {
            await Task.Run(() =>
            {
                var fi = new FileInfo(item.Path);
                if (fi.IsReadOnly) fi.IsReadOnly = false;
                fi.Delete();
            });
            item.Action = UserAction.DeletedPermanently;
            await _s.Store.UpdateActionForFileAsync(item.Path, item.Sha256, UserAction.DeletedPermanently);
            await _s.Store.AddAuditAsync("DeletePermanently", item.Path, $"{item.Summary}; sha256={item.Sha256}");
            _s.NotifyDataChanged();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Dialogs.Error($"File tidak dapat dihapus: {ex.Message}");
        }
    }
}
