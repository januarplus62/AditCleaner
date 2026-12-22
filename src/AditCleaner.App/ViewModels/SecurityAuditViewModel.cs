using System.Collections.ObjectModel;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;
using AditCleaner.Windows;

namespace AditCleaner.App.ViewModels;

/// <summary>"Hacking Detection": looks for indicators that the PC may have been compromised and shows the evidence.</summary>
public sealed class SecurityAuditViewModel : PageViewModel
{
    private readonly AppServices _s;
    private bool _running, _hasResult;
    private string? _step, _lastRun, _assessment, _disclaimer, _summary;
    private double _progress;
    private RiskLevel _overall;
    private SecurityIndicator? _selected;
    private int _days = 7;

    public SecurityAuditViewModel(AppServices services)
    {
        _s = services;
        RunCommand = new AsyncRelayCommand(RunAsync, () => !IsRunning);
    }

    public override string Title => "Hacking Detection";
    public bool IsElevated => _s.IsElevated;

    public IReadOnlyList<int> DayOptions { get; } = [1, 7, 14, 30];
    public int Days { get => _days; set => Set(ref _days, value); }

    public ObservableCollection<SecurityIndicator> Indicators { get; } = new();
    public ObservableCollection<string> Unreadable { get; } = new();
    public ObservableCollection<string> Checked { get; } = new();

    public bool IsRunning { get => _running; private set => Set(ref _running, value); }
    public bool HasResult { get => _hasResult; private set => Set(ref _hasResult, value); }
    public string? Step { get => _step; private set => Set(ref _step, value); }
    public double Progress { get => _progress; private set => Set(ref _progress, value); }
    public string? LastRun { get => _lastRun; private set => Set(ref _lastRun, value); }
    public RiskLevel Overall { get => _overall; private set => Set(ref _overall, value); }
    public string? Assessment { get => _assessment; private set => Set(ref _assessment, value); }
    public string? Disclaimer { get => _disclaimer; private set => Set(ref _disclaimer, value); }
    public string? Summary { get => _summary; private set => Set(ref _summary, value); }
    public SecurityIndicator? Selected { get => _selected; set => Set(ref _selected, value); }

    public AsyncRelayCommand RunCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        if (HasResult) return;
        var last = await _s.Store.GetLastAuditAsync();
        LastRun = last is null
            ? "Belum pernah dijalankan."
            : $"Audit terakhir: {last.RunAt:dd MMM yyyy HH:mm} • {last.Indicators} temuan • risiko {last.Overall}";
    }

    private async Task RunAsync()
    {
        IsRunning = true;
        Indicators.Clear();
        Unreadable.Clear();
        Checked.Clear();
        Selected = null;
        try
        {
            var progress = new Progress<SecurityAuditCollector.Progress>(p =>
            {
                Step = p.Step;
                Progress = p.Total == 0 ? 0 : 100.0 * p.Done / p.Total;
            });
            await _s.Store.AddAuditAsync("SecurityAuditStarted", $"{Days} hari", null);
            var report = await new SecurityAuditCollector(_s.Log).RunAsync(Days, progress);

            foreach (var i in report.Indicators.Where(i => i.Risk > RiskLevel.None || _s.Settings.ShowInformationalFindings)
                         .OrderByDescending(i => i.Risk).ThenBy(i => i.Module))
                Indicators.Add(i);
            foreach (var u in report.UnreadableSources) Unreadable.Add(u);
            foreach (var c in report.CheckedSources) Checked.Add(c);
            Overall = report.Overall;
            Assessment = report.Assessment;
            Disclaimer = report.Disclaimer;
            Summary = $"{report.Indicators.Count(i => i.Risk >= RiskLevel.High)} tinggi/kritis • "
                      + $"{report.Indicators.Count(i => i.Risk == RiskLevel.Medium)} sedang • "
                      + $"{report.Indicators.Count(i => i.Risk <= RiskLevel.Low)} rendah/info • "
                      + $"{report.CheckedSources.Count} sumber diperiksa • {report.Duration.TotalSeconds:0.0} detik";
            Selected = Indicators.FirstOrDefault();
            HasResult = true;
            LastRun = $"Audit selesai {DateTime.Now:dd MMM yyyy HH:mm}";

            _s.LastAudit = report;
            _s.LastAuditDays = Days;
            await _s.Store.SaveAuditAsync(report, Days);
            await _s.Store.AddAuditAsync("SecurityAuditFinished", report.Overall.ToString(), $"{report.Indicators.Count} indicators");
            _s.NotifyDataChanged();
        }
        finally
        {
            IsRunning = false;
            Step = null;
        }
    }
}
