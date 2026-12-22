using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Windows.Data;
using System.Windows.Threading;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Audit;
using AditCleaner.Core.Models;
using AditCleaner.Windows;

namespace AditCleaner.App.ViewModels;

public sealed class ConnectionRow(ConnectionAssessment a)
{
    public NetConnection C { get; } = a.Connection;
    public RiskLevel Risk { get; } = a.Risk;
    public string Reasons { get; } = a.ReasonText;
    public string Process => C.ProcessName ?? "(tidak diketahui)";
    public int Pid => C.Pid;
    public string Protocol => C.Protocol;
    public string Local => $"{IpClassifier.Normalize(C.LocalAddress)}:{C.LocalPort}";
    public string Remote => C.RemoteAddress is null ? "—" : $"{IpClassifier.Normalize(C.RemoteAddress)}:{C.RemotePort}";
    public string State => C.State == "-" ? (C.IsListening ? "Listen" : "-") : C.State;
    public string Path => C.ExecutablePath ?? "";
    public bool IsExternal => C.IsExternal;
    public bool IsListening => C.IsListening;
    public string Scope => C.IsListening ? "Mendengarkan" : C.IsExternal ? "Internet" : "Lokal";
    public string Signature => C.Signature switch
    {
        SignatureStatus.Signed => "Bertanda tangan",
        SignatureStatus.SystemCatalog => "Windows",
        SignatureStatus.Unsigned => "Tanpa tanda tangan",
        SignatureStatus.Invalid => "TIDAK VALID",
        _ => "—",
    };
}

/// <summary>Live view of connections, listening ports, adapters and network configuration indicators.</summary>
public sealed class NetworkViewModel : PageViewModel
{
    private readonly AppServices _s;
    private readonly NetworkCollector _collector = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(5) };
    private bool _busy, _autoRefresh = true;
    private string _filter = "Internet";
    private string _search = "";
    private string? _status;
    private ConnectionRow? _selected;
    private int _total, _external, _listening, _flagged;

    public NetworkViewModel(AppServices services)
    {
        _s = services;
        ConnectionsView = CollectionViewSource.GetDefaultView(Connections);
        ConnectionsView.Filter = Matches;
        _timer.Tick += async (_, _) => { if (AutoRefresh) await RefreshAsync(); };
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        OpenLocationCommand = new RelayCommand(() => Dialogs.ShowInExplorer(Selected!.Path), () => Selected is { Path.Length: > 0 });
        ScanProgramCommand = new AsyncRelayCommand(ScanProgramAsync, () => Selected is { Path.Length: > 0 });
        TerminateCommand = new AsyncRelayCommand(TerminateAsync, () => Selected is { Pid: > 4 });
    }

    public override string Title => "Network Security";

    public ObservableCollection<ConnectionRow> Connections { get; } = new();
    public ICollectionView ConnectionsView { get; }
    public ObservableCollection<AdapterInfo> Adapters { get; } = new();
    public ObservableCollection<SecurityIndicator> Indicators { get; } = new();
    public IReadOnlyList<string> FilterOptions { get; } = ["Internet", "Mendengarkan", "Berisiko", "Semua"];

    public string Filter { get => _filter; set { if (Set(ref _filter, value)) ConnectionsView.Refresh(); } }
    public string Search { get => _search; set { if (Set(ref _search, value)) ConnectionsView.Refresh(); } }
    public bool AutoRefresh { get => _autoRefresh; set => Set(ref _autoRefresh, value); }
    public string? Status { get => _status; private set => Set(ref _status, value); }
    public ConnectionRow? Selected { get => _selected; set => Set(ref _selected, value); }
    public int Total { get => _total; private set => Set(ref _total, value); }
    public int External { get => _external; private set => Set(ref _external, value); }
    public int Listening { get => _listening; private set => Set(ref _listening, value); }
    public int Flagged { get => _flagged; private set => Set(ref _flagged, value); }
    public string? ProxyText { get; private set; }

    public AsyncRelayCommand RefreshCommand { get; }
    public RelayCommand OpenLocationCommand { get; }
    public AsyncRelayCommand ScanProgramCommand { get; }
    public AsyncRelayCommand TerminateCommand { get; }

    public override async Task OnNavigatedToAsync()
    {
        _timer.Start();
        await RefreshAsync();
    }

    public override Task OnNavigatedFromAsync()
    {
        _timer.Stop();
        return Task.CompletedTask;
    }

    private bool Matches(object o)
    {
        if (o is not ConnectionRow r) return false;
        bool ok = Filter switch
        {
            "Internet" => r.IsExternal,
            "Mendengarkan" => r.IsListening,
            "Berisiko" => r.Risk > RiskLevel.None,
            _ => true,
        };
        if (!ok) return false;
        if (string.IsNullOrWhiteSpace(Search)) return true;
        return r.Process.Contains(Search, StringComparison.OrdinalIgnoreCase)
            || r.Remote.Contains(Search, StringComparison.OrdinalIgnoreCase)
            || r.Local.Contains(Search, StringComparison.OrdinalIgnoreCase)
            || r.Pid.ToString() == Search.Trim();
    }

    private async Task RefreshAsync()
    {
        if (_busy) return;
        _busy = true;
        try
        {
            var snap = await _collector.CollectAsync(checkSignatures: true);
            var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var assessed = await Task.Run(() => NetworkAnalyzer.AssessConnections(snap.Connections, windir));

            var keepPid = Selected?.Pid;
            var keepRemote = Selected?.Remote;
            Connections.Clear();
            foreach (var a in assessed
                         .Where(a => a.Connection.State is not ("TimeWait" or "Closed" or "DeleteTcb"))
                         .OrderByDescending(a => a.Risk).ThenBy(a => a.Connection.ProcessName))
                Connections.Add(new ConnectionRow(a));
            Selected = Connections.FirstOrDefault(c => c.Pid == keepPid && c.Remote == keepRemote);

            Adapters.Clear();
            foreach (var ad in snap.Adapters) Adapters.Add(ad);

            Indicators.Clear();
            foreach (var i in NetworkAnalyzer.AnalyzeConfiguration(snap).Concat(NetworkAnalyzer.SummarizeConnections(assessed))
                         .OrderByDescending(i => i.Risk))
                Indicators.Add(i);

            ProxyText = snap.Proxy is { Enabled: true } p ? $"Proxy: {p.Server}" : snap.Proxy?.AutoConfigUrl is { } pac ? $"PAC: {pac}" : "Proxy: tidak aktif";
            OnPropertyChanged(nameof(ProxyText));
            Total = Connections.Count;
            External = Connections.Count(c => c.IsExternal);
            Listening = Connections.Count(c => c.IsListening);
            Flagged = Connections.Count(c => c.Risk >= RiskLevel.Medium);
            Status = $"Diperbarui {DateTime.Now:HH:mm:ss}" + (_s.IsElevated ? "" : " • Jalankan sebagai Administrator untuk melihat program pemilik semua koneksi");
        }
        catch (Exception ex)
        {
            Status = "Gagal membaca tabel koneksi: " + ex.Message;
            _s.Log.Error("Network refresh failed", ex);
        }
        finally { _busy = false; }
    }

    private async Task ScanProgramAsync()
    {
        var path = Selected!.Path;
        if (!File.Exists(path)) { Dialogs.Error("File program tidak ditemukan."); return; }
        var req = new ScanRequest { Mode = ScanMode.Custom, ConfirmWithDefender = true, InspectArchives = false };
        var (detections, skipped) = await _s.Engine.ScanSingleFileAsync(path, req);
        await _s.Store.AddAuditAsync("ScanProgram", path, $"{detections.Count} temuan");
        if (skipped.Count > 0 && detections.Count == 0)
            Dialogs.Info($"File tidak dapat diperiksa: {skipped[0].Reason} {skipped[0].Detail}");
        else if (detections.Count == 0)
            Dialogs.Info($"Tidak ada temuan pada:\n{path}\n\n(Signature, heuristik dan script analyzer tidak menemukan indikator.)");
        else
        {
            var d = detections[0];
            Dialogs.Info($"{path}\n\nVonis: {d.Verdict} • Risiko: {d.Risk}\n\n" +
                         string.Join("\n", d.Findings.OrderByDescending(f => f.Risk).Take(6).Select(f => "• " + f.Title)) +
                         (d.SecondOpinion is null ? "" : "\n\n" + d.SecondOpinion) +
                         "\n\nGunakan Custom Scan untuk mengarantina file ini jika diperlukan.", "Hasil pemindaian program");
        }
    }

    private async Task TerminateAsync()
    {
        var r = Selected!;
        if (!Dialogs.Confirm($"Hentikan proses berikut?\n\n{r.Process} (PID {r.Pid})\n{r.Path}\n\nPekerjaan yang belum disimpan di program ini akan hilang. Program dapat berjalan lagi saat restart jika terpasang sebagai startup/service.", "Hentikan proses"))
            return;
        try
        {
            NetworkCollector.TerminateProcess(r.Pid, r.C.ProcessName);
            await _s.Store.AddAuditAsync("TerminateProcess", $"{r.Process} ({r.Pid})", r.Path);
            await RefreshAsync();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException)
        {
            Dialogs.Error("Proses tidak dapat dihentikan: " + ex.Message);
        }
    }
}
