using System.Diagnostics;
using System.IO;
using AditCleaner.App.Mvvm;
using AditCleaner.App.Services;
using AditCleaner.Core.Settings;

namespace AditCleaner.App.ViewModels;

public sealed class SettingsViewModel : PageViewModel
{
    private readonly AppServices _s;
    private string? _status;

    public SettingsViewModel(AppServices services)
    {
        _s = services;
        var c = services.Settings;
        InspectArchives = c.InspectArchives;
        ConfirmWithDefender = c.ConfirmWithDefender;
        DeepScanDefenderAllExecutables = c.DeepScanDefenderAllExecutables;
        MaxContentAnalysisMb = c.MaxContentAnalysisMb;
        ScanThreads = c.ScanThreads;
        AllowConnectivityCheck = c.AllowConnectivityCheck;
        ShowInformationalFindings = c.ShowInformationalFindings;

        SaveCommand = new AsyncRelayCommand(SaveAsync);
        BackupCommand = new AsyncRelayCommand(async () =>
        {
            var f = await _s.Store.BackupAsync(AppPaths.Backups);
            Status = $"Backup dibuat: {f}";
        });
        IntegrityCommand = new AsyncRelayCommand(async () =>
        {
            var r = await _s.Store.IntegrityCheckAsync();
            Status = r == "ok" ? "Database sehat (integrity_check: ok)." : $"Masalah database: {r}";
        });
        OpenLogsCommand = new RelayCommand(() => OpenFolder(AppPaths.Logs));
        OpenDataCommand = new RelayCommand(() => OpenFolder(AppPaths.DataRoot));
    }

    public override string Title => "Pengaturan";

    public bool InspectArchives { get; set; }
    public bool ConfirmWithDefender { get; set; }
    public bool DeepScanDefenderAllExecutables { get; set; }
    public int MaxContentAnalysisMb { get; set; }
    public int ScanThreads { get; set; }
    public bool AllowConnectivityCheck { get; set; }
    public bool ShowInformationalFindings { get; set; }
    public int MaxThreads => Environment.ProcessorCount;
    public bool DefenderAvailable => _s.Defender.IsAvailable;
    public string DefenderPath => _s.Defender.ExecutablePath ?? "MpCmdRun.exe tidak ditemukan";
    public string DataFolder => AppPaths.DataRoot;
    public string? Status { get => _status; private set => Set(ref _status, value); }

    public AsyncRelayCommand SaveCommand { get; }
    public AsyncRelayCommand BackupCommand { get; }
    public AsyncRelayCommand IntegrityCommand { get; }
    public RelayCommand OpenLogsCommand { get; }
    public RelayCommand OpenDataCommand { get; }

    private async Task SaveAsync()
    {
        // Start from the current settings so values owned by other pages (update sources, keys) are kept.
        var c = _s.Settings.Clone();
        c.InspectArchives = InspectArchives;
        c.ConfirmWithDefender = ConfirmWithDefender;
        c.DeepScanDefenderAllExecutables = DeepScanDefenderAllExecutables;
        c.MaxContentAnalysisMb = Math.Clamp(MaxContentAnalysisMb, 1, 512);
        c.ScanThreads = Math.Clamp(ScanThreads, 1, Environment.ProcessorCount);
        c.AllowConnectivityCheck = AllowConnectivityCheck;
        c.ShowInformationalFindings = ShowInformationalFindings;
        await _s.Store.SaveSettingsAsync(c);
        _s.Settings = c;
        await _s.Store.AddAuditAsync("SettingsChanged", "settings", null);
        _s.NotifyDataChanged();
        Status = "Pengaturan disimpan.";
    }

    private static void OpenFolder(string path)
    {
        Directory.CreateDirectory(path);
        var psi = new ProcessStartInfo("explorer.exe") { UseShellExecute = false };
        psi.ArgumentList.Add(path);
        Process.Start(psi);
    }
}

public sealed record EngineComponent(string Name, string Status, bool Available);
public sealed record RoadmapItem(string Phase, string Module, string Description);

public sealed class AboutViewModel(AppServices s) : PageViewModel
{
    public override string Title => "Tentang Adit Cleaner";
    public string Version => typeof(AboutViewModel).Assembly.GetName().Version?.ToString(3) ?? "0.7.0";

    public override Task OnNavigatedToAsync()
    {
        OnPropertyChanged(nameof(Engines));
        return Task.CompletedTask;
    }

    public IReadOnlyList<EngineComponent> Engines =>
    [
        new("Signature & hash database",
            s.SignatureLoadError is null ? $"Versi {s.Signatures.Version} • {s.Signatures.HashCount} hash, {s.Signatures.ContentSignatureCount} pola" : "Gagal dimuat: " + s.SignatureLoadError,
            s.SignatureLoadError is null),
        new("Heuristik statis (PE, LNK, PDF, Office, nama file)", "Aktif", true),
        new("Script Security Analyzer", $"Aktif • {AditCleaner.Core.Scripts.ScriptRules.All.Count} aturan + deteksi obfuskasi & payload Base64", true),
        new("Inspeksi arsip ZIP (bersarang, dengan batas anti zip-bomb)", "Aktif • RAR/7z/ISO dilaporkan sebagai tidak diperiksa", true),
        new("Microsoft Defender (second opinion)", s.Defender.IsAvailable ? "Tersedia • " + s.Defender.ExecutablePath : "Tidak ditemukan", s.Defender.IsAvailable),
        new("Network Security Monitor", "Aktif • koneksi TCP/UDP per proses, port, adapter, proxy, DNS, hosts, ARP", true),
        new("Hacking Detection", "Aktif • event log login/akun/service/Defender, RDP, remote tools, persistensi, eksklusi Defender", true),
        new("Junk Cleaner", "Aktif • 8 kategori dengan pratinjau; dokumen pribadi, password dan profil browser tidak disentuh", true),
        new("Startup & Performance", "Aktif • startup apps (format Task Manager), proses, service, rekomendasi", true),
        new("Software Manager", "Aktif • inventaris, PUP, software usang/rentan (daftar bawaan), duplikat, uninstall resmi", true),
        new("Privacy Audit", "Aktif • izin kamera/mikrofon/lokasi, telemetri, kunci layar, UAC, SmartScreen, Defender, BitLocker", true),
        new("Reports", "Aktif • 10 jenis laporan dalam PDF, HTML, CSV, JSON", true),
        new("YARA (YARA-X)", s.YaraStatus, s.Yara.IsAvailable),
        new("Database hash malware (Update Center)", s.HashStatus, s.HashFeed.Store.Count > 0),
    ];

    public IReadOnlyList<RoadmapItem> Roadmap { get; } =
    [
        new("Berikutnya", "Sniffing Detection lanjutan", "Pemantauan perubahan ARP/DNS dari waktu ke waktu, adapter baru, sertifikat root mencurigakan, packet capture opsional."),
        new("Lanjutan", "Real-time & Ransomware Protection", "Pemantauan file baru dan perubahan massal (memerlukan driver/minifilter atau ETW)."),
        new("Lanjutan", "Hardware Health", "SMART disk, suhu CPU/GPU dan riwayat kesehatan baterai."),
    ];

}
