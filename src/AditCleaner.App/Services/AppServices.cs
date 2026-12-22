using System.IO;
using AditCleaner.Core.Abstractions;
using AditCleaner.Core.Detection;
using AditCleaner.Core.Logging;
using AditCleaner.Core.Platform;
using AditCleaner.Core.Quarantine;
using AditCleaner.Core.Scanning;
using AditCleaner.Core.Settings;
using AditCleaner.Data;
using AditCleaner.Windows;

namespace AditCleaner.App.Services;

/// <summary>Composition root. Created once at startup; every view model gets its services from here.</summary>
public sealed class AppServices
{
    public static AppServices? Current { get; private set; }

    public required FileLogger Log { get; init; }
    public required SqliteStore Store { get; init; }
    public required SignatureDatabase Signatures { get; init; }
    public required DefenderScanner Defender { get; init; }
    public required ScanEngine Engine { get; init; }
    public required QuarantineManager Quarantine { get; init; }
    public required SystemInfoProvider SystemInfo { get; init; }
    public required SecurityStatusProvider SecurityStatus { get; init; }
    public required SwitchableYaraEngine Yara { get; init; }
    public required HashFeedDetector HashFeed { get; init; }
    public required AditCleaner.Core.Updates.UpdateManager Updates { get; init; }
    public AditCleaner.Core.Updates.AppUpdater AppUpdater { get; } = new(AppPaths.AppUpdates);
    public Version CurrentVersion => typeof(AppServices).Assembly.GetName().Version ?? new Version(0, 0, 0);
    public string YaraStatus { get; private set; } = "Memuat aturan YARA…";
    public string HashStatus { get; private set; } = "Belum ada database hash yang diunduh";
    /// <summary>Completes when YARA rules and hash feeds have been loaded in the background.</summary>
    public Task DetectionContentReady { get; private set; } = Task.CompletedTask;
    public required AppSettings Settings { get; set; }

    /// <summary>Licensing (Professional/VVIP). Premium features need a valid license; everything else always runs.</summary>
    public LicenseGate License { get; private set; } = null!;
    public string? SignatureLoadError { get; init; }
    public bool IsElevated { get; } = WindowsPlatform.IsElevated();

    // Latest results kept in memory so reports can use them without re-running.
    public AditCleaner.Core.Models.ScanSession? LastScanSession { get; set; }
    public AditCleaner.Core.Audit.AuditReport? LastAudit { get; set; }
    public int LastAuditDays { get; set; } = 7;
    public IReadOnlyList<AditCleaner.Core.Cleaning.JunkCategoryResult>? LastJunkScan { get; set; }
    public AditCleaner.Core.Cleaning.CleanResult? LastClean { get; set; }
    public IReadOnlyList<string> LastCleanedCategories { get; set; } = [];
    public TimeSpan? LastCleanDuration { get; set; }

    public string Version => typeof(AppServices).Assembly.GetName().Version?.ToString(3) ?? "";

    private IReadOnlyList<KeyValuePair<string, string>>? _device;

    /// <summary>Device identity for report headers (cached).</summary>
    public IReadOnlyList<KeyValuePair<string, string>> DeviceInfo()
    {
        if (_device is not null) return _device;
        var list = new List<KeyValuePair<string, string>>
        {
            new("Nama komputer", Environment.MachineName),
            new("Pengguna", $@"{Environment.UserDomainName}\{Environment.UserName}"),
            new("Sistem operasi", System.Runtime.InteropServices.RuntimeInformation.OSDescription),
        };
        try
        {
            var info = SystemInfo.CollectAsync().GetAwaiter().GetResult();
            foreach (var name in new[] { "Edisi Windows", "Build", "Produsen", "Model", "CPU", "RAM total", "System UUID" })
                if (info.FirstOrDefault(i => i.Name == name) is { } it) list.Add(new(name, it.Value));
        }
        catch (Exception ex) { Log.Warn("Device info for report failed", new { ex.Message }); }
        return _device = list;
    }

    /// <summary>Raised after scans, quarantine actions or settings changes so pages can refresh.</summary>
    public event EventHandler? DataChanged;
    public void NotifyDataChanged() => DataChanged?.Invoke(this, EventArgs.Empty);

    public static async Task<AppServices> CreateAsync()
    {
        var log = new FileLogger(AppPaths.Logs);
        log.Info("Adit Cleaner starting", new { Version = typeof(AppServices).Assembly.GetName().Version?.ToString(), Elevated = WindowsPlatform.IsElevated() });

        var store = new SqliteStore(AppPaths.Database, log);
        await store.InitializeAsync();
        var integrity = await store.IntegrityCheckAsync();
        if (!string.Equals(integrity, "ok", StringComparison.OrdinalIgnoreCase))
            log.Error("Database integrity check failed", data: new { integrity });

        var settings = await store.LoadSettingsAsync();

        SignatureDatabase sigs;
        string? sigError = null;
        try { sigs = SignatureDatabase.LoadFromFile(AppPaths.SignatureFile); }
        catch (Exception ex)
        {
            sigs = SignatureDatabase.Empty;
            sigError = ex.Message;
            log.Error("Signature database failed to load", ex);
        }

        var yara = new SwitchableYaraEngine();
        var hashFeed = new HashFeedDetector();
        var defender = new DefenderScanner(log);
        var engine = new ScanEngine(DetectionPipeline.CreateDefault(sigs, yara, hashFeed), defender, new ArchiveInspector(), log);
        AppServices? self = null;
        var updates = new AditCleaner.Core.Updates.UpdateManager(AppPaths.Updates, AppPaths.BuiltinYara,
            id => self?.GetAuthKey(id), log: log);
        var quarantine = new QuarantineManager(AppPaths.Quarantine, new DpapiKeyProtector(), log);

        // Daily rolling DB backup (cheap; keeps 5).
        _ = Task.Run(async () =>
        {
            try
            {
                var newest = Directory.Exists(AppPaths.Backups)
                    ? new DirectoryInfo(AppPaths.Backups).GetFiles("aditcleaner-*.db").MaxBy(f => f.CreationTimeUtc)
                    : null;
                if (newest is null || DateTime.UtcNow - newest.CreationTimeUtc > TimeSpan.FromDays(1))
                    await store.BackupAsync(AppPaths.Backups);
            }
            catch (Exception ex) { log.Warn("Backup failed", new { ex.Message }); }
        });

        Current = new AppServices
        {
            Log = log,
            Store = store,
            Signatures = sigs,
            Defender = defender,
            Engine = engine,
            Quarantine = quarantine,
            SystemInfo = new SystemInfoProvider(),
            SecurityStatus = new SecurityStatusProvider(),
            Yara = yara,
            HashFeed = hashFeed,
            Updates = updates,
            Settings = settings,
            SignatureLoadError = sigError,
        };
        self = Current;
        Current.License = new LicenseGate(Current);
        Current.DetectionContentReady = Task.Run(Current.ReloadDetectionContent);
        if (settings.AutoUpdateOnStart && Current.License.Allowed(AditCleaner.Licensing.Features.UpdateCenter) && (settings.LastUpdateCheck is null || DateTimeOffset.Now - settings.LastUpdateCheck > TimeSpan.FromDays(1)))
            _ = Task.Run(async () =>
            {
                await Current.DetectionContentReady;
                try { await Current.RunUpdatesAsync(); } catch (Exception ex) { log.Warn("Auto update failed", new { ex.Message }); }
            });
        return Current;
    }

    /// <summary>(Re)loads YARA rules and hash feeds from the Update Center's active versions.</summary>
    public void ReloadDetectionContent()
    {
        try
        {
            var enabled = Settings.EnabledUpdateSources.ToHashSet();
            var (engine, status) = Updates.BuildYara(enabled, Log);
            if (engine is not null) Yara.Swap(engine);
            YaraStatus = status;
            var store = Updates.BuildHashStore(enabled);
            HashFeed.Store = store;
            HashStatus = store.Count == 0 ? "Belum ada database hash yang diunduh" : $"{store.Count:N0} hash malware dikenal";
            Log.Info("Detection content loaded", new { YaraStatus, HashStatus });
        }
        catch (Exception ex)
        {
            YaraStatus = "Gagal memuat aturan YARA: " + ex.Message;
            Log.Error("Detection content load failed", ex);
        }
    }

    /// <summary>Runs every enabled update source, records history and reloads the engines.</summary>
    public async Task<List<AditCleaner.Core.Updates.UpdateResult>> RunUpdatesAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var results = new List<AditCleaner.Core.Updates.UpdateResult>();
        foreach (var src in Updates.Sources.Where(s => Settings.EnabledUpdateSources.Contains(s.Id)))
        {
            progress?.Report($"Memperbarui {src.Name}…");
            var r = await Updates.UpdateAsync(src.Id, ct);
            results.Add(r);
            await Store.AddUpdateHistoryAsync(r, ct);
            await Store.AddAuditAsync("Update", src.Id, $"{r.Status}: {r.Message}", ct);
        }
        if (results.Any(r => r.Status == AditCleaner.Core.Updates.UpdateStatus.Updated))
        {
            progress?.Report("Memuat ulang aturan…");
            await Task.Run(ReloadDetectionContent, ct);
        }
        Settings.LastUpdateCheck = DateTimeOffset.Now;
        await Store.SaveSettingsAsync(Settings, ct);
        NotifyDataChanged();
        return results;
    }

    // ---- Auth keys (DPAPI-protected, never written in plain text) ----

    public string? GetAuthKey(string sourceId)
    {
        if (!Settings.ProtectedAuthKeys.TryGetValue(sourceId, out var b64)) return null;
        try { return System.Text.Encoding.UTF8.GetString(new DpapiKeyProtector().Unprotect(Convert.FromBase64String(b64))); }
        catch (Exception) { return null; }
    }

    public async Task SetAuthKeyAsync(string sourceId, string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) Settings.ProtectedAuthKeys.Remove(sourceId);
        else Settings.ProtectedAuthKeys[sourceId] = Convert.ToBase64String(new DpapiKeyProtector().Protect(System.Text.Encoding.UTF8.GetBytes(key.Trim())));
        await Store.SaveSettingsAsync(Settings);
    }
}
