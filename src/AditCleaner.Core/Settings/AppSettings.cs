using System.Text.Json;

namespace AditCleaner.Core.Settings;

/// <summary>User settings. Persisted as JSON in the SQLite app_settings table (see AditCleaner.Data).</summary>
public sealed class AppSettings
{
    public bool InspectArchives { get; set; } = true;
    public bool ConfirmWithDefender { get; set; } = true;
    public bool DeepScanDefenderAllExecutables { get; set; }
    public int MaxContentAnalysisMb { get; set; } = 32;
    public int ScanThreads { get; set; } = Math.Max(1, Environment.ProcessorCount / 2);
    /// <summary>Connectivity check resolves a Microsoft NCSI host name; can be turned off.</summary>
    public bool AllowConnectivityCheck { get; set; } = true;
    public bool ShowInformationalFindings { get; set; } = true;
    /// <summary>Update sources the user enabled (ids from UpdateManager.BuiltInSources).</summary>
    public List<string> EnabledUpdateSources { get; set; } = ["yara-forge-core"];
    /// <summary>Check for rule updates once a day when the app starts (needs internet).</summary>
    public bool AutoUpdateOnStart { get; set; }
    public DateTimeOffset? LastUpdateCheck { get; set; }
    /// <summary>Auth keys for update sources, DPAPI-protected (base64). Never stored in plain text.</summary>
    public Dictionary<string, string> ProtectedAuthKeys { get; set; } = new();
    /// <summary>GitHub repository ("owner/name") whose releases carry new Adit Cleaner versions. Empty = app update check off.</summary>
    public string? AppUpdateRepo { get; set; }
    public DateTimeOffset? LastAppUpdateCheck { get; set; }
    /// <summary>Real-time monitor: also ask Microsoft Defender about each new executable (slower).</summary>
    public bool RealtimeUseDefender { get; set; }
    /// <summary>How often the background monitor re-checks the network for interception signs (minutes).</summary>
    public int NetworkWatchMinutes { get; set; } = 15;

    // Licensing (Professional/VVIP). Secrets are DPAPI-protected base64; never stored in plain text.
    public string? LicenseServerUrl { get; set; }
    public string? LicenseId { get; set; }
    public string? LicenseEmail { get; set; }
    public string? ProtectedLicenseSnapshot { get; set; }
    public string? ProtectedLicenseJwt { get; set; }
    public string? ProtectedHardwareId { get; set; }

    public AppSettings Clone() => FromJson(ToJson());

    public string ToJson() => JsonSerializer.Serialize(this);

    public static AppSettings FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new AppSettings();
        try { return JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings(); }
        catch (JsonException) { return new AppSettings(); }
    }
}

/// <summary>Standard application folders.</summary>
public static class AppPaths
{
    public static string DataRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AditCleaner");

    public static string Logs => Path.Combine(DataRoot, "Logs");
    public static string Database => Path.Combine(DataRoot, "aditcleaner.db");
    public static string Backups => Path.Combine(DataRoot, "Backups");

    /// <summary>Folder name matches ScanTargets' exclusion so the engine never scans its own quarantine.</summary>
    public static string Quarantine => Path.Combine(DataRoot, "AditCleaner.Quarantine");

    /// <summary>Downloaded YARA rules and hash feeds (excluded from scans, like the quarantine).</summary>
    public static string Updates => Path.Combine(DataRoot, "AditCleaner.Updates");

    public static string AppUpdates => Path.Combine(DataRoot, "AditCleaner.Updates", "app");
    public static string BuiltinYara => Path.Combine(AppContext.BaseDirectory, "rules", "yara");

    /// <summary>Rules ship next to the executable; user-updated rules (future Update Center) override them.</summary>
    public static string SignatureFile
    {
        get
        {
            string user = Path.Combine(DataRoot, "rules", "signatures.json");
            return File.Exists(user) ? user : Path.Combine(AppContext.BaseDirectory, "rules", "signatures.json");
        }
    }
}
