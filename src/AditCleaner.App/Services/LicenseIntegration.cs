using System.Net.Http;
using System.Text;
using System.Text.Json;
using AditCleaner.Core.Platform;
using AditCleaner.Licensing;

namespace AditCleaner.App.Services;

/// <summary>
/// Persists licensing state as one DPAPI-protected value under its own app_settings key. It is separate from
/// AppSettings because the app and the background monitor each keep a copy of those in memory: saving any setting
/// would otherwise overwrite the license state written by the other process.
/// </summary>
public sealed class SqliteLicenseStore(AppServices services) : ILicenseStore
{
    private const string Key = "license";

    public PersistedLicenseState Load()
    {
        // Task.Run: called from the UI thread, which must not be captured while blocking.
        var stored = Task.Run(() => services.Store.GetValueAsync(Key)).GetAwaiter().GetResult();
        if (Unprotect(stored) is { } json)
        {
            try { if (JsonSerializer.Deserialize<PersistedLicenseState>(json) is { } state) return state; }
            catch (JsonException ex) { services.Log.Warn("License state unreadable", new { ex.Message }); }
        }
        // Random installation identifier (not a hardware serial / MAC) — one active device per license.
        var fresh = new PersistedLicenseState { HardwareId = "inst_" + Guid.NewGuid().ToString("N") };
        Save(fresh);
        return fresh;
    }

    public void Save(PersistedLicenseState state)
    {
        try
        {
            var value = Convert.ToBase64String(new DpapiKeyProtector().Protect(JsonSerializer.SerializeToUtf8Bytes(state)));
            Task.Run(() => services.Store.SetValueAsync(Key, value)).GetAwaiter().GetResult();
        }
        catch (Exception ex) { services.Log.Error("License state could not be saved", ex); }
    }

    private static string? Unprotect(string? protectedB64)
    {
        if (string.IsNullOrEmpty(protectedB64)) return null;
        try { return Encoding.UTF8.GetString(new DpapiKeyProtector().Unprotect(Convert.FromBase64String(protectedB64))); }
        catch (Exception) { return null; }
    }
}

/// <summary>Holds the <see cref="LicenseManager"/>, answers whether a premium feature may run, and keeps the
/// license validated in the background so the 72-hour offline window only matters when really offline.</summary>
public sealed class LicenseGate
{
    /// <summary>How often the license is looked at; the server is only asked when <see cref="ValidateAfter"/> has passed.</summary>
    public static readonly TimeSpan RefreshEvery = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan ValidateAfter = TimeSpan.FromHours(12);
    private static readonly HttpClient Http = CreateHttp();

    private readonly AppServices _services;

    public LicenseManager Manager { get; }

    public LicenseGate(AppServices services)
    {
        _services = services;
        var version = (typeof(LicenseGate).Assembly.GetName().Version ?? new Version(0, 0, 0)).ToString(3);
        Manager = new LicenseManager(new LicenseApiClient(Http, TrustedKeys.ServerUrl), new SqliteLicenseStore(services), TrustedKeys.CreateVerifier(), version);
    }

    /// <summary>Only a development build without an embedded public key runs unenforced.</summary>
    public bool Enforced => TrustedKeys.Configured;

    /// <summary>Whether a premium feature may be used.</summary>
    public bool Allowed(string feature) => !Enforced || Manager.HasFeature(feature);

    /// <summary>For background processes: brings the license up to date (never throws), then checks the feature.</summary>
    public async Task<bool> RefreshAndCheckAsync(string feature)
    {
        await RefreshAsync();
        return Allowed(feature);
    }

    /// <summary>Starts the periodic refresh of the app window; <paramref name="changed"/> runs after each server validation.</summary>
    public void StartAutoRefresh(Action changed) => _ = Task.Run(async () =>
    {
        while (true)
        {
            if (await RefreshAsync()) changed();
            await Task.Delay(RefreshEvery);
        }
    });

    private async Task<bool> RefreshAsync()
    {
        if (!Enforced) return false;
        try
        {
            var r = await Manager.RefreshIfDueAsync(ValidateAfter);
            if (r is { Ok: false }) _services.Log.Warn("License validation failed", new { r.Status, r.Message });
            return r is not null;
        }
        catch (Exception ex)
        {
            _services.Log.Warn("License refresh failed", new { ex.Message });
            return false;
        }
    }

    public string StatusSummary()
    {
        if (!Enforced) return "Tidak diberlakukan (kunci publik belum ditanam di build ini)";
        var text = Manager.Evaluate().Status.ToIndonesian();
        return Manager.LicenseId is not null && !Manager.LoggedIn ? text + " — silakan masuk kembali" : text;
    }

    public static string LockedMessage(string feature) =>
        $"{feature} adalah fitur premium. Aktifkan lisensi Professional atau VVIP Anda di halaman Lisensi untuk memakainya.";

    private static HttpClient CreateHttp()
    {
        var c = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("AditCleaner-Desktop");
        return c;
    }
}
