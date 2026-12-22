using System.Net.Http;
using System.Text;
using System.Text.Json;
using AditCleaner.Core.Platform;
using AditCleaner.Licensing;

namespace AditCleaner.App.Services;

/// <summary>Persists licensing state in AppSettings, with secrets (JWT, snapshot, hardware id) protected by
/// Windows DPAPI. Reused for the one-device installation identifier.</summary>
public sealed class SettingsLicenseStore(AppServices services) : ILicenseStore
{
    public PersistedLicenseState Load()
    {
        var s = services.Settings;
        string hardwareId = Unprotect(s.ProtectedHardwareId) ?? CreateHardwareId(s);
        LicenseClientSnapshot snap = LicenseClientSnapshot.Empty;
        if (Unprotect(s.ProtectedLicenseSnapshot) is { } json)
        {
            try { snap = JsonSerializer.Deserialize<LicenseClientSnapshot>(json) ?? LicenseClientSnapshot.Empty; }
            catch (JsonException) { snap = LicenseClientSnapshot.Empty; }
        }
        return new PersistedLicenseState
        {
            Snapshot = snap,
            Jwt = Unprotect(s.ProtectedLicenseJwt),
            LicenseId = s.LicenseId,
            Email = s.LicenseEmail,
            HardwareId = hardwareId,
        };
    }

    public void Save(PersistedLicenseState state)
    {
        var s = services.Settings;
        s.ProtectedLicenseSnapshot = Protect(JsonSerializer.Serialize(state.Snapshot));
        s.ProtectedLicenseJwt = Protect(state.Jwt);
        s.ProtectedHardwareId = Protect(state.HardwareId);
        s.LicenseId = state.LicenseId;
        s.LicenseEmail = state.Email;
        // License updates are infrequent (activation/validation); persist in the background.
        _ = services.Store.SaveSettingsAsync(s);
    }

    private string CreateHardwareId(Core.Settings.AppSettings s)
    {
        // Random installation identifier (not a hardware serial / MAC) — one active device per license.
        string id = "inst_" + Guid.NewGuid().ToString("N");
        s.ProtectedHardwareId = Protect(id);
        _ = services.Store.SaveSettingsAsync(s);
        return id;
    }

    private static string? Protect(string? plain)
    {
        if (string.IsNullOrEmpty(plain)) return null;
        try { return Convert.ToBase64String(new DpapiKeyProtector().Protect(Encoding.UTF8.GetBytes(plain))); }
        catch (Exception) { return null; }
    }

    private static string? Unprotect(string? protectedB64)
    {
        if (string.IsNullOrEmpty(protectedB64)) return null;
        try { return Encoding.UTF8.GetString(new DpapiKeyProtector().Unprotect(Convert.FromBase64String(protectedB64))); }
        catch (Exception) { return null; }
    }
}

/// <summary>Builds and holds the <see cref="LicenseManager"/> for the app, and decides when licensing is
/// actually enforced (only once a trusted key is embedded and a server URL is set — otherwise the app runs
/// as before, so an un-provisioned build is not locked out).</summary>
public sealed class LicenseGate
{
    private static readonly HttpClient Http = CreateHttp();

    public LicenseManager Manager { get; }

    public LicenseGate(AppServices services)
    {
        var version = (typeof(LicenseGate).Assembly.GetName().Version ?? new Version(0, 0, 0)).ToString(3);
        var api = new LicenseApiClient(Http, services.Settings.LicenseServerUrl ?? "");
        Manager = new LicenseManager(api, new SettingsLicenseStore(services), TrustedKeys.CreateVerifier(), version);
        _hasServerUrl = !string.IsNullOrWhiteSpace(services.Settings.LicenseServerUrl);
    }

    private readonly bool _hasServerUrl;

    /// <summary>Licensing is enforced only when a trusted key is embedded AND a server URL is configured.</summary>
    public bool Enforced => TrustedKeys.Configured && _hasServerUrl;

    /// <summary>Whether a premium feature may be used. Unenforced builds allow everything.</summary>
    public bool Allowed(string feature) => !Enforced || Manager.HasFeature(feature);

    public string StatusSummary()
    {
        if (!TrustedKeys.Configured) return "Lisensi tidak diberlakukan (kunci publik belum ditanam di build ini).";
        if (!_hasServerUrl) return "Lisensi tidak diberlakukan (URL server belum diatur).";
        var e = Manager.Evaluate();
        return $"{e.Status.ToIndonesian()}" + (e.PremiumEnabled ? "" : " — fitur premium nonaktif");
    }

    private static HttpClient CreateHttp()
    {
        var c = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("AditCleaner-Desktop");
        return c;
    }
}
