using System.Net.Http.Json;
using System.Text.Json;

namespace AditCleaner.Licensing;

public sealed record LoginResult(bool Ok, string? Jwt, string? CustomerId, string Message);

public sealed record LicenseApiResult(bool Ok, string? Token, string Status, int RemainingDays, DateTimeOffset? ExpiresAtUtc, string Message)
{
    public const string SessionExpiredStatus = "SessionExpired";

    /// <summary>The server itself answered the license request (as opposed to a network/HTTP failure), so a
    /// negative answer is a decision to act on, not a reason to fall back to offline grace.</summary>
    public bool ServerDecision { get; init; }

    public static LicenseApiResult Error(string message) => new(false, null, "Error", 0, null, message);
}

/// <summary>
/// Talks to the Adit Cleaner license backend over HTTPS. Only ever sends the customer's credentials to the
/// configured server to obtain a JWT, then carries that JWT. It parses — but does not trust — the returned
/// token; the caller verifies the Ed25519 signature with <see cref="TokenVerifier"/>.
/// </summary>
public sealed class LicenseApiClient(HttpClient http, string baseUrl)
{
    private readonly string _base = baseUrl.TrimEnd('/');

    public bool IsConfigured => Uri.TryCreate(_base, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps;

    public Task<LoginResult> LoginAsync(string email, string password, CancellationToken ct = default) =>
        AuthAsync("login", new { email, password }, "Login berhasil.", "Login gagal.", ct);

    /// <summary>Creates a customer account; the server signs the new customer in right away.</summary>
    public Task<LoginResult> RegisterAsync(string email, string password, string? fullName, CancellationToken ct = default) =>
        AuthAsync("register", new { email, password, fullName }, "Akun dibuat dan Anda sudah masuk.", "Pendaftaran gagal.", ct);

    /// <summary>Reports a client-side security observation. Best effort: false when it could not be delivered.</summary>
    public async Task<bool> ReportEventAsync(string jwt, string licenseId, string hardwareId, string category, string severity, string? productVersion, string evidenceSummary, CancellationToken ct = default)
    {
        if (!IsConfigured) return false;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_base}/api/v1/security/events")
            { Content = JsonContent.Create(new { licenseId, hardwareId, category, severity, productVersion, evidenceSummary }) };
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", jwt);
            using var res = await http.SendAsync(req, ct);
            return res.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { return false; }
    }

    private async Task<LoginResult> AuthAsync(string action, object payload, string success, string failure, CancellationToken ct)
    {
        if (!IsConfigured) return new LoginResult(false, null, null, "URL server lisensi belum diatur (harus https).");
        try
        {
            using var res = await http.PostAsJsonAsync($"{_base}/api/v1/auth/{action}", payload, ct);
            var body = await ReadAsync(res, ct);
            if (!res.IsSuccessStatusCode)
                return new LoginResult(false, null, null, Message(body, HttpFailure(res, failure)));
            if (Str(body, "token") is not { Length: > 0 } token)
                return new LoginResult(false, null, null, "Jawaban server tidak dikenali.");
            return new LoginResult(true, token, Str(body, "customerId"), success);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new LoginResult(false, null, null, "Tidak dapat terhubung ke server: " + ex.Message);
        }
    }

    public Task<LicenseApiResult> ActivateAsync(string jwt, string licenseId, string hardwareId, string? deviceName, string? productVersion, CancellationToken ct = default) =>
        PostLicenseAsync(jwt, "/api/v1/licenses/activate", new { licenseId, hardwareId, deviceName, productVersion }, ct);

    public Task<LicenseApiResult> ValidateAsync(string jwt, string licenseId, string hardwareId, string? productVersion, CancellationToken ct = default) =>
        PostLicenseAsync(jwt, "/api/v1/licenses/validate", new { licenseId, hardwareId, productVersion }, ct);

    public async Task<bool> DeactivateAsync(string jwt, string licenseId, string hardwareId, CancellationToken ct = default)
    {
        if (!IsConfigured) return false;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_base}/api/v1/licenses/deactivate") { Content = JsonContent.Create(new { licenseId, hardwareId }) };
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", jwt);
            using var res = await http.SendAsync(req, ct);
            return res.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { return false; }
    }

    public async Task<LicenseApiResult> RequestReplacementAsync(string jwt, string licenseId, string newHardwareId, string? deviceName, CancellationToken ct = default)
    {
        if (!IsConfigured) return LicenseApiResult.Error("URL server lisensi belum diatur.");
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_base}/api/v1/licenses/devices/replacement-request")
            { Content = JsonContent.Create(new { licenseId, newHardwareId, newDeviceName = deviceName }) };
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", jwt);
            using var res = await http.SendAsync(req, ct);
            var body = await ReadAsync(res, ct);
            return new LicenseApiResult(res.IsSuccessStatusCode, null, "Pending", 0, null, Message(body, res.IsSuccessStatusCode ? "Permintaan dikirim." : "Gagal."));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return LicenseApiResult.Error("Tidak dapat terhubung ke server: " + ex.Message);
        }
    }

    private async Task<LicenseApiResult> PostLicenseAsync(string jwt, string path, object payload, CancellationToken ct)
    {
        if (!IsConfigured) return LicenseApiResult.Error("URL server lisensi belum diatur (harus https).");
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_base}{path}") { Content = JsonContent.Create(payload) };
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", jwt);
            using var res = await http.SendAsync(req, ct);
            var body = await ReadAsync(res, ct);
            if (res.StatusCode == System.Net.HttpStatusCode.Unauthorized)
                return LicenseApiResult.Error("Sesi berakhir, silakan masuk kembali.") with { Status = LicenseApiResult.SessionExpiredStatus };
            // Proxy error pages, rate limiting (429, empty body) and 5xx are not license decisions.
            if (!res.IsSuccessStatusCode || body.ValueKind != JsonValueKind.Object || !body.TryGetProperty("ok", out var ok))
                return LicenseApiResult.Error(Message(body, HttpFailure(res, "Jawaban server tidak dikenali.")));
            return new LicenseApiResult(
                ok.ValueKind == JsonValueKind.True,
                Str(body, "token"),
                Str(body, "status") ?? "Unknown",
                body.TryGetProperty("remainingDays", out var rd) && rd.ValueKind == JsonValueKind.Number && rd.TryGetInt32(out var days) ? days : 0,
                body.TryGetProperty("expiresAtUtc", out var ex) && ex.ValueKind == JsonValueKind.String && ex.TryGetDateTimeOffset(out var e) ? e : null,
                Message(body, "Selesai.")) { ServerDecision = true };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return LicenseApiResult.Error("Tidak dapat terhubung ke server: " + ex.Message);
        }
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage res, CancellationToken ct)
    {
        var text = await res.Content.ReadAsStringAsync(ct);
        if (string.IsNullOrWhiteSpace(text)) return default;
        try { return JsonDocument.Parse(text).RootElement.Clone(); } catch (JsonException) { return default; }
    }

    private static string? Str(JsonElement e, string k) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string HttpFailure(HttpResponseMessage res, string fallback) => (int)res.StatusCode switch
    {
        429 => "Terlalu banyak percobaan. Tunggu sebentar lalu coba lagi.",
        >= 500 => $"Server lisensi sedang bermasalah (HTTP {(int)res.StatusCode}). Coba lagi nanti.",
        _ => fallback,
    };

    private static string Message(JsonElement e, string fallback) => Str(e, "message") ?? fallback;
}
