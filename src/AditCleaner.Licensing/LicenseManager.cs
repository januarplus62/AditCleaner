namespace AditCleaner.Licensing;

/// <summary>Everything the app needs to persist for licensing. Secrets (JWT, snapshot) are stored by the
/// app layer under Windows DPAPI; this record is the shape, not the storage.</summary>
public sealed record PersistedLicenseState
{
    public LicenseClientSnapshot Snapshot { get; init; } = LicenseClientSnapshot.Empty;
    public string? Jwt { get; init; }
    public string? LicenseId { get; init; }
    public string? Email { get; init; }
    public required string HardwareId { get; init; }
    /// <summary>Security observation category → Unix time it was last reported (limits repeats across restarts).</summary>
    public IReadOnlyDictionary<string, long> ReportedEvents { get; init; } = new Dictionary<string, long>();
}

/// <summary>Synchronous storage. The app and its background monitor are separate processes sharing one store,
/// so <see cref="Load"/> must return what the other process saved last.</summary>
public interface ILicenseStore
{
    PersistedLicenseState Load();
    void Save(PersistedLicenseState state);
}

/// <summary>
/// Orchestrates licensing on the desktop: login, activation, validation/heartbeat, and offline evaluation.
/// It verifies every server token's Ed25519 signature before trusting it, requires the token to belong to this
/// device and license, enforces the 72-hour offline grace and clock-rollback rules via <see cref="LicenseClient"/>,
/// and persists state through <see cref="ILicenseStore"/>.
/// </summary>
public sealed class LicenseManager
{
    private static readonly TimeSpan ReportInterval = TimeSpan.FromHours(24);

    private readonly LicenseApiClient _api;
    private readonly ILicenseStore _store;
    private readonly TokenVerifier _verifier;
    private readonly LicenseClient _client;
    private readonly string _productVersion;
    private readonly TimeProvider _time;
    // One server operation at a time, so a background refresh cannot undo a sign-out or deactivation.
    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile PersistedLicenseState _state;

    public event Action? Changed;

    public LicenseManager(LicenseApiClient api, ILicenseStore store, TokenVerifier verifier, string productVersion,
        LicenseClientOptions? options = null, TimeProvider? time = null)
    {
        _api = api;
        _store = store;
        _verifier = verifier;
        _client = new LicenseClient(verifier, options);
        _productVersion = productVersion;
        _time = time ?? TimeProvider.System;
        _state = store.Load();
    }

    public bool KeysConfigured => TrustedKeys.Configured;
    public string HardwareId => _state.HardwareId;
    public string? Email => _state.Email;
    public string? LicenseId => _state.LicenseId;
    public bool LoggedIn => !string.IsNullOrEmpty(_state.Jwt);

    public LicenseEvaluation Evaluate()
    {
        var s = _state;
        var e = _client.Evaluate(s.Snapshot, _time.GetUtcNow());
        // A valid token issued for another installation (copied state) grants nothing here.
        return e.Token is { } t && t.DeviceId != s.HardwareId
            ? new LicenseEvaluation(LicenseStatus.ValidationRequired, false, false, null, 0, null)
            : e;
    }

    public bool IsPremium => Evaluate().PremiumEnabled;
    public bool HasFeature(string feature) => Evaluate().HasFeature(feature);

    public Task<LoginResult> LoginAsync(string email, string password, CancellationToken ct = default) =>
        SignInAsync(email, () => _api.LoginAsync(email, password, ct), ct);

    public Task<LoginResult> RegisterAsync(string email, string password, string? fullName = null, CancellationToken ct = default) =>
        SignInAsync(email, () => _api.RegisterAsync(email, password, fullName, ct), ct);

    private Task<LoginResult> SignInAsync(string email, Func<Task<LoginResult>> call, CancellationToken ct) => Locked(async () =>
    {
        var r = await call();
        if (r.Ok) Persist(_state with { Jwt = r.Jwt, Email = email });
        return r;
    }, ct);

    public Task SignOutAsync(CancellationToken ct = default) => Locked(() =>
    {
        Persist(_state with { Jwt = null });
        return Task.FromResult(true);
    }, ct);

    public Task<LicenseApiResult> ActivateAsync(string licenseId, string? deviceName, CancellationToken ct = default) => Locked(async () =>
    {
        if (!LoggedIn) return LicenseApiResult.Error("Silakan masuk dengan akun pembelian Anda terlebih dahulu.");
        string id = licenseId.Trim();
        return Apply(id, await _api.ActivateAsync(_state.Jwt!, id, _state.HardwareId, deviceName, _productVersion, ct));
    }, ct);

    public Task<LicenseApiResult> ValidateAsync(CancellationToken ct = default) => Locked(() => ValidateCoreAsync(ct), ct);

    private async Task<LicenseApiResult> ValidateCoreAsync(CancellationToken ct)
    {
        if (string.IsNullOrEmpty(_state.LicenseId)) return LicenseApiResult.Error("Belum ada lisensi yang diaktivasi.");
        if (!LoggedIn) return LicenseApiResult.Error("Silakan masuk kembali untuk memvalidasi.");
        string id = _state.LicenseId!;
        return Apply(id, await _api.ValidateAsync(_state.Jwt!, id, _state.HardwareId, _productVersion, ct));
    }

    /// <summary>
    /// Heartbeat, called periodically by the app and the background monitor. Picks up what the other process saved,
    /// records the clock, validates online when the last validation is older than <paramref name="maxAge"/> or premium
    /// is off, and reports tampering signs. Returns null when no validation was needed or possible.
    /// </summary>
    public Task<LicenseApiResult?> RefreshIfDueAsync(TimeSpan maxAge, CancellationToken ct = default) => Locked<LicenseApiResult?>(async () =>
    {
        _state = _store.Load();
        if (string.IsNullOrEmpty(_state.LicenseId)) return null;
        var now = _time.GetUtcNow();
        var before = Evaluate();
        var suspicion = Suspicion(before);   // before validating: a successful validation replaces the evidence
        Persist(_state with { Snapshot = _client.ObserveClock(_state.Snapshot, now) });
        if (!LoggedIn) return null;

        string jwt = _state.Jwt!, licenseId = _state.LicenseId!;
        long age = now.ToUnixTimeSeconds() - _state.Snapshot.LastValidationUnix;
        LicenseApiResult? result = null;
        if (!before.PremiumEnabled || age < 0 || age >= (long)maxAge.TotalSeconds)
            result = await ValidateCoreAsync(ct);
        if (suspicion is { } s) await ReportAsync(jwt, licenseId, s, now, ct);
        return result;
    }, ct);

    public Task<bool> DeactivateAsync(CancellationToken ct = default) => Locked(async () =>
    {
        if (string.IsNullOrEmpty(_state.LicenseId) || !LoggedIn) return false;
        bool ok = await _api.DeactivateAsync(_state.Jwt!, _state.LicenseId!, _state.HardwareId, ct);
        if (ok) Persist(_state with { Snapshot = LicenseClientSnapshot.Empty, LicenseId = null });
        return ok;
    }, ct);

    public Task<LicenseApiResult> RequestReplacementAsync(string licenseId, string? deviceName, CancellationToken ct = default) =>
        LoggedIn ? _api.RequestReplacementAsync(_state.Jwt!, licenseId.Trim(), _state.HardwareId, deviceName, ct)
                 : Task.FromResult(LicenseApiResult.Error("Silakan masuk terlebih dahulu."));

    private LicenseApiResult Apply(string licenseId, LicenseApiResult r)
    {
        if (r.Status == LicenseApiResult.SessionExpiredStatus)
        {
            Persist(_state with { Jwt = null });   // the UI asks to sign in again; offline grace keeps running
            return r;
        }
        if (r.Ok)
        {
            if (r.Token is not null
                && _verifier.Verify(r.Token).Token is { } t && t.LicenseId == licenseId && t.DeviceId == _state.HardwareId
                && _client.TryRecordValidation(_state.Snapshot, r.Token, _time.GetUtcNow(), out var snap))
            {
                Persist(_state with { Snapshot = snap, LicenseId = licenseId });
                return r;
            }
            return LicenseApiResult.Error("Token lisensi dari server tidak dapat diverifikasi. Perbarui Adit Cleaner ke versi terbaru lalu coba lagi.");
        }
        if (!r.ServerDecision) return r;   // network/server trouble: offline grace applies

        // A refusal about some other license id (failed activation attempt) must not disturb the current license.
        bool isCurrent = _state.LicenseId is null || _state.LicenseId == licenseId;
        if (!isCurrent) return r;
        if (Enum.TryParse<LicenseStatus>(r.Status, out var status) && status is LicenseStatus.Revoked or LicenseStatus.Suspended)
            Persist(_state with { Snapshot = _client.RecordServerTerminal(_state.Snapshot, status), LicenseId = licenseId });
        else if (_state.LicenseId is not null && status != LicenseStatus.Expired)
            // The server no longer accepts this device (replaced or released): do not keep premium for the grace period.
            // An expired token stays, so the page can keep showing "Kedaluwarsa".
            Persist(_state with { Snapshot = _state.Snapshot with { TokenWire = null } });
        return r;
    }

    // ---------------------------------------------------------------- tampering signs

    private sealed record Observation(string Category, string Severity, string Evidence);

    private Observation? Suspicion(LicenseEvaluation e)
    {
        if (e.ClockRollbackSuspected)
            return new("clock_rollback", "Medium", "Jam sistem lebih awal daripada waktu terakhir yang tercatat.");
        if (string.IsNullOrEmpty(_state.Snapshot.TokenWire)) return null;
        var v = _verifier.Verify(_state.Snapshot.TokenWire);
        // An unknown kid is normal after key rotation, so only an altered token counts.
        if (v.Error is TokenVerifyError.BadSignature or TokenVerifyError.Malformed)
            return new("token_tampered", "High", "Token lisensi tersimpan gagal verifikasi: " + v.Error);
        if (v.Token is { } t && t.DeviceId != _state.HardwareId)
            return new("token_device_mismatch", "High", "Token lisensi tersimpan milik instalasi lain.");
        return null;
    }

    private async Task ReportAsync(string jwt, string licenseId, Observation o, DateTimeOffset now, CancellationToken ct)
    {
        long unix = now.ToUnixTimeSeconds();
        if (_state.ReportedEvents.TryGetValue(o.Category, out long last) && Math.Abs(unix - last) < (long)ReportInterval.TotalSeconds) return;
        if (!await _api.ReportEventAsync(jwt, licenseId, _state.HardwareId, o.Category, o.Severity, _productVersion, o.Evidence, ct)) return;
        Persist(_state with { ReportedEvents = new Dictionary<string, long>(_state.ReportedEvents) { [o.Category] = unix } });
    }

    // ---------------------------------------------------------------- plumbing

    private async Task<T> Locked<T>(Func<Task<T>> action, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try { return await action(); }
        finally { _lock.Release(); }
    }

    private void Persist(PersistedLicenseState state)
    {
        _state = state;
        _store.Save(state);
        try { Changed?.Invoke(); } catch { /* UI handler errors must not break licensing */ }
    }
}
