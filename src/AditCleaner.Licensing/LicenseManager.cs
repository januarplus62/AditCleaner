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
}

public interface ILicenseStore
{
    PersistedLicenseState Load();
    void Save(PersistedLicenseState state);
}

/// <summary>
/// Orchestrates licensing on the desktop: login, activation, validation/heartbeat, and offline evaluation.
/// It verifies every server token's Ed25519 signature before trusting it, enforces the 72-hour offline
/// grace and clock-rollback rules via <see cref="LicenseClient"/>, and persists state through <see cref="ILicenseStore"/>.
/// </summary>
public sealed class LicenseManager
{
    private readonly LicenseApiClient _api;
    private readonly ILicenseStore _store;
    private readonly LicenseClient _client;
    private readonly string _productVersion;
    private PersistedLicenseState _state;

    public event Action? Changed;

    public LicenseManager(LicenseApiClient api, ILicenseStore store, TokenVerifier verifier, string productVersion, LicenseClientOptions? options = null)
    {
        _api = api;
        _store = store;
        _client = new LicenseClient(verifier, options);
        _productVersion = productVersion;
        _state = store.Load();
    }

    public bool ServerConfigured => _api.IsConfigured;
    public bool KeysConfigured => TrustedKeys.Configured;
    public string HardwareId => _state.HardwareId;
    public string? Email => _state.Email;
    public string? LicenseId => _state.LicenseId;
    public bool LoggedIn => !string.IsNullOrEmpty(_state.Jwt);

    public LicenseEvaluation Evaluate() => _client.Evaluate(_state.Snapshot, DateTimeOffset.UtcNow);
    public bool IsPremium => Evaluate().PremiumEnabled;
    public bool HasFeature(string feature) => Evaluate().HasFeature(feature);

    public void ObserveClock()
    {
        var updated = _client.ObserveClock(_state.Snapshot, DateTimeOffset.UtcNow);
        if (!ReferenceEquals(updated, _state.Snapshot)) Persist(_state with { Snapshot = updated });
    }

    public async Task<LoginResult> LoginAsync(string email, string password, CancellationToken ct = default)
    {
        var r = await _api.LoginAsync(email, password, ct);
        if (r.Ok) Persist(_state with { Jwt = r.Jwt, Email = email });
        return r;
    }

    public void SignOut() => Persist(_state with { Jwt = null });

    public async Task<LicenseApiResult> ActivateAsync(string licenseId, string? deviceName, CancellationToken ct = default)
    {
        if (!LoggedIn) return LicenseApiResult.Error("Silakan masuk dengan akun pembelian Anda terlebih dahulu.");
        var r = await _api.ActivateAsync(_state.Jwt!, licenseId.Trim(), _state.HardwareId, deviceName, _productVersion, ct);
        ApplyResult(licenseId.Trim(), r);
        return r;
    }

    public async Task<LicenseApiResult> ValidateAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_state.LicenseId)) return LicenseApiResult.Error("Belum ada lisensi yang diaktivasi.");
        if (!LoggedIn) return LicenseApiResult.Error("Silakan masuk kembali untuk memvalidasi.");
        var r = await _api.ValidateAsync(_state.Jwt!, _state.LicenseId!, _state.HardwareId, _productVersion, ct);
        ApplyResult(_state.LicenseId!, r);
        return r;
    }

    public async Task<bool> DeactivateAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_state.LicenseId) || !LoggedIn) return false;
        bool ok = await _api.DeactivateAsync(_state.Jwt!, _state.LicenseId!, _state.HardwareId, ct);
        if (ok) Persist(_state with { Snapshot = LicenseClientSnapshot.Empty, LicenseId = null });
        return ok;
    }

    public Task<LicenseApiResult> RequestReplacementAsync(string licenseId, string? deviceName, CancellationToken ct = default) =>
        LoggedIn ? _api.RequestReplacementAsync(_state.Jwt!, licenseId.Trim(), _state.HardwareId, deviceName, ct)
                 : Task.FromResult(LicenseApiResult.Error("Silakan masuk terlebih dahulu."));

    private void ApplyResult(string licenseId, LicenseApiResult r)
    {
        if (r.Ok && r.Token is not null && _client.TryRecordValidation(_state.Snapshot, r.Token, DateTimeOffset.UtcNow, out var snap))
        {
            Persist(_state with { Snapshot = snap, LicenseId = licenseId });
            return;
        }
        // Server reported a terminal state (no token issued): enforce it offline too.
        if (Enum.TryParse<LicenseStatus>(r.Status, out var status) && status is LicenseStatus.Revoked or LicenseStatus.Suspended)
            Persist(_state with { Snapshot = _client.RecordServerTerminal(_state.Snapshot, status), LicenseId = licenseId });
    }

    private void Persist(PersistedLicenseState state)
    {
        _state = state;
        _store.Save(state);
        try { Changed?.Invoke(); } catch { /* UI handler errors must not break licensing */ }
    }
}
