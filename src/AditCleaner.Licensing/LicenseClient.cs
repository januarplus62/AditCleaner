namespace AditCleaner.Licensing;

/// <summary>
/// Persistable client-side licensing state. On the desktop this is stored protected by Windows DPAPI.
/// It records only what is needed to enforce the offline-grace window and to detect clock rollback.
/// </summary>
public sealed record LicenseClientSnapshot
{
    public string? TokenWire { get; init; }
    /// <summary>Wall-clock UTC (client) when the last successful ONLINE validation happened.</summary>
    public long LastValidationUnix { get; init; }
    /// <summary>Largest server issued-at (iat) ever seen. Anti-rollback reference.</summary>
    public long MaxServerTimeUnix { get; init; }
    /// <summary>Largest local wall-clock ever observed. Detects the OS clock being moved backward.</summary>
    public long MaxLocalTimeUnix { get; init; }
    /// <summary>Set to Revoked/Suspended when a server response said so; cleared on the next good validation.</summary>
    public LicenseStatus? ServerTerminalStatus { get; init; }

    public static readonly LicenseClientSnapshot Empty = new();
}

public sealed record LicenseEvaluation(
    LicenseStatus Status,
    bool PremiumEnabled,
    bool ClockRollbackSuspected,
    EntitlementToken? Token,
    int RemainingDays,
    DateTimeOffset? ExpiresAt)
{
    public IReadOnlyList<string> Features => Token?.Features ?? [];
    public bool HasFeature(string feature) => PremiumEnabled && Features.Contains(feature);
}

public sealed record LicenseClientOptions
{
    public int OfflineGraceHours { get; init; } = 72;
    /// <summary>Within this many hours of the last validation, the state reads ACTIVE; beyond it (but within
    /// the grace window) it reads OFFLINE_GRACE so the user is nudged to reconnect.</summary>
    public int FreshHours { get; init; } = 24;
    public int ExpiringSoonDays { get; init; } = 7;
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);
}

/// <summary>
/// The desktop client's license brain. It verifies the stored token's signature on every evaluation,
/// enforces the 72-hour offline-grace window measured from the last successful validation, and refuses
/// to extend entitlement when the system clock appears to have been rolled back. It never trusts the
/// client clock to lengthen a subscription: the server's signed <c>exp</c> is authoritative.
/// </summary>
public sealed class LicenseClient(TokenVerifier verifier, LicenseClientOptions? options = null)
{
    private readonly LicenseClientOptions _opt = options ?? new();

    /// <summary>Verifies and ingests a token from a successful online validation. Returns false if the
    /// token does not verify (then the snapshot is unchanged).</summary>
    public bool TryRecordValidation(LicenseClientSnapshot current, string wireToken, DateTimeOffset localNowUtc, out LicenseClientSnapshot updated)
    {
        updated = current;
        var result = verifier.Verify(wireToken);
        if (!result.Ok || result.Token is null) return false;
        long iat = result.Token.IssuedAtUnix;
        long localNow = localNowUtc.ToUnixTimeSeconds();
        // The server's fresh iat confirms the local clock is right, so an earlier wrong "future" clock that was
        // corrected since must not count as a rollback forever. MaxServerTimeUnix still never decreases.
        bool clockConfirmed = Math.Abs(localNow - iat) <= (long)_opt.ClockSkew.TotalSeconds;
        updated = current with
        {
            TokenWire = wireToken,
            LastValidationUnix = localNow,
            MaxServerTimeUnix = Math.Max(current.MaxServerTimeUnix, iat),
            MaxLocalTimeUnix = clockConfirmed ? localNow : Math.Max(current.MaxLocalTimeUnix, localNow),
            ServerTerminalStatus = null,
        };
        return true;
    }

    /// <summary>Records a terminal server decision (REVOKED/SUSPENDED) learned from an online response.</summary>
    public LicenseClientSnapshot RecordServerTerminal(LicenseClientSnapshot current, LicenseStatus terminal) =>
        current with { ServerTerminalStatus = terminal };

    /// <summary>Call periodically while running so a later backward clock jump can be detected.</summary>
    public LicenseClientSnapshot ObserveClock(LicenseClientSnapshot current, DateTimeOffset localNowUtc) =>
        current with { MaxLocalTimeUnix = Math.Max(current.MaxLocalTimeUnix, localNowUtc.ToUnixTimeSeconds()) };

    public LicenseEvaluation Evaluate(LicenseClientSnapshot s, DateTimeOffset localNowUtc)
    {
        // Server's word is final for revocation/suspension once we've heard it.
        if (s.ServerTerminalStatus == LicenseStatus.Revoked) return Term(LicenseStatus.Revoked);
        if (s.ServerTerminalStatus == LicenseStatus.Suspended) return Term(LicenseStatus.Suspended);

        if (string.IsNullOrEmpty(s.TokenWire)) return Term(LicenseStatus.PendingActivation);
        var vr = verifier.Verify(s.TokenWire);
        if (!vr.Ok || vr.Token is null)
            // Stored token missing/tampered: we had a license but can't trust local state → must reconnect.
            return new LicenseEvaluation(LicenseStatus.ValidationRequired, false, false, null, 0, null);

        var token = vr.Token;
        long now = localNowUtc.ToUnixTimeSeconds();
        long skew = (long)_opt.ClockSkew.TotalSeconds;

        // Clock rollback: local now earlier than the max server time or max local time we've recorded.
        bool rollback = now + skew < s.MaxServerTimeUnix || now + skew < s.MaxLocalTimeUnix;

        var expiresAt = token.ExpiresAt;
        int remainingDays = (int)Math.Max(0, Math.Ceiling((token.ExpiresAtUnix - now) / 86400.0));

        if (rollback)
            // Don't trust "now": neither grant premium nor falsely declare expiry. Force reconnect.
            return new LicenseEvaluation(LicenseStatus.ValidationRequired, false, true, token, remainingDays, expiresAt);

        if (now > token.ExpiresAtUnix)
            return new LicenseEvaluation(LicenseStatus.Expired, false, false, token, 0, expiresAt);

        long graceEnd = Math.Min(token.ExpiresAtUnix, s.LastValidationUnix + _opt.OfflineGraceHours * 3600L);
        if (now > graceEnd)
            // Subscription still valid, but too long since last online check: premium paused until reconnect.
            return new LicenseEvaluation(LicenseStatus.ValidationRequired, false, false, token, remainingDays, expiresAt);

        // Premium is on. Decide how to label it.
        if (token.ExpiresAtUnix - now <= _opt.ExpiringSoonDays * 86400L)
            return new LicenseEvaluation(LicenseStatus.ExpiringSoon, true, false, token, remainingDays, expiresAt);
        bool fresh = now <= s.LastValidationUnix + _opt.FreshHours * 3600L;
        return new LicenseEvaluation(fresh ? LicenseStatus.Active : LicenseStatus.OfflineGrace, true, false, token, remainingDays, expiresAt);
    }

    private static LicenseEvaluation Term(LicenseStatus status) => new(status, status.PremiumEnabled(), false, null, 0, null);
}
