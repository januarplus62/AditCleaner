namespace AditCleaner.Licensing;

/// <summary>
/// The license server identity and its trusted PUBLIC signing key(s), embedded in the executable.
///
/// SETUP (one-time, before production):
///   1. On the backend run:  dotnet run --project tools/AditCleaner.KeyGen
///   2. Copy the printed kid + public key into <see cref="Keys"/> below (you may list several for rotation).
///   3. Put the matching PRIVATE key into the server env (ADIT_SIGNING_*). The private key never goes here.
/// Until a real key is set, no token verifies and the app stays unlicensed (safe default).
/// </summary>
public static class TrustedKeys
{
    public const string Issuer = "https://aditcleaner.taildc4daf.ts.net";   // must equal the server's ADIT_ISSUER
    /// <summary>License server address. Embedded (not a setting), so licensing cannot be switched off by clearing it.</summary>
    public const string ServerUrl = Issuer;
    public const string Audience = "adit-cleaner-desktop";
    public const string Product = "AditCleaner";

    private const string Placeholder = "REPLACE_ME";

    // kid → base64 public key (32 bytes). Replace the placeholder with your server's real key(s).
    private static readonly (string Kid, string PublicKeyBase64)[] Keys =
    [
        ("kd8d88d7bb624", "Fk9U+x20GibYlhLopqWBp949I3s/GiCkDEsEHqtaM4Q="),   // production key (server ADIT_SIGNING_KID)
    ];

    public static bool Configured => Keys.Any(k => k.Kid != Placeholder && k.PublicKeyBase64.Length > 0);

    public static TokenVerifier CreateVerifier()
    {
        var map = new Dictionary<string, byte[]>();
        foreach (var (kid, pub) in Keys)
        {
            if (kid == Placeholder || string.IsNullOrWhiteSpace(pub)) continue;
            try { map[kid] = Convert.FromBase64String(pub); } catch (FormatException) { /* skip malformed */ }
        }
        return new TokenVerifier(map, Issuer, Audience, Product);
    }
}
