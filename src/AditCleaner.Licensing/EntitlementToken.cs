using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AditCleaner.Licensing;

/// <summary>
/// The signed entitlement token the backend issues on every successful validation. It is the only
/// thing the desktop client trusts offline. All timestamps are Unix seconds in UTC server time.
/// The client must never modify any field (the Ed25519 signature covers the exact payload bytes).
/// </summary>
public sealed record EntitlementToken
{
    /// <summary>Token format version, for forward compatibility.</summary>
    [JsonPropertyName("ver")] public int Version { get; init; } = 1;
    /// <summary>Key id of the signing key, so the public key can be rotated safely.</summary>
    [JsonPropertyName("kid")] public required string KeyId { get; init; }
    [JsonPropertyName("iss")] public required string Issuer { get; init; }
    [JsonPropertyName("aud")] public required string Audience { get; init; }
    [JsonPropertyName("prod")] public required string Product { get; init; }
    [JsonPropertyName("lic")] public required string LicenseId { get; init; }
    [JsonPropertyName("cust")] public required string CustomerId { get; init; }
    [JsonPropertyName("dev")] public required string DeviceId { get; init; }
    [JsonPropertyName("plan")] public required string PlanCode { get; init; }
    [JsonPropertyName("feats")] public required IReadOnlyList<string> Features { get; init; }
    /// <summary>Issued-at (server UTC). Also the anti-rollback reference the client remembers.</summary>
    [JsonPropertyName("iat")] public required long IssuedAtUnix { get; init; }
    /// <summary>Subscription end (server UTC). Server authority; never derived from the client clock.</summary>
    [JsonPropertyName("exp")] public required long ExpiresAtUnix { get; init; }
    /// <summary>Latest instant premium may run without a fresh validation = min(exp, iat + 72h).</summary>
    [JsonPropertyName("ogu")] public required long OfflineValidUntilUnix { get; init; }
    /// <summary>Unique per token (replay protection / dedup).</summary>
    [JsonPropertyName("nonce")] public required string Nonce { get; init; }

    [JsonIgnore] public DateTimeOffset IssuedAt => DateTimeOffset.FromUnixTimeSeconds(IssuedAtUnix);
    [JsonIgnore] public DateTimeOffset ExpiresAt => DateTimeOffset.FromUnixTimeSeconds(ExpiresAtUnix);
    [JsonIgnore] public DateTimeOffset OfflineValidUntil => DateTimeOffset.FromUnixTimeSeconds(OfflineValidUntilUnix);

    private static readonly JsonSerializerOptions PayloadJson = new()
    {
        // Deterministic: fixed property order (declaration order), no indentation, no extra escaping.
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    /// <summary>Canonical payload bytes that the signature is computed over.</summary>
    public byte[] CanonicalBytes() => JsonSerializer.SerializeToUtf8Bytes(this, PayloadJson);

    public static EntitlementToken FromCanonicalBytes(byte[] bytes) =>
        JsonSerializer.Deserialize<EntitlementToken>(bytes, PayloadJson)
        ?? throw new FormatException("Payload token kosong/tidak valid.");
}

/// <summary>Serializes a signed token to/from the wire string: "v1.&lt;kid&gt;.&lt;b64url(payload)&gt;.&lt;b64url(sig)&gt;".</summary>
public static class TokenCodec
{
    public const string Prefix = "v1";

    public static string Encode(EntitlementToken token, byte[] signature)
    {
        var payload = token.CanonicalBytes();
        return string.Join('.', Prefix, token.KeyId, B64Url.Encode(payload), B64Url.Encode(signature));
    }

    public static bool TryDecode(string wire, out EntitlementToken token, out byte[] signature, out string keyId, out byte[] signedBytes)
    {
        token = null!; signature = []; keyId = ""; signedBytes = [];
        if (string.IsNullOrWhiteSpace(wire)) return false;
        var parts = wire.Split('.');
        if (parts.Length != 4 || parts[0] != Prefix) return false;
        try
        {
            keyId = parts[1];
            signedBytes = B64Url.Decode(parts[2]);
            signature = B64Url.Decode(parts[3]);
            token = EntitlementToken.FromCanonicalBytes(signedBytes);
            return token.KeyId == keyId;
        }
        catch (Exception e) when (e is FormatException or JsonException)
        {
            return false;
        }
    }
}

public static class B64Url
{
    public static string Encode(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string s)
    {
        string b = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(b.PadRight(b.Length + (4 - b.Length % 4) % 4, '='));
    }
}
