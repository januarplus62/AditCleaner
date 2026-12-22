namespace AditCleaner.Licensing;

public enum TokenVerifyError
{
    None,
    Malformed,
    UnknownKeyId,
    BadSignature,
    WrongIssuer,
    WrongAudience,
    WrongProduct,
}

public sealed record TokenVerifyResult(bool Ok, EntitlementToken? Token, TokenVerifyError Error)
{
    public static TokenVerifyResult Fail(TokenVerifyError e) => new(false, null, e);
    public static TokenVerifyResult Success(EntitlementToken t) => new(true, t, TokenVerifyError.None);
}

/// <summary>
/// Verifies entitlement tokens with one or more trusted public keys (keyed by kid, for rotation).
/// Verification never needs a private key. Fields are trusted only after the signature checks out.
/// </summary>
public sealed class TokenVerifier(IReadOnlyDictionary<string, byte[]> publicKeysByKid, string expectedIssuer, string expectedAudience, string expectedProduct)
{
    public TokenVerifyResult Verify(string wireToken)
    {
        if (!TokenCodec.TryDecode(wireToken, out var token, out var signature, out var keyId, out var signedBytes))
            return TokenVerifyResult.Fail(TokenVerifyError.Malformed);
        if (!publicKeysByKid.TryGetValue(keyId, out var publicKey))
            return TokenVerifyResult.Fail(TokenVerifyError.UnknownKeyId);
        if (!Ed25519Verify.Verify(signedBytes, signature, publicKey))
            return TokenVerifyResult.Fail(TokenVerifyError.BadSignature);
        if (token.Issuer != expectedIssuer) return TokenVerifyResult.Fail(TokenVerifyError.WrongIssuer);
        if (token.Audience != expectedAudience) return TokenVerifyResult.Fail(TokenVerifyError.WrongAudience);
        if (token.Product != expectedProduct) return TokenVerifyResult.Fail(TokenVerifyError.WrongProduct);
        return TokenVerifyResult.Success(token);
    }
}
