using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AditCleaner.Licensing;

/// <summary>Ed25519 signature verification (public key only). The desktop never signs tokens.</summary>
public static class Ed25519Verify
{
    public const int PublicKeySize = 32;
    public const int SignatureSize = 64;

    public static bool Verify(byte[] message, byte[] signature, byte[] publicKey)
    {
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;
        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(forSigning: false, new Ed25519PublicKeyParameters(publicKey, 0));
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }
}
