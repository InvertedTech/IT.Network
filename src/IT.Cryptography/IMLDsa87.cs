namespace IT.Cryptography;

/// <summary>ML-DSA-87 (FIPS 204) in pure mode. Private keys are the 32-byte FIPS 204 seed.</summary>
public interface IMLDsa87
{
    /// <summary>Seed length in bytes.</summary>
    const int SeedSize = 32;

    /// <summary>Encoded public key length in bytes.</summary>
    const int PublicKeySize = 2592;

    /// <summary>Signature length in bytes.</summary>
    const int SignatureSize = 4627;

    /// <summary>Maximum context length in bytes (FIPS 204).</summary>
    const int MaxContextSize = 255;

    /// <summary>Name of the provider implementing this algorithm.</summary>
    string ProviderName { get; }

    /// <summary>Derives the encoded public key for <paramref name="seed"/>.</summary>
    byte[] GetPublicKey(ReadOnlySpan<byte> seed);

    /// <summary>Signs <paramref name="message"/> with the hedged (randomized) variant.</summary>
    byte[] Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context);

    /// <summary>Verifies a signature. Returns false for a wrong-length or invalid signature.</summary>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The public key is malformed.</exception>
    bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature);
}
