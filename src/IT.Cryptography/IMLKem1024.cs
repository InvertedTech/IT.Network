namespace IT.Cryptography;

/// <summary>ML-KEM-1024 (FIPS 203). Private keys are the 64-byte FIPS 203 seed (d || z).</summary>
public interface IMLKem1024
{
    /// <summary>Seed length in bytes.</summary>
    const int SeedSize = 64;

    /// <summary>Encapsulation key length in bytes.</summary>
    const int EncapsulationKeySize = 1568;

    /// <summary>Ciphertext length in bytes.</summary>
    const int CiphertextSize = 1568;

    /// <summary>Shared secret length in bytes.</summary>
    const int SharedSecretSize = 32;

    /// <summary>Name of the provider implementing this algorithm.</summary>
    string ProviderName { get; }

    /// <summary>Derives the encapsulation key for <paramref name="seed"/>.</summary>
    byte[] GetEncapsulationKey(ReadOnlySpan<byte> seed);

    /// <summary>Encapsulates a fresh shared secret to <paramref name="encapsulationKey"/>.</summary>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The encapsulation key fails the FIPS 203 input check.</exception>
    void Encapsulate(ReadOnlySpan<byte> encapsulationKey, Span<byte> ciphertext, Span<byte> sharedSecret);

    /// <summary>Decapsulates <paramref name="ciphertext"/>. Invalid ciphertexts yield the implicit-rejection secret.</summary>
    void Decapsulate(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret);
}
