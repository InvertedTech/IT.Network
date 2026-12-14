namespace IT.Cryptography;

/// <summary>X25519 key agreement (RFC 7748).</summary>
public interface IX25519
{
    /// <summary>Private key, public key and shared secret length in bytes.</summary>
    const int KeySize = 32;

    /// <summary>Name of the provider implementing this algorithm.</summary>
    string ProviderName { get; }

    /// <summary>Computes the public key for <paramref name="privateKey"/>.</summary>
    byte[] GetPublicKey(ReadOnlySpan<byte> privateKey);

    /// <summary>Computes the shared secret.</summary>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The result is all zero (small-order peer key).</exception>
    void Agree(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret);
}
