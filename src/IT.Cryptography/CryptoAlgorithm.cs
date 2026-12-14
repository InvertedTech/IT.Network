namespace IT.Cryptography;

/// <summary>
/// Primitives whose availability differs between providers and platforms.
/// SHA-512, HKDF and AES-256-GCM are not listed: they come from the .NET runtime on every supported platform.
/// </summary>
public enum CryptoAlgorithm
{
    /// <summary>ML-DSA-87 signatures (FIPS 204), pure mode with a context string.</summary>
    MLDsa87,

    /// <summary>ML-KEM-1024 key encapsulation (FIPS 203).</summary>
    MLKem1024,

    /// <summary>X25519 key agreement (RFC 7748).</summary>
    X25519,

    /// <summary>Argon2id password hashing, version 0x13 (RFC 9106).</summary>
    Argon2id,
}
