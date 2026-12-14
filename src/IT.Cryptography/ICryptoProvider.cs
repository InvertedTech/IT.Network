namespace IT.Cryptography;

/// <summary>A source of primitive implementations. A null member means the algorithm is unavailable on this runtime.</summary>
public interface ICryptoProvider
{
    /// <summary>Stable provider name shown in diagnostics.</summary>
    string Name { get; }

    /// <summary>ML-DSA-87, or null when unavailable.</summary>
    IMLDsa87? MLDsa87 { get; }

    /// <summary>ML-KEM-1024, or null when unavailable.</summary>
    IMLKem1024? MLKem1024 { get; }

    /// <summary>X25519, or null when unavailable.</summary>
    IX25519? X25519 { get; }

    /// <summary>Argon2id, or null when unavailable.</summary>
    IArgon2id? Argon2id { get; }
}
