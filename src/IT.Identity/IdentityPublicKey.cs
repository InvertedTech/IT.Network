using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>The public half of an identity key: its suite and encoded public key.</summary>
public sealed class IdentityPublicKey : IEquatable<IdentityPublicKey>
{
    private readonly byte[] _key;

    private IdentityPublicKey(IdentitySuite suite, byte[] key)
    {
        Suite = suite;
        _key = key;
        PeerId = PeerId.FromPublicKey(suite, key);
    }

    /// <summary>Identity suite.</summary>
    public IdentitySuite Suite { get; }

    /// <summary>Encoded public key.</summary>
    public ReadOnlySpan<byte> Key => _key;

    /// <summary>Peer ID derived from this key.</summary>
    public PeerId PeerId { get; }

    /// <summary>Wraps an encoded public key.</summary>
    /// <exception cref="CryptographicException">The key has the wrong length for <paramref name="suite"/>.</exception>
    public static IdentityPublicKey Create(IdentitySuite suite, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(suite);
        return new IdentityPublicKey(suite, key.ToArray());
    }

    /// <inheritdoc />
    public bool Equals(IdentityPublicKey? other) =>
        other is not null && ReferenceEquals(Suite, other.Suite) && _key.AsSpan().SequenceEqual(other._key);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as IdentityPublicKey);

    /// <inheritdoc />
    public override int GetHashCode() => PeerId.GetHashCode();

    /// <inheritdoc />
    public override string ToString() => PeerId.ToString();

    internal bool Verify(ReadOnlySpan<byte> domain, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, CryptoProviderSet? crypto) =>
        Suite.SignatureAlgorithm == CryptoAlgorithm.MLDsa87
            ? (crypto ?? CryptoProviderSet.Default).MLDsa87.Verify(_key, message, domain, signature)
            : throw new NotSupportedException($"Identity suite '{Suite.Id}' has no verifier.");
}
