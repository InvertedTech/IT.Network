using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>
/// A private identity key (primary or device). There is deliberately no public signing method: identity
/// keys sign only internal networking, delegation and discovery structures under distinct signing domains, and TLS 1.3
/// CertificateVerify inputs for IT.Network.Security sessions.
/// </summary>
/// <remarks>The seed is cleared on <see cref="Dispose"/> on a best-effort basis; managed memory erasure is not guaranteed.</remarks>
public sealed class IdentityKey : IDisposable
{
    private readonly byte[] _seed;
    private readonly CryptoProviderSet _crypto;
    private bool _disposed;

    private IdentityKey(IdentitySuite suite, byte[] seed, CryptoProviderSet crypto)
    {
        _seed = seed;
        _crypto = crypto;
        PublicKey = IdentityPublicKey.Create(suite, crypto.MLDsa87.GetPublicKey(seed));
    }

    /// <summary>Public key and peer ID.</summary>
    public IdentityPublicKey PublicKey { get; }

    /// <summary>Peer ID of this key.</summary>
    public PeerId PeerId => PublicKey.PeerId;

    /// <summary>Generates a new random key in <see cref="IdentitySuite.MLDsa87Sha512"/>.</summary>
    public static IdentityKey Generate(CryptoProviderSet? crypto = null)
    {
        Span<byte> seed = stackalloc byte[IMLDsa87.SeedSize];
        RandomNumberGenerator.Fill(seed);
        try
        {
            return FromSeed(IdentitySuite.MLDsa87Sha512, seed, crypto);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Recreates a key from its seed (for example after opening an <see cref="EncryptedKeyFile"/>).</summary>
    /// <exception cref="CryptographicException">The seed has the wrong length.</exception>
    /// <exception cref="NotSupportedException">The suite's signature algorithm is not ML-DSA-87.</exception>
    public static IdentityKey FromSeed(IdentitySuite suite, ReadOnlySpan<byte> seed, CryptoProviderSet? crypto = null)
    {
        ArgumentNullException.ThrowIfNull(suite);
        if (suite.SignatureAlgorithm != CryptoAlgorithm.MLDsa87)
        {
            throw new NotSupportedException($"Identity suite '{suite.Id}' is not supported.");
        }

        if (seed.Length != IMLDsa87.SeedSize)
        {
            throw new CryptographicException($"Identity seed must be {IMLDsa87.SeedSize} bytes.");
        }

        return new IdentityKey(suite, seed.ToArray(), crypto ?? CryptoProviderSet.Default);
    }

    /// <summary>Returns a copy of the secret seed for encrypted storage. The caller must protect and clear it.</summary>
    public byte[] ExportSeed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return (byte[])_seed.Clone();
    }

    /// <summary>
    /// Returns the seed as a 24-word BIP-39 recovery phrase (see <see cref="RecoveryPhrase"/>). The phrase is as
    /// sensitive as the private key and cannot be wiped from memory; never log or display it in diagnostics.
    /// </summary>
    public string ExportRecoveryPhrase()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return RecoveryPhrase.Encode(_seed);
    }

    /// <summary>Restores a key in <see cref="IdentitySuite.MLDsa87Sha512"/> from a 24-word BIP-39 recovery phrase.</summary>
    /// <exception cref="FormatException">The phrase is malformed or fails its checksum.</exception>
    public static IdentityKey FromRecoveryPhrase(string phrase, CryptoProviderSet? crypto = null)
    {
        var seed = RecoveryPhrase.Decode(phrase);
        try
        {
            return FromSeed(IdentitySuite.MLDsa87Sha512, seed, crypto);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            CryptographicOperations.ZeroMemory(_seed);
        }
    }

    /// <summary>
    /// Signs a TLS 1.3 CertificateVerify input (RFC 8446 section 4.4.3) for a secure session that authenticates with this
    /// key. Signing uses pure ML-DSA with an empty context, as TLS ML-DSA requires; the other identity signing domains use
    /// non-empty contexts, so the signatures cannot be confused.
    /// </summary>
    /// <param name="content">
    /// 64 spaces, the client or server context string, a zero byte and the transcript hash (32, 48 or 64 bytes).
    /// </param>
    /// <exception cref="ArgumentException"><paramref name="content"/> is not a TLS 1.3 CertificateVerify input.</exception>
    internal byte[] SignTls13CertificateVerify(ReadOnlySpan<byte> content)
    {
        if (!IsTls13CertificateVerifyContent(content))
        {
            throw new ArgumentException("The content is not a TLS 1.3 CertificateVerify input.", nameof(content));
        }

        return Sign([], content);
    }

    private static bool IsTls13CertificateVerifyContent(ReadOnlySpan<byte> content)
    {
        const int PadLength = 64;
        var server = "TLS 1.3, server CertificateVerify"u8;
        var client = "TLS 1.3, client CertificateVerify"u8;
        var hashLength = content.Length - PadLength - server.Length - 1;
        if (hashLength is not (32 or 48 or 64) || content[..PadLength].ContainsAnyExcept((byte)0x20))
        {
            return false;
        }

        var label = content.Slice(PadLength, server.Length);
        return (label.SequenceEqual(server) || label.SequenceEqual(client)) && content[PadLength + server.Length] == 0;
    }

    internal byte[] Sign(ReadOnlySpan<byte> domain, ReadOnlySpan<byte> message)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _crypto.MLDsa87.Sign(_seed, message, domain);
    }
}
