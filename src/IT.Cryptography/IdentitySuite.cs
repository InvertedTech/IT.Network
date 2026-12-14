using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace IT.Cryptography;

/// <summary>
/// A registry-defined identity suite: the signature algorithm of a peer's primary identity key and the fingerprint
/// that names it. Identity suites are independent of session suites. A new suite or key means a new peer ID.
/// </summary>
/// <remarks>
/// <para><b>Proposal, not frozen.</b> The suite identifier and the fingerprint encoding are proposals recorded in
/// docs/STATUS.md and may change before release:</para>
/// <code>
/// fingerprint = SHA-512( "IT.Network identity fingerprint v1" || 0x00
///                        || u8 len(suiteId) || ASCII(suiteId)
///                        || u32be len(publicKey) || publicKey )
/// </code>
/// </remarks>
public sealed class IdentitySuite
{
    /// <summary>Identifier of the ML-DSA-87 / SHA-512 suite (proposal).</summary>
    public const string MLDsa87Sha512Id = "mldsa87-sha512";

    /// <summary>Maximum identifier length in characters.</summary>
    public const int MaxIdLength = 32;

    private static readonly byte[] FingerprintDomain = "IT.Network identity fingerprint v1\0"u8.ToArray();

    private IdentitySuite(string id, CryptoAlgorithm signatureAlgorithm, int publicKeySize, int fingerprintSize)
    {
        if (!IsValidId(id))
        {
            throw new ArgumentException("Suite identifiers are 1-32 characters of [a-z0-9-], starting with a letter.", nameof(id));
        }

        Id = id;
        SignatureAlgorithm = signatureAlgorithm;
        PublicKeySize = publicKeySize;
        FingerprintSize = fingerprintSize;
    }

    /// <summary>ML-DSA-87 identity keys with 512-bit SHA-512 fingerprints, the initial validated suite.</summary>
    public static IdentitySuite MLDsa87Sha512 { get; } = new(MLDsa87Sha512Id, CryptoAlgorithm.MLDsa87, IMLDsa87.PublicKeySize, SHA512.HashSizeInBytes);

    /// <summary>Lowercase ASCII suite identifier used in peer IDs.</summary>
    public string Id { get; }

    /// <summary>Signature algorithm of identity keys in this suite.</summary>
    public CryptoAlgorithm SignatureAlgorithm { get; }

    /// <summary>Encoded public key length in bytes.</summary>
    public int PublicKeySize { get; }

    /// <summary>Fingerprint length in bytes.</summary>
    public int FingerprintSize { get; }

    /// <summary>Returns whether <paramref name="id"/> is syntactically a valid suite identifier.</summary>
    public static bool IsValidId(ReadOnlySpan<char> id)
    {
        if (id.IsEmpty || id.Length > MaxIdLength || id[0] is < 'a' or > 'z')
        {
            return false;
        }

        foreach (var c in id)
        {
            if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '-'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Computes the identity fingerprint of an encoded public key.</summary>
    /// <exception cref="CryptographicException">The public key has the wrong length for this suite.</exception>
    public byte[] ComputeFingerprint(ReadOnlySpan<byte> publicKey)
    {
        Guard.KeyLength(publicKey, PublicKeySize, $"{Id} public key");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(FingerprintDomain);
        Span<byte> header = stackalloc byte[1 + MaxIdLength + sizeof(uint)];
        header[0] = (byte)Id.Length;
        var idLength = Encoding.ASCII.GetBytes(Id, header[1..]);
        BinaryPrimitives.WriteUInt32BigEndian(header[(1 + idLength)..], (uint)publicKey.Length);
        hash.AppendData(header[..(1 + idLength + sizeof(uint))]);
        hash.AppendData(publicKey);
        return hash.GetHashAndReset();
    }

    /// <inheritdoc />
    public override string ToString() => Id;
}
