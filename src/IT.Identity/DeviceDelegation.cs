using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>State of a <see cref="DeviceDelegation"/> at a point in time.</summary>
public enum DelegationStatus
{
    /// <summary>Within its validity period and not revoked.</summary>
    Valid,

    /// <summary>Issued in the future relative to the checked time.</summary>
    NotYetValid,

    /// <summary>Past its expiry.</summary>
    Expired,

    /// <summary>Revoked by a revocation signed by the same primary identity.</summary>
    Revoked,
}

/// <summary>
/// A primary identity's ML-DSA signed statement that an independently generated device identity acts for it.
/// Instances are always authentic: <see cref="Decode"/> verifies the signature and <see cref="Create"/> signs.
/// Use <see cref="Check"/> for validity period and revocation.
/// </summary>
/// <remarks>
/// <para><b>Proposal v1, not frozen.</b> Layout (integers big-endian, times in Unix seconds, expiry 0 = none):</para>
/// <code>
/// "ITNETDLG" | u8 version=1 | primaryKey | deviceKey | delegationId[16] | i64 issuedAt | i64 expiresAt
/// | u16 len(signature) | signature
/// key = u8 len(suiteId) | suiteId | u16 len(publicKey) | publicKey
/// </code>
/// <para>The signature covers every byte before the signature length, with the ML-DSA context
/// "IT.Network device delegation v1".</para>
/// </remarks>
public sealed class DeviceDelegation
{
    /// <summary>Record version.</summary>
    public const byte Version = 1;

    /// <summary>Length of <see cref="DelegationId"/>.</summary>
    public const int DelegationIdSize = 16;

    private static readonly byte[] Magic = "ITNETDLG"u8.ToArray();
    private readonly byte[] _delegationId;
    private readonly byte[] _encoded;

    private DeviceDelegation(IdentityPublicKey primary, IdentityPublicKey device, byte[] delegationId, DateTimeOffset issuedAt, DateTimeOffset? expiresAt, byte[] encoded)
    {
        Primary = primary;
        Device = device;
        _delegationId = delegationId;
        IssuedAt = issuedAt;
        ExpiresAt = expiresAt;
        _encoded = encoded;
    }

    /// <summary>The delegating primary identity.</summary>
    public IdentityPublicKey Primary { get; }

    /// <summary>The delegated device identity.</summary>
    public IdentityPublicKey Device { get; }

    /// <summary>Random identifier used to revoke this delegation.</summary>
    public ReadOnlySpan<byte> DelegationId => _delegationId;

    /// <summary>Start of validity (whole seconds).</summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>End of validity (whole seconds), or null for none.</summary>
    public DateTimeOffset? ExpiresAt { get; }

    /// <summary>Signs a delegation from <paramref name="primary"/> to <paramref name="device"/>. Times are truncated to whole seconds.</summary>
    /// <exception cref="ArgumentException">The device is the primary key, or the expiry is not after issuance.</exception>
    public static DeviceDelegation Create(IdentityKey primary, IdentityPublicKey device, DateTimeOffset issuedAt, DateTimeOffset? expiresAt)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(device);
        if (device.Equals(primary.PublicKey))
        {
            throw new ArgumentException("A primary identity cannot delegate to itself.", nameof(device));
        }

        issuedAt = RecordCodec.TruncateToSeconds(issuedAt);
        expiresAt = expiresAt is { } e ? RecordCodec.TruncateToSeconds(e) : null;
        if (issuedAt.ToUnixTimeSeconds() < 0 || expiresAt <= issuedAt)
        {
            throw new ArgumentException("Issuance must not precede the Unix epoch and expiry must follow issuance.", nameof(expiresAt));
        }

        var delegationId = RandomNumberGenerator.GetBytes(DelegationIdSize);
        var body = new List<byte>(8 + 1 + 2 * (primary.PublicKey.Key.Length + 32) + DelegationIdSize + 16);
        body.AddRange(Magic);
        body.Add(Version);
        RecordCodec.WriteKey(body, primary.PublicKey);
        RecordCodec.WriteKey(body, device);
        body.AddRange(delegationId);
        RecordCodec.WriteInt64(body, issuedAt.ToUnixTimeSeconds());
        RecordCodec.WriteInt64(body, expiresAt?.ToUnixTimeSeconds() ?? 0);
        var signature = primary.Sign(SigningDomain.DeviceDelegation, body.ToArray());
        RecordCodec.WriteUInt16(body, signature.Length);
        body.AddRange(signature);
        return new DeviceDelegation(primary.PublicKey, device, delegationId, issuedAt, expiresAt, body.ToArray());
    }

    /// <summary>Decodes and verifies an encoded delegation.</summary>
    /// <exception cref="FormatException">The record is malformed, non-canonical or uses an unregistered suite.</exception>
    /// <exception cref="CryptographicException">The signature is invalid.</exception>
    public static DeviceDelegation Decode(ReadOnlySpan<byte> data, IdentitySuiteRegistry? registry = null, CryptoProviderSet? crypto = null)
    {
        RecordCodec.ThrowIfTooLarge(data);
        registry ??= IdentitySuiteRegistry.Default;
        var reader = new RecordCodec.Reader(data);
        reader.Magic(Magic, Version);
        var primary = reader.Key(registry);
        var device = reader.Key(registry);
        var delegationId = reader.Bytes(DelegationIdSize).ToArray();
        var issuedAt = reader.Time();
        var expiresSeconds = reader.Int64();
        DateTimeOffset? expiresAt = null;
        if (expiresSeconds != 0)
        {
            if (expiresSeconds <= issuedAt.ToUnixTimeSeconds() || expiresSeconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            {
                throw new FormatException("Expiry must follow issuance.");
            }

            expiresAt = DateTimeOffset.FromUnixTimeSeconds(expiresSeconds);
        }

        if (device.Equals(primary))
        {
            throw new FormatException("A primary identity cannot delegate to itself.");
        }

        var bodyLength = reader.Position;
        var signature = reader.Bytes(reader.UInt16());
        if (!reader.AtEnd)
        {
            throw new FormatException("Trailing data after record.");
        }

        RecordCodec.VerifySignature(primary, SigningDomain.DeviceDelegation, data[..bodyLength], signature, crypto);
        return new DeviceDelegation(primary, device, delegationId, issuedAt, expiresAt, data.ToArray());
    }

    /// <summary>Returns the canonical signed encoding.</summary>
    public byte[] Encode() => (byte[])_encoded.Clone();

    /// <summary>
    /// Evaluates the delegation at <paramref name="now"/> against verified <paramref name="revocations"/>. Only
    /// revocations signed by this delegation's primary identity apply. Offline revocation propagation is not guaranteed.
    /// </summary>
    public DelegationStatus Check(DateTimeOffset now, IEnumerable<DeviceRevocation>? revocations = null)
    {
        if (revocations is not null && revocations.Any(r => r.Revokes(this)))
        {
            return DelegationStatus.Revoked;
        }

        if (now < IssuedAt)
        {
            return DelegationStatus.NotYetValid;
        }

        return now >= ExpiresAt ? DelegationStatus.Expired : DelegationStatus.Valid;
    }
}
