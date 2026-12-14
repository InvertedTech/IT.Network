using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>
/// A primary identity's ML-DSA signed revocation of one <see cref="DeviceDelegation"/>, so devices are individually
/// revocable. Instances are always authentic. Revocation cannot guarantee immediate offline propagation.
/// </summary>
/// <remarks>
/// <para><b>Proposal v1, not frozen.</b> Layout (integers big-endian, time in Unix seconds):</para>
/// <code>
/// "ITNETRVK" | u8 version=1 | primaryKey | deviceKey | delegationId[16] | i64 revokedAt | u16 len(signature) | signature
/// </code>
/// <para>Keys use the <see cref="DeviceDelegation"/> key encoding. The device key lets verifiers reject a revoked device even
/// when it does not present its delegation. The signature covers every byte before the signature length, with the ML-DSA context
/// "IT.Network device revocation v1".</para>
/// </remarks>
public sealed class DeviceRevocation
{
    /// <summary>Record version.</summary>
    public const byte Version = 1;

    private static readonly byte[] Magic = "ITNETRVK"u8.ToArray();
    private readonly byte[] _delegationId;
    private readonly byte[] _encoded;

    private DeviceRevocation(IdentityPublicKey primary, IdentityPublicKey device, byte[] delegationId, DateTimeOffset revokedAt, byte[] encoded)
    {
        Primary = primary;
        Device = device;
        _delegationId = delegationId;
        RevokedAt = revokedAt;
        _encoded = encoded;
    }

    /// <summary>The revoking primary identity.</summary>
    public IdentityPublicKey Primary { get; }

    /// <summary>The device identity of the revoked delegation.</summary>
    public IdentityPublicKey Device { get; }

    /// <summary>Identifier of the revoked delegation.</summary>
    public ReadOnlySpan<byte> DelegationId => _delegationId;

    /// <summary>When the revocation was issued (informational; a revocation applies regardless of time).</summary>
    public DateTimeOffset RevokedAt { get; }

    /// <summary>Signs a revocation of <paramref name="delegation"/>, which must have been issued by <paramref name="primary"/>.</summary>
    public static DeviceRevocation Create(IdentityKey primary, DeviceDelegation delegation, DateTimeOffset revokedAt)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(delegation);
        if (!delegation.Primary.Equals(primary.PublicKey))
        {
            throw new ArgumentException("Only the delegating primary identity can revoke a delegation.", nameof(primary));
        }

        revokedAt = RecordCodec.TruncateToSeconds(revokedAt);
        if (revokedAt.ToUnixTimeSeconds() < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(revokedAt));
        }

        var body = new List<byte>();
        body.AddRange(Magic);
        body.Add(Version);
        RecordCodec.WriteKey(body, primary.PublicKey);
        RecordCodec.WriteKey(body, delegation.Device);
        body.AddRange(delegation.DelegationId.ToArray());
        RecordCodec.WriteInt64(body, revokedAt.ToUnixTimeSeconds());
        var signature = primary.Sign(SigningDomain.DeviceRevocation, body.ToArray());
        RecordCodec.WriteUInt16(body, signature.Length);
        body.AddRange(signature);
        return new DeviceRevocation(primary.PublicKey, delegation.Device, delegation.DelegationId.ToArray(), revokedAt, body.ToArray());
    }

    /// <summary>Decodes and verifies an encoded revocation.</summary>
    /// <exception cref="FormatException">The record is malformed, non-canonical or uses an unregistered suite.</exception>
    /// <exception cref="CryptographicException">The signature is invalid.</exception>
    public static DeviceRevocation Decode(ReadOnlySpan<byte> data, IdentitySuiteRegistry? registry = null, CryptoProviderSet? crypto = null)
    {
        RecordCodec.ThrowIfTooLarge(data);
        var reader = new RecordCodec.Reader(data);
        reader.Magic(Magic, Version);
        registry ??= IdentitySuiteRegistry.Default;
        var primary = reader.Key(registry);
        var device = reader.Key(registry);
        if (device.Equals(primary))
        {
            throw new FormatException("A primary identity cannot revoke itself as a device.");
        }

        var delegationId = reader.Bytes(DeviceDelegation.DelegationIdSize).ToArray();
        var revokedAt = reader.Time();
        var bodyLength = reader.Position;
        var signature = reader.Bytes(reader.UInt16());
        if (!reader.AtEnd)
        {
            throw new FormatException("Trailing data after record.");
        }

        RecordCodec.VerifySignature(primary, SigningDomain.DeviceRevocation, data[..bodyLength], signature, crypto);
        return new DeviceRevocation(primary, device, delegationId, revokedAt, data.ToArray());
    }

    /// <summary>Returns the canonical signed encoding.</summary>
    public byte[] Encode() => (byte[])_encoded.Clone();

    /// <summary>Returns whether this revocation applies to <paramref name="delegation"/>.</summary>
    public bool Revokes(DeviceDelegation delegation)
    {
        ArgumentNullException.ThrowIfNull(delegation);
        return delegation.Primary.Equals(Primary) && delegation.Device.Equals(Device) && delegation.DelegationId.SequenceEqual(_delegationId);
    }
}
