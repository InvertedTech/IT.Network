using System.Text;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>A transport address published in a <see cref="ContactRecord"/>: a scheme such as <c>hyperdht</c> and opaque bytes.</summary>
public sealed class ContactAddress : IEquatable<ContactAddress>
{
    /// <summary>Maximum scheme length.</summary>
    public const int MaxSchemeLength = 32;

    /// <summary>Maximum address length.</summary>
    public const int MaxValueLength = 1024;

    private readonly byte[] _value;

    /// <summary>Creates an address.</summary>
    /// <param name="scheme">1 to 32 lowercase ASCII letters, digits or hyphens.</param>
    /// <param name="value">1 to 1024 bytes.</param>
    /// <exception cref="ArgumentException">The scheme or value is invalid.</exception>
    public ContactAddress(string scheme, ReadOnlySpan<byte> value)
    {
        if (!IsValidScheme(scheme))
        {
            throw new ArgumentException("The scheme must be 1 to 32 lowercase ASCII letters, digits or hyphens.", nameof(scheme));
        }

        if (value.IsEmpty || value.Length > MaxValueLength)
        {
            throw new ArgumentException($"The address must be 1 to {MaxValueLength} bytes.", nameof(value));
        }

        Scheme = scheme;
        _value = value.ToArray();
    }

    /// <summary>The transport scheme.</summary>
    public string Scheme { get; }

    /// <summary>The address bytes.</summary>
    public ReadOnlyMemory<byte> Value => _value;

    /// <summary>True if <paramref name="scheme"/> is a valid scheme.</summary>
    public static bool IsValidScheme(string? scheme) =>
        scheme is { Length: > 0 and <= MaxSchemeLength } && scheme.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-');

    /// <inheritdoc />
    public bool Equals(ContactAddress? other) =>
        other is not null && string.Equals(Scheme, other.Scheme, StringComparison.Ordinal) && _value.AsSpan().SequenceEqual(other._value);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as ContactAddress);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Scheme, StringComparer.Ordinal);
        hash.AddBytes(_value);
        return hash.ToHashCode();
    }

    /// <summary><c>scheme:hex</c>.</summary>
    public override string ToString() => Scheme + ":" + Convert.ToHexStringLower(_value);
}

/// <summary>State of a <see cref="ContactRecord"/> at a point in time.</summary>
public enum ContactRecordStatus
{
    /// <summary>Within its validity period.</summary>
    Valid,

    /// <summary>Issued in the future relative to the checked time (beyond the allowed clock skew).</summary>
    NotYetValid,

    /// <summary>Past its expiry.</summary>
    Expired,
}

/// <summary>
/// An identity's ML-DSA signed, versioned statement of where it can be reached. Instances are always authentic:
/// <see cref="Decode"/> verifies the signature and <see cref="Create"/> signs. A valid record proves only that the identity
/// published these addresses; it does not authenticate whoever answers at them (the PQC handshake does), and it does not
/// make the identity trusted. Use <see cref="Check"/> for the validity period; rollback protection is the caller's job
/// (keep the highest <see cref="Sequence"/> seen per identity).
/// </summary>
/// <remarks>
/// <para><b>v1, frozen (owner 2026-12-14).</b> Layout (integers big-endian, times in Unix seconds):</para>
/// <code>
/// "ITNETCON" | u8 version=1 | identityKey | u64 sequence | i64 issuedAt | i64 expiresAt
/// | u8 count(1..16) | count * (u8 len(scheme) | scheme | u16 len(address) | address)
/// | u16 len(signature) | signature
/// key = u8 len(suiteId) | suiteId | u16 len(publicKey) | publicKey
/// </code>
/// <para>Expiry is mandatory and follows issuance by at most <see cref="MaxLifetime"/>. Addresses are distinct. The
/// signature covers every byte before the signature length, with the ML-DSA context "IT.Network contact record v1".</para>
/// </remarks>
public sealed class ContactRecord
{
    /// <summary>Record version.</summary>
    public const byte Version = 1;

    /// <summary>Maximum number of addresses.</summary>
    public const int MaxAddresses = 16;

    /// <summary>Maximum validity period.</summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(30);

    private static readonly byte[] Magic = "ITNETCON"u8.ToArray();
    private readonly byte[] _encoded;

    private ContactRecord(IdentityPublicKey identity, ulong sequence, DateTimeOffset issuedAt, DateTimeOffset expiresAt, IReadOnlyList<ContactAddress> addresses, byte[] encoded)
    {
        Identity = identity;
        Sequence = sequence;
        IssuedAt = issuedAt;
        ExpiresAt = expiresAt;
        Addresses = addresses;
        _encoded = encoded;
    }

    /// <summary>The publishing identity.</summary>
    public IdentityPublicKey Identity { get; }

    /// <summary>The publisher's peer ID.</summary>
    public PeerId PeerId => Identity.PeerId;

    /// <summary>Monotonic version chosen by the publisher; a higher sequence supersedes a lower one.</summary>
    public ulong Sequence { get; }

    /// <summary>Start of validity (whole seconds).</summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>End of validity (whole seconds).</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>The published addresses, in publisher order.</summary>
    public IReadOnlyList<ContactAddress> Addresses { get; }

    /// <summary>Signs a contact record for <paramref name="identity"/>. Times are truncated to whole seconds.</summary>
    /// <exception cref="ArgumentException">
    /// No or too many addresses, duplicate addresses, or expiry not after issuance or beyond <see cref="MaxLifetime"/>.
    /// </exception>
    public static ContactRecord Create(IdentityKey identity, ulong sequence, IEnumerable<ContactAddress> addresses, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(addresses);
        var list = addresses.ToArray();
        if (list.Length is 0 or > MaxAddresses || list.Any(a => a is null) || list.Distinct().Count() != list.Length)
        {
            throw new ArgumentException($"A contact record has 1 to {MaxAddresses} distinct addresses.", nameof(addresses));
        }

        issuedAt = RecordCodec.TruncateToSeconds(issuedAt);
        expiresAt = RecordCodec.TruncateToSeconds(expiresAt);
        if (issuedAt.ToUnixTimeSeconds() < 0 || expiresAt <= issuedAt || expiresAt - issuedAt > MaxLifetime)
        {
            throw new ArgumentException("Issuance must not precede the Unix epoch and expiry must follow issuance within the maximum lifetime.", nameof(expiresAt));
        }

        var body = new List<byte>(8 + 1 + identity.PublicKey.Key.Length + 64 + list.Sum(a => a.Value.Length + a.Scheme.Length + 3));
        body.AddRange(Magic);
        body.Add(Version);
        RecordCodec.WriteKey(body, identity.PublicKey);
        RecordCodec.WriteUInt64(body, sequence);
        RecordCodec.WriteInt64(body, issuedAt.ToUnixTimeSeconds());
        RecordCodec.WriteInt64(body, expiresAt.ToUnixTimeSeconds());
        body.Add((byte)list.Length);
        foreach (var address in list)
        {
            body.Add((byte)address.Scheme.Length);
            body.AddRange(Encoding.ASCII.GetBytes(address.Scheme));
            RecordCodec.WriteUInt16(body, address.Value.Length);
            body.AddRange(address.Value.ToArray());
        }

        var signature = identity.Sign(SigningDomain.ContactRecord, body.ToArray());
        RecordCodec.WriteUInt16(body, signature.Length);
        body.AddRange(signature);
        var encoded = body.ToArray();
        RecordCodec.ThrowIfTooLarge(encoded);
        return new ContactRecord(identity.PublicKey, sequence, issuedAt, expiresAt, list, encoded);
    }

    /// <summary>Decodes and verifies an encoded contact record.</summary>
    /// <exception cref="FormatException">The record is malformed, non-canonical or uses an unregistered suite.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The signature is invalid.</exception>
    public static ContactRecord Decode(ReadOnlySpan<byte> data, IdentitySuiteRegistry? registry = null, CryptoProviderSet? crypto = null)
    {
        RecordCodec.ThrowIfTooLarge(data);
        registry ??= IdentitySuiteRegistry.Default;
        var reader = new RecordCodec.Reader(data);
        reader.Magic(Magic, Version);
        var identity = reader.Key(registry);
        var sequence = reader.UInt64();
        var issuedAt = reader.Time();
        var expiresAt = reader.Time();
        if (expiresAt <= issuedAt || expiresAt - issuedAt > MaxLifetime)
        {
            throw new FormatException("Expiry must follow issuance within the maximum lifetime.");
        }

        var count = reader.Byte();
        if (count is 0 or > MaxAddresses)
        {
            throw new FormatException($"A contact record has 1 to {MaxAddresses} addresses.");
        }

        var addresses = new ContactAddress[count];
        for (var i = 0; i < count; i++)
        {
            var schemeBytes = reader.Bytes(reader.Byte());
            var scheme = Encoding.ASCII.GetString(schemeBytes);
            var value = reader.Bytes(reader.UInt16());
            if (!ContactAddress.IsValidScheme(scheme) || value.IsEmpty || value.Length > ContactAddress.MaxValueLength)
            {
                throw new FormatException("Invalid contact address.");
            }

            addresses[i] = new ContactAddress(scheme, value);
        }

        if (addresses.Distinct().Count() != addresses.Length)
        {
            throw new FormatException("Duplicate contact address.");
        }

        var bodyLength = reader.Position;
        var signature = reader.Bytes(reader.UInt16());
        if (!reader.AtEnd)
        {
            throw new FormatException("Trailing data after record.");
        }

        RecordCodec.VerifySignature(identity, SigningDomain.ContactRecord, data[..bodyLength], signature, crypto);
        return new ContactRecord(identity, sequence, issuedAt, expiresAt, addresses, data.ToArray());
    }

    /// <summary>Returns the canonical signed encoding.</summary>
    public byte[] Encode() => (byte[])_encoded.Clone();

    /// <summary>Evaluates the validity period at <paramref name="now"/>, tolerating <paramref name="clockSkew"/> before issuance.</summary>
    public ContactRecordStatus Check(DateTimeOffset now, TimeSpan clockSkew = default)
    {
        if (now + clockSkew < IssuedAt)
        {
            return ContactRecordStatus.NotYetValid;
        }

        return now >= ExpiresAt ? ContactRecordStatus.Expired : ContactRecordStatus.Valid;
    }

    /// <summary>True if both records carry the same signed content.</summary>
    public bool ContentEquals(ContactRecord other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return Identity.Equals(other.Identity) && Sequence == other.Sequence && IssuedAt == other.IssuedAt && ExpiresAt == other.ExpiresAt
            && Addresses.SequenceEqual(other.Addresses);
    }
}
