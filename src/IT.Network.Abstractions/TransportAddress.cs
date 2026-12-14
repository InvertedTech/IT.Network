namespace IT.Network.Abstractions;

/// <summary>
/// A transport-specific address of a remote endpoint, for example a HyperDHT public key (<c>hyperdht</c>). Addresses are
/// routing hints, not identities: they are never authenticated as a PQC peer.
/// </summary>
public sealed class TransportAddress : IEquatable<TransportAddress>
{
    /// <summary>Maximum scheme length.</summary>
    public const int MaxSchemeLength = 32;

    /// <summary>Maximum address value length.</summary>
    public const int MaxValueLength = 1024;

    private readonly byte[] _value;

    /// <summary>Creates an address.</summary>
    /// <param name="scheme">Lowercase ASCII letters, digits and hyphens, 1 to 32 characters.</param>
    /// <param name="value">1 to 1024 bytes.</param>
    /// <exception cref="ArgumentException">The scheme or value is invalid.</exception>
    public TransportAddress(string scheme, ReadOnlySpan<byte> value)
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

    /// <summary>The transport-specific address bytes.</summary>
    public ReadOnlyMemory<byte> Value => _value;

    /// <summary>True if <paramref name="scheme"/> is a valid scheme.</summary>
    public static bool IsValidScheme(string? scheme) =>
        scheme is { Length: > 0 and <= MaxSchemeLength } && scheme.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-');

    /// <inheritdoc />
    public bool Equals(TransportAddress? other) =>
        other is not null && string.Equals(Scheme, other.Scheme, StringComparison.Ordinal) && _value.AsSpan().SequenceEqual(other._value);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as TransportAddress);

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
