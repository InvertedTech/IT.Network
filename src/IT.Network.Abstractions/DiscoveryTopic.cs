namespace IT.Network.Abstractions;

/// <summary>
/// A 32-byte discovery topic: the key under which peers announce themselves and look each other up. Topics are visible
/// to discovery infrastructure (for example DHT nodes), together with the IP addresses that announce or query them.
/// </summary>
public sealed class DiscoveryTopic : IEquatable<DiscoveryTopic>
{
    /// <summary>Topic length in bytes.</summary>
    public const int Size = 32;

    private readonly byte[] _value;

    /// <summary>Wraps an existing 32-byte topic.</summary>
    /// <exception cref="ArgumentException"><paramref name="value"/> is not 32 bytes.</exception>
    public DiscoveryTopic(ReadOnlySpan<byte> value)
    {
        if (value.Length != Size)
        {
            throw new ArgumentException($"A discovery topic is {Size} bytes.", nameof(value));
        }

        _value = value.ToArray();
    }

    /// <summary>The topic bytes.</summary>
    public ReadOnlyMemory<byte> Value => _value;

    /// <summary>Parses 64 hexadecimal characters.</summary>
    /// <exception cref="FormatException"><paramref name="hex"/> is not 64 hexadecimal characters.</exception>
    public static DiscoveryTopic Parse(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        if (hex.Length != Size * 2)
        {
            throw new FormatException($"A discovery topic is {Size * 2} hexadecimal characters.");
        }

        return new DiscoveryTopic(Convert.FromHexString(hex));
    }

    /// <inheritdoc />
    public bool Equals(DiscoveryTopic? other) => other is not null && _value.AsSpan().SequenceEqual(other._value);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as DiscoveryTopic);

    /// <inheritdoc />
    public override int GetHashCode() => BitConverter.ToInt32(_value, 0);

    /// <summary>Lowercase hexadecimal.</summary>
    public override string ToString() => Convert.ToHexStringLower(_value);
}
