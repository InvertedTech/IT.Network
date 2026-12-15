namespace IT.Network.Multiplexing;

/// <summary>
/// A versioned channel protocol: name, supported version range and optional extensions. Both peers send their descriptor
/// in the Protomux open handshake; the channel uses the highest version both support and only the extensions both
/// support. The handshake format is a proposal pending owner approval (docs/STATUS.md, Phase 6):
/// <c>uint format(1) | uint minVersion | uint maxVersion | uint count | count * string extension | raw application handshake</c>
/// (compact-encoding integers and strings).
/// </summary>
public sealed record ProtocolDescriptor
{
    /// <summary>Most extensions per descriptor.</summary>
    public const int MaxExtensions = 32;

    /// <summary>Longest extension name in UTF-8 bytes.</summary>
    public const int MaxExtensionNameBytes = 64;

    internal const ulong HandshakeFormat = 1;

    /// <summary>Creates a descriptor.</summary>
    public ProtocolDescriptor(string name, uint minVersion, uint maxVersion, IEnumerable<string>? extensions = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(minVersion, maxVersion);
        var list = (extensions ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        if (list.Length > MaxExtensions || list.Any(e => string.IsNullOrEmpty(e) || CompactEncoding.Utf8ByteCount(e) > MaxExtensionNameBytes))
        {
            throw new ArgumentException("Too many extensions, or an empty or too long extension name.", nameof(extensions));
        }

        Name = name;
        MinVersion = minVersion;
        MaxVersion = maxVersion;
        Extensions = list;
    }

    /// <summary>The Protomux protocol name.</summary>
    public string Name { get; }

    /// <summary>Lowest supported version.</summary>
    public uint MinVersion { get; }

    /// <summary>Highest supported version.</summary>
    public uint MaxVersion { get; }

    /// <summary>Supported optional extensions, deduplicated and sorted ordinally.</summary>
    public IReadOnlyList<string> Extensions { get; }

    internal byte[] EncodeHandshake(ReadOnlySpan<byte> application)
    {
        var length = CompactEncoding.UintLength(HandshakeFormat) + CompactEncoding.UintLength(MinVersion) + CompactEncoding.UintLength(MaxVersion) +
            CompactEncoding.UintLength((ulong)Extensions.Count) + Extensions.Sum(CompactEncoding.StringLength) + application.Length;
        var buffer = new byte[length];
        var offset = CompactEncoding.WriteUint(buffer, HandshakeFormat);
        offset += CompactEncoding.WriteUint(buffer.AsSpan(offset), MinVersion);
        offset += CompactEncoding.WriteUint(buffer.AsSpan(offset), MaxVersion);
        offset += CompactEncoding.WriteUint(buffer.AsSpan(offset), (ulong)Extensions.Count);
        foreach (var extension in Extensions)
        {
            offset += CompactEncoding.WriteString(buffer.AsSpan(offset), extension);
        }

        application.CopyTo(buffer.AsSpan(offset));
        return buffer;
    }

    /// <summary>Negotiates with the peer's handshake.</summary>
    /// <exception cref="MultiplexerException">Malformed handshake or no common version (<see cref="MultiplexerError.NegotiationFailed"/>).</exception>
    internal (uint Version, string[] Extensions, ReadOnlyMemory<byte> Application) Negotiate(ReadOnlyMemory<byte> remote)
    {
        uint remoteMin, remoteMax;
        var remoteExtensions = new HashSet<string>(StringComparer.Ordinal);
        ReadOnlyMemory<byte> application;
        try
        {
            var reader = new CompactEncoding.Reader(remote);
            if (reader.ReadUint() != HandshakeFormat)
            {
                throw new MultiplexerException(MultiplexerError.NegotiationFailed, "Unsupported protocol handshake format.");
            }

            remoteMin = ReadVersion(ref reader);
            remoteMax = ReadVersion(ref reader);
            var count = reader.ReadInt32(MaxExtensions);
            string? previous = null;
            for (var i = 0; i < count; i++)
            {
                // Canonical form: non-empty, strictly increasing in ordinal order (so also distinct).
                var extension = reader.ReadString(MaxExtensionNameBytes);
                if (extension.Length == 0 || (previous is not null && string.CompareOrdinal(previous, extension) >= 0))
                {
                    throw new MultiplexerException(MultiplexerError.NegotiationFailed, "Protocol extensions must be non-empty, sorted and distinct.");
                }

                remoteExtensions.Add(extension);
                previous = extension;
            }

            application = reader.ReadRest();
        }
        catch (MultiplexerException ex) when (ex.Error != MultiplexerError.NegotiationFailed)
        {
            throw new MultiplexerException(MultiplexerError.NegotiationFailed, "Malformed protocol handshake.", ex);
        }

        var version = Math.Min(MaxVersion, remoteMax);
        if (remoteMin > remoteMax || version < Math.Max(MinVersion, remoteMin))
        {
            throw new MultiplexerException(
                MultiplexerError.NegotiationFailed,
                $"No common version for '{Name}': local {MinVersion}-{MaxVersion}, peer {remoteMin}-{remoteMax}.");
        }

        return (version, [.. Extensions.Where(remoteExtensions.Contains)], application);
    }

    private static uint ReadVersion(ref CompactEncoding.Reader reader)
    {
        var value = reader.ReadUint();
        return value <= uint.MaxValue
            ? (uint)value
            : throw new MultiplexerException(MultiplexerError.NegotiationFailed, "Protocol version out of range.");
    }
}

/// <summary>A channel whose protocol version and extensions were negotiated.</summary>
public sealed class ProtocolChannel : IAsyncDisposable
{
    internal ProtocolChannel(MuxChannel channel, ProtocolDescriptor descriptor, uint version, string[] extensions, ReadOnlyMemory<byte> remoteApplicationHandshake)
    {
        Channel = channel;
        Descriptor = descriptor;
        Version = version;
        Extensions = extensions;
        RemoteApplicationHandshake = remoteApplicationHandshake;
    }

    /// <summary>The underlying channel.</summary>
    public MuxChannel Channel { get; }

    /// <summary>The local descriptor.</summary>
    public ProtocolDescriptor Descriptor { get; }

    /// <summary>The negotiated version: the highest version both peers support.</summary>
    public uint Version { get; }

    /// <summary>Extensions both peers support, sorted ordinally. Only these may be used.</summary>
    public IReadOnlyList<string> Extensions { get; }

    /// <summary>The application part of the peer's handshake.</summary>
    public ReadOnlyMemory<byte> RemoteApplicationHandshake { get; }

    /// <summary>True if both peers support <paramref name="extension"/>.</summary>
    public bool HasExtension(string extension) => Extensions.Contains(extension, StringComparer.Ordinal);

    /// <summary>Closes the channel.</summary>
    public ValueTask DisposeAsync() => Channel.DisposeAsync();
}

/// <summary>Accepts channels for a <see cref="ProtocolDescriptor"/>, rejecting peers without a common version.</summary>
public sealed class ProtocolListener : IDisposable
{
    private readonly ChannelListener _listener;

    internal ProtocolListener(ChannelListener listener, ProtocolDescriptor descriptor)
    {
        _listener = listener;
        Descriptor = descriptor;
    }

    /// <summary>The local descriptor.</summary>
    public ProtocolDescriptor Descriptor { get; }

    /// <summary>
    /// Waits for the next compatible open request and accepts it with <paramref name="applicationHandshake"/>. Incompatible
    /// requests are rejected and skipped.
    /// </summary>
    public async ValueTask<ProtocolChannel> AcceptAsync(ReadOnlyMemory<byte> applicationHandshake = default, CancellationToken cancellationToken = default)
    {
        var handshake = Descriptor.EncodeHandshake(applicationHandshake.Span);
        while (true)
        {
            var request = await _listener.AcceptRequestAsync(cancellationToken).ConfigureAwait(false);
            (uint Version, string[] Extensions, ReadOnlyMemory<byte> Application) negotiated;
            try
            {
                negotiated = Descriptor.Negotiate(request.RemoteHandshake);
            }
            catch (MultiplexerException ex) when (ex.Error == MultiplexerError.NegotiationFailed)
            {
                request.Reject();
                continue;
            }

            MuxChannel channel;
            try
            {
                channel = request.Accept(handshake);
            }
            catch (MultiplexerException ex) when (ex.Error == MultiplexerError.ChannelClosed)
            {
                continue;
            }

            return new ProtocolChannel(channel, Descriptor, negotiated.Version, negotiated.Extensions, negotiated.Application);
        }
    }

    /// <summary>Stops listening.</summary>
    public void Dispose() => _listener.Dispose();
}

/// <summary>Versioned protocol channels on a <see cref="Multiplexer"/>.</summary>
public static class ProtocolNegotiation
{
    /// <summary>Listens for <paramref name="descriptor"/>.</summary>
    public static ProtocolListener ListenProtocol(this Multiplexer multiplexer, ProtocolDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(multiplexer);
        ArgumentNullException.ThrowIfNull(descriptor);
        return new ProtocolListener(multiplexer.Listen(descriptor.Name), descriptor);
    }

    /// <summary>
    /// Opens a channel for <paramref name="descriptor"/> and negotiates the version. If the peer has no common version it
    /// rejects the channel (<see cref="MultiplexerError.ChannelRejected"/>), or, when both sides opened, the channel is
    /// closed and <see cref="MultiplexerError.NegotiationFailed"/> is thrown.
    /// </summary>
    public static async Task<ProtocolChannel> OpenProtocolAsync(
        this Multiplexer multiplexer,
        ProtocolDescriptor descriptor,
        ReadOnlyMemory<byte> id = default,
        ReadOnlyMemory<byte> applicationHandshake = default,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(multiplexer);
        ArgumentNullException.ThrowIfNull(descriptor);
        var channel = await multiplexer.OpenChannelAsync(descriptor.Name, id, descriptor.EncodeHandshake(applicationHandshake.Span), cancellationToken).ConfigureAwait(false);
        try
        {
            var (version, extensions, application) = descriptor.Negotiate(channel.RemoteHandshake);
            return new ProtocolChannel(channel, descriptor, version, extensions, application);
        }
        catch
        {
            channel.Close();
            throw;
        }
    }
}
