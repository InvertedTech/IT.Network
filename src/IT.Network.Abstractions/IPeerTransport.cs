namespace IT.Network.Abstractions;

/// <summary>
/// A raw connection from <see cref="IPeerTransport"/>. The stream carries only the transport's own protection (for
/// HyperDHT, classical Noise encryption), so high-level traffic must first establish a mandatory PQC secure session over
/// it. Disposing the connection disposes the stream.
/// </summary>
public sealed class TransportConnection : IAsyncDisposable
{
    /// <summary>Creates a connection.</summary>
    /// <param name="stream">The raw bidirectional stream; ownership passes to the connection.</param>
    /// <param name="remoteAddress">The remote transport address.</param>
    /// <param name="remoteEndpoint">
    /// A key for the remote network endpoint that the remote side cannot cheaply vary (an IP address without the port),
    /// used for handshake rate limits; null if unknown. Not authenticated.
    /// </param>
    /// <param name="isInitiator">True if this side opened the connection.</param>
    public TransportConnection(Stream stream, TransportAddress remoteAddress, string? remoteEndpoint, bool isInitiator)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(remoteAddress);
        Stream = stream;
        RemoteAddress = remoteAddress;
        RemoteEndpoint = remoteEndpoint;
        IsInitiator = isInitiator;
    }

    /// <summary>The raw stream.</summary>
    public Stream Stream { get; }

    /// <summary>The remote transport address.</summary>
    public TransportAddress RemoteAddress { get; }

    /// <summary>The remote network endpoint key (IP address without port), or null.</summary>
    public string? RemoteEndpoint { get; }

    /// <summary>True if this side opened the connection.</summary>
    public bool IsInitiator { get; }

    /// <inheritdoc />
    public ValueTask DisposeAsync() => Stream.DisposeAsync();
}

/// <summary>
/// A raw peer transport with topic discovery: one local transport address that can listen, connect, announce and look
/// up topics. This is a legacy-capable surface; discovery results and connections are unauthenticated.
/// </summary>
public interface IPeerTransport : IAsyncDisposable
{
    /// <summary>Transport name for diagnostics, including its protection (for example "HyperDHT (classical Noise)").</summary>
    string Name { get; }

    /// <summary>The address remote peers connect to.</summary>
    TransportAddress LocalAddress { get; }

    /// <summary>Starts accepting connections at <see cref="LocalAddress"/>. Idempotent.</summary>
    Task StartListeningAsync(CancellationToken cancellationToken = default);

    /// <summary>Waits for the next inbound connection.</summary>
    /// <exception cref="InvalidOperationException">The transport is not listening.</exception>
    /// <exception cref="ObjectDisposedException">The transport was disposed.</exception>
    ValueTask<TransportConnection> AcceptAsync(CancellationToken cancellationToken = default);

    /// <summary>Opens a raw connection to <paramref name="remote"/>.</summary>
    /// <exception cref="NotSupportedException">The address scheme is not supported by this transport.</exception>
    Task<TransportConnection> ConnectAsync(TransportAddress remote, CancellationToken cancellationToken = default);

    /// <summary>Announces <see cref="LocalAddress"/> under <paramref name="topic"/>. Announcements expire; callers refresh them periodically.</summary>
    Task AnnounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default);

    /// <summary>Withdraws an announcement of <see cref="LocalAddress"/> under <paramref name="topic"/>.</summary>
    Task UnannounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default);

    /// <summary>Returns the distinct addresses currently announced under <paramref name="topic"/>. Results are unauthenticated hints.</summary>
    Task<IReadOnlyList<TransportAddress>> LookupAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default);
}
