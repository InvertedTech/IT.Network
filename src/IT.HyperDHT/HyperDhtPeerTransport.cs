using IT.Network.Abstractions;

namespace IT.HyperDHT;

/// <summary>
/// Adapts a <see cref="HyperDhtNode"/> and one key pair to <see cref="IPeerTransport"/>. Addresses use the
/// <see cref="Scheme"/> scheme with the 32-byte HyperDHT public key. Streams carry HyperDHT's classical Noise encryption
/// only; IT.Network requires a PQC secure session on top. The transport does not own the node or the key pair.
/// </summary>
public sealed class HyperDhtPeerTransport : IPeerTransport
{
    /// <summary>The address scheme.</summary>
    public const string Scheme = "hyperdht";

    private readonly HyperDhtNode _node;
    private readonly HyperDhtKeyPair _keyPair;
    private readonly HyperDhtServerOptions _serverOptions;
    private readonly SemaphoreSlim _listenGate = new(1, 1);
    private HyperDhtServer? _server;
    private int _disposed;

    /// <summary>Creates a transport.</summary>
    /// <param name="node">The DHT node used for every operation.</param>
    /// <param name="keyPair">The key pair this transport listens and announces under.</param>
    /// <param name="serverOptions">Options for the server started by <see cref="StartListeningAsync"/>.</param>
    public HyperDhtPeerTransport(HyperDhtNode node, HyperDhtKeyPair keyPair, HyperDhtServerOptions? serverOptions = null)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(keyPair);
        _node = node;
        _keyPair = keyPair;
        _serverOptions = serverOptions ?? new HyperDhtServerOptions();
        LocalAddress = ToAddress(keyPair.PublicKey.Span);
    }

    /// <inheritdoc />
    public string Name => "HyperDHT (classical Noise)";

    /// <inheritdoc />
    public TransportAddress LocalAddress { get; }

    /// <summary>Converts a 32-byte HyperDHT public key into an address.</summary>
    public static TransportAddress ToAddress(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != HyperDhtKeyPair.PublicKeyLength)
        {
            throw new ArgumentException($"A HyperDHT public key is {HyperDhtKeyPair.PublicKeyLength} bytes.", nameof(publicKey));
        }

        return new TransportAddress(Scheme, publicKey);
    }

    /// <inheritdoc />
    public async Task StartListeningAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _listenGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _server ??= await _node.ListenAsync(_keyPair, _serverOptions, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _listenGate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<TransportConnection> AcceptAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var server = Volatile.Read(ref _server) ?? throw new InvalidOperationException("The transport is not listening.");
        var stream = await server.AcceptAsync(cancellationToken).ConfigureAwait(false);
        return new TransportConnection(stream, ToAddress(stream.RemotePublicKey.Span), stream.RemoteEndPoint?.Address.ToString(), isInitiator: false);
    }

    /// <inheritdoc />
    public async Task<TransportConnection> ConnectAsync(TransportAddress remote, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(remote);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (remote.Scheme != Scheme || remote.Value.Length != HyperDhtKeyPair.PublicKeyLength)
        {
            throw new NotSupportedException($"Only {Scheme} addresses with 32-byte keys are supported.");
        }

        var stream = await _node.ConnectAsync(remote.Value, new HyperDhtConnectOptions { KeyPair = _keyPair }, cancellationToken).ConfigureAwait(false);
        return new TransportConnection(stream, remote, stream.RemoteEndPoint?.Address.ToString(), isInitiator: true);
    }

    /// <inheritdoc />
    public Task AnnounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(topic);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _node.AnnounceAsync(topic.Value, _keyPair, cancellationToken);
    }

    /// <inheritdoc />
    public Task UnannounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(topic);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _node.UnannounceAsync(topic.Value, _keyPair, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<TransportAddress>> LookupAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(topic);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var replies = await _node.LookupAsync(topic.Value, cancellationToken).ConfigureAwait(false);
        return [.. replies.SelectMany(r => r.Peers).Select(p => ToAddress(p.PublicKey.Span)).Distinct()];
    }

    /// <summary>Stops listening. Does not dispose the node or the key pair.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _listenGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_server is not null)
            {
                await _server.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _listenGate.Release();
        }
    }
}
