using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using IT.HyperDHT;
using IT.Identity;
using IT.Network.Abstractions;
using IT.Network.Discovery;
using IT.Network.Multiplexing;
using IT.Network.Security;
using IT.Network.Security.Tls;
using IT.Network.Swarm;

using Microsoft.Extensions.Logging;

namespace IT.Network.TestHarness;

internal enum SwarmTopicKind
{
    PublicName,
    PrivateSecret,
}

internal sealed record SwarmPeerItem(SwarmPeer Peer)
{
    public override string ToString() => SwarmSession.Describe(Peer);
}

/// <summary>
/// The harness's peer swarm on the running node. Every admitted peer completed the PQC secure session; legacy raw peers
/// are never listed. The swarm uses its own HyperDHT transport key pair so it never collides with the raw listener.
/// Topic secrets are never logged; topics are shown as short prefixes. Each peer's session is multiplexed: a chat
/// channel (opened by the initiator) carries text messages and any number of stream channels carry hashed transfers.
/// </summary>
internal sealed class SwarmSession : IAsyncDisposable
{
    internal const string ChatProtocol = "it.network/harness-chat";
    internal const string TransferProtocol = "it.network/harness-transfer";
    internal const long MaxTransferBytes = 1L << 30;

    private readonly Dictionary<SwarmPeer, PeerChannels> _channels = [];
    private readonly RawNodeSession _node;
    private readonly SwarmOptions? _options;
    private readonly TlsSecureSessionProvider _provider = new();
    private readonly Lock _gate = new();
    private readonly Dictionary<DiscoveryTopic, string> _labels = [];
    private HyperDhtKeyPair? _transportKey;
    private HyperDhtPeerTransport? _transport;
    private PeerSwarm? _swarm;
    private IdentityKey? _identity;

    public SwarmSession(RawNodeSession node, SwarmOptions? options = null)
    {
        _node = node;
        _options = options;
        node.Stopping += StopAsync;
    }

    public event Action<string>? Log;

    public event Action? Changed;

    public bool IsRunning => _swarm is not null;

    public PeerId? LocalPeer => _swarm?.LocalPeer;

    public string? LocalAddress => _transport?.LocalAddress.ToString();

    /// <summary>Admitted peers whose multiplexer is running (the swarm lists a peer just before it is multiplexed).</summary>
    public IReadOnlyList<SwarmPeer> Peers
    {
        get
        {
            var peers = _swarm?.Peers ?? [];
            lock (_gate)
            {
                return [.. peers.Where(_channels.ContainsKey)];
            }
        }
    }

    public IReadOnlyList<string> Topics
    {
        get
        {
            var swarm = _swarm;
            if (swarm is null)
            {
                return [];
            }

            lock (_gate)
            {
                return [.. swarm.Topics.Select(t => $"{Label(t.Key)} ({t.Value})")];
            }
        }
    }

    /// <summary>A new random private-topic secret as hex. Share it out of band; anyone holding it can find the swarm.</summary>
    public static string GenerateSecretHex()
    {
        var secret = DiscoveryTopics.GenerateSecret();
        try
        {
            return Convert.ToHexStringLower(secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public static DiscoveryTopic ParseTopic(SwarmTopicKind kind, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        switch (kind)
        {
            case SwarmTopicKind.PublicName:
                if (string.IsNullOrWhiteSpace(text))
                {
                    throw new FormatException("Enter a public topic name.");
                }

                return DiscoveryTopics.Public(text);
            case SwarmTopicKind.PrivateSecret:
                byte[] secret;
                try
                {
                    secret = Convert.FromHexString(text.Trim());
                }
                catch (FormatException)
                {
                    throw new FormatException("The private topic secret must be hex.");
                }

                try
                {
                    return DiscoveryTopics.Private(secret);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(secret);
                }

            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }
    }

    /// <summary>Starts the swarm on the running node. Takes ownership of <paramref name="identity"/>.</summary>
    public void Start(IdentityKey identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        lock (_gate)
        {
            if (_swarm is not null || _node.Node is not { } node)
            {
                identity.Dispose();
                throw new InvalidOperationException(_swarm is not null ? "The swarm is already running." : "Start the node first.");
            }

            _identity = identity;
            _transportKey = HyperDhtKeyPair.Generate();
            _transport = new HyperDhtPeerTransport(node, _transportKey);
            _swarm = new PeerSwarm(_transport, _provider, identity, _options, logger: new Forwarder(this));
            _swarm.PeerConnected += (_, e) => OnConnected(e.Peer);
            _swarm.PeerDisconnected += (_, _) => Changed?.Invoke();
        }

        Log?.Invoke($"Swarm started as {identity.PeerId} (transport {Short(_transport.LocalAddress.ToString())})");
        Changed?.Invoke();
    }

    public async Task JoinAsync(SwarmTopicKind kind, string text, SwarmJoinMode mode, CancellationToken cancellationToken)
    {
        var swarm = RequireSwarm();
        var topic = ParseTopic(kind, text);
        var label = kind == SwarmTopicKind.PublicName ? $"public \"{text}\" {Short(topic.ToString())}" : $"private {Short(topic.ToString())}";
        lock (_gate)
        {
            _labels[topic] = label;
        }

        await swarm.JoinAsync(topic, mode, cancellationToken);
        Log?.Invoke($"Swarm: joined {label} as {mode}");
        Changed?.Invoke();
    }

    public async Task LeaveAsync(SwarmTopicKind kind, string text, CancellationToken cancellationToken)
    {
        var swarm = RequireSwarm();
        var topic = ParseTopic(kind, text);
        await swarm.LeaveAsync(topic, cancellationToken);
        Log?.Invoke($"Swarm: left {Label(topic)} (existing connections stay open)");
        Changed?.Invoke();
    }

    /// <summary>Announces this identity under its peer topic so others can connect by peer ID.</summary>
    public async Task AnnounceSelfAsync(CancellationToken cancellationToken)
    {
        var swarm = RequireSwarm();
        lock (_gate)
        {
            _labels[DiscoveryTopics.ForPeer(swarm.LocalPeer)] = "own peer topic";
        }

        await swarm.AnnounceSelfAsync(cancellationToken);
        Log?.Invoke("Swarm: announced own peer topic");
        Changed?.Invoke();
    }

    /// <summary>Connects to one identity found under its peer topic; only that identity is admitted.</summary>
    public async Task<SwarmPeer> ConnectToPeerAsync(string peerIdText, CancellationToken cancellationToken)
    {
        var swarm = RequireSwarm();
        if (!PeerId.TryParse(peerIdText.Trim(), out var peerId))
        {
            throw new FormatException("Enter a valid peer ID.");
        }

        return await swarm.ConnectToPeerAsync(peerId, new DhtPeerResolver(_transport!), cancellationToken);
    }

    /// <summary>Sends a text message on the peer's chat channel.</summary>
    public async Task SendAsync(SwarmPeer peer, string text, CancellationToken cancellationToken)
    {
        var chat = await Channels(peer).Chat.Task.WaitAsync(cancellationToken);
        await chat.SendAsync(0, Encoding.UTF8.GetBytes(text), cancellationToken);
    }

    /// <summary>Sends <paramref name="length"/> random bytes on a new stream channel; returns their SHA-256 as hex.</summary>
    public async Task<string> SendTransferAsync(SwarmPeer peer, long length, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, MaxTransferBytes);
        var channels = Channels(peer);
        await using var stream = await MuxStream.OpenAsync(channels.Multiplexer, TransferProtocol, cancellationToken: cancellationToken);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var chunk = new byte[64 * 1024];
        for (long sent = 0; sent < length;)
        {
            var count = (int)Math.Min(chunk.Length, length - sent);
            RandomNumberGenerator.Fill(chunk.AsSpan(0, count));
            hash.AppendData(chunk, 0, count);
            await stream.WriteAsync(chunk.AsMemory(0, count), cancellationToken);
            sent += count;
        }

        await stream.CompleteWritesAsync(cancellationToken);

        // The receiver ends its side after reading everything; disposing before that would abort the stream.
        if (await stream.ReadAsync(chunk, cancellationToken) != 0)
        {
            throw new InvalidDataException("The receiver sent unexpected data on a transfer stream.");
        }

        var digest = Convert.ToHexStringLower(hash.GetHashAndReset());
        Log?.Invoke(string.Create(CultureInfo.InvariantCulture, $"[swarm {Short(peer.PeerId)}] transfer sent: {length} bytes, sha256 {digest}"));
        return digest;
    }

    public static string Describe(SwarmPeer peer) => string.Create(CultureInfo.InvariantCulture,
        $"[PQC] {Short(peer.PeerId)} | {(peer.IsInitiator ? "outgoing" : "incoming")} | {peer.Parameters.KeyExchangeGroup}, {peer.Parameters.SignatureScheme}, {peer.Parameters.CipherSuite} | {Short(peer.RemoteAddress.ToString())}");

    public async Task StopAsync()
    {
        PeerSwarm? swarm;
        HyperDhtPeerTransport? transport;
        HyperDhtKeyPair? key;
        IdentityKey? identity;
        lock (_gate)
        {
            swarm = _swarm;
            transport = _transport;
            key = _transportKey;
            identity = _identity;
            _swarm = null;
            _transport = null;
            _transportKey = null;
            _identity = null;
            _labels.Clear();
        }

        if (swarm is null)
        {
            return;
        }

        await swarm.DisposeAsync();
        await transport!.DisposeAsync();
        key!.Dispose();
        identity!.Dispose();
        Log?.Invoke("Swarm stopped");
        Changed?.Invoke();
    }

    public async ValueTask DisposeAsync()
    {
        _node.Stopping -= StopAsync;
        await StopAsync();
    }

    private static string Short(PeerId peer) => peer.ToString() is var s && s.Length > 32 ? s[..32] + "…" : peer.ToString();

    private static string Short(string text) => text.Length > 24 ? text[..24] + "…" : text;

    private string Label(DiscoveryTopic topic)
    {
        lock (_gate)
        {
            return _labels.TryGetValue(topic, out var label) ? label : Short(topic.ToString());
        }
    }

    private PeerSwarm RequireSwarm() => _swarm ?? throw new InvalidOperationException("Start the swarm first.");

    private PeerChannels Channels(SwarmPeer peer)
    {
        lock (_gate)
        {
            return _channels.TryGetValue(peer, out var channels) ? channels : throw new InvalidOperationException("The peer is not connected.");
        }
    }

    // Every admitted session is multiplexed; the multiplexer always reads, so closed sessions are noticed promptly.
    private void OnConnected(SwarmPeer peer)
    {
        var multiplexer = new Multiplexer(peer.Session);
        var channels = new PeerChannels(multiplexer, multiplexer.Listen(ChatProtocol), multiplexer.Listen(TransferProtocol));
        lock (_gate)
        {
            _channels[peer] = channels;
        }

        multiplexer.Start();
        Log?.Invoke("Swarm: admitted " + Describe(peer));
        Changed?.Invoke();
        _ = RunPeerAsync(peer, channels);
    }

    private async Task RunPeerAsync(SwarmPeer peer, PeerChannels channels)
    {
        var chat = ChatLoopAsync(peer, channels);
        var transfers = AcceptTransfersAsync(peer, channels);
        try
        {
            await channels.Multiplexer.Completion;
        }
        catch (Exception ex) when (ex is MultiplexerException or IOException or SecureSessionException)
        {
            Log?.Invoke($"[swarm {Short(peer.PeerId)}] multiplexer ended: {ex.Message}");
        }

        lock (_gate)
        {
            _channels.Remove(peer);
        }

        channels.Chat.TrySetException(new InvalidOperationException("The peer disconnected."));
        channels.ChatListener.Dispose();
        channels.TransferListener.Dispose();
        await channels.Multiplexer.DisposeAsync();
        await peer.DisposeAsync();
        await Task.WhenAll(chat, transfers);
    }

    private async Task ChatLoopAsync(SwarmPeer peer, PeerChannels channels)
    {
        try
        {
            var chat = peer.IsInitiator
                ? await channels.Multiplexer.OpenChannelAsync(ChatProtocol)
                : await channels.ChatListener.AcceptAsync();
            channels.Chat.TrySetResult(chat);
            await foreach (var message in chat.ReadAllAsync())
            {
                Log?.Invoke($"[swarm {Short(peer.PeerId)}] received: {PeerConnection.Describe(message.Payload.Span)}");
            }
        }
        catch (Exception ex) when (ex is MultiplexerException or OperationCanceledException)
        {
            channels.Chat.TrySetException(ex);
        }
    }

    private async Task AcceptTransfersAsync(SwarmPeer peer, PeerChannels channels)
    {
        var receiving = new List<Task>();
        try
        {
            while (true)
            {
                var stream = await MuxStream.AcceptAsync(channels.TransferListener);
                receiving.Add(ReceiveTransferAsync(peer, stream));
            }
        }
        catch (Exception ex) when (ex is MultiplexerException or OperationCanceledException)
        {
        }

        await Task.WhenAll(receiving);
    }

    private async Task ReceiveTransferAsync(SwarmPeer peer, MuxStream stream)
    {
        await using var _ = stream;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[64 * 1024];
        long total = 0;
        try
        {
            int read;
            while ((read = await stream.ReadAsync(buffer)) > 0)
            {
                hash.AppendData(buffer, 0, read);
                total += read;
            }

            await stream.CompleteWritesAsync();
            Log?.Invoke(string.Create(CultureInfo.InvariantCulture,
                $"[swarm {Short(peer.PeerId)}] transfer received: {total} bytes, sha256 {Convert.ToHexStringLower(hash.GetHashAndReset())}"));
        }
        catch (Exception ex) when (ex is IOException or MultiplexerException or OperationCanceledException)
        {
            Log?.Invoke(string.Create(CultureInfo.InvariantCulture, $"[swarm {Short(peer.PeerId)}] transfer failed after {total} bytes: {ex.Message}"));
        }
    }

    private sealed class PeerChannels(Multiplexer multiplexer, ChannelListener chatListener, ChannelListener transferListener)
    {
        public Multiplexer Multiplexer { get; } = multiplexer;

        public ChannelListener ChatListener { get; } = chatListener;

        public ChannelListener TransferListener { get; } = transferListener;

        public TaskCompletionSource<MuxChannel> Chat { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class Forwarder(SwarmSession owner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Debug;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                var message = formatter(state, exception);
                owner.Log?.Invoke(exception is null ? $"Swarm: {message}" : $"Swarm: {message} ({exception.Message})");
            }
        }
    }
}
