using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using IT.HyperDHT;
using IT.Identity;
using IT.Network.Abstractions;
using IT.Network.Discovery;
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
/// Topic secrets are never logged; topics are shown as short prefixes.
/// </summary>
internal sealed class SwarmSession : IAsyncDisposable
{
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

    public IReadOnlyList<SwarmPeer> Peers => _swarm?.Peers ?? [];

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

    public static async Task SendAsync(SwarmPeer peer, string text, CancellationToken cancellationToken)
    {
        await peer.Stream.WriteAsync(Encoding.UTF8.GetBytes(text), cancellationToken);
        await peer.Stream.FlushAsync(cancellationToken);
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

    // The harness reads every admitted peer so messages are shown and closed sessions are noticed promptly.
    private void OnConnected(SwarmPeer peer)
    {
        Log?.Invoke("Swarm: admitted " + Describe(peer));
        Changed?.Invoke();
        _ = ReadLoopAsync(peer);
    }

    private async Task ReadLoopAsync(SwarmPeer peer)
    {
        var buffer = new byte[16 * 1024];
        try
        {
            int read;
            while ((read = await peer.Stream.ReadAsync(buffer)) > 0)
            {
                Log?.Invoke($"[swarm {Short(peer.PeerId)}] received: {PeerConnection.Describe(buffer.AsSpan(0, read))}");
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or SecureSessionException)
        {
        }

        await peer.DisposeAsync();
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
