using System.Buffers.Binary;
using System.Globalization;
using System.Text;

using IT.HyperDHT;
using IT.Identity;
using IT.Network.Abstractions;
using IT.Network.Connectivity;
using IT.Network.Multiplexing;
using IT.Network.Security;
using IT.Network.Security.Tls;

using Microsoft.Extensions.Logging;

namespace IT.Network.TestHarness;

/// <summary>One adaptive (recoverable, path-switching) PQC connection: outgoing through the connector or accepted.</summary>
internal sealed class AdaptivePeer : IAsyncDisposable
{
    private readonly AdaptiveConnection? _connection;
    private volatile string _incomingPath = "unknown";

    public AdaptivePeer(AdaptiveConnection connection)
    {
        _connection = connection;
        Session = connection.Session;
    }

    public AdaptivePeer(ResumableSession session) => Session = session;

    public ResumableSession Session { get; }

    public AdaptiveConnection? Connection => _connection;

    public bool IsInitiator => _connection is not null;

    public PeerId PeerId => Session.Peer.PeerId;

    public string IncomingPath
    {
        get => _incomingPath;
        set => _incomingPath = value;
    }

    /// <summary>The current path, or the last one while suspended. Never invented: a responder shows what its listener reports.</summary>
    public string PathText => _connection is { } c ? ConnectivitySession.DescribePath(c.Path, c.RelayKind, c.RelayIndex) : _incomingPath;

    public override string ToString()
    {
        var transport = Session.Transport;
        var crypto = transport is null ? "no transport (suspended)" : $"{transport.Parameters.KeyExchangeGroup}, resumed handshake {(transport.IsResumed ? "yes" : "no")}";
        var upgrades = _connection is { } c
            ? string.Create(CultureInfo.InvariantCulture, $" | migrations {c.Migrations} | direct upgrades {c.UpgradeAttempts} ({c.UpgradeFailures} failed)")
            : string.Empty;
        return string.Create(CultureInfo.InvariantCulture,
            $"[PQC] {ConnectivitySession.Short(PeerId)} | {(IsInitiator ? "outgoing" : "incoming")} | {PathText} | {Session.State} | recoveries {Session.Recoveries}{upgrades} | {crypto}");
    }

    public ValueTask DisposeAsync() => _connection is { } c ? c.DisposeAsync() : Session.DisposeAsync();
}

/// <summary>
/// Adaptive connectivity on the running node (Phase 7): an adaptive listener, outgoing connections that try direct, then
/// the chosen dedicated relays, then (opt-in) volunteer relays, and a relay this node can run (dedicated, or announced as a
/// volunteer). Path changes, relay selection, direct upgrades and migrations are logged as they happen. Every connection is
/// the hybrid post-quantum session; relays only forward its ciphertext. Keys are shown only as public keys; secrets never.
/// Messages are length-prefixed UTF-8 on the logical session (at most <see cref="MaxMessageBytes"/>).
/// </summary>
internal sealed class ConnectivitySession : IAsyncDisposable
{
    internal const int MaxMessageBytes = 64 * 1024;

    private readonly RawNodeSession _node;
    private readonly AdaptiveConnectionOptions _template;
    private readonly AdaptiveListenerOptions _listenerTemplate;
    private readonly TlsSecureSessionProvider _provider = new();
    private readonly Lock _gate = new();
    private readonly List<AdaptivePeer> _peers = [];
    private CancellationTokenSource? _stop;
    private HyperDhtKeyPair? _transportKey;
    private IdentityKey? _identity;
    private AdaptiveListener? _listener;
    private Task? _acceptLoop;
    private HyperDhtKeyPair? _relayKey;
    private HyperDhtRelay? _relay;
    private VolunteerRelay? _volunteer;
    private volatile bool _allowLocalDirect = true;

    public ConnectivitySession(RawNodeSession node, AdaptiveConnectionOptions? template = null, AdaptiveListenerOptions? listenerTemplate = null)
    {
        _node = node;
        _template = template ?? AdaptiveConnectionOptions.Default;
        _listenerTemplate = listenerTemplate ?? AdaptiveListenerOptions.Default;
        node.Stopping += StopAsync;
    }

    public event Action<string>? Log;

    public event Action? Changed;

    public bool IsRunning => _listener is not null;

    public PeerId? LocalPeer => _identity?.PeerId;

    /// <summary>The listener's HyperDHT public key (hex) that peers connect to.</summary>
    public string? ListenKey => _listener is { } l ? Convert.ToHexStringLower(l.PublicKey.Span) : null;

    /// <summary>The public key (hex) of the relay this node runs, or null.</summary>
    public string? RelayKey => (_volunteer?.Relay ?? _relay) is { } r ? Convert.ToHexStringLower(r.PublicKey.Span) : null;

    public bool IsVolunteering => _volunteer is not null;

    /// <summary>
    /// Allows LAN and loopback direct paths on later attempts (initial, recovery and upgrade). Clearing it forces relays on
    /// one machine; setting it again lets the next background upgrade find the direct path.
    /// </summary>
    public bool AllowLocalDirect
    {
        get => _allowLocalDirect;
        set => _allowLocalDirect = value;
    }

    public IReadOnlyList<AdaptivePeer> Peers
    {
        get
        {
            lock (_gate)
            {
                return [.. _peers];
            }
        }
    }

    public static string Short(PeerId peer) => peer.ToString() is var s && s.Length > 32 ? s[..32] + "…" : peer.ToString();

    public static string DescribePath(ConnectionPath path, RelayKind kind, int relayIndex) => (path, kind) switch
    {
        (ConnectionPath.Direct, _) => "path Direct",
        (_, RelayKind.Dedicated) => string.Create(CultureInfo.InvariantCulture, $"path Relayed via dedicated relay #{relayIndex}"),
        (_, RelayKind.Volunteer) => "path Relayed via a volunteer relay",
        _ => "path Relayed (chosen by the responder)",
    };

    /// <summary>Parses relay public keys: 64 hex characters each, separated by commas, spaces or new lines.</summary>
    public static IReadOnlyList<ReadOnlyMemory<byte>> ParseRelays(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var keys = new List<ReadOnlyMemory<byte>>();
        foreach (var part in text.Split([',', ' ', '\n', '\r', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] key;
            try
            {
                key = Convert.FromHexString(part);
            }
            catch (FormatException)
            {
                throw new FormatException("Relay keys must be hex.");
            }

            if (key.Length != HyperDhtKeyPair.PublicKeyLength)
            {
                throw new FormatException($"A relay key is {HyperDhtKeyPair.PublicKeyLength} bytes (64 hex characters).");
            }

            keys.Add(key);
        }

        return keys;
    }

    /// <summary>
    /// Starts the adaptive listener on the running node. Takes ownership of <paramref name="identity"/>. With
    /// <paramref name="holepunch"/> false only local paths (when the initiator allows them) or relays reach this node.
    /// </summary>
    public async Task StartAsync(IdentityKey identity, bool holepunch, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identity);
        HyperDhtNode node;
        lock (_gate)
        {
            if (_listener is not null || _stop is not null || _node.Node is null)
            {
                identity.Dispose();
                throw new InvalidOperationException(_node.Node is null ? "Start the node first." : "Adaptive connectivity is already running.");
            }

            node = _node.Node;
            _stop = new CancellationTokenSource();
            _identity = identity;
            _transportKey = HyperDhtKeyPair.Generate();
        }

        try
        {
            var server = _listenerTemplate.Server ?? new HyperDhtServerOptions();
            server.Holepunch = holepunch;
            _listener = await AdaptiveListener.StartAsync(node, _transportKey, _provider, identity, _listenerTemplate with { Server = server },
                new Forwarder(this), cancellationToken);
        }
        catch
        {
            await StopAsync();
            throw;
        }

        _acceptLoop = AcceptLoopAsync(_listener, _stop.Token);
        Log?.Invoke($"Adaptive: listening as {identity.PeerId} on key {ListenKey} (holepunching {(holepunch ? "on" : "off")})");
        Changed?.Invoke();
    }

    /// <summary>
    /// Connects to <paramref name="remoteKeyHex"/> and authenticates <paramref name="peerIdText"/>, trying direct, then
    /// <paramref name="relaysText"/> in order, then volunteers when <paramref name="useVolunteers"/> is set.
    /// </summary>
    public async Task<AdaptivePeer> ConnectAsync(string remoteKeyHex, string peerIdText, string relaysText, bool useVolunteers, bool directUpgrade,
        CancellationToken cancellationToken)
    {
        var node = _node.Node ?? throw new InvalidOperationException("Start the node first.");
        if (_identity is null || _transportKey is null)
        {
            throw new InvalidOperationException("Start adaptive connectivity first.");
        }

        byte[] remoteKey;
        try
        {
            remoteKey = Convert.FromHexString((remoteKeyHex ?? string.Empty).Trim());
        }
        catch (FormatException)
        {
            throw new FormatException("The remote listen key must be hex.");
        }

        if (remoteKey.Length != HyperDhtKeyPair.PublicKeyLength)
        {
            throw new FormatException("The remote listen key is 32 bytes (64 hex characters).");
        }

        if (!PeerId.TryParse((peerIdText ?? string.Empty).Trim(), out var peerId))
        {
            throw new FormatException("Enter the expected remote peer ID.");
        }

        var relays = ParseRelays(relaysText ?? string.Empty);
        var configure = _template.ConfigureConnect;
        var options = _template with
        {
            Relays = relays,
            UseVolunteerRelays = useVolunteers,
            DirectUpgrade = directUpgrade,
            ConfigureConnect = o =>
            {
                configure?.Invoke(o);
                o.LocalConnection = _allowLocalDirect;
            },
        };
        var connector = new AdaptiveConnector(node, _transportKey, _provider, _identity, options, new Forwarder(this));
        var connection = await connector.ConnectAsync(remoteKey, peerId, cancellationToken);
        var peer = new AdaptivePeer(connection);
        Log?.Invoke($"Adaptive: connected to {Short(peerId)}, relay selection: {peer.PathText} " +
            $"(candidates: direct, {relays.Count} dedicated, volunteers {(useVolunteers ? "on" : "off")}; direct upgrade {(directUpgrade ? "on" : "off")})");
        connection.PathChanged += (_, e) => OnPathChanged(peer, e);
        connection.DirectUpgradeFailed += (_, e) => Log?.Invoke(string.Create(CultureInfo.InvariantCulture,
            $"[adaptive {Short(peerId)}] direct upgrade attempt {e.Attempt} failed ({e.ErrorType}); staying relayed, next attempt in {e.NextAttemptIn.TotalSeconds:0.#} s"));
        Track(peer);
        return peer;
    }

    /// <summary>Sends <paramref name="text"/> as one length-prefixed UTF-8 message on the logical session.</summary>
    public static async Task SendAsync(AdaptivePeer peer, string text, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(peer);
        var payload = Encoding.UTF8.GetBytes(text ?? string.Empty);
        if (payload.Length > MaxMessageBytes)
        {
            throw new ArgumentException($"A message is at most {MaxMessageBytes} UTF-8 bytes.", nameof(text));
        }

        var frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, payload.Length);
        payload.CopyTo(frame, 4);
        await peer.Session.WriteAsync(frame, cancellationToken);
    }

    /// <summary>Runs a blind relay on this node under a new key: dedicated (native default limits) or a volunteer.</summary>
    public async Task StartRelayAsync(bool volunteer, CancellationToken cancellationToken)
    {
        var node = _node.Node ?? throw new InvalidOperationException("Start the node first.");
        lock (_gate)
        {
            if (_relayKey is not null)
            {
                throw new InvalidOperationException("A relay is already running on this node.");
            }

            _relayKey = HyperDhtKeyPair.Generate();
        }

        try
        {
            if (volunteer)
            {
                _volunteer = await VolunteerRelay.StartAsync(node, _relayKey, loggerFactory: new Forwarder(this), cancellationToken: cancellationToken);
            }
            else
            {
                _relay = await node.StartRelayAsync(_relayKey, cancellationToken: cancellationToken);
            }
        }
        catch
        {
            _relayKey.Dispose();
            _relayKey = null;
            throw;
        }

        Log?.Invoke(volunteer
            ? $"Adaptive: volunteering as a relay with key {RelayKey}; it is announced publicly on the volunteer topic with tight limits"
            : $"Adaptive: dedicated relay running with key {RelayKey}");
        Changed?.Invoke();
    }

    public async Task StopRelayAsync()
    {
        HyperDhtRelay? relay;
        VolunteerRelay? volunteer;
        HyperDhtKeyPair? key;
        lock (_gate)
        {
            relay = _relay;
            volunteer = _volunteer;
            key = _relayKey;
            _relay = null;
            _volunteer = null;
            _relayKey = null;
        }

        if (volunteer is not null)
        {
            await volunteer.DisposeAsync();
        }

        if (relay is not null)
        {
            await relay.DisposeAsync();
        }

        if (key is not null)
        {
            key.Dispose();
            Log?.Invoke("Adaptive: relay stopped");
            Changed?.Invoke();
        }
    }

    /// <summary>Relay statistics of the relay this node runs, or null.</summary>
    public async Task<HyperDhtRelayStatistics?> GetRelayStatisticsAsync(CancellationToken cancellationToken) =>
        (_volunteer?.Relay ?? _relay) is { } relay ? await relay.GetStatisticsAsync(cancellationToken) : null;

    /// <summary>Looks up volunteer relays and returns their public keys as hex.</summary>
    public async Task<IReadOnlyList<string>> FindVolunteersAsync(CancellationToken cancellationToken)
    {
        var node = _node.Node ?? throw new InvalidOperationException("Start the node first.");
        var found = await VolunteerRelay.DiscoverAsync(node, 16, cancellationToken: cancellationToken);
        var keys = found.Select(k => Convert.ToHexStringLower(k.Span)).ToList();
        Log?.Invoke(string.Create(CultureInfo.InvariantCulture, $"Adaptive: found {keys.Count} volunteer relays"));
        return keys;
    }

    public async Task StopAsync()
    {
        CancellationTokenSource? stop;
        AdaptiveListener? listener;
        Task? acceptLoop;
        HyperDhtKeyPair? key;
        IdentityKey? identity;
        List<AdaptivePeer> peers;
        lock (_gate)
        {
            stop = _stop;
            listener = _listener;
            acceptLoop = _acceptLoop;
            key = _transportKey;
            identity = _identity;
            peers = [.. _peers];
            _stop = null;
            _listener = null;
            _acceptLoop = null;
            _transportKey = null;
            _identity = null;
            _peers.Clear();
        }

        await StopRelayAsync();
        if (stop is null)
        {
            return;
        }

        await stop.CancelAsync();
        foreach (var peer in peers)
        {
            await peer.DisposeAsync();
        }

        if (listener is not null)
        {
            await listener.DisposeAsync();
        }

        if (acceptLoop is not null)
        {
            await acceptLoop;
        }

        stop.Dispose();
        key?.Dispose();
        identity?.Dispose();
        Log?.Invoke("Adaptive connectivity stopped");
        Changed?.Invoke();
    }

    public async ValueTask DisposeAsync()
    {
        _node.Stopping -= StopAsync;
        await StopAsync();
    }

    private void OnPathChanged(AdaptivePeer peer, ConnectionPathChangedEventArgs e)
    {
        var path = DescribePath(e.Path, e.RelayKind, e.RelayIndex);
        var transport = peer.Session.Transport;
        var handshake = transport is null ? string.Empty : $"; {(transport.IsResumed ? "resumed" : "full")} hybrid handshake, {transport.Parameters.KeyExchangeGroup}";
        var text = e.Reason switch
        {
            ConnectionPathChangeReason.Migrated => $"migrated to {path} without losing bytes{handshake}",
            ConnectionPathChangeReason.TransportUpgraded => "transport upgraded to a direct path in place (same secure session)",
            _ => $"recovered on {path}{handshake}",
        };
        Log?.Invoke($"[adaptive {Short(peer.PeerId)}] {text}");
        Changed?.Invoke();
    }

    private void Track(AdaptivePeer peer)
    {
        lock (_gate)
        {
            _peers.Add(peer);
        }

        peer.Session.StateChanged += (_, state) =>
        {
            Log?.Invoke(string.Create(CultureInfo.InvariantCulture, $"[adaptive {Short(peer.PeerId)}] session {state} (recoveries {peer.Session.Recoveries})"));
            if (!peer.IsInitiator && state == ResumableSessionState.Connected)
            {
                _ = RefreshIncomingPathAsync(peer);
            }

            Changed?.Invoke();
        };
        Changed?.Invoke();
        _ = ReadLoopAsync(peer);
    }

    private async Task AcceptLoopAsync(AdaptiveListener listener, CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                var session = await listener.AcceptAsync(cancellationToken);
                var peer = new AdaptivePeer(session);
                await RefreshIncomingPathAsync(peer);
                Log?.Invoke($"Adaptive: accepted {Short(peer.PeerId)} on {peer.IncomingPath}");
                Track(peer);
            }
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or IOException)
        {
        }
    }

    private async Task RefreshIncomingPathAsync(AdaptivePeer peer)
    {
        var listener = _listener;
        if (listener is null)
        {
            return;
        }

        try
        {
            var path = await listener.GetPathAsync(peer.Session);
            peer.IncomingPath = path is { } p ? (p == ConnectionPath.Direct ? "path Direct" : "path Relayed") : "path unavailable";
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or HyperDhtException)
        {
            peer.IncomingPath = "path unavailable";
        }

        Changed?.Invoke();
    }

    private async Task ReadLoopAsync(AdaptivePeer peer)
    {
        var header = new byte[4];
        try
        {
            while (true)
            {
                await peer.Session.ReadExactlyAsync(header);
                var length = BinaryPrimitives.ReadInt32LittleEndian(header);
                if (length is < 0 or > MaxMessageBytes)
                {
                    throw new InvalidDataException("The peer sent an oversized message.");
                }

                var payload = new byte[length];
                await peer.Session.ReadExactlyAsync(payload);
                Log?.Invoke($"[adaptive {Short(peer.PeerId)}] received: {PeerConnection.Describe(payload)}");
            }
        }
        catch (Exception e) when (e is EndOfStreamException or IOException or ObjectDisposedException or InvalidDataException or OperationCanceledException)
        {
            Log?.Invoke($"[adaptive {Short(peer.PeerId)}] closed: {e.Message}");
        }

        bool removed;
        lock (_gate)
        {
            removed = _peers.Remove(peer);
        }

        if (removed)
        {
            await peer.DisposeAsync();
        }

        Changed?.Invoke();
    }

    private sealed class Forwarder(ConnectivitySession owner) : ILoggerFactory, ILogger
    {
        public void AddProvider(ILoggerProvider provider)
        {
        }

        public ILogger CreateLogger(string categoryName) => this;

        public void Dispose()
        {
        }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                owner.Log?.Invoke($"Adaptive: {formatter(state, exception)}");
            }
        }
    }
}
