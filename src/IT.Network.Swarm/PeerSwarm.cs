using IT.Identity;
using IT.Identity.Trust;
using IT.Network.Abstractions;
using IT.Network.Discovery;
using IT.Network.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Swarm;

/// <summary>Event data for <see cref="PeerSwarm.PeerConnected"/> and <see cref="PeerSwarm.PeerDisconnected"/>.</summary>
public sealed class SwarmPeerEventArgs(SwarmPeer peer) : EventArgs
{
    /// <summary>The peer.</summary>
    public SwarmPeer Peer { get; } = peer;
}

/// <summary>
/// Joins static discovery topics over a raw <see cref="IPeerTransport"/> and admits only peers that complete the mandatory
/// PQC secure session handshake and pass the trust policy, ban/allow lists and peer policy. There is one admitted
/// connection per peer identity: when two connections to the same peer race (for example both sides dialed), both sides
/// keep the one initiated by the peer with the lower peer ID. The swarm does not own the transport or the identity.
/// </summary>
/// <remarks>
/// Topics, announcements and transport addresses are visible to the discovery infrastructure. Connecting to a topic
/// peer discloses this swarm's identity certificate to whoever answers before the peer is checked by trust policy.
/// Peers that only speak the raw transport (for example legacy Hyperswarm peers) fail the handshake and are never
/// admitted; their addresses back off. There is no group encryption or membership credential: anyone who knows a topic
/// can try to connect, and the trust provider decides.
/// </remarks>
public sealed partial class PeerSwarm : IAsyncDisposable
{
    private readonly IPeerTransport _transport;
    private readonly ISecureSessionProvider _security;
    private readonly IdentityKey _identity;
    private readonly SwarmOptions _options;
    private readonly ISwarmPeerPolicy _policy;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly Lock _gate = new();
    private readonly Dictionary<DiscoveryTopic, TopicState> _topics = [];
    private readonly Dictionary<PeerId, SwarmPeer> _peers = [];
    private readonly HashSet<TransportAddress> _dialing = [];
    private readonly HashSet<PeerId> _banned = [];
    private readonly HashSet<Task> _background = [];
    private readonly AddressBackoff _backoff;
    private readonly SemaphoreSlim _dialSlots;
    private readonly SemaphoreSlim _listenGate = new(1, 1);
    private readonly CancellationTokenSource _shutdown = new();
    private HashSet<PeerId>? _allowed;
    private Task? _acceptLoop;
    private int _inboundHandshakes;
    private bool _disposed;

    /// <summary>Creates a swarm.</summary>
    /// <param name="transport">The raw transport used for discovery and connections.</param>
    /// <param name="security">The PQC secure session provider every connection must complete.</param>
    /// <param name="identity">This swarm's identity.</param>
    /// <param name="options">Limits, timers and policy.</param>
    /// <param name="timeProvider">Clock for refresh timers and backoff.</param>
    /// <param name="logger">Structured logger; peer IDs and addresses are logged as short prefixes.</param>
    public PeerSwarm(IPeerTransport transport, ISecureSessionProvider security, IdentityKey identity, SwarmOptions? options = null, TimeProvider? timeProvider = null, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(security);
        ArgumentNullException.ThrowIfNull(identity);
        _options = options ?? SwarmOptions.Default;
        _options.Validate();
        _transport = transport;
        _security = security;
        _identity = identity;
        LocalPeer = identity.PeerId;
        _policy = _options.Policy ?? DefaultPolicy.Instance;
        _time = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger.Instance;
        _backoff = new AddressBackoff(_options);
        _dialSlots = new SemaphoreSlim(_options.MaxConcurrentDials, _options.MaxConcurrentDials);
    }

    /// <summary>Raised after a peer is admitted. Handlers run synchronously on a background thread; exceptions are logged and ignored.</summary>
    public event EventHandler<SwarmPeerEventArgs>? PeerConnected;

    /// <summary>Raised once after an admitted peer's connection ended and it was removed.</summary>
    public event EventHandler<SwarmPeerEventArgs>? PeerDisconnected;

    /// <summary>This swarm's peer ID.</summary>
    public PeerId LocalPeer { get; }

    /// <summary>This swarm's transport address.</summary>
    public TransportAddress LocalAddress => _transport.LocalAddress;

    /// <summary>A snapshot of the admitted peers.</summary>
    public IReadOnlyList<SwarmPeer> Peers
    {
        get
        {
            lock (_gate)
            {
                return [.. _peers.Values];
            }
        }
    }

    /// <summary>A snapshot of the joined topics and their modes.</summary>
    public IReadOnlyDictionary<DiscoveryTopic, SwarmJoinMode> Topics
    {
        get
        {
            lock (_gate)
            {
                return _topics.ToDictionary(t => t.Key, t => t.Value.Mode);
            }
        }
    }

    /// <summary>Outbound dials queued or in progress (diagnostics).</summary>
    public int PendingDials
    {
        get
        {
            lock (_gate)
            {
                return _dialing.Count;
            }
        }
    }

    /// <summary>
    /// Joins <paramref name="topic"/>, runs one refresh round (announce and/or lookup) and then refreshes every
    /// <see cref="SwarmOptions.RefreshInterval"/> in the background. If the first round fails, the exception propagates but
    /// the topic stays joined and is retried; call <see cref="LeaveAsync"/> to stop. Joining a joined topic updates its
    /// mode (withdrawing the announcement if <see cref="SwarmJoinMode.Server"/> is dropped) and refreshes.
    /// </summary>
    public async Task JoinAsync(DiscoveryTopic topic, SwarmJoinMode mode = SwarmJoinMode.Both, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(topic);
        if (mode is not (SwarmJoinMode.Client or SwarmJoinMode.Server or SwarmJoinMode.Both))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        if (mode.HasFlag(SwarmJoinMode.Server))
        {
            await StartListeningAsync(cancellationToken).ConfigureAwait(false);
        }

        TopicState state;
        var withdraw = false;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_topics.TryGetValue(topic, out var existing))
            {
                existing.Mode = mode;
                if (!mode.HasFlag(SwarmJoinMode.Server) && existing.MayBeAnnounced)
                {
                    existing.MayBeAnnounced = false;
                    withdraw = true;
                }

                state = existing;
            }
            else
            {
                state = new TopicState(topic, mode, CancellationTokenSource.CreateLinkedTokenSource(_shutdown.Token));
                _topics.Add(topic, state);
                state.Loop = Track(RefreshLoopAsync(state));
            }
        }

        Log.Joined(_logger, Short(topic.ToString()), mode);
        if (withdraw)
        {
            await _transport.UnannounceAsync(topic, cancellationToken).ConfigureAwait(false);
        }

        await RefreshAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Leaves <paramref name="topic"/>: stops refreshing and withdraws the announcement. Existing connections stay open;
    /// the topic is removed from their topic sets. Unknown topics are ignored.
    /// </summary>
    public async Task LeaveAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(topic);
        TopicState? state;
        SwarmPeer[] peers;
        lock (_gate)
        {
            if (!_topics.Remove(topic, out state))
            {
                return;
            }

            peers = [.. _peers.Values];
        }

        await state.Cancellation.CancelAsync().ConfigureAwait(false);
        if (state.Loop is { } loop)
        {
            await loop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        state.Cancellation.Dispose();
        foreach (var peer in peers)
        {
            peer.RemoveTopic(topic);
        }

        Log.Left(_logger, Short(topic.ToString()));
        if (state.MayBeAnnounced)
        {
            await _transport.UnannounceAsync(topic, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Runs one refresh round for a joined topic now (announce and/or lookup and dial).</summary>
    /// <exception cref="InvalidOperationException">The topic is not joined.</exception>
    public Task RefreshAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(topic);
        TopicState? state;
        lock (_gate)
        {
            if (!_topics.TryGetValue(topic, out state))
            {
                throw new InvalidOperationException("The topic is not joined.");
            }
        }

        return RefreshAsync(state, cancellationToken);
    }

    /// <summary>
    /// Connects to a specific identity: resolves candidate addresses and dials them in order, pinning the PQC handshake
    /// to <paramref name="peer"/>. Returns the existing connection if the peer is already admitted. Explicit connects
    /// ignore address backoff but still record failures.
    /// </summary>
    /// <exception cref="IOException">No candidate connected; the inner exception lists the failures.</exception>
    /// <exception cref="InvalidOperationException">The peer is banned, not allowed, or this swarm itself.</exception>
    public async Task<SwarmPeer> ConnectToPeerAsync(PeerId peer, IPeerResolver resolver, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(resolver);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (peer.Equals(LocalPeer) || !IsPermitted(peer))
            {
                throw new InvalidOperationException("The peer is this swarm, banned or not allowed.");
            }

            if (_peers.TryGetValue(peer, out var existing))
            {
                return existing;
            }
        }

        var candidates = await resolver.ResolveAsync(peer, cancellationToken).ConfigureAwait(false);
        var failures = new List<Exception>();
        foreach (var candidate in candidates.Where(c => c.Peer is null || c.Peer.Equals(peer)).DistinctBy(c => c.Address))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _shutdown.Token);
            timeout.CancelAfter(_options.DialTimeout);
            try
            {
                var connection = await _transport.ConnectAsync(candidate.Address, timeout.Token).ConfigureAwait(false);
                var trust = new SwarmTrustProvider(this, _options.Session.TrustProvider);
                var session = await _security.ConnectAsync(connection.Stream, _identity, peer, SessionOptions(connection, trust), timeout.Token).ConfigureAwait(false);
                var (admitted, outcome) = await AdmitAsync(session, connection, null).ConfigureAwait(false);
                if (admitted is not null)
                {
                    lock (_gate)
                    {
                        _backoff.Success(candidate.Address);
                    }

                    return admitted;
                }

                failures.Add(new InvalidOperationException("The connection was not admitted: " + outcome + "."));
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                failures.Add(ex);
                RecordFailure(candidate.Address, ex);
            }
        }

        throw new IOException(failures.Count == 0 ? "No candidate address was found." : "No candidate address connected.", new AggregateException(failures));
    }

    /// <summary>Announces this swarm under its own peer topic (<see cref="DiscoveryTopics.ForPeer"/>) so <see cref="DhtPeerResolver"/> can find it. Off by default.</summary>
    public Task AnnounceSelfAsync(CancellationToken cancellationToken = default) =>
        JoinAsync(DiscoveryTopics.ForPeer(LocalPeer), SwarmJoinMode.Server, cancellationToken);

    /// <summary>Bans <paramref name="peer"/>: disconnects it and refuses future connections from and to it.</summary>
    public async Task BanAsync(PeerId peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        SwarmPeer? connected;
        lock (_gate)
        {
            _banned.Add(peer);
            _peers.TryGetValue(peer, out connected);
        }

        if (connected is not null)
        {
            await connected.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Removes a ban.</summary>
    public bool Unban(PeerId peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        lock (_gate)
        {
            return _banned.Remove(peer);
        }
    }

    /// <summary>
    /// Restricts admission to <paramref name="peers"/> (null removes the restriction) and disconnects admitted peers that
    /// are no longer allowed. The ban list still applies.
    /// </summary>
    public async Task SetAllowListAsync(IEnumerable<PeerId>? peers)
    {
        SwarmPeer[] removed;
        lock (_gate)
        {
            _allowed = peers is null ? null : [.. peers];
            removed = [.. _peers.Values.Where(p => !IsPermitted(p.PeerId))];
        }

        foreach (var peer in removed)
        {
            await peer.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Disconnects <paramref name="peer"/> if connected. It may reconnect later; use <see cref="BanAsync"/> to prevent that.</summary>
    public async Task<bool> DisconnectAsync(PeerId peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        SwarmPeer? connected;
        lock (_gate)
        {
            _peers.TryGetValue(peer, out connected);
        }

        if (connected is null)
        {
            return false;
        }

        await connected.DisposeAsync().ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// Stops all topics (withdrawing announcements, best effort), closes every connection and waits for background work.
    /// Does not dispose the transport or the identity.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        TopicState[] topics;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            topics = [.. _topics.Values];
            _topics.Clear();
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);
        foreach (var topic in topics.Where(t => t.MayBeAnnounced))
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await _transport.UnannounceAsync(topic.Topic, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log.UnannounceFailed(_logger, Short(topic.Topic.ToString()), ex);
            }
        }

        Task[] background;
        lock (_gate)
        {
            background = [.. _background];
        }

        await Task.WhenAll(background).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        foreach (var peer in Peers)
        {
            await peer.DisposeAsync().ConfigureAwait(false);
        }

        foreach (var topic in topics)
        {
            topic.Cancellation.Dispose();
        }

        _shutdown.Dispose();
    }

    private async Task StartListeningAsync(CancellationToken cancellationToken)
    {
        await _listenGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_acceptLoop is not null)
            {
                return;
            }

            await _transport.StartListeningAsync(cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _acceptLoop = Track(AcceptLoopAsync());
            }
        }
        finally
        {
            _listenGate.Release();
        }
    }

    private async Task RefreshLoopAsync(TopicState state)
    {
        var token = state.Cancellation.Token;
        while (!token.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_options.RefreshInterval, _time, token).ConfigureAwait(false);
                await RefreshAsync(state, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.RefreshFailed(_logger, Short(state.Topic.ToString()), ex);
            }
        }
    }

    private async Task RefreshAsync(TopicState state, CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, state.Cancellation.Token);
        SwarmJoinMode mode;
        lock (_gate)
        {
            mode = state.Mode;
            if (mode.HasFlag(SwarmJoinMode.Server))
            {
                state.MayBeAnnounced = true;
            }
        }

        var failures = new List<Exception>();
        if (mode.HasFlag(SwarmJoinMode.Server))
        {
            try
            {
                await _transport.AnnounceAsync(state.Topic, linked.Token).ConfigureAwait(false);

                // A concurrent JoinAsync may have dropped Server mode and withdrawn while this announce was in flight.
                bool stillServer;
                lock (_gate)
                {
                    stillServer = state.Mode.HasFlag(SwarmJoinMode.Server);
                }

                if (!stillServer)
                {
                    await _transport.UnannounceAsync(state.Topic, linked.Token).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failures.Add(ex);
            }
        }

        if (mode.HasFlag(SwarmJoinMode.Client))
        {
            try
            {
                var addresses = await _transport.LookupAsync(state.Topic, linked.Token).ConfigureAwait(false);
                ConsiderCandidates(state.Topic, addresses);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failures.Add(ex);
            }
        }

        if (failures.Count > 0)
        {
            throw failures.Count == 1 ? failures[0] : new AggregateException(failures);
        }
    }

    private void ConsiderCandidates(DiscoveryTopic topic, IReadOnlyList<TransportAddress> addresses)
    {
        var shuffled = addresses.Distinct().Take(_options.MaxLookupResults).ToArray();
        Random.Shared.Shuffle(shuffled);
        var now = _time.GetUtcNow();
        foreach (var address in shuffled)
        {
            lock (_gate)
            {
                if (_disposed || !_topics.ContainsKey(topic))
                {
                    return;
                }

                if (address.Equals(_transport.LocalAddress) || _dialing.Contains(address))
                {
                    continue;
                }

                var connected = _peers.Values.FirstOrDefault(p => p.RemoteAddress.Equals(address));
                if (connected is not null)
                {
                    connected.AddTopic(topic);
                    continue;
                }

                if (!_backoff.CanDial(address, now) || _peers.Count + _dialing.Count >= _options.MaxPeers || _dialing.Count >= _options.MaxPendingDials)
                {
                    continue;
                }

                if (!InvokePolicy(() => _policy.ShouldDial(address, topic)))
                {
                    continue;
                }

                _dialing.Add(address);
                Track(DialAsync(address, topic));
            }
        }
    }

    private async Task DialAsync(TransportAddress address, DiscoveryTopic topic)
    {
        var acquired = false;
        try
        {
            await _dialSlots.WaitAsync(_shutdown.Token).ConfigureAwait(false);
            acquired = true;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_shutdown.Token);
            timeout.CancelAfter(_options.DialTimeout);
            var connection = await _transport.ConnectAsync(address, timeout.Token).ConfigureAwait(false);
            var trust = new SwarmTrustProvider(this, _options.Session.TrustProvider);
            SecureSession session;
            try
            {
                session = await _security.ConnectToAnyPeerAsync(connection.Stream, _identity, SessionOptions(connection, trust), timeout.Token).ConfigureAwait(false);
            }
            catch (SecureSessionException) when (trust.RejectedSelf)
            {
                lock (_gate)
                {
                    _backoff.Block(address);
                }

                Log.SelfAddress(_logger, Short(address.ToString()));
                return;
            }

            var (_, outcome) = await AdmitAsync(session, connection, topic).ConfigureAwait(false);
            lock (_gate)
            {
                if (outcome is AdmitOutcome.Admitted or AdmitOutcome.Duplicate)
                {
                    _backoff.Success(address);
                }
                else
                {
                    _backoff.Failure(address, _time.GetUtcNow());
                }
            }
        }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            RecordFailure(address, ex);
        }
        finally
        {
            if (acquired)
            {
                _dialSlots.Release();
            }

            lock (_gate)
            {
                _dialing.Remove(address);
            }
        }
    }

    private async Task AcceptLoopAsync()
    {
        var token = _shutdown.Token;
        while (!token.IsCancellationRequested)
        {
            TransportConnection connection;
            try
            {
                connection = await _transport.AcceptAsync(token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.AcceptFailed(_logger, ex);
                try
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(100), _time, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                continue;
            }

            bool admit;
            lock (_gate)
            {
                admit = !_disposed && _inboundHandshakes < _options.MaxConcurrentInboundHandshakes && _peers.Count < _options.MaxPeers;
                if (admit)
                {
                    _inboundHandshakes++;
                    Track(HandleInboundAsync(connection));
                }
            }

            if (!admit)
            {
                Log.InboundDropped(_logger, Short(connection.RemoteAddress.ToString()));
                await connection.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task HandleInboundAsync(TransportConnection connection)
    {
        try
        {
            var trust = new SwarmTrustProvider(this, _options.Session.TrustProvider);
            var session = await _security.AcceptAsync(connection.Stream, _identity, SessionOptions(connection, trust), _shutdown.Token).ConfigureAwait(false);
            await AdmitAsync(session, connection, null).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log.InboundFailed(_logger, Short(connection.RemoteAddress.ToString()), ex);
            InvokePolicy(() =>
            {
                _policy.OnConnectionFailed(connection.RemoteAddress, ex);
                return true;
            });
        }
        finally
        {
            lock (_gate)
            {
                _inboundHandshakes--;
            }
        }
    }

    private async Task<(SwarmPeer? Peer, AdmitOutcome Outcome)> AdmitAsync(SecureSession session, TransportConnection connection, DiscoveryTopic? topic)
    {
        if (!InvokePolicy(() => _policy.ShouldAdmit(session.Peer, session.Trust, connection.RemoteAddress, session.IsInitiator)))
        {
            await session.DisposeAsync().ConfigureAwait(false);
            Log.NotAdmitted(_logger, Short(session.Peer.PeerId.ToString()), AdmitOutcome.PolicyRejected);
            return (null, AdmitOutcome.PolicyRejected);
        }

        var candidate = new SwarmPeer(session, connection, _time.GetUtcNow(), OnPeerClosed);
        if (topic is not null)
        {
            candidate.AddTopic(topic);
        }

        SwarmPeer? replaced = null;
        SwarmPeer? existing;
        AdmitOutcome outcome;
        lock (_gate)
        {
            var id = session.Peer.PeerId;
            if (_disposed)
            {
                outcome = AdmitOutcome.ShuttingDown;
                existing = null;
            }
            else if (!IsPermitted(id))
            {
                outcome = AdmitOutcome.NotPermitted;
                existing = null;
            }
            else if (_peers.TryGetValue(id, out existing))
            {
                if (PreferNew(existing, candidate))
                {
                    replaced = existing;
                    foreach (var t in existing.Topics)
                    {
                        candidate.AddTopic(t);
                    }

                    _peers[id] = candidate;
                    outcome = AdmitOutcome.Admitted;
                }
                else
                {
                    if (topic is not null)
                    {
                        existing.AddTopic(topic);
                    }

                    outcome = AdmitOutcome.Duplicate;
                }
            }
            else if (_peers.Count >= _options.MaxPeers)
            {
                outcome = AdmitOutcome.PeerLimit;
            }
            else
            {
                _peers.Add(id, candidate);
                outcome = AdmitOutcome.Admitted;
            }
        }

        if (outcome != AdmitOutcome.Admitted)
        {
            // Not admitted: close quietly without raising events.
            await candidate.DisposeAsync().ConfigureAwait(false);
            Log.NotAdmitted(_logger, Short(session.Peer.PeerId.ToString()), outcome);
            return (outcome == AdmitOutcome.Duplicate ? existing : null, outcome);
        }

        Log.Admitted(_logger, Short(candidate.PeerId.ToString()), candidate.IsInitiator, Short(connection.RemoteAddress.ToString()));
        if (replaced is not null)
        {
            await replaced.DisposeAsync().ConfigureAwait(false);
        }

        candidate.MarkAnnounced();
        Raise(PeerConnected, candidate);
        return (candidate, outcome);
    }

    // Both sides must keep the same connection: the one initiated by the peer with the lower peer ID. If both
    // connections have the same initiator, keep the existing one.
    private bool PreferNew(SwarmPeer existing, SwarmPeer candidate)
    {
        var localIsLower = string.CompareOrdinal(LocalPeer.ToString(), candidate.PeerId.ToString()) < 0;
        bool Preferred(SwarmPeer p) => p.IsInitiator == localIsLower;
        return existing.IsClosed || (Preferred(candidate) && !Preferred(existing));
    }

    private void OnPeerClosed(SwarmPeer peer)
    {
        bool removed;
        lock (_gate)
        {
            removed = _peers.TryGetValue(peer.PeerId, out var current) && ReferenceEquals(current, peer) && _peers.Remove(peer.PeerId);
        }

        if (removed || peer.WasAnnounced)
        {
            Log.Disconnected(_logger, Short(peer.PeerId.ToString()));
            InvokePolicy(() =>
            {
                _policy.OnPeerDisconnected(peer.PeerId, _time.GetUtcNow() - peer.ConnectedAt);
                return true;
            });
            Raise(PeerDisconnected, peer);
        }
    }

    private bool IsPermitted(PeerId peer) => !_banned.Contains(peer) && (_allowed is null || _allowed.Contains(peer));

    private SecureSessionOptions SessionOptions(TransportConnection connection, IPeerTrustProvider trust) =>
        _options.Session with { RemoteEndpoint = connection.RemoteEndpoint, TrustProvider = trust };

    private void RecordFailure(TransportAddress address, Exception error)
    {
        TimeSpan delay;
        lock (_gate)
        {
            delay = _backoff.Failure(address, _time.GetUtcNow());
        }

        Log.DialFailed(_logger, Short(address.ToString()), delay, error);
        InvokePolicy(() =>
        {
            _policy.OnConnectionFailed(address, error);
            return true;
        });
    }

    private void Raise(EventHandler<SwarmPeerEventArgs>? handler, SwarmPeer peer)
    {
        if (handler is null)
        {
            return;
        }

        try
        {
            handler(this, new SwarmPeerEventArgs(peer));
        }
        catch (Exception ex)
        {
            Log.HandlerFailed(_logger, ex);
        }
    }

    private bool InvokePolicy(Func<bool> call)
    {
        try
        {
            return call();
        }
        catch (Exception ex)
        {
            Log.PolicyFailed(_logger, ex);
            return false;
        }
    }

    private Task Track(Task task)
    {
        lock (_gate)
        {
            _background.Add(task);
        }

        _ = task.ContinueWith(
            t =>
            {
                lock (_gate)
                {
                    _background.Remove(t);
                }
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        return task;
    }

    private static string Short(string value) => value.Length <= 16 ? value : value[..16];

    private enum AdmitOutcome
    {
        Admitted,
        Duplicate,
        PeerLimit,
        NotPermitted,
        PolicyRejected,
        ShuttingDown,
    }

    private sealed class TopicState(DiscoveryTopic topic, SwarmJoinMode mode, CancellationTokenSource cancellation)
    {
        public DiscoveryTopic Topic { get; } = topic;

        public SwarmJoinMode Mode { get; set; } = mode;

        /// <summary>True once an announcement was attempted and not yet withdrawn; guarded by the swarm lock.</summary>
        public bool MayBeAnnounced { get; set; }

        public CancellationTokenSource Cancellation { get; } = cancellation;

        public Task? Loop { get; set; }
    }

    private sealed class DefaultPolicy : ISwarmPeerPolicy
    {
        public static readonly DefaultPolicy Instance = new();
    }

    /// <summary>Applies self, ban and allow-list checks during the handshake, before the configured trust provider.</summary>
    private sealed class SwarmTrustProvider(PeerSwarm swarm, IPeerTrustProvider inner) : IPeerTrustProvider
    {
        public bool RejectedSelf { get; private set; }

        public ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
        {
            if (peer.PeerId.Equals(swarm.LocalPeer))
            {
                RejectedSelf = true;
                return ValueTask.FromResult(PeerTrustResult.Rejected("Connection to self."));
            }

            lock (swarm._gate)
            {
                if (!swarm.IsPermitted(peer.PeerId))
                {
                    return ValueTask.FromResult(PeerTrustResult.Rejected("Banned or not on the allow list."));
                }
            }

            return inner.EvaluateAsync(peer, cancellationToken);
        }

        public ValueTask<bool> CommitAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default) => inner.CommitAsync(peer, cancellationToken);
    }

    private static partial class Log
    {
        [LoggerMessage(1, LogLevel.Information, "Joined topic {Topic} as {Mode}")]
        public static partial void Joined(ILogger logger, string topic, SwarmJoinMode mode);

        [LoggerMessage(2, LogLevel.Information, "Left topic {Topic}")]
        public static partial void Left(ILogger logger, string topic);

        [LoggerMessage(3, LogLevel.Warning, "Refreshing topic {Topic} failed")]
        public static partial void RefreshFailed(ILogger logger, string topic, Exception exception);

        [LoggerMessage(4, LogLevel.Debug, "Dial to {Address} failed; retry after {Delay}")]
        public static partial void DialFailed(ILogger logger, string address, TimeSpan delay, Exception exception);

        [LoggerMessage(5, LogLevel.Debug, "Inbound handshake from {Address} failed")]
        public static partial void InboundFailed(ILogger logger, string address, Exception exception);

        [LoggerMessage(6, LogLevel.Information, "Admitted peer {Peer} (initiator {IsInitiator}) at {Address}")]
        public static partial void Admitted(ILogger logger, string peer, bool isInitiator, string address);

        [LoggerMessage(7, LogLevel.Debug, "Did not admit peer {Peer}: {Outcome}")]
        public static partial void NotAdmitted(ILogger logger, string peer, AdmitOutcome outcome);

        [LoggerMessage(8, LogLevel.Information, "Peer {Peer} disconnected")]
        public static partial void Disconnected(ILogger logger, string peer);

        [LoggerMessage(9, LogLevel.Debug, "Address {Address} leads to this swarm; it is no longer dialed")]
        public static partial void SelfAddress(ILogger logger, string address);

        [LoggerMessage(10, LogLevel.Warning, "Inbound connection from {Address} dropped: limit reached")]
        public static partial void InboundDropped(ILogger logger, string address);

        [LoggerMessage(11, LogLevel.Warning, "Accepting a connection failed")]
        public static partial void AcceptFailed(ILogger logger, Exception exception);

        [LoggerMessage(12, LogLevel.Warning, "A swarm event handler failed")]
        public static partial void HandlerFailed(ILogger logger, Exception exception);

        [LoggerMessage(13, LogLevel.Warning, "The swarm peer policy failed; treating the call as a refusal")]
        public static partial void PolicyFailed(ILogger logger, Exception exception);

        [LoggerMessage(14, LogLevel.Debug, "Withdrawing the announcement of topic {Topic} failed")]
        public static partial void UnannounceFailed(ILogger logger, string topic, Exception exception);
    }
}
