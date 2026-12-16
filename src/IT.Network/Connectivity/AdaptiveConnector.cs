using System.Runtime.CompilerServices;

using IT.HyperDHT;
using IT.Identity;
using IT.Network.Multiplexing;
using IT.Network.Security;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Connectivity;

/// <summary>
/// Opens authenticated, recoverable connections over the best available path (docs/04-networking.md): a direct HyperDHT
/// connection first (holepunching, LAN or public address), then each configured dedicated blind relay in order, then (opt-in)
/// volunteer relays discovered on the DHT. Every path carries the same mandatory hybrid post-quantum <see cref="SecureSession"/>, so relays see only ciphertext. The resulting
/// <see cref="AdaptiveConnection"/> recovers lost transports through the same path order and, while relayed, keeps retrying
/// direct paths in the background and migrates when one succeeds.
/// </summary>
public sealed partial class AdaptiveConnector
{
    private readonly HyperDhtNode _node;
    private readonly HyperDhtKeyPair _keyPair;
    private readonly ISecureSessionProvider _provider;
    private readonly IdentityKey _identity;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger _logger;
    private readonly ConditionalWeakTable<SecureSession, TransportInfo> _transports = new();

    /// <summary>Creates a connector.</summary>
    /// <param name="node">The DHT node used for every transport attempt.</param>
    /// <param name="keyPair">The transport key pair this side connects with (not the PQC identity).</param>
    /// <param name="provider">The secure session provider; its handshake is mandatory on every path.</param>
    /// <param name="identity">The local PQC identity.</param>
    /// <param name="options">Path, upgrade and session options.</param>
    /// <param name="loggerFactory">Logger factory; logs contain path kinds and relay indexes, never keys or addresses.</param>
    public AdaptiveConnector(HyperDhtNode node, HyperDhtKeyPair keyPair, ISecureSessionProvider provider, IdentityKey identity,
        AdaptiveConnectionOptions? options = null, ILoggerFactory? loggerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(keyPair);
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(identity);
        options ??= AdaptiveConnectionOptions.Default;
        options.Validate();
        _node = node;
        _keyPair = keyPair;
        _provider = provider;
        _identity = identity;
        Options = options;
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<AdaptiveConnector>();
    }

    /// <summary>The options.</summary>
    public AdaptiveConnectionOptions Options { get; }

    /// <summary>
    /// Connects to the peer listening on <paramref name="remotePublicKey"/> and authenticates it as
    /// <paramref name="expectedPeer"/>, then starts a resumable logical session over the transport.
    /// </summary>
    /// <exception cref="IOException">No path reached the peer; the inner exception is the last path failure.</exception>
    /// <exception cref="SecureSessionException">A transport was reached but the handshake failed. Other paths are not tried.</exception>
    /// <exception cref="ResumableSessionException">The responder did not accept the logical session.</exception>
    public async Task<AdaptiveConnection> ConnectAsync(ReadOnlyMemory<byte> remotePublicKey, PeerId expectedPeer, CancellationToken cancellationToken = default)
    {
        if (remotePublicKey.Length != HyperDhtKeyPair.PublicKeyLength)
        {
            throw new ArgumentException($"The remote key is {HyperDhtKeyPair.PublicKeyLength} bytes.", nameof(remotePublicKey));
        }

        var target = new Target(remotePublicKey.ToArray(), expectedPeer);
        var transport = await OpenAsync(target, null, directOnly: false, cancellationToken).ConfigureAwait(false);
        var session = await ResumableSession.ConnectAsync(transport, (ticket, ct) => new ValueTask<SecureSession>(OpenAsync(target, ticket, directOnly: false, ct, recovery: true)),
            Options.Session, _loggerFactory.CreateLogger<ResumableSession>(), cancellationToken).ConfigureAwait(false);
        return new AdaptiveConnection(this, target, session, _loggerFactory.CreateLogger<AdaptiveConnection>());
    }

    internal bool TryGetTransport(SecureSession? session, out TransportInfo info)
    {
        info = null!;
        return session is not null && _transports.TryGetValue(session, out info!);
    }

    // Attempts are direct, the dedicated relays in order, then (if enabled) up to MaxVolunteerRelays discovered volunteers.
    // A recovery from a relayed path starts with that relay, then the other relays, and tries direct last, so a lost
    // transport is replaced within the recovery window; background upgrades find direct afterwards.
    internal async Task<SecureSession> OpenAsync(Target target, ResumptionTicket? ticket, bool directOnly, CancellationToken cancellationToken, bool recovery = false)
    {
        var lastRelay = recovery ? Volatile.Read(ref target.LastRelayIndex) : -1;
        var lastVolunteer = recovery ? Volatile.Read(ref target.LastVolunteerKey) : null;
        var relayFirst = !directOnly && (lastRelay >= 0 || lastVolunteer is not null);
        var candidates = new List<Candidate>();
        if (!directOnly)
        {
            if (lastVolunteer is not null)
            {
                candidates.Add(new Candidate(-1, lastVolunteer, RelayKind.Volunteer));
            }

            for (var i = 0; i < Options.Relays.Count; i++)
            {
                var index = lastRelay >= 0 ? (lastRelay + i) % Options.Relays.Count : i;
                candidates.Add(new Candidate(index, Options.Relays[index], RelayKind.Dedicated));
            }
        }

        if (!relayFirst)
        {
            candidates.Insert(0, new Candidate(-1, null, RelayKind.None));
        }

        Exception? last = null;
        var volunteersAdded = directOnly || !Options.UseVolunteerRelays;
        for (var attempt = 0; ; attempt++)
        {
            if (attempt == candidates.Count && !volunteersAdded)
            {
                volunteersAdded = true;
                var exclude = Options.Relays.Append(_keyPair.PublicKey).Append(target.RemotePublicKey);
                if (lastVolunteer is not null)
                {
                    exclude = exclude.Append(lastVolunteer);
                }

                try
                {
                    using var lookupTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    lookupTimeout.CancelAfter(Options.RelayConnectTimeout);
                    var volunteers = await VolunteerRelay.DiscoverAsync(_node, Options.MaxVolunteerRelays, exclude, lookupTimeout.Token).ConfigureAwait(false);
                    candidates.AddRange(volunteers.Select(v => new Candidate(-1, v, RelayKind.Volunteer)));
                    LogVolunteersFound(_logger, volunteers.Count);
                }
                catch (Exception e) when (IsPathFailure(e, cancellationToken))
                {
                    last = e;
                    LogVolunteerLookupFailed(_logger, e.GetType().Name);
                }
            }

            if (attempt == candidates.Count)
            {
                if (relayFirst && !directOnly)
                {
                    relayFirst = false;
                    candidates.Add(new Candidate(-1, null, RelayKind.None));
                }
                else
                {
                    break;
                }
            }

            var candidate = candidates[attempt];
            var timeout = candidate.Kind == RelayKind.None ? Options.DirectConnectTimeout : Options.RelayConnectTimeout;
            HyperDhtStream stream;
            ConnectionPath path;
            try
            {
                using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutSource.CancelAfter(timeout);
                var connectOptions = new HyperDhtConnectOptions { KeyPair = _keyPair, RelayKeepAlive = Options.RelayKeepAlive };
                Options.ConfigureConnect?.Invoke(connectOptions);
                connectOptions.KeyPair = _keyPair;
                connectOptions.RelayThrough = candidate.Relay;
                stream = await _node.ConnectAsync(target.RemotePublicKey, connectOptions, timeoutSource.Token).ConfigureAwait(false);
                try
                {
                    path = await stream.GetPathAsync(timeoutSource.Token).ConfigureAwait(false) == HyperDhtStreamPath.Relayed ? ConnectionPath.Relayed : ConnectionPath.Direct;
                }
                catch
                {
                    await stream.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            }
            catch (Exception e) when (IsPathFailure(e, cancellationToken))
            {
                last = e;
                LogPathFailed(_logger, candidate.Kind, candidate.Index, e.GetType().Name);
                continue;
            }

            if (directOnly && path != ConnectionPath.Direct)
            {
                // The responder chose a relay itself, so this attempt does not improve the path.
                await stream.DisposeAsync().ConfigureAwait(false);
                last = new IOException("The direct attempt was relayed by the responder.");
                LogPathFailed(_logger, candidate.Kind, candidate.Index, nameof(IOException));
                continue;
            }

            var resume = ticket is { IsConsumed: false };
            var session = resume
                ? await _provider.ResumeAsync(stream, _identity, ticket!, Options.Security, cancellationToken).ConfigureAwait(false)
                : await _provider.ConnectAsync(stream, _identity, target.ExpectedPeer, Options.Security, cancellationToken).ConfigureAwait(false);
            if (!session.Peer.PeerId.Equals(target.ExpectedPeer))
            {
                // A resumed handshake authenticates the ticket issuer; it must still be the peer this connection targets.
                await session.DisposeAsync().ConfigureAwait(false);
                throw new SecureSessionException(SecureSessionError.PeerIdentityMismatch, "The resumed session authenticated a different peer.");
            }

            // A relayed path we did not request was chosen by the responder.
            var kind = path == ConnectionPath.Relayed ? candidate.Kind : RelayKind.None;
            var relayIndex = kind == RelayKind.Dedicated ? candidate.Index : -1;
            _transports.AddOrUpdate(session, new TransportInfo(stream, path, relayIndex, kind));
            Volatile.Write(ref target.LastRelayIndex, relayIndex);
            Volatile.Write(ref target.LastVolunteerKey, kind == RelayKind.Volunteer ? candidate.Relay!.Value.ToArray() : null);
            LogPathOpened(_logger, path, kind, relayIndex, resume);
            return session;
        }

        throw new IOException(directOnly ? "No direct path to the peer is available." : "No direct or relayed path to the peer is available.", last);
    }
    private static bool IsPathFailure(Exception e, CancellationToken cancellationToken) =>
        e is HyperDhtException or IOException || (e is OperationCanceledException && !cancellationToken.IsCancellationRequested);

    internal sealed class Target(byte[] remotePublicKey, PeerId expectedPeer)
    {
        public byte[] RemotePublicKey { get; } = remotePublicKey;

        public PeerId ExpectedPeer { get; } = expectedPeer;

        // The dedicated relay of the latest transport, or -1.
        public int LastRelayIndex = -1;

        // The volunteer relay of the latest transport, or null.
        public byte[]? LastVolunteerKey;
    }

    internal sealed record TransportInfo(HyperDhtStream Stream, ConnectionPath Path, int RelayIndex, RelayKind RelayKind);

    private readonly record struct Candidate(int Index, ReadOnlyMemory<byte>? Relay, RelayKind Kind);

    [LoggerMessage(EventId = 7101, Level = LogLevel.Debug, Message = "Path attempt failed (relay kind {RelayKind}, relay index {RelayIndex}): {ErrorType}")]
    private static partial void LogPathFailed(ILogger logger, RelayKind relayKind, int relayIndex, string errorType);

    [LoggerMessage(EventId = 7102, Level = LogLevel.Information, Message = "Secure transport opened on a {Path} path (relay kind {RelayKind}, relay index {RelayIndex}, resumed handshake: {Resumed})")]
    private static partial void LogPathOpened(ILogger logger, ConnectionPath path, RelayKind relayKind, int relayIndex, bool resumed);

    [LoggerMessage(EventId = 7106, Level = LogLevel.Debug, Message = "Found {Count} volunteer relays")]
    private static partial void LogVolunteersFound(ILogger logger, int count);

    [LoggerMessage(EventId = 7107, Level = LogLevel.Debug, Message = "Volunteer relay lookup failed: {ErrorType}")]
    private static partial void LogVolunteerLookupFailed(ILogger logger, string errorType);
}
