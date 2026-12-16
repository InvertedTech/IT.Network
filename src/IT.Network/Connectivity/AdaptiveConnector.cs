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
/// connection first (holepunching, LAN or public address), then each configured dedicated blind relay in order. Every path
/// carries the same mandatory hybrid post-quantum <see cref="SecureSession"/>, so relays see only ciphertext. The resulting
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

    // Attempts are direct then relays in order. A recovery from a relayed path starts with that relay, then the others,
    // and tries direct last, so a lost transport is replaced within the recovery window; background upgrades find direct.
    internal async Task<SecureSession> OpenAsync(Target target, ResumptionTicket? ticket, bool directOnly, CancellationToken cancellationToken, bool recovery = false)
    {
        var attempts = directOnly ? 1 : 1 + Options.Relays.Count;
        var first = recovery ? Volatile.Read(ref target.LastRelayIndex) : -1;
        Exception? last = null;
        for (var attempt = 0; attempt < attempts; attempt++)
        {
            var relayIndex = first < 0 ? attempt - 1 : attempt == attempts - 1 ? -1 : (first + attempt) % Options.Relays.Count;
            var timeout = relayIndex < 0 ? Options.DirectConnectTimeout : Options.RelayConnectTimeout;
            HyperDhtStream stream;
            ConnectionPath path;
            try
            {
                using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutSource.CancelAfter(timeout);
                var connectOptions = new HyperDhtConnectOptions { KeyPair = _keyPair, RelayKeepAlive = Options.RelayKeepAlive };
                Options.ConfigureConnect?.Invoke(connectOptions);
                connectOptions.KeyPair = _keyPair;
                connectOptions.RelayThrough = relayIndex < 0 ? (ReadOnlyMemory<byte>?)null : Options.Relays[relayIndex];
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
                LogPathFailed(_logger, relayIndex, e.GetType().Name);
                continue;
            }

            if (directOnly && path != ConnectionPath.Direct)
            {
                // The responder chose a relay itself, so this attempt does not improve the path.
                await stream.DisposeAsync().ConfigureAwait(false);
                last = new IOException("The direct attempt was relayed by the responder.");
                LogPathFailed(_logger, relayIndex, nameof(IOException));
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

            _transports.AddOrUpdate(session, new TransportInfo(stream, path, path == ConnectionPath.Relayed ? relayIndex : -1));
            Volatile.Write(ref target.LastRelayIndex, path == ConnectionPath.Relayed ? relayIndex : -1);
            LogPathOpened(_logger, path, path == ConnectionPath.Relayed ? relayIndex : -1, resume);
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

        // The relay of the latest transport, or -1 when direct (or relayed by the responder's choice).
        public int LastRelayIndex = -1;
    }

    internal sealed record TransportInfo(HyperDhtStream Stream, ConnectionPath Path, int RelayIndex);

    [LoggerMessage(EventId = 7101, Level = LogLevel.Debug, Message = "Path attempt failed (relay index {RelayIndex}, -1 is direct): {ErrorType}")]
    private static partial void LogPathFailed(ILogger logger, int relayIndex, string errorType);

    [LoggerMessage(EventId = 7102, Level = LogLevel.Information, Message = "Secure transport opened on a {Path} path (relay index {RelayIndex}, resumed handshake: {Resumed})")]
    private static partial void LogPathOpened(ILogger logger, ConnectionPath path, int relayIndex, bool resumed);
}
