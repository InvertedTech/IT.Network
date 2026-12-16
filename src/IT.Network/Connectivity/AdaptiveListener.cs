using System.Runtime.CompilerServices;
using System.Threading.Channels;

using IT.HyperDHT;
using IT.Identity;
using IT.Network.Multiplexing;
using IT.Network.Security;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Connectivity;

/// <summary>Options for <see cref="AdaptiveListener"/>.</summary>
public sealed record AdaptiveListenerOptions
{
    /// <summary>Default options.</summary>
    public static AdaptiveListenerOptions Default { get; } = new();

    /// <summary>
    /// Transport server options (firewall, holepunching, an optional relay the server itself relays through). Null uses the
    /// defaults.
    /// </summary>
    public HyperDhtServerOptions? Server { get; init; }

    /// <summary>
    /// Secure session options for every accepted handshake. <see cref="SecureSessionOptions.ResumptionTickets"/> is replaced
    /// by the listener's own store and <see cref="SecureSessionOptions.RemoteEndpoint"/> by the remote transport key, which
    /// keys the provider's per-peer rate limit.
    /// </summary>
    public SecureSessionOptions Security { get; init; } = SecureSessionOptions.Default;

    /// <summary>Resumable session bounds.</summary>
    public ResumableSessionOptions Session { get; init; } = ResumableSessionOptions.Default;

    /// <summary>Lifetime of the resumption tickets the listener issues. Defaults to <see cref="ResumptionTicketStore.DefaultLifetime"/>.</summary>
    public TimeSpan TicketLifetime { get; init; } = ResumptionTicketStore.DefaultLifetime;

    /// <summary>Most live logical sessions. Defaults to 1024.</summary>
    public int MaxSessions { get; init; } = 1024;

    /// <summary>Most transports in their handshake or hello at once; further transports are refused. Defaults to 64.</summary>
    public int MaxPendingHandshakes { get; init; } = 64;

    /// <summary>Most new logical sessions waiting for <see cref="AdaptiveListener.AcceptAsync"/>; further ones are closed. Defaults to 64.</summary>
    public int AcceptBacklog { get; init; } = 64;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Security);
        ArgumentNullException.ThrowIfNull(Session);
        if (MaxSessions < 1 || MaxPendingHandshakes < 1 || AcceptBacklog < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxSessions), "Limits must be positive.");
        }

        if (TicketLifetime <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(TicketLifetime), "TicketLifetime must be positive.");
        }
    }
}

/// <summary>
/// Accepts connections from <see cref="AdaptiveConnector"/> peers on any path (direct or through a blind relay): runs the
/// mandatory PQC handshake, issues resumption tickets, and attaches replacement transports (recoveries and migrations) to
/// their existing logical sessions. Only new logical sessions are returned by <see cref="AcceptAsync"/>.
/// </summary>
public sealed partial class AdaptiveListener : IAsyncDisposable
{
    private readonly HyperDhtServer _server;
    private readonly ISecureSessionProvider _provider;
    private readonly IdentityKey _identity;
    private readonly AdaptiveListenerOptions _options;
    private readonly ResumptionTicketStore _tickets;
    private readonly ResumableSessionListener _sessions;
    private readonly Channel<ResumableSession> _accepted;
    private readonly ConditionalWeakTable<SecureSession, HyperDhtStream> _transports = new();
    private readonly SemaphoreSlim _pending;
    private readonly CancellationTokenSource _stop = new();
    private readonly ILogger _logger;
    private readonly Lock _sync = new();
    private readonly HashSet<Task> _handshakes = [];
    private readonly Task _acceptLoop;
    private int _disposed;

    private AdaptiveListener(HyperDhtServer server, ISecureSessionProvider provider, IdentityKey identity, AdaptiveListenerOptions options, ILoggerFactory loggerFactory)
    {
        _server = server;
        _provider = provider;
        _identity = identity;
        _options = options;
        _tickets = new ResumptionTicketStore(options.TicketLifetime, maxTickets: Math.Max(options.MaxSessions * 4, 16), options.Session.TimeProvider);
        _sessions = new ResumableSessionListener(_tickets, options.Session, options.MaxSessions, loggerFactory.CreateLogger<ResumableSession>());
        _accepted = Channel.CreateBounded<ResumableSession>(new BoundedChannelOptions(options.AcceptBacklog) { SingleWriter = false });
        _pending = new SemaphoreSlim(options.MaxPendingHandshakes, options.MaxPendingHandshakes);
        _logger = loggerFactory.CreateLogger<AdaptiveListener>();
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    /// <summary>The transport public key peers connect to.</summary>
    public ReadOnlyMemory<byte> PublicKey => _server.PublicKey;

    /// <summary>Number of live logical sessions.</summary>
    public int Count => _sessions.Count;

    /// <summary>Starts listening on <paramref name="keyPair"/>.</summary>
    public static async Task<AdaptiveListener> StartAsync(HyperDhtNode node, HyperDhtKeyPair keyPair, ISecureSessionProvider provider, IdentityKey identity,
        AdaptiveListenerOptions? options = null, ILoggerFactory? loggerFactory = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(keyPair);
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(identity);
        options ??= AdaptiveListenerOptions.Default;
        options.Validate();
        var server = await node.ListenAsync(keyPair, options.Server, cancellationToken).ConfigureAwait(false);
        return new AdaptiveListener(server, provider, identity, options, loggerFactory ?? NullLoggerFactory.Instance);
    }

    /// <summary>Waits for the next new logical session. Replacement transports never surface here.</summary>
    /// <exception cref="ChannelClosedException">The listener was disposed or its server closed.</exception>
    public async Task<ResumableSession> AcceptAsync(CancellationToken cancellationToken = default) =>
        await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>The path of <paramref name="session"/>'s attached transport, or null while it is suspended or closed.</summary>
    public async Task<ConnectionPath?> GetPathAsync(ResumableSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        var transport = session.Transport;
        if (transport is null || !_transports.TryGetValue(transport, out var stream))
        {
            return null;
        }

        try
        {
            return await stream.GetPathAsync(cancellationToken).ConfigureAwait(false) == HyperDhtStreamPath.Relayed ? ConnectionPath.Relayed : ConnectionPath.Direct;
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            return null;
        }
    }

    /// <summary>Stops accepting, closes every logical session and the server.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        await _server.DisposeAsync().ConfigureAwait(false);
        await _acceptLoop.ConfigureAwait(false);
        Task[] handshakes;
        lock (_sync)
        {
            handshakes = [.. _handshakes];
        }

        await Task.WhenAll(handshakes).ConfigureAwait(false);
        _accepted.Writer.TryComplete();
        while (_accepted.Reader.TryRead(out var session))
        {
            await session.DisposeAsync().ConfigureAwait(false);
        }

        await _sessions.DisposeAsync().ConfigureAwait(false);
        _pending.Dispose();
        _stop.Dispose();
    }

    private async Task AcceptLoopAsync()
    {
        var token = _stop.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                var stream = await _server.AcceptAsync(token).ConfigureAwait(false);
                if (!_pending.Wait(0, CancellationToken.None))
                {
                    LogRefused(_logger);
                    await stream.DisposeAsync().ConfigureAwait(false);
                    continue;
                }

                var handshake = Task.Run(() => HandleAsync(stream, token), CancellationToken.None);
                lock (_sync)
                {
                    _handshakes.Add(handshake);
                }

                _ = handshake.ContinueWith(t =>
                {
                    lock (_sync)
                    {
                        _handshakes.Remove(t);
                    }
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or HyperDhtException or IOException or ChannelClosedException)
        {
            // Disposed, or the server closed.
        }
        finally
        {
            // On dispose, DisposeAsync completes the channel after the handshakes drain.
            if (!token.IsCancellationRequested)
            {
                _accepted.Writer.TryComplete();
            }
        }
    }

    private async Task HandleAsync(HyperDhtStream stream, CancellationToken cancellationToken)
    {
        try
        {
            var security = _options.Security with
            {
                ResumptionTickets = _tickets,
                RemoteEndpoint = Convert.ToHexString(stream.RemotePublicKey.Span),
            };
            SecureSession transport;
            try
            {
                transport = await _provider.AcceptAsync(stream, _identity, security, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                LogHandshakeFailed(_logger, e.GetType().Name);
                return;
            }

            _transports.AddOrUpdate(transport, stream);
            ResumableSession? session;
            try
            {
                session = await _sessions.AcceptAsync(transport, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                LogHandshakeFailed(_logger, e.GetType().Name);
                return;
            }

            if (session is not null && !_accepted.Writer.TryWrite(session))
            {
                LogRefused(_logger);
                await session.DisposeAsync().ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _pending.Release();
        }
    }

    [LoggerMessage(EventId = 7111, Level = LogLevel.Warning, Message = "Refused a transport: the handshake or accept backlog is full")]
    private static partial void LogRefused(ILogger logger);

    [LoggerMessage(EventId = 7112, Level = LogLevel.Debug, Message = "Rejected an incoming transport: {ErrorType}")]
    private static partial void LogHandshakeFailed(ILogger logger, string errorType);
}
