using System.Threading.Channels;

using IT.HyperDHT;
using IT.Network.Multiplexing;
using IT.Network.Security;

using Microsoft.Extensions.Logging;

namespace IT.Network.Connectivity;

/// <summary>
/// A recoverable logical session opened by <see cref="AdaptiveConnector"/>, with the path it currently uses. While the path
/// is relayed it watches for an in-place transport upgrade and periodically retries a direct connection (exponential
/// backoff); a successful direct connection runs a fresh hybrid handshake (resumed with the latest ticket when one is
/// available) and the session migrates to it without losing or duplicating bytes. Use <see cref="Session"/> for I/O, for
/// example under a <see cref="Multiplexer"/>.
/// </summary>
public sealed partial class AdaptiveConnection : IAsyncDisposable
{
    private readonly AdaptiveConnector _connector;
    private readonly AdaptiveConnector.Target _target;
    private readonly ILogger _logger;
    private readonly Channel<bool> _wake = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private readonly CancellationTokenSource _stop = new();
    private readonly Lock _sync = new();
    private readonly Task _loop;
    private SecureSession? _transport;
    private HyperDhtStream? _stream;
    private ConnectionPath _path;
    private int _relayIndex;
    private RelayKind _relayKind;
    private bool _migrating;
    private int _migrations;
    private int _upgradeAttempts;
    private int _upgradeFailures;
    private int _disposed;

    internal AdaptiveConnection(AdaptiveConnector connector, AdaptiveConnector.Target target, ResumableSession session, ILogger logger)
    {
        _connector = connector;
        _target = target;
        _logger = logger;
        Session = session;
        var transport = session.Transport;
        if (connector.TryGetTransport(transport, out var info))
        {
            _transport = transport;
            _stream = info.Stream;
            _path = info.Path;
            _relayIndex = info.RelayIndex;
            _relayKind = info.RelayKind;
        }
        else
        {
            _path = ConnectionPath.Relayed;
            _relayIndex = -1;
        }

        session.StateChanged += OnStateChanged;
        _loop = Task.Run(RunAsync);
    }

    /// <summary>The logical session. Disposing the connection disposes it.</summary>
    public ResumableSession Session { get; }

    /// <summary>The path of the attached transport (or of the last one while suspended).</summary>
    public ConnectionPath Path
    {
        get
        {
            lock (_sync)
            {
                return _path;
            }
        }
    }

    /// <summary>
    /// The index in <see cref="AdaptiveConnectionOptions.Relays"/> of the dedicated relay in use, or -1 on a direct path, a
    /// volunteer relay or a relay chosen by the responder.
    /// </summary>
    public int RelayIndex
    {
        get
        {
            lock (_sync)
            {
                return _relayIndex;
            }
        }
    }

    /// <summary>The kind of relay in use (<see cref="RelayKind.None"/> on a direct path or a relay chosen by the responder).</summary>
    public RelayKind RelayKind
    {
        get
        {
            lock (_sync)
            {
                return _relayKind;
            }
        }
    }

    /// <summary>Number of successful migrations to a direct transport opened by the background upgrade.</summary>
    public int Migrations => Volatile.Read(ref _migrations);

    /// <summary>Number of background direct upgrade attempts.</summary>
    public int UpgradeAttempts => Volatile.Read(ref _upgradeAttempts);

    /// <summary>Number of failed background direct upgrade attempts (the connection stayed on its relay).</summary>
    public int UpgradeFailures => Volatile.Read(ref _upgradeFailures);

    /// <summary>Raised from a background task when the path changes or a replacement transport is attached.</summary>
    public event EventHandler<ConnectionPathChangedEventArgs>? PathChanged;

    /// <summary>Raised from a background task when a direct upgrade attempt fails; the connection stays relayed.</summary>
    public event EventHandler<DirectUpgradeFailedEventArgs>? DirectUpgradeFailed;

    /// <summary>Stops the upgrade loop and closes the logical session.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Session.StateChanged -= OnStateChanged;
        await _stop.CancelAsync().ConfigureAwait(false);
        try
        {
            await _loop.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        await Session.DisposeAsync().ConfigureAwait(false);
        _stop.Dispose();
    }

    private void OnStateChanged(object? sender, ResumableSessionState state) => _wake.Writer.TryWrite(true);

    private async Task RunAsync()
    {
        var options = _connector.Options;
        var time = options.TimeProvider;
        var delay = options.InitialUpgradeDelay;
        var attempt = 0;
        var nextUpgrade = time.GetUtcNow() + delay;
        var token = _stop.Token;
        try
        {
            while (!token.IsCancellationRequested && Session.State != ResumableSessionState.Closed)
            {
                Refresh();
                HyperDhtStream? stream;
                ConnectionPath path;
                lock (_sync)
                {
                    stream = _stream;
                    path = _path;
                }

                if (path == ConnectionPath.Direct)
                {
                    delay = options.InitialUpgradeDelay;
                    attempt = 0;
                    nextUpgrade = time.GetUtcNow() + delay;
                }
                else if (stream is not null && Session.State == ResumableSessionState.Connected)
                {
                    if (await IsUpgradedInPlaceAsync(stream, token).ConfigureAwait(false))
                    {
                        SetPath(ConnectionPath.Direct, -1, RelayKind.None, ConnectionPathChangeReason.TransportUpgraded, stream);
                        continue;
                    }

                    if (options.DirectUpgrade && time.GetUtcNow() >= nextUpgrade)
                    {
                        attempt++;
                        Interlocked.Increment(ref _upgradeAttempts);
                        try
                        {
                            lock (_sync)
                            {
                                _migrating = true;
                            }

                            await Session.MigrateAsync((ticket, ct) => new ValueTask<SecureSession>(_connector.OpenAsync(_target, ticket, directOnly: true, ct)), token)
                                .ConfigureAwait(false);
                            Refresh();
                            continue;
                        }
                        catch (Exception e) when (!token.IsCancellationRequested && e is not ObjectDisposedException)
                        {
                            Interlocked.Increment(ref _upgradeFailures);
                            delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, options.MaxUpgradeDelay.Ticks));
                            nextUpgrade = time.GetUtcNow() + delay;
                            LogUpgradeFailed(_logger, attempt, delay, e.GetType().Name);
                            Raise(DirectUpgradeFailed, new DirectUpgradeFailedEventArgs(attempt, delay, e.GetType().Name));
                        }
                        finally
                        {
                            lock (_sync)
                            {
                                _migrating = false;
                            }
                        }
                    }
                }

                var wait = options.PathCheckInterval;
                if (path == ConnectionPath.Relayed && options.DirectUpgrade && stream is not null && Session.State == ResumableSessionState.Connected)
                {
                    var untilUpgrade = nextUpgrade - time.GetUtcNow();
                    wait = untilUpgrade < wait ? (untilUpgrade > TimeSpan.Zero ? untilUpgrade : TimeSpan.FromMilliseconds(1)) : wait;
                }

                using var waitSource = CancellationTokenSource.CreateLinkedTokenSource(token);
                var woken = _wake.Reader.WaitToReadAsync(waitSource.Token).AsTask();
                var timer = Task.Delay(wait, time, waitSource.Token);
                await Task.WhenAny(woken, timer).ConfigureAwait(false);
                await waitSource.CancelAsync().ConfigureAwait(false);
                _wake.Reader.TryRead(out _);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException)
        {
            // The session closed while an operation was running.
        }
    }

    private static async Task<bool> IsUpgradedInPlaceAsync(HyperDhtStream stream, CancellationToken cancellationToken)
    {
        try
        {
            return await stream.GetPathAsync(cancellationToken).ConfigureAwait(false) == HyperDhtStreamPath.UpgradedToDirect;
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // The transport closed; the session's recovery replaces it.
            return false;
        }
    }

    private void Refresh()
    {
        var transport = Session.Transport;
        if (transport is null || !_connector.TryGetTransport(transport, out var info))
        {
            return;
        }

        bool migrating;
        lock (_sync)
        {
            if (ReferenceEquals(transport, _transport))
            {
                return;
            }

            _transport = transport;
            migrating = _migrating;
        }

        if (migrating && info.Path == ConnectionPath.Direct)
        {
            Interlocked.Increment(ref _migrations);
        }

        SetPath(info.Path, info.RelayIndex, info.RelayKind, migrating ? ConnectionPathChangeReason.Migrated : ConnectionPathChangeReason.Recovered, info.Stream);
    }

    private void SetPath(ConnectionPath path, int relayIndex, RelayKind relayKind, ConnectionPathChangeReason reason, HyperDhtStream stream)
    {
        lock (_sync)
        {
            _path = path;
            _relayIndex = relayIndex;
            _relayKind = relayKind;
            _stream = reason == ConnectionPathChangeReason.TransportUpgraded ? null : stream;
        }

        LogPathChanged(_logger, path, relayKind, relayIndex, reason);
        Raise(PathChanged, new ConnectionPathChangedEventArgs(path, relayIndex, relayKind, reason));
    }

    private void Raise<T>(EventHandler<T>? handler, T args)
    {
        try
        {
            handler?.Invoke(this, args);
        }
        catch (Exception e)
        {
            LogHandlerFailed(_logger, e.GetType().Name);
        }
    }

    [LoggerMessage(EventId = 7103, Level = LogLevel.Information, Message = "Connection path is now {Path} (relay kind {RelayKind}, relay index {RelayIndex}, reason: {Reason})")]
    private static partial void LogPathChanged(ILogger logger, ConnectionPath path, RelayKind relayKind, int relayIndex, ConnectionPathChangeReason reason);

    [LoggerMessage(EventId = 7104, Level = LogLevel.Information, Message = "Direct upgrade attempt {Attempt} failed ({ErrorType}); retrying in {Delay}")]
    private static partial void LogUpgradeFailed(ILogger logger, int attempt, TimeSpan delay, string errorType);

    [LoggerMessage(EventId = 7105, Level = LogLevel.Warning, Message = "A connection event handler threw {ErrorType}")]
    private static partial void LogHandlerFailed(ILogger logger, string errorType);
}
