using System.Security.Cryptography;

using IT.HyperDHT;
using IT.Network.Abstractions;
using IT.Network.Discovery;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Connectivity;

/// <summary>Options for <see cref="VolunteerRelay"/>.</summary>
public sealed record VolunteerRelayOptions
{
    /// <summary>
    /// The relay limits. The defaults are deliberately tight because a volunteer is publicly discoverable and serves
    /// strangers: 64 clients (2 per key), 16 pairs (2 per key), 32 pending pairings, a 30 s idle timeout, 5 minute bans,
    /// 1 MiB/s per pair and 4 MiB/s across the relay.
    /// </summary>
    public HyperDhtRelayOptions Limits { get; init; } = TightLimits();

    /// <summary>How often the announcement is refreshed. Defaults to 5 minutes (the swarm refresh interval).</summary>
    public TimeSpan AnnounceInterval { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>The clock for the refresh loop.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Creates the default tight volunteer limits.</summary>
    public static HyperDhtRelayOptions TightLimits() => new()
    {
        MaxSessions = 64,
        MaxSessionsPerKey = 2,
        MaxPairs = 16,
        MaxPairsPerKey = 2,
        MaxPendingPairings = 32,
        PairingTimeout = TimeSpan.FromSeconds(15),
        IdleTimeout = TimeSpan.FromSeconds(30),
        BanDuration = TimeSpan.FromMinutes(5),
        MaxPairBytesPerSecond = 1024 * 1024,
        MaxRelayBytesPerSecond = 4 * 1024 * 1024,
    };
}

/// <summary>
/// An opt-in volunteer blind relay: a native relay with tight limits, announced on the well-known
/// <see cref="Topic"/> so that peers with <see cref="AdaptiveConnectionOptions.UseVolunteerRelays"/> can find it. Nothing
/// volunteers unless the application starts one.
/// </summary>
/// <remarks>
/// <para>Volunteering is an abuse and privacy trade-off. The relay key and the node's IP address become publicly
/// discoverable by anyone who looks up the topic, strangers can consume the configured bandwidth, and the relay observes
/// the metadata described in apps/IT.Network.Relay/README.md (relayed peers' transport keys and addresses, timing and
/// volume). It never sees payload: every relayed connection carries an end-to-end hybrid post-quantum session.</para>
/// <para>Use a dedicated relay key pair, not the node's connection key pair, so that volunteering does not link the
/// relay to the application's peer identity or transport key.</para>
/// </remarks>
public sealed partial class VolunteerRelay : IAsyncDisposable
{
    /// <summary>The topic name, owner to confirm: <c>it.network/volunteer-relay/v1</c>.</summary>
    public const string TopicName = "it.network/volunteer-relay/v1";

    private static readonly TimeSpan UnannounceTimeout = TimeSpan.FromSeconds(5);

    private readonly HyperDhtNode _node;
    private readonly HyperDhtKeyPair _keyPair;
    private readonly VolunteerRelayOptions _options;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;
    private int _disposed;
    private int _announcements;

    private VolunteerRelay(HyperDhtNode node, HyperDhtKeyPair keyPair, HyperDhtRelay relay, VolunteerRelayOptions options, ILogger logger)
    {
        _node = node;
        _keyPair = keyPair;
        Relay = relay;
        _options = options;
        _logger = logger;
        _loop = Task.Run(AnnounceLoopAsync);
    }

    /// <summary>The well-known public discovery topic on which volunteers announce (<see cref="TopicName"/>).</summary>
    public static DiscoveryTopic Topic { get; } = DiscoveryTopics.Public(TopicName);

    /// <summary>The running native relay (public key, statistics).</summary>
    public HyperDhtRelay Relay { get; }

    /// <summary>Number of successful announcements so far.</summary>
    public int Announcements => Volatile.Read(ref _announcements);

    /// <summary>
    /// Starts a relay under <paramref name="relayKeyPair"/> on <paramref name="node"/>, announces it once (failure throws
    /// and stops the relay) and keeps refreshing the announcement until disposed.
    /// </summary>
    /// <exception cref="HyperDhtException">The relay could not start or the first announcement failed.</exception>
    public static async Task<VolunteerRelay> StartAsync(HyperDhtNode node, HyperDhtKeyPair relayKeyPair, VolunteerRelayOptions? options = null,
        ILoggerFactory? loggerFactory = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(relayKeyPair);
        options ??= new VolunteerRelayOptions();
        ArgumentNullException.ThrowIfNull(options.Limits);
        ArgumentNullException.ThrowIfNull(options.TimeProvider);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.AnnounceInterval, TimeSpan.Zero, nameof(options.AnnounceInterval));

        var relay = await node.StartRelayAsync(relayKeyPair, options.Limits, cancellationToken).ConfigureAwait(false);
        try
        {
            await node.AnnounceAsync(Topic.Value, relayKeyPair, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await relay.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        var logger = (loggerFactory ?? NullLoggerFactory.Instance).CreateLogger<VolunteerRelay>();
        LogStarted(logger);
        var volunteer = new VolunteerRelay(node, relayKeyPair, relay, options, logger);
        Interlocked.Increment(ref volunteer._announcements);
        return volunteer;
    }

    /// <summary>
    /// Looks up volunteer relays on <see cref="Topic"/>: at most <paramref name="max"/> distinct keys, in random order so
    /// clients spread across volunteers and an announcer cannot choose its position, excluding <paramref name="exclude"/>.
    /// </summary>
    /// <exception cref="HyperDhtException">The lookup failed.</exception>
    public static async Task<IReadOnlyList<ReadOnlyMemory<byte>>> DiscoverAsync(HyperDhtNode node, int max,
        IEnumerable<ReadOnlyMemory<byte>>? exclude = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentOutOfRangeException.ThrowIfLessThan(max, 1);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var key in exclude ?? [])
        {
            seen.Add(Convert.ToHexString(key.Span));
        }

        var found = new List<ReadOnlyMemory<byte>>();
        var replies = await node.LookupAsync(Topic.Value, cancellationToken).ConfigureAwait(false);
        foreach (var reply in replies)
        {
            foreach (var peer in reply.Peers)
            {
                if (peer.PublicKey.Length == HyperDhtKeyPair.PublicKeyLength && seen.Add(Convert.ToHexString(peer.PublicKey.Span)))
                {
                    found.Add(peer.PublicKey);
                }
            }
        }

        var shuffled = found.ToArray();
        RandomNumberGenerator.Shuffle(shuffled.AsSpan());
        return shuffled.Length <= max ? shuffled : shuffled[..max];
    }

    /// <summary>Stops refreshing, withdraws the announcement (best effort, bounded) and stops the relay.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        await _loop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        try
        {
            using var timeout = new CancellationTokenSource(UnannounceTimeout);
            await _node.UnannounceAsync(Topic.Value, _keyPair, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is HyperDhtException or OperationCanceledException or ObjectDisposedException)
        {
            // The record expires from the DHT by itself.
            LogUnannounceFailed(_logger, e.GetType().Name);
        }

        await Relay.DisposeAsync().ConfigureAwait(false);
        _stop.Dispose();
        LogStopped(_logger);
    }

    private async Task AnnounceLoopAsync()
    {
        var token = _stop.Token;
        while (!token.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_options.AnnounceInterval, _options.TimeProvider, token).ConfigureAwait(false);
                await _node.AnnounceAsync(Topic.Value, _keyPair, token).ConfigureAwait(false);
                Interlocked.Increment(ref _announcements);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e) when (e is HyperDhtException or ObjectDisposedException)
            {
                LogAnnounceFailed(_logger, e.GetType().Name);
                if (e is ObjectDisposedException)
                {
                    return;
                }
            }
        }
    }

    [LoggerMessage(EventId = 7121, Level = LogLevel.Information, Message = "Volunteer relay started and announced")]
    private static partial void LogStarted(ILogger logger);

    [LoggerMessage(EventId = 7122, Level = LogLevel.Warning, Message = "Volunteer relay announcement failed ({ErrorType}); retrying at the next interval")]
    private static partial void LogAnnounceFailed(ILogger logger, string errorType);

    [LoggerMessage(EventId = 7123, Level = LogLevel.Debug, Message = "Volunteer relay withdrawal failed ({ErrorType})")]
    private static partial void LogUnannounceFailed(ILogger logger, string errorType);

    [LoggerMessage(EventId = 7124, Level = LogLevel.Information, Message = "Volunteer relay stopped")]
    private static partial void LogStopped(ILogger logger);
}
